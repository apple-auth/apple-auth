#include <apple_auth/fairplay.hpp>
#include <apple_auth/session_crypto.hpp>

// SINF framing and validation are adapted from hyperion-cs/Appleseum
// (Apache-2.0); see THIRD_PARTY_NOTICES.md.

#include "client/client_internal.hpp"
#include "fairplay/keybag.hpp"
#include "fairplay/sidb.hpp"

#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <utility>

namespace apple_auth {
namespace {
using netdetail::require;

struct WipeBytes {
    Bytes& value;

    ~WipeBytes() {
        if (!value.empty()) {
            mbedtls_platform_zeroize(value.data(), value.size());
        }
    }
};

struct Atom {
    std::array<char, 4> tag{};
    std::size_t begin{}, end{};
};

std::uint32_t be32(ByteView value, std::size_t offset) {
    require(offset <= value.size() && value.size() - offset >= 4, "Truncated FairPlay field");
    return std::uint32_t(value[offset]) << 24 | std::uint32_t(value[offset + 1]) << 16 |
           std::uint32_t(value[offset + 2]) << 8 | value[offset + 3];
}

std::vector<Atom> atoms(ByteView value, std::size_t begin, std::size_t end) {
    require(begin <= end && end <= value.size(), "Invalid FairPlay atom bounds");
    std::vector<Atom> result;
    for (auto position = begin; position < end;) {
        require(end - position >= 8, "Truncated FairPlay atom");
        const auto size = be32(value, position);
        require(size >= 8 && size <= end - position, "Invalid FairPlay atom size");
        Atom atom;
        std::copy_n(
            reinterpret_cast<const char*>(value.data() + position + 4), 4, atom.tag.begin());
        atom.begin = position + 8;
        atom.end = position + size;
        result.push_back(atom);
        position += size;
    }
    return result;
}

ByteView unique(ByteView raw, const std::vector<Atom>& values, std::string_view tag) {
    const Atom* found = nullptr;
    for (const auto& value : values) {
        if (std::equal(value.tag.begin(), value.tag.end(), tag.begin(), tag.end())) {
            require(!found, "Duplicate FairPlay atom");
            found = &value;
        }
    }
    require(found, "Missing FairPlay atom");
    return raw.subspan(found->begin, found->end - found->begin);
}

void append_be32(Bytes& output, std::uint32_t value) {
    output.push_back(std::uint8_t(value >> 24));
    output.push_back(std::uint8_t(value >> 16));
    output.push_back(std::uint8_t(value >> 8));
    output.push_back(std::uint8_t(value));
}

void append_atom(Bytes& output, std::string_view tag, ByteView data) {
    require(tag.size() == 4 && data.size() <= 0xffffffffu - 8, "Invalid FairPlay atom");
    append_be32(output, std::uint32_t(data.size() + 8));
    output.insert(output.end(), tag.begin(), tag.end());
    output.insert(output.end(), data.begin(), data.end());
}

Bytes clean_rights(ByteView source, std::uint64_t dsid) {
    require(source.size() >= 64 && source.size() % 8 == 0, "Invalid SINF rights field");
    Bytes result(source.begin(), source.end());
    bool found_high = false;
    std::size_t mode_end = std::string::npos, opaque = std::string::npos;
    for (std::size_t offset = 0; offset < result.size(); offset += 8) {
        const std::string_view tag(reinterpret_cast<const char*>(result.data() + offset), 4);
        if (tag == "tran") {
            std::fill_n(result.begin() + std::ptrdiff_t(offset + 4), 4, std::uint8_t{});
        } else if (tag == "hi32") {
            const auto high = std::uint32_t(dsid >> 32);
            for (unsigned i = 0; i < 4; ++i) {
                result[offset + 4 + i] = std::uint8_t(high >> (24 - 8 * i));
            }
            found_high = true;
        } else if (tag == "mode") {
            mode_end = offset + 8;
        } else if (opaque == std::string::npos &&
                   std::any_of(result.begin() + std::ptrdiff_t(offset),
                               result.begin() + std::ptrdiff_t(offset + 4),
                               [](std::uint8_t value) {
                                   return value < 0x20 || value > 0x7e;
                               })) {
            opaque = offset;
        }
    }
    const auto high = std::uint32_t(dsid >> 32);
    if (!found_high && high != 0) {
        const auto position = mode_end != std::string::npos ? mode_end
                              : opaque != std::string::npos ? opaque
                                                            : result.size();
        std::array<std::uint8_t, 8> field{'h',
                                          'i',
                                          '3',
                                          '2',
                                          std::uint8_t(high >> 24),
                                          std::uint8_t(high >> 16),
                                          std::uint8_t(high >> 8),
                                          std::uint8_t(high)};
        result.insert(result.begin() + std::ptrdiff_t(position), field.begin(), field.end());
    }
    return result;
}

struct Model {
    Block key{};
    Block whitening{};
    std::array<std::uint8_t, 16 * 256> decode{};

    explicit Model(ByteView source) {
        require(source.size() == key.size(), "FairPlay model key must contain 16 bytes");
        std::copy(source.begin(), source.end(), key.begin());
        for (std::size_t row = 0; row < 16; ++row) {
            for (std::size_t value = 0; value < 256; ++value) {
                decode[row * 256 + value] = std::uint8_t(value);
            }
        }
    }

    Model(Model&&) = default;
    Model& operator=(Model&&) = default;
    Model(const Model&) = delete;
    Model& operator=(const Model&) = delete;

    ~Model() {
        mbedtls_platform_zeroize(key.data(), key.size());
        mbedtls_platform_zeroize(whitening.data(), whitening.size());
        mbedtls_platform_zeroize(decode.data(), decode.size());
    }
};

struct RecipeData {
    Block key{}, inner_iv{};
    Bytes rights;
};

RecipeData decrypt_recipe(ByteView raw,
                          std::uint32_t expected_user,
                          std::uint32_t expected_key,
                          const Model& model) {
    const auto root = atoms(raw, 0, raw.size());
    require(root.size() == 1 && std::string_view(root[0].tag.data(), 4) == "sinf",
            "Invalid SINF root");
    const auto outer = atoms(raw, root[0].begin, root[0].end);
    const auto scheme_raw = unique(raw, outer, "schi");
    const auto scheme = atoms(scheme_raw, 0, scheme_raw.size());
    const auto user = unique(scheme_raw, scheme, "user");
    const auto key_id = unique(scheme_raw, scheme, "key ");
    const auto outer_iv = unique(scheme_raw, scheme, "iviv");
    const auto rights = unique(scheme_raw, scheme, "righ");
    const auto name = unique(scheme_raw, scheme, "name");
    const auto private_record = unique(scheme_raw, scheme, "priv");
    require(user.size() == 4 && key_id.size() == 4 && outer_iv.size() == 16 && name.size() == 256,
            "Invalid SINF fields");
    require(be32(user, 0) == expected_user && be32(key_id, 0) == expected_key,
            "SINF does not match FairPlay enrollment");
    require(private_record.size() >= 48, "Invalid SINF private record");
    const auto trailer = (private_record.size() - 16) % 16;
    require((trailer == 0 || trailer == 8) &&
                std::all_of(private_record.end() - std::ptrdiff_t(trailer),
                            private_record.end(),
                            [](std::uint8_t value) {
                                return value == 0;
                            }),
            "Invalid SINF private trailer");

    Bytes logical(private_record.size() - trailer);
    for (std::size_t i = 0; i < logical.size(); ++i) {
        const auto row = i % 16;
        logical[i] = model.decode[row * 256 + (private_record[i] ^ model.whitening[row])];
    }
    Block logical_iv{};
    std::copy_n(logical.begin(), 16, logical_iv.begin());
    Bytes plain(logical.size() - 16 + trailer);
    WipeBytes wipe_plain{plain};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    require(mbedtls_aes_setkey_dec(&aes, model.key.data(), 128) == 0,
            "Cannot initialize FairPlay cipher");
    auto iv = logical_iv;
    const auto cipher_size = logical.size() - 16;
    const auto status = mbedtls_aes_crypt_cbc(
        &aes, MBEDTLS_AES_DECRYPT, cipher_size, iv.data(), logical.data() + 16, plain.data());
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(logical.data(), logical.size());
    require(status == 0, "Cannot decrypt SINF private record");

    // Authenticate the otherwise unauthenticated CBC result against the public SINF fields.
    Block first{}, header{};
    for (std::size_t i = 0; i < 16; ++i) {
        first[i] = model.decode[i * 256 + (private_record[i] ^ model.whitening[i])];
    }
    mbedtls_aes_init(&aes);
    require(mbedtls_aes_setkey_dec(&aes, model.key.data(), 128) == 0 &&
                mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_DECRYPT, first.data(), header.data()) == 0,
            "Cannot verify SINF private record");
    mbedtls_aes_free(&aes);
    const auto name_end = std::find(name.begin(), name.end(), std::uint8_t(0));
    Bytes digest_input(name.begin(), name_end);
    digest_input.insert(digest_input.end(), outer_iv.begin(), outer_iv.end());
    Block digest{};
    const auto* md5 = mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    require(md5 && mbedtls_md(md5, digest_input.data(), digest_input.size(), digest.data()) == 0,
            "Cannot hash SINF header");
    constexpr Block expected{'i', 't', 'u', 'n', 0, 0, 0, 12, 'v', 'e', 'r', 's', 0, 0, 0, 1};
    for (std::size_t i = 0; i < 16; ++i) {
        header[i] ^= digest[i];
    }
    require(header == expected, "SINF private header verification failed");

    const ByteView plain_view(plain);
    const auto inner = atoms(plain_view, 0, plain.size());
    require(inner.size() == 5 && std::string_view(inner[0].tag.data(), 4) == "key " &&
                std::string_view(inner[1].tag.data(), 4) == "iviv" &&
                std::string_view(inner[2].tag.data(), 4) == "tmpr" &&
                std::string_view(inner[3].tag.data(), 4) == "righ" &&
                std::string_view(inner[4].tag.data(), 4) == "name",
            "Invalid SINF private fields");
    const auto content = plain_view.subspan(inner[0].begin, inner[0].end - inner[0].begin);
    const auto inner_rights = plain_view.subspan(inner[3].begin, inner[3].end - inner[3].begin);
    const auto inner_name = plain_view.subspan(inner[4].begin, inner[4].end - inner[4].begin);
    require(content.size() == 16 && inner_rights.size() == rights.size() &&
                inner_name.size() == name.size() && std::ranges::equal(rights, inner_rights) &&
                std::ranges::equal(name, inner_name),
            "SINF private fields do not match license");
    const auto decoded_inner_iv = plain_view.subspan(inner[1].begin, inner[1].end - inner[1].begin);
    require(decoded_inner_iv.size() == 16, "Invalid SINF private IV");
    RecipeData result;
    std::copy(content.begin(), content.end(), result.key.begin());
    std::copy(decoded_inner_iv.begin(), decoded_inner_iv.end(), result.inner_iv.begin());
    result.rights = clean_rights(rights, 0);
    return result;
}

Bytes encode_private(ByteView plain, const Model& model, Block iv) {
    require(plain.size() >= 32, "Invalid FairPlay private plaintext");
    const auto trailer = plain.size() % 16;
    require((trailer == 0 || trailer == 8) && std::all_of(plain.end() - std::ptrdiff_t(trailer),
                                                          plain.end(),
                                                          [](std::uint8_t value) {
                                                              return value == 0;
                                                          }),
            "Invalid FairPlay private plaintext trailer");
    const auto body_size = plain.size() - trailer;
    Bytes logical(16 + body_size);
    WipeBytes wipe_logical{logical};
    std::copy(iv.begin(), iv.end(), logical.begin());
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    require(mbedtls_aes_setkey_enc(&aes, model.key.data(), 128) == 0 &&
                mbedtls_aes_crypt_cbc(&aes,
                                      MBEDTLS_AES_ENCRYPT,
                                      body_size,
                                      iv.data(),
                                      plain.data(),
                                      logical.data() + 16) == 0,
            "Cannot encrypt FairPlay private record");
    mbedtls_aes_free(&aes);
    Bytes result(logical.size() + trailer);
    for (std::size_t i = 0; i < logical.size(); ++i) {
        const auto row = i % 16;
        result[i] = logical[i] ^ model.whitening[row]; // Identity encode table.
    }
    return result;
}
} // namespace

struct FairPlayEnrollment::Impl {
    explicit Impl(std::uint32_t value) : user(value) {}

    std::uint32_t user;
    std::map<std::uint32_t, Model> models;
};

FairPlaySinfRecipe::FairPlaySinfRecipe() = default;

FairPlaySinfRecipe::~FairPlaySinfRecipe() {
    mbedtls_platform_zeroize(content_key.data(), content_key.size());
    mbedtls_platform_zeroize(inner_iv.data(), inner_iv.size());
    if (!rights.empty()) {
        mbedtls_platform_zeroize(rights.data(), rights.size());
    }
}

FairPlaySinfRecipe::FairPlaySinfRecipe(FairPlaySinfRecipe&& other) noexcept
    : content_key(std::exchange(other.content_key, {})),
      inner_iv(std::exchange(other.inner_iv, {})), rights(std::move(other.rights)) {}

FairPlaySinfRecipe& FairPlaySinfRecipe::operator=(FairPlaySinfRecipe&& other) noexcept {
    if (this != &other) {
        this->~FairPlaySinfRecipe();
        new (this) FairPlaySinfRecipe(std::move(other));
    }
    return *this;
}

FairPlayEnrollment::FairPlayEnrollment(std::uint32_t user) : impl_(std::make_unique<Impl>(user)) {}

FairPlayEnrollment::~FairPlayEnrollment() = default;
FairPlayEnrollment::FairPlayEnrollment(FairPlayEnrollment&&) noexcept = default;
FairPlayEnrollment& FairPlayEnrollment::operator=(FairPlayEnrollment&&) noexcept = default;

void FairPlayEnrollment::add_model_key(std::uint32_t key_id, ByteView key) {
    require(impl_ != nullptr, "Moved-from FairPlay enrollment");
    require(!impl_->models.contains(key_id), "Duplicate FairPlay key id");
    impl_->models.emplace(key_id, Model(key));
}

FairPlayEnrollment FairPlayEnrollment::clone() const {
    require(impl_ != nullptr, "Moved-from FairPlay enrollment");
    FairPlayEnrollment result(impl_->user);
    for (const auto& [key_id, model] : impl_->models) {
        result.impl_->models.emplace(key_id, Model(model.key));
    }
    return result;
}

std::uint32_t FairPlayEnrollment::user() const noexcept {
    return impl_ ? impl_->user : 0;
}

FairPlayAccount::FairPlayAccount(std::uint64_t dsid, std::uint32_t user)
    : dsid_(dsid), enrollment_(user) {
    require(dsid != 0, "FairPlay account DSID must be nonzero");
}

FairPlayAccount FairPlayAccount::from_keybag(std::uint64_t dsid,
                                             ByteView keybag,
                                             ByteView logical,
                                             ByteView hardware) {
    require(dsid != 0 && logical.size() == 52 && hardware.size() == 6,
            "FairPlay keybag import requires DSID, logical52 and hardware6");
    auto sidb = fairplaydetail::import_keybag(keybag,
                                              std::span<const std::uint8_t, 52>(logical.data(), 52),
                                              std::span<const std::uint8_t, 6>(hardware.data(), 6),
                                              dsid);
    WipeBytes wipe_sidb{sidb};
    auto decoded =
        fairplaydetail::decode_sidb(sidb, std::span<const std::uint8_t, 6>(hardware.data(), 6));

    struct Wipe {
        fairplaydetail::SidbAccount& value;

        ~Wipe() {
            for (auto& key : value.keys) {
                mbedtls_platform_zeroize(key.model.data(), key.model.size());
            }
        }
    } wipe{decoded};

    FairPlayAccount result(dsid, decoded.user);
    for (const auto& key : decoded.keys) {
        result.add_model_key(key.id, key.model);
    }
    return result;
}

FairPlayAccount::~FairPlayAccount() = default;
FairPlayAccount::FairPlayAccount(FairPlayAccount&&) noexcept = default;
FairPlayAccount& FairPlayAccount::operator=(FairPlayAccount&&) noexcept = default;

void FairPlayAccount::add_model_key(std::uint32_t key_id, ByteView key, bool preferred) {
    require(std::find(key_ids_.begin(), key_ids_.end(), key_id) == key_ids_.end(),
            "Duplicate FairPlay account key id");
    enrollment_.add_model_key(key_id, key);
    key_ids_.push_back(key_id);
    if (preferred) {
        preferred_key_id_ = key_id;
    }
}

void FairPlayAccount::set_preferred_key(std::uint32_t key_id) {
    require(std::find(key_ids_.begin(), key_ids_.end(), key_id) != key_ids_.end(),
            "FairPlay account lacks preferred key id");
    preferred_key_id_ = key_id;
}

FairPlayAccount FairPlayAccount::clone() const {
    require(dsid_ != 0, "Moved-from FairPlay account");
    FairPlayAccount result(dsid_, enrollment_.user());
    result.enrollment_ = enrollment_.clone();
    result.key_ids_ = key_ids_;
    result.preferred_key_id_ = preferred_key_id_;
    return result;
}

std::uint64_t FairPlayAccount::dsid() const noexcept {
    return dsid_;
}

std::uint32_t FairPlayAccount::user() const noexcept {
    return enrollment_.user();
}

std::vector<std::uint32_t> FairPlayAccount::key_ids() const {
    return key_ids_;
}

std::uint32_t FairPlayAccount::preferred_key_id() const {
    require(!key_ids_.empty(), "FairPlay account has no model keys");
    return preferred_key_id_.value_or(*std::max_element(key_ids_.begin(), key_ids_.end()));
}

const FairPlayEnrollment& FairPlayAccount::enrollment() const noexcept {
    return enrollment_;
}

namespace {
constexpr std::array<std::uint8_t, 8> fpbag_magic{'A', 'A', 'U', 'T', 'H', 'F', 'P', 0x01};
constexpr std::size_t fpbag_header_size = 27;
constexpr std::size_t fpbag_entry_size = 20;
constexpr std::uint8_t fpbag_flag_preferred = 0x01;

void append_be16(Bytes& output, std::uint16_t value) {
    output.push_back(std::uint8_t(value >> 8));
    output.push_back(std::uint8_t(value));
}

void append_be64(Bytes& output, std::uint64_t value) {
    append_be32(output, std::uint32_t(value >> 32));
    append_be32(output, std::uint32_t(value));
}

std::uint16_t be16(ByteView value, std::size_t offset) {
    require(offset <= value.size() && value.size() - offset >= 2, "Truncated FairPlay field");
    return std::uint16_t(std::uint16_t(value[offset]) << 8 | value[offset + 1]);
}

std::uint64_t be64(ByteView value, std::size_t offset) {
    return (std::uint64_t(be32(value, offset)) << 32) | be32(value, offset + 4);
}
} // namespace

Bytes FairPlayAccount::serialize(std::optional<ByteView> encryption_key) const {
    require(dsid_ != 0 && enrollment_.impl_ != nullptr, "Moved-from FairPlay account");
    require(key_ids_.size() <= 0xffffu, "Too many FairPlay model keys");
    Bytes raw;
    raw.reserve(fpbag_header_size + key_ids_.size() * fpbag_entry_size);
    WipeBytes wipe_raw{raw};
    raw.insert(raw.end(), fpbag_magic.begin(), fpbag_magic.end());
    append_be64(raw, dsid_);
    append_be32(raw, enrollment_.user());
    raw.push_back(preferred_key_id_ ? fpbag_flag_preferred : std::uint8_t{0});
    append_be32(raw, preferred_key_id_.value_or(0));
    append_be16(raw, static_cast<std::uint16_t>(key_ids_.size()));
    for (const auto key_id : key_ids_) {
        const auto found = enrollment_.impl_->models.find(key_id);
        require(found != enrollment_.impl_->models.end(), "Missing FairPlay model key");
        append_be32(raw, key_id);
        raw.insert(raw.end(), found->second.key.begin(), found->second.key.end());
    }
    return encryption_key ? encrypt_session(raw, *encryption_key) : Bytes(raw.begin(), raw.end());
}

FairPlayAccount FairPlayAccount::deserialize(ByteView data,
                                             std::optional<ByteView> encryption_key) {
    auto clear =
        encryption_key ? decrypt_session(data, *encryption_key) : Bytes(data.begin(), data.end());
    WipeBytes wipe_clear{clear};
    const ByteView view(clear);
    require(view.size() >= fpbag_header_size &&
                std::equal(fpbag_magic.begin(), fpbag_magic.end(), view.begin()),
            "Unsupported FairPlay account format");
    const auto dsid = be64(view, 8);
    const auto user = be32(view, 16);
    const auto flags = view[20];
    require((flags & ~fpbag_flag_preferred) == 0, "Invalid FairPlay account flags");
    const auto preferred = be32(view, 21);
    const auto count = be16(view, 25);
    require(dsid != 0 && view.size() == fpbag_header_size + std::size_t(count) * fpbag_entry_size,
            "Invalid FairPlay account payload");
    FairPlayAccount result(dsid, user);
    for (std::size_t i = 0; i < count; ++i) {
        const auto offset = fpbag_header_size + i * fpbag_entry_size;
        const auto key_id = be32(view, offset);
        result.add_model_key(key_id, view.subspan(offset + 4, 16));
    }
    if ((flags & fpbag_flag_preferred) != 0) {
        result.set_preferred_key(preferred);
    } else {
        require(preferred == 0, "Invalid FairPlay account preferred key id");
    }
    return result;
}

void FairPlayAccount::save(const std::filesystem::path& file,
                           std::optional<ByteView> encryption_key) const {
    auto encoded = serialize(encryption_key);
    WipeBytes wipe_encoded{encoded};
    netdetail::write_private(file, encoded);
}

FairPlayAccount FairPlayAccount::load(const std::filesystem::path& file,
                                      std::optional<ByteView> encryption_key) {
    constexpr std::size_t file_limit = 16 * 1024 * 1024 + session_encryption_overhead;
    auto raw = netdetail::read_file(file, file_limit);
    WipeBytes wipe_raw{raw};
    return deserialize(raw, encryption_key);
}

Block FairPlayEnrollment::content_key(ByteView sinf) const {
    auto recipe = extract_recipe(sinf);
    return recipe.content_key;
}

FairPlaySinfRecipe FairPlayEnrollment::extract_recipe(ByteView sinf) const {
    require(impl_ != nullptr, "Moved-from FairPlay enrollment");
    const auto root = atoms(sinf, 0, sinf.size());
    require(root.size() == 1, "Invalid SINF root");
    const auto outer = atoms(sinf, root[0].begin, root[0].end);
    const auto scheme_raw = unique(sinf, outer, "schi");
    const auto scheme = atoms(scheme_raw, 0, scheme_raw.size());
    const auto key = unique(scheme_raw, scheme, "key ");
    require(key.size() == 4, "Invalid SINF key id");
    const auto key_id = be32(key, 0);
    const auto found = impl_->models.find(key_id);
    require(found != impl_->models.end(), "FairPlay enrollment lacks SINF key id");
    auto decoded = decrypt_recipe(sinf, impl_->user, key_id, found->second);
    FairPlaySinfRecipe result;
    result.content_key = decoded.key;
    result.inner_iv = decoded.inner_iv;
    result.rights = std::move(decoded.rights);
    mbedtls_platform_zeroize(decoded.key.data(), decoded.key.size());
    mbedtls_platform_zeroize(decoded.inner_iv.data(), decoded.inner_iv.size());
    return result;
}

Bytes FairPlayEnrollment::synthesize_sinf(const FairPlaySinfRecipe& recipe,
                                          std::uint64_t target_dsid,
                                          std::uint32_t key_id,
                                          std::string_view owner_name) const {
    require(impl_ != nullptr, "Moved-from FairPlay enrollment");
    const auto found = impl_->models.find(key_id);
    require(found != impl_->models.end(), "FairPlay enrollment lacks target key id");
    require(!owner_name.empty() && owner_name.size() < 256 &&
                owner_name.find('\0') == std::string_view::npos,
            "Invalid synthetic SINF owner name");
    auto rights = clean_rights(recipe.rights, target_dsid);
    std::array<std::uint8_t, 256> name{};
    std::copy(owner_name.begin(), owner_name.end(), name.begin());
    const auto outer_random = netdetail::random_bytes(16);
    Block outer_iv{};
    std::copy(outer_random.begin(), outer_random.end(), outer_iv.begin());
    auto temporary = netdetail::random_bytes(16);

    Bytes digest_input(owner_name.begin(), owner_name.end());
    digest_input.insert(digest_input.end(), outer_iv.begin(), outer_iv.end());
    Block digest{};
    const auto* md5 = mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    require(md5 && mbedtls_md(md5, digest_input.data(), digest_input.size(), digest.data()) == 0,
            "Cannot hash synthetic SINF header");
    Block header{'i', 't', 'u', 'n', 0, 0, 0, 12, 'v', 'e', 'r', 's', 0, 0, 0, 1};
    for (std::size_t i = 0; i < 16; ++i) {
        header[i] ^= digest[i];
    }
    Block private_iv{};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    require(
        mbedtls_aes_setkey_enc(&aes, found->second.key.data(), 128) == 0 &&
            mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, header.data(), private_iv.data()) == 0,
        "Cannot create synthetic SINF IV");
    mbedtls_aes_free(&aes);

    Bytes inner;
    append_atom(inner, "key ", recipe.content_key);
    append_atom(inner, "iviv", recipe.inner_iv);
    append_atom(inner, "tmpr", temporary);
    append_atom(inner, "righ", rights);
    append_atom(inner, "name", name);
    auto private_record = encode_private(inner, found->second, private_iv);
    mbedtls_platform_zeroize(inner.data(), inner.size());
    mbedtls_platform_zeroize(temporary.data(), temporary.size());

    std::array<std::uint8_t, 4> user_bytes{std::uint8_t(impl_->user >> 24),
                                           std::uint8_t(impl_->user >> 16),
                                           std::uint8_t(impl_->user >> 8),
                                           std::uint8_t(impl_->user)};
    std::array<std::uint8_t, 4> key_bytes{std::uint8_t(key_id >> 24),
                                          std::uint8_t(key_id >> 16),
                                          std::uint8_t(key_id >> 8),
                                          std::uint8_t(key_id)};
    Bytes scheme;
    append_atom(scheme, "user", user_bytes);
    append_atom(scheme, "key ", key_bytes);
    append_atom(scheme, "iviv", outer_iv);
    append_atom(scheme, "righ", rights);
    append_atom(scheme, "name", name);
    append_atom(scheme, "priv", private_record);
    mbedtls_platform_zeroize(private_record.data(), private_record.size());

    constexpr std::array<std::uint8_t, 12> schm{0, 0, 0, 0, 'i', 't', 'u', 'n', 0, 0, 0, 0};
    std::array<std::uint8_t, 128> signature{};
    Bytes body;
    append_atom(body, "frma", ByteView(reinterpret_cast<const std::uint8_t*>("game"), 4));
    append_atom(body, "schm", schm);
    append_atom(body, "schi", scheme);
    append_atom(body, "sign", signature);
    Bytes result;
    append_atom(result, "sinf", body);
    auto verified = extract_recipe(result);
    require(verified.content_key == recipe.content_key && verified.inner_iv == recipe.inner_iv,
            "Synthetic SINF failed verification");
    return result;
}

} // namespace apple_auth
