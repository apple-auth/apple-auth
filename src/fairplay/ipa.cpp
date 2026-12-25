#include <apple_auth/fairplay.hpp>

// Page-key and SUPF handling are adapted from hyperion-cs/Appleseum
// (Apache-2.0); see THIRD_PARTY_NOTICES.md.
#include "archive/internal.hpp"
#include "archive/zip_input.hpp"
#include "client/file_io.hpp"

#include <algorithm>
#include <array>
#include <lzfse.h>
#include <map>
#include <mbedtls/aes.h>
#include <mbedtls/platform_util.h>
#include <memory>
#include <set>
#include <zip.h>
#include <zlib.h>

namespace apple_auth {
namespace {
using namespace archivedetail;
using netdetail::move_file_no_replace;
using netdetail::Path;
using netdetail::random_bytes;
using netdetail::require;
using netdetail::View;

constexpr std::size_t page_size = 4096;
constexpr std::uint32_t arm64 = 0x0100000c;

std::uint32_t be32(View v, std::size_t p) {
    require(p <= v.size() && v.size() - p >= 4, "Truncated big-endian field");
    return std::uint32_t(v[p]) << 24 | std::uint32_t(v[p + 1]) << 16 |
           std::uint32_t(v[p + 2]) << 8 | v[p + 3];
}

std::uint64_t be64(View v, std::size_t p) {
    return std::uint64_t(be32(v, p)) << 32 | be32(v, p + 4);
}

std::uint32_t le32(View v, std::size_t p) {
    require(p <= v.size() && v.size() - p >= 4, "Truncated little-endian field");
    return std::uint32_t(v[p + 3]) << 24 | std::uint32_t(v[p + 2]) << 16 |
           std::uint32_t(v[p + 1]) << 8 | v[p];
}

void put_le32(Bytes& v, std::size_t p, std::uint32_t value) {
    require(p <= v.size() && v.size() - p >= 4, "Truncated little-endian field");
    for (unsigned i = 0; i < 4; ++i) {
        v[p + i] = std::uint8_t(value >> (8 * i));
    }
}

struct MachLayout {
    std::uint64_t base{};
    std::uint32_t cpu{}, subtype{}, crypt_offset{}, crypt_size{};
    std::size_t crypt_id_offset{};
    std::uint32_t crypt_id{};
    std::uint32_t signature_offset{}, signature_size{};
};

MachLayout macho_layout(View data) {
    require(data.size() >= 4, "Truncated Mach-O");
    MachLayout result;
    const auto magic = be32(data, 0);
    if (magic == 0xcafebabe || magic == 0xcafebabf) {
        require(data.size() >= 8, "Truncated universal Mach-O");
        const auto count = be32(data, 4);
        const std::size_t width = magic == 0xcafebabf ? 32 : 20;
        require(count > 0 && count <= 32 && 8 + std::uint64_t(count) * width <= data.size(),
                "Invalid universal Mach-O table");
        bool found = false;
        for (std::uint32_t i = 0; i < count; ++i) {
            const auto p = 8 + std::size_t(i) * width;
            if (be32(data, p) != arm64) {
                continue;
            }
            require(!found, "Multiple arm64 Mach-O slices are unsupported");
            result.base = width == 32 ? be64(data, p + 8) : be32(data, p + 8);
            const auto size = width == 32 ? be64(data, p + 16) : be32(data, p + 12);
            require(result.base <= data.size() && size <= data.size() - result.base,
                    "Mach-O slice exceeds file");
            found = true;
        }
        require(found, "Mach-O has no arm64 slice");
    }
    require(result.base <= data.size() && data.size() - result.base >= 32 &&
                le32(data, std::size_t(result.base)) == 0xfeedfacf,
            "Unsupported arm64 Mach-O");
    const auto base = std::size_t(result.base);
    result.cpu = le32(data, base + 4);
    result.subtype = le32(data, base + 8);
    require(result.cpu == arm64, "Selected Mach-O slice is not arm64");
    const auto commands = le32(data, base + 16), command_bytes = le32(data, base + 20);
    require(commands <= 4096 && command_bytes <= 1024 * 1024 &&
                command_bytes <= data.size() - base - 32,
            "Invalid Mach-O load commands");
    std::size_t pos = base + 32, end = pos + command_bytes;
    bool found = false;
    for (std::uint32_t i = 0; i < commands; ++i) {
        require(pos <= end && end - pos >= 8, "Truncated Mach-O load command");
        const auto cmd = le32(data, pos), size = le32(data, pos + 4);
        require(size >= 8 && size <= end - pos, "Invalid Mach-O load command size");
        if (cmd == 0x2c || cmd == 0x21) {
            require(!found && size >= 20, "Invalid Mach-O encryption command");
            result.crypt_offset = le32(data, pos + 8);
            result.crypt_size = le32(data, pos + 12);
            result.crypt_id = le32(data, pos + 16);
            result.crypt_id_offset = pos + 16;
            found = true;
        } else if (cmd == 0x1d) {
            require(size >= 16, "Invalid Mach-O code-signature command");
            result.signature_offset = le32(data, pos + 8);
            result.signature_size = le32(data, pos + 12);
        }
        pos += size;
    }
    require(found, "Mach-O has no encryption command");
    require(result.crypt_size % page_size == 0 &&
                std::uint64_t(result.crypt_offset) + result.crypt_size <= data.size() - result.base,
            "Invalid Mach-O encrypted region");
    require(std::uint64_t(result.signature_offset) + result.signature_size <=
                data.size() - result.base,
            "Mach-O code signature exceeds slice");
    return result;
}

struct PageRecord {
    Block wrapped{}, iv{};
};

std::vector<PageRecord>
supf_records(View raw, std::uint32_t cpu, std::uint32_t subtype, std::size_t count) {
    require(raw.size() >= 12 && (raw[0] == 3 || raw[0] == 5), "Unsupported SUPF version");
    const auto arches = be32(raw, 8);
    require(arches > 0 && arches <= 32, "Invalid SUPF architecture count");
    const auto entry_header = raw[0] == 3 ? 32u : 12u;
    std::size_t pos = 12;
    std::optional<std::vector<PageRecord>> fallback;
    for (std::uint32_t arch = 0; arch < arches; ++arch) {
        require(pos <= raw.size() && raw.size() - pos >= 4 + entry_header,
                "Truncated SUPF architecture");
        const auto size = be32(raw, pos), entry_cpu = be32(raw, pos + 4),
                   entry_subtype = be32(raw, pos + 8);
        const auto pages = be32(raw, pos + entry_header);
        require(size >= entry_header && size <= raw.size() - pos - 4 &&
                    std::uint64_t(pages) * 32 <= size - entry_header,
                "Invalid SUPF architecture");
        if (entry_cpu == cpu && count <= pages) {
            std::vector<PageRecord> records(count);
            const auto start = pos + 4 + entry_header;
            for (std::size_t i = 0; i < count; ++i) {
                std::copy_n(
                    raw.begin() + std::ptrdiff_t(start + i * 32), 16, records[i].wrapped.begin());
                std::copy_n(
                    raw.begin() + std::ptrdiff_t(start + i * 32 + 16), 16, records[i].iv.begin());
            }
            if ((entry_subtype & 0x00ffffff) == (subtype & 0x00ffffff)) {
                return records;
            }
            if (!fallback) {
                fallback = std::move(records);
            }
        }
        pos += 4 + size;
    }
    require(fallback.has_value(), "Matching SUPF architecture was not found");
    return std::move(*fallback);
}

using Words = std::array<std::uint16_t, 8>;

Words unpack(const Block& block) {
    Words out{};
    for (std::size_t i = 0; i < 8; ++i) {
        out[i] = std::uint16_t(block[i * 2]) << 8 | block[i * 2 + 1];
    }
    return out;
}

Words xor_words(const Words& a, const Words& b) {
    Words out{};
    for (std::size_t i = 0; i < 8; ++i) {
        out[i] = a[i] ^ b[i];
    }
    return out;
}

Words mix_words(const Words& state) {
    constexpr std::array selectors{
        std::array<std::array<int, 2>, 4>{{{0, 1}, {2, 3}, {4, 5}, {6, 7}}},
        std::array<std::array<int, 2>, 4>{{{2, 1}, {0, 3}, {4, 7}, {6, 5}}},
        std::array<std::array<int, 2>, 4>{{{2, 0}, {4, 1}, {6, 3}, {7, 5}}},
        std::array<std::array<int, 2>, 4>{{{1, 2}, {4, 0}, {7, 3}, {5, 6}}}};
    constexpr std::array<std::uint32_t, 4> constants{
        0x68547c2e, 0x7e05e1de, 0xd495038b, 0x0ab24add};
    Words source = state;
    for (const auto& round : selectors) {
        Words destination{};
        for (std::size_t j = 0; j < 4; ++j) {
            const auto mixed = std::uint32_t(source[round[j][0]]) + source[round[j][1]];
            const auto square = std::uint64_t(mixed) * mixed;
            const auto x = std::uint32_t(square) ^ (mixed >> 16) ^ constants[j];
            destination[j * 2] = std::uint16_t(x);
            destination[j * 2 + 1] = std::uint16_t(x >> 16);
        }
        source = destination;
    }
    constexpr std::array final_selectors{std::array<int, 4>{0, 1, 2, 3},
                                         std::array<int, 4>{0, 2, 4, 6},
                                         std::array<int, 4>{0, 3, 5, 7},
                                         std::array<int, 4>{4, 5, 6, 7}};
    constexpr std::array<std::uint32_t, 4> final_constants{
        0x5b7198c7, 0xeb5de22c, 0x0f8aa8fa, 0xf6e1bb3f};
    Words destination{};
    for (std::size_t j = 0; j < 4; ++j) {
        const auto& q = final_selectors[j];
        const auto a = std::uint32_t(source[q[1]]) << 16 | source[q[0]];
        const auto b = std::uint32_t(source[q[3]]) << 16 | source[q[2]];
        const auto mixed32 = std::uint32_t(a + b);
        const auto mixed = std::uint64_t(mixed32), square = mixed * mixed;
        const auto x = std::uint32_t(square) ^ std::uint32_t(square >> 32) ^ final_constants[j];
        destination[j * 2] = std::uint16_t(x);
        destination[j * 2 + 1] = std::uint16_t(x >> 16);
    }
    return xor_words(state, destination);
}

Block page_key(const Block& work, const Block& wrapped, std::uint32_t page) {
    Block offset{};
    const auto byte_offset = std::uint64_t(page) * page_size;
    for (unsigned i = 0; i < 8; ++i) {
        offset[15 - i] = std::uint8_t(byte_offset >> (8 * i));
    }
    Block source0{}, source1 = wrapped, source2{};
    std::copy(wrapped.begin() + 8, wrapped.end(), source0.begin());
    std::copy(offset.begin() + 8, offset.end(), source0.begin() + 8);
    std::copy(offset.begin() + 8, offset.end(), source2.begin());
    std::copy(wrapped.begin(), wrapped.begin() + 8, source2.begin() + 8);
    Block encrypted0{}, encrypted1{}, encrypted2{};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    require(
        mbedtls_aes_setkey_enc(&aes, work.data(), 128) == 0 &&
            mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, source0.data(), encrypted0.data()) ==
                0 &&
            mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, source1.data(), encrypted1.data()) ==
                0 &&
            mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, source2.data(), encrypted2.data()) ==
                0,
        "Cannot derive FairPlay page key");
    mbedtls_aes_free(&aes);
    const auto mixed =
        mix_words(xor_words(mix_words(xor_words(mix_words(unpack(encrypted0)), unpack(encrypted1))),
                            unpack(encrypted2)));
    Block result{};
    for (std::size_t i = 0; i < 8; ++i) {
        result[i * 2] = std::uint8_t(mixed[i] >> 8);
        result[i * 2 + 1] = std::uint8_t(mixed[i]);
    }
    return result;
}

Bytes decrypt_macho(Bytes source, View supf, const Block& content_key, std::size_t& pages) {
    const auto layout = macho_layout(source);
    if (layout.crypt_id == 0) {
        return source;
    }
    require(layout.crypt_id == 1 && layout.crypt_size != 0, "Unsupported Mach-O cryptid");
    pages = layout.crypt_size / page_size;
    const auto records = supf_records(supf, layout.cpu, layout.subtype, pages);
    Block work = content_key;
    for (std::size_t local = 0; local < pages; ++local) {
        const auto absolute = (layout.base + layout.crypt_offset) / page_size + local;
        require(absolute <= 0xffffffff, "FairPlay page index exceeds format");
        auto key = page_key(work, records[local].wrapped, std::uint32_t(absolute));
        auto iv = records[local].iv;
        const auto start = std::size_t(layout.base) + layout.crypt_offset + local * page_size;
        mbedtls_aes_context aes;
        mbedtls_aes_init(&aes);
        require(mbedtls_aes_setkey_dec(&aes, key.data(), 128) == 0 &&
                    mbedtls_aes_crypt_cbc(&aes,
                                          MBEDTLS_AES_DECRYPT,
                                          page_size,
                                          iv.data(),
                                          source.data() + start,
                                          source.data() + start) == 0,
                "Cannot decrypt FairPlay page");
        mbedtls_aes_free(&aes);
        mbedtls_platform_zeroize(key.data(), key.size());
    }
    mbedtls_platform_zeroize(work.data(), work.size());
    put_le32(source, layout.crypt_id_offset, 0);
    return source;
}

using Archive = std::unique_ptr<zip_t, decltype(&zip_discard)>;

Bytes read_member(zip_t* archive, zip_uint64_t index, bool apple) {
    zip_stat_t stat{};
    require(zip_stat_index(archive, index, 0, &stat) == 0 && stat.size <= (1ull << 31),
            "Cannot inspect IPA member");
    const auto flags = apple ? ZIP_FL_COMPRESSED : 0;
    std::unique_ptr<zip_file_t, decltype(&zip_fclose)> file(zip_fopen_index(archive, index, flags),
                                                            zip_fclose);
    require(bool(file), "Cannot read IPA member");
    if (apple) {
        require(stat.comp_size <= (1ull << 31), "Compressed IPA member exceeds limit");
        Bytes compressed(std::size_t(stat.comp_size)), result(std::size_t(stat.size));
        std::size_t done = 0;
        while (done < compressed.size()) {
            const auto n =
                zip_fread(file.get(), compressed.data() + done, compressed.size() - done);
            require(n > 0, "Truncated Apple ZIP member");
            done += std::size_t(n);
        }
        const auto decoded = lzfse_decode_buffer(
            result.data(), result.size(), compressed.data(), compressed.size(), nullptr);
        require(decoded == result.size() &&
                    crc32(0, result.data(), uInt(result.size())) == stat.crc,
                "Apple ZIP member failed validation");
        return result;
    }
    Bytes result(std::size_t(stat.size));
    std::size_t done = 0;
    while (done < result.size()) {
        const auto n = zip_fread(file.get(), result.data() + done, result.size() - done);
        require(n > 0, "Truncated IPA member");
        done += std::size_t(n);
    }
    return result;
}

struct Input {
    Bytes encoded;
    std::set<std::uint64_t> apple;
    Archive archive{nullptr, zip_discard};

    explicit Input(const Path& path)
        : encoded(archivedetail::read_file(path)),
          apple(archivedetail::detail::apple_zip_parser_view(encoded)) {
        zip_error_t error;
        zip_error_init(&error);
        auto* source = zip_source_buffer_create(encoded.data(), encoded.size(), 0, &error);
        require(source, "Cannot create IPA source");
        auto* opened = zip_open_from_source(source, ZIP_RDONLY | ZIP_CHECKCONS, &error);
        if (!opened) {
            zip_source_free(source);
        }
        zip_error_fini(&error);
        require(opened, "Cannot open IPA");
        archive.reset(opened);
    }

    Bytes member(std::uint64_t index) const {
        return read_member(archive.get(), index, apple.contains(index));
    }
};

std::string strip_suffix(std::string value, std::string_view suffix) {
    require(value.ends_with(suffix), "Invalid suffix");
    value.resize(value.size() - suffix.size());
    return value;
}

std::string enclosing_sinf(const std::map<std::string, std::uint64_t>& names,
                           const std::string& bundle) {
    auto search = bundle.size();
    while (search != std::string::npos) {
        const auto app = bundle.rfind(".app", search);
        if (app == std::string::npos) {
            break;
        }
        const auto app_end = app + 4;
        if (app_end != bundle.size() && bundle[app_end] != '/') {
            search = app == 0 ? std::string::npos : app - 1;
            continue;
        }
        const auto app_path = bundle.substr(0, app_end);
        const auto prefix = app_path + "/SC_Info/";
        const auto slash = app_path.rfind('/');
        const auto app_name =
            app_path.substr(slash == std::string::npos ? 0 : slash + 1,
                            app_path.size() - (slash == std::string::npos ? 0 : slash + 1) - 4);
        for (const auto& preferred :
             {prefix + app_name + ".sinf", prefix + app_name + ".v4.sinf"}) {
            if (names.contains(preferred)) {
                return preferred;
            }
        }
        std::string fallback;
        for (const auto& [candidate, unused] : names) {
            (void)unused;
            if (candidate.starts_with(prefix) && candidate.ends_with(".sinf") &&
                candidate.find('/', prefix.size()) == std::string::npos) {
                if (!candidate.ends_with(".v4.sinf")) {
                    return candidate;
                }
                fallback = candidate;
            }
        }
        if (!fallback.empty()) {
            return fallback;
        }
        search = app == 0 ? std::string::npos : app - 1;
    }
    return {};
}
} // namespace

FairPlayDecryptResult decrypt_fairplay_ipa(const std::filesystem::path& source,
                                           const std::filesystem::path& destination,
                                           const FairPlayEnrollment& enrollment,
                                           ByteView fallback_sinf) {
    require(!std::filesystem::exists(destination), "IPA output already exists");
    require(std::filesystem::absolute(source).lexically_normal() !=
                std::filesystem::absolute(destination).lexically_normal(),
            "IPA input and output must differ");
    Input input(source);
    const auto count = zip_get_num_entries(input.archive.get(), 0);
    require(count > 0 && count <= 1000000, "Invalid IPA member count");
    std::map<std::string, std::uint64_t> names;
    for (zip_int64_t i = 0; i < count; ++i) {
        const auto* raw = zip_get_name(input.archive.get(), std::uint64_t(i), ZIP_FL_ENC_GUESS);
        require(raw && names.emplace(raw, std::uint64_t(i)).second,
                "Invalid or duplicate IPA member");
    }
    std::map<std::string, Bytes> replacements;
    FairPlayDecryptResult result;
    for (const auto& [supf_name, supf_index] : names) {
        const bool v5 = supf_name.ends_with(".v5.supf");
        if (!v5 && !supf_name.ends_with(".supf")) {
            continue;
        }
        if (!v5 && names.contains(strip_suffix(supf_name, ".supf") + ".v5.supf")) {
            continue;
        }
        const auto marker = supf_name.rfind("/SC_Info/");
        require(marker != std::string::npos, "SUPF is outside SC_Info");
        const auto bundle = supf_name.substr(0, marker);
        const auto filename = supf_name.substr(marker + 9);
        const auto stem = strip_suffix(filename, v5 ? ".v5.supf" : ".supf");
        const auto binary_name = bundle + "/" + stem;
        require(names.contains(binary_name), "SUPF has no matching binary");
        auto binary = input.member(names.at(binary_name));
        const auto layout = macho_layout(binary);
        if (layout.crypt_id == 0) {
            continue;
        }
        auto sinf_name = bundle + "/SC_Info/" + stem + (v5 ? ".v4.sinf" : ".sinf");
        if (!names.contains(sinf_name) && v5) {
            sinf_name = bundle + "/SC_Info/" + stem + ".sinf";
        }
        if (!names.contains(sinf_name)) {
            sinf_name = enclosing_sinf(names, bundle);
        }
        Bytes embedded_sinf;
        ByteView sinf = fallback_sinf;
        if (names.contains(sinf_name)) {
            embedded_sinf = input.member(names.at(sinf_name));
            sinf = embedded_sinf;
        }
        require(!sinf.empty(), "SUPF has no usable SINF: " + supf_name);
        auto content_key = enrollment.content_key(sinf);
        std::size_t pages = 0;
        auto decrypted =
            decrypt_macho(std::move(binary), input.member(supf_index), content_key, pages);
        mbedtls_platform_zeroize(content_key.data(), content_key.size());
        require(macho_layout(decrypted).crypt_id == 0, "Decrypted Mach-O still has a cryptid");
        replacements.emplace(binary_name, std::move(decrypted));
        ++result.binaries;
        result.pages += pages;
    }
    require(!replacements.empty(), "IPA has no supported encrypted binaries");
    if (!destination.parent_path().empty()) {
        std::filesystem::create_directories(destination.parent_path());
    }
    auto temporary = destination;
    temporary += "." + netdetail::hex(random_bytes(8)) + ".partial";
    try {
        int error = 0;
        const auto filename = temporary.u8string();
        Archive output(zip_open(reinterpret_cast<const char*>(filename.c_str()),
                                ZIP_CREATE | ZIP_EXCL,
                                &error),
                       zip_discard);
        require(bool(output), "Cannot create decrypted IPA");
        std::vector<Bytes> buffers;
        buffers.reserve(std::size_t(count));
        for (zip_int64_t i = 0; i < count; ++i) {
            const auto* raw_name =
                zip_get_name(input.archive.get(), std::uint64_t(i), ZIP_FL_ENC_GUESS);
            const std::string name(raw_name);
            auto replacement = replacements.find(name);
            buffers.push_back(replacement == replacements.end() ? input.member(std::uint64_t(i))
                                                                : std::move(replacement->second));
            auto& data = buffers.back();
            auto* zip_source = zip_source_buffer(output.get(), data.data(), data.size(), 0);
            require(zip_source, "Cannot create decrypted IPA member");
            const auto added =
                zip_file_add(output.get(), name.c_str(), zip_source, ZIP_FL_ENC_UTF_8);
            if (added < 0) {
                zip_source_free(zip_source);
            }
            require(added >= 0, "Cannot add decrypted IPA member");
            zip_stat_t stat{};
            zip_uint8_t os = 0;
            zip_uint32_t attributes = 0;
            require(zip_stat_index(input.archive.get(), std::uint64_t(i), 0, &stat) == 0 &&
                        zip_file_get_external_attributes(
                            input.archive.get(), std::uint64_t(i), 0, &os, &attributes) == 0 &&
                        zip_file_set_external_attributes(
                            output.get(), std::uint64_t(added), 0, os, attributes) == 0 &&
                        zip_file_set_mtime(output.get(), std::uint64_t(added), stat.mtime, 0) ==
                            0 &&
                        zip_set_file_compression(
                            output.get(), std::uint64_t(added), ZIP_CM_DEFLATE, 6) == 0,
                    "Cannot preserve IPA member metadata");
            ++result.members;
        }
        require(zip_close(output.get()) == 0, "Cannot finalize decrypted IPA");
        output.release();
        move_file_no_replace(temporary, destination);
    } catch (...) {
        std::error_code code;
        std::filesystem::remove(temporary, code);
        throw;
    }
    return result;
}

FairPlaySignaturePreservation
verify_fairplay_signature_preservation(const std::filesystem::path& original,
                                       const std::filesystem::path& personalized) {
    Input source(original), target(personalized);
    auto index = [](const Input& input) {
        std::map<std::string, std::uint64_t> result;
        const auto count = zip_get_num_entries(input.archive.get(), 0);
        require(count > 0 && count <= 1000000, "Invalid IPA member count");
        for (zip_int64_t i = 0; i < count; ++i) {
            const auto* name =
                zip_get_name(input.archive.get(), std::uint64_t(i), ZIP_FL_ENC_GUESS);
            require(name && result.emplace(name, std::uint64_t(i)).second,
                    "Invalid or duplicate IPA member");
        }
        return result;
    };
    const auto source_names = index(source), target_names = index(target);
    std::set<std::string> binaries;
    for (const auto& [name, unused] : source_names) {
        (void)unused;
        const bool v5 = name.ends_with(".v5.supf");
        if (!v5 && !name.ends_with(".supf")) {
            continue;
        }
        if (!v5 && source_names.contains(strip_suffix(name, ".supf") + ".v5.supf")) {
            continue;
        }
        const auto marker = name.rfind("/SC_Info/");
        require(marker != std::string::npos, "SUPF is outside SC_Info");
        const auto filename = name.substr(marker + 9);
        const auto stem = strip_suffix(filename, v5 ? ".v5.supf" : ".supf");
        binaries.insert(name.substr(0, marker) + "/" + stem);
    }
    require(!binaries.empty(), "IPA has no FairPlay executables");
    FairPlaySignaturePreservation result;
    for (const auto& name : binaries) {
        require(source_names.contains(name) && target_names.contains(name),
                "Personalized IPA is missing a FairPlay executable");
        const auto before = source.member(source_names.at(name));
        const auto after = target.member(target_names.at(name));
        require(before == after, "Personalization changed an Apple-signed executable: " + name);
        const auto layout = macho_layout(before);
        require(layout.signature_size != 0, "FairPlay executable has no Apple signature: " + name);
        const auto start = std::size_t(layout.base) + layout.signature_offset;
        require(std::equal(before.begin() + std::ptrdiff_t(start),
                           before.begin() + std::ptrdiff_t(start + layout.signature_size),
                           after.begin() + std::ptrdiff_t(start)),
                "Personalization changed an Apple code-signature blob: " + name);
        ++result.binaries;
        ++result.signed_binaries;
    }
    return result;
}

FairPlayRebindResult rebind_fairplay_ipa(const std::filesystem::path& source_path,
                                         const std::filesystem::path& destination,
                                         const FairPlayEnrollment& source_enrollment,
                                         std::uint64_t target_dsid,
                                         const FairPlayEnrollment& target_enrollment,
                                         std::uint32_t target_key_id) {
    require(target_dsid != 0, "Target FairPlay DSID must be nonzero");
    require(!std::filesystem::exists(destination), "IPA output already exists");
    require(std::filesystem::absolute(source_path).lexically_normal() !=
                std::filesystem::absolute(destination).lexically_normal(),
            "IPA input and output must differ");
    Input input(source_path);
    const auto count = zip_get_num_entries(input.archive.get(), 0);
    require(count > 0 && count <= 1000000, "Invalid IPA member count");
    std::map<std::string, std::uint64_t> names;
    std::map<std::string, Bytes> replacements;
    for (zip_int64_t i = 0; i < count; ++i) {
        const auto* raw = zip_get_name(input.archive.get(), std::uint64_t(i), ZIP_FL_ENC_GUESS);
        require(raw && names.emplace(raw, std::uint64_t(i)).second,
                "Invalid or duplicate IPA member");
    }
    for (const auto& [name, index] : names) {
        if (!name.ends_with(".sinf")) {
            continue;
        }
        auto raw = input.member(index);
        auto recipe = source_enrollment.extract_recipe(raw);
        mbedtls_platform_zeroize(raw.data(), raw.size());
        auto rebound = target_enrollment.synthesize_sinf(recipe, target_dsid, target_key_id);
        auto target_key = target_enrollment.content_key(rebound);
        require(target_key == recipe.content_key,
                "Rebound SINF changed the application content key");
        mbedtls_platform_zeroize(target_key.data(), target_key.size());
        replacements.emplace(name, std::move(rebound));
    }
    require(!replacements.empty(), "IPA has no embedded SINF to rebind");
    if (!destination.parent_path().empty()) {
        std::filesystem::create_directories(destination.parent_path());
    }
    auto temporary = destination;
    temporary += "." + netdetail::hex(random_bytes(8)) + ".partial";
    try {
        int error = 0;
        const auto filename = temporary.u8string();
        Archive output(zip_open(reinterpret_cast<const char*>(filename.c_str()),
                                ZIP_CREATE | ZIP_EXCL,
                                &error),
                       zip_discard);
        require(bool(output), "Cannot create rebound IPA");
        std::vector<Bytes> buffers;
        buffers.reserve(std::size_t(count));
        for (zip_int64_t i = 0; i < count; ++i) {
            const auto* raw_name =
                zip_get_name(input.archive.get(), std::uint64_t(i), ZIP_FL_ENC_GUESS);
            const std::string name(raw_name);
            const auto replacement = replacements.find(name);
            buffers.push_back(replacement == replacements.end() ? input.member(std::uint64_t(i))
                                                                : replacement->second);
            auto& data = buffers.back();
            auto* zip_source = zip_source_buffer(output.get(), data.data(), data.size(), 0);
            require(zip_source, "Cannot create rebound IPA member");
            const auto added =
                zip_file_add(output.get(), name.c_str(), zip_source, ZIP_FL_ENC_UTF_8);
            if (added < 0) {
                zip_source_free(zip_source);
            }
            require(added >= 0, "Cannot add rebound IPA member");
            zip_stat_t stat{};
            zip_uint8_t os = 0;
            zip_uint32_t attributes = 0;
            require(zip_stat_index(input.archive.get(), std::uint64_t(i), 0, &stat) == 0 &&
                        zip_file_get_external_attributes(
                            input.archive.get(), std::uint64_t(i), 0, &os, &attributes) == 0 &&
                        zip_file_set_external_attributes(
                            output.get(), std::uint64_t(added), 0, os, attributes) == 0 &&
                        zip_file_set_mtime(output.get(), std::uint64_t(added), stat.mtime, 0) ==
                            0 &&
                        zip_set_file_compression(
                            output.get(), std::uint64_t(added), ZIP_CM_DEFLATE, 6) == 0,
                    "Cannot preserve rebound IPA metadata");
        }
        require(zip_close(output.get()) == 0, "Cannot finalize rebound IPA");
        output.release();
        move_file_no_replace(temporary, destination);
    } catch (...) {
        std::error_code code;
        std::filesystem::remove(temporary, code);
        throw;
    }
    FairPlayRebindResult result;
    result.sinfs = replacements.size();
    result.signatures = verify_fairplay_signature_preservation(source_path, destination);
    return result;
}

} // namespace apple_auth
