#include "fairplay/sidb.hpp"
#include "fairplay/data/assets.hpp"
#include "fairplay/sidb_outer.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <map>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <stdexcept>
#include <string>

namespace apple_auth::fairplaydetail {
namespace {
using U32 = std::uint32_t;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

struct WipeBytes {
    Bytes& value;

    ~WipeBytes() {
        if (!value.empty()) {
            mbedtls_platform_zeroize(value.data(), value.size());
        }
    }
};

U32 be32(ByteView raw, std::size_t offset) {
    require(offset <= raw.size() && raw.size() - offset >= 4, "Truncated SIDB data");
    return U32(raw[offset]) << 24 | U32(raw[offset + 1]) << 16 | U32(raw[offset + 2]) << 8 |
           U32(raw[offset + 3]);
}

void store_be32(std::uint8_t* output, U32 value) {
    for (unsigned i = 0; i < 4; ++i) {
        output[i] = std::uint8_t(value >> (24 - 8 * i));
    }
}

Block block_at(ByteView raw, std::size_t offset) {
    require(offset <= raw.size() && raw.size() - offset >= 16, "Truncated SIDB key asset");
    Block result{};
    std::copy_n(raw.begin() + std::ptrdiff_t(offset), 16, result.begin());
    return result;
}

Block aes_ecb(ByteView key, ByteView source, bool decrypt = false) {
    require(key.size() == 16 && source.size() == 16, "Invalid SIDB AES block");
    Block output{};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const auto setup = decrypt ? mbedtls_aes_setkey_dec(&aes, key.data(), 128)
                               : mbedtls_aes_setkey_enc(&aes, key.data(), 128);
    const auto status =
        setup == 0 ? mbedtls_aes_crypt_ecb(&aes,
                                           decrypt ? MBEDTLS_AES_DECRYPT : MBEDTLS_AES_ENCRYPT,
                                           source.data(),
                                           output.data())
                   : setup;
    mbedtls_aes_free(&aes);
    require(status == 0, "SIDB AES operation failed");
    return output;
}

Bytes aes_cbc(ByteView key, Block iv, ByteView source, bool decrypt) {
    require(key.size() == 16 && !source.empty() && source.size() % 16 == 0,
            "Invalid SIDB AES-CBC input");
    Bytes output(source.size());
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    const auto setup = decrypt ? mbedtls_aes_setkey_dec(&aes, key.data(), 128)
                               : mbedtls_aes_setkey_enc(&aes, key.data(), 128);
    const auto status =
        setup == 0 ? mbedtls_aes_crypt_cbc(&aes,
                                           decrypt ? MBEDTLS_AES_DECRYPT : MBEDTLS_AES_ENCRYPT,
                                           source.size(),
                                           iv.data(),
                                           source.data(),
                                           output.data())
                   : setup;
    mbedtls_aes_free(&aes);
    require(status == 0, "SIDB AES-CBC operation failed");
    return output;
}

Bytes decode_body(ByteView container, const SidbOuter& outer) {
    const auto& layout = outer.layout;
    require(layout.codec_bytes >= 14 && layout.codec_bytes <= 373 &&
                container.size() >= 4 + layout.codec_bytes + 32 &&
                be32(container, 0) == 0x0007000b && outer.source.size() >= 48 &&
                outer.source.size() <= 320 && (outer.source.size() - 32) % 16 == 0 &&
                layout.selected_slot < (outer.source.size() - 32) / 16 &&
                layout.selected_slot ==
                    container[4 + layout.codec_bytes - 1] % ((outer.source.size() - 32) / 16),
            "Invalid SIDB source geometry");
    const auto body_offset = 4 + layout.codec_bytes;
    const auto body_size = container.size() - body_offset - 16;
    require(body_size && body_size % 16 == 0, "Invalid SIDB body geometry");

    Block auth_key{};
    for (std::size_t i = 0; i < auth_key.size(); ++i) {
        auth_key[i] = outer.source[i] ^ 0x1b;
    }
    Block digest{};
    const auto* md5 = mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    require(md5 && mbedtls_md(md5, container.data(), container.size() - 16, digest.data()) == 0,
            "Cannot hash SIDB container");
    const auto tag = aes_ecb(auth_key, digest);
    unsigned difference = 0;
    for (std::size_t i = 0; i < tag.size(); ++i) {
        difference |= unsigned(tag[i] ^ container[container.size() - 16 + i]);
    }
    mbedtls_platform_zeroize(auth_key.data(), auth_key.size());
    mbedtls_platform_zeroize(digest.data(), digest.size());
    require(difference == 0, "SIDB authentication failed");

    const ByteView crypto(assets::sidb_body_crypto);
    Bytes selection(16 * (layout.selected_slot + 1));
    for (std::size_t i = 0; i < selection.size(); ++i) {
        selection[i] = outer.source[32 + i] ^ 0x1b;
    }
    selection = aes_cbc(ByteView(crypto).first<16>(), block_at(crypto, 16), selection, false);
    const auto body_key =
        aes_ecb(ByteView(crypto).subspan<32, 16>(), ByteView(selection).last<16>());
    mbedtls_platform_zeroize(selection.data(), selection.size());
    auto decoded =
        aes_cbc(body_key, block_at(crypto, 64), container.subspan(body_offset, body_size), true);
    for (std::size_t i = 0; i < decoded.size(); ++i) {
        decoded[i] ^= crypto[48 + i % 16] ^ crypto[64 + i % 16];
    }
    return decoded;
}

std::uint8_t tree_mask(std::size_t offset) {
    return assets::sidb_tags[272 + (offset + 12) % 16];
}

U32 raw_word(ByteView body, std::size_t offset) {
    require(offset <= body.size() && body.size() - offset >= 4, "Truncated SIDB tree word");
    std::array<std::uint8_t, 4> raw{};
    for (std::size_t i = 0; i < raw.size(); ++i) {
        raw[i] = body[offset + i] ^ tree_mask(offset + i);
    }
    return be32(raw, 0);
}

U32 masked_word(ByteView body, std::size_t offset) {
    return raw_word(body, offset) * 0xa46fd0ff + 0xfe063531;
}

U32 number(ByteView body, std::size_t offset, std::size_t size, unsigned prefix_bits) {
    require(size > 0 && size <= 4 && offset <= body.size() && body.size() - offset >= size,
            "Truncated SIDB tree number");
    std::array<std::uint8_t, 4> encoded{};
    for (std::size_t i = 0; i < size; ++i) {
        encoded[4 - size + i] = body[offset + i] ^ tree_mask(offset + i);
    }
    const auto word = be32(encoded, 0);
    auto width = word >> (unsigned(size * 8) - prefix_bits);
    if (width == 0) {
        width = U32(size * 8);
    }
    return width >= 32 ? word : word & ((U32(1) << width) - 1);
}

struct Node {
    std::size_t offset{}, length{}, children{};
    std::string tag;
    U32 id{};
};

std::vector<Node> tree_geometry(ByteView body, int root) {
    require(root >= 0 && std::size_t(root) <= body.size() && body.size() - std::size_t(root) >= 20,
            "Invalid SIDB tree root");
    std::vector<Node> nodes;
    const auto parse =
        [&](auto&& self, std::size_t offset, std::size_t end, unsigned depth) -> std::size_t {
        require(depth <= 32 && nodes.size() < 4096 && offset <= end && end <= body.size() &&
                    end - offset >= 20,
                "Invalid SIDB tree geometry");
        const auto length = std::size_t(number(body, offset, 4, 5));
        require(length >= 20 && length <= end - offset, "Invalid SIDB node length");
        const auto children = std::size_t(number(body, offset + 14, 2, 4));
        require(children <= 4096 - nodes.size() - 1, "Too many SIDB children");
        nodes.push_back({offset, length, children, {}, 0});
        auto cursor = offset + 20;
        for (std::size_t i = 0; i < children; ++i) {
            cursor = self(self, cursor, offset + length, depth + 1);
        }
        require(children == 0 || cursor == offset + length, "SIDB children do not fill parent");
        return offset + length;
    };
    const auto end = parse(parse, std::size_t(root), body.size(), 1);
    require(body.size() - end <= 15, "Excessive SIDB tree padding");
    return nodes;
}

std::uint8_t rot8(std::uint8_t value, int shift) {
    return std::rotl(value, shift);
}

void tag_mix(std::array<std::uint8_t, 256>& state, std::uint8_t i) {
    switch (state[i] & 3) {
    case 0: {
        const auto x = U32(state[i]), y = U32(state[std::uint8_t(5 * unsigned(i) + 8)]), x2 = x * x,
                   y2 = y * y;
        const auto polynomial =
            y + 231 * x * y2 + x2 * y2 * y + 11 * x2 * x * y2 * y2 * y + 117 * x2 * x2 * x;
        const auto remainder = U32(std::int32_t(polynomial) % 599);
        state[i] = assets::sidb_tags[std::uint8_t(129 * remainder + 201)] ^ 0x1b;
        break;
    }
    case 1: {
        const auto x = U32(state[i]) << 8 | state[std::uint8_t(i + 3)];
        const auto y = U32(state[std::uint8_t(i + 5)]) << 8 | state[std::uint8_t(i + 9)];
        const auto x2 = x * x, y2 = y * y;
        const auto polynomial = U32(0x7e0d) + 0xf707 * x * y2 * y2 * y + 0xa14b * x2 * x2 * x * y;
        state[i] = std::uint8_t(std::int32_t(polynomial) % 0xf6eb);
        break;
    }
    case 2:
        state[i] = std::uint8_t(21 - 5 * (assets::sidb_tags[state[i]] ^ 0x1b));
        state[i] = std::uint8_t((state[i] ^ state[std::uint8_t(i + 11)]) + 1);
        [[fallthrough]];
    case 3: {
        state[i] = rot8(state[i], -int(state[std::uint8_t(i + 1)]));
        const auto word = U32(state[i]) << 24 | U32(state[std::uint8_t(i + 17)]) << 16 |
                          U32(state[std::uint8_t(2 * unsigned(i))]) << 8 |
                          U32(state[std::uint8_t(unsigned(i) * unsigned(i) + 17)]);
        const auto x = word + ((word << 3) ^ (word >> 5)), y = x >> 8, z = x >> 16, y2 = y * y,
                   z2 = z * z;
        state[i] = std::uint8_t(x * x * x + y2 * y2 * y + z2 * z2 * z2 * z + z);
        break;
    }
    }
}

std::map<U32, std::string> tag_codebook(const std::array<std::uint8_t, 6>& hardware) {
    static constexpr std::array<std::string_view, 44> names{
        "sean", "vers", "grup", "head", "guid", "user", "sess", "key ", "valu", "type", "salt",
        "iviv", "sign", "tail", "itgr", "rand", "usag", "flur", "dong", "dval", "dtyp", "dsal",
        "dgui", "rbag", "time", "cfid", "poli", "leew", "dirs", "dstg", "filt", "base", "suff",
        "poli", "rtal", "rori", "rwri", "gval", "dval", "qhtz", "hi32", "drml", "mpos", "dmid"};
    std::array<std::uint8_t, 256> state{};
    for (std::size_t position = 0; position < state.size(); ++position) {
        const auto q = position / 6, r = position % 6;
        const auto shift = int(((q ^ ((q & 2) << 1)) + 5 * q * r) & 7);
        state[position] = rot8(hardware[r], shift);
    }
    const auto rounds = 2569 + 256 * unsigned(hardware[3] % 7);
    for (unsigned step = 0; step < rounds; ++step) {
        tag_mix(state, std::uint8_t(step));
    }
    Block iv{};
    for (std::size_t i = 0; i < iv.size(); ++i) {
        iv[i] = std::uint8_t(i);
    }
    const auto encrypted =
        aes_cbc(ByteView(assets::sidb_tags).subspan<256, 16>(), iv, state, false);
    std::map<U32, std::string> result;
    for (std::size_t i = 0; i < names.size(); ++i) {
        const auto code = be32(encrypted, 4 * i) * 0x75f58395 + 0x84bed201;
        require(!result.contains(code), "Ambiguous SIDB tag codebook");
        result.emplace(code, names[i]);
    }
    return result;
}

U32 version(ByteView body, const Node& node) {
    require(node.children == 0 && node.length == 36, "Invalid SIDB version leaf");
    U32 result = 0;
    for (std::size_t i = 0; i < 4; ++i) {
        result = result << 8 | (number(body, node.offset + 20 + 4 * i, 4, 5) & 0xff);
    }
    require(result == 0x10001 || result == 0x10002, "Unsupported SIDB version");
    return result;
}

constexpr U32 class_modulus = 32767;

std::uint16_t class_power(U32 base, U32 exponent) {
    U32 result = 1;
    while (exponent) {
        if (exponent & 1) {
            result = result * base % class_modulus;
        }
        base = base * base % class_modulus;
        exponent >>= 1;
    }
    return std::uint16_t(result);
}

U32 distance(const std::array<std::uint16_t, 3>& a, const std::array<std::uint16_t, 3>& b) {
    U32 norm = 0;
    for (std::size_t i = 0; i < 3; ++i) {
        const auto delta = (U32(a[i]) + class_modulus - U32(b[i])) % class_modulus;
        norm += delta * delta;
    }
    return class_power(norm % class_modulus, 45);
}

U32 workspace_word(std::uint16_t seed) {
    const auto exponent = U32(seed) % class_modulus + 1, base = U32(seed) % class_modulus;
    std::array<std::uint16_t, 9> product{}, current{};
    for (std::size_t i = 0; i < 9; ++i) {
        product[i] = class_power((exponent + U32(i)) % class_modulus, exponent);
        current[i] = std::uint16_t(base);
    }
    for (std::size_t column = 0; column < 3; ++column) {
        for (std::size_t row = 0; row < 3; ++row) {
            const auto position = row * 3 + column;
            U32 force = 0;
            for (std::size_t other = 0; other < 3; ++other) {
                if (other == row) {
                    continue;
                }
                const std::array<std::uint16_t, 3> left{
                    product[row * 3], product[row * 3 + 1], product[row * 3 + 2]};
                const std::array<std::uint16_t, 3> right{
                    product[other * 3], product[other * 3 + 1], product[other * 3 + 2]};
                force += (U32(product[other * 3 + column]) - U32(product[position])) *
                         distance(left, right);
            }
            const auto drift =
                U32(class_power(5, (U32(product[position]) + base + U32(current[position])) % 150));
            const auto forward = (force + drift + base) % class_modulus;
            current[position] = std::uint16_t((forward + U32(current[position])) % class_modulus);
            product[position] =
                std::uint16_t((U32(product[position]) + U32(current[position])) % class_modulus);
        }
    }
    return U32(product[0]) + U32(product[8]) + ((U32(product[1]) + U32(product[3])) << 8) +
           ((U32(product[2]) + U32(product[4]) + U32(product[6])) << 16) +
           ((U32(product[5]) + U32(product[7])) << 24);
}

std::uint8_t galois(std::uint8_t a, std::uint8_t b) {
    std::uint8_t result = 0;
    for (unsigned i = 0; i < 8; ++i) {
        if (b & 1) {
            result ^= a;
        }
        const bool high = (a & 0x80) != 0;
        a = std::uint8_t(a << 1);
        if (high) {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    return result;
}

Block class_key(const std::array<std::uint8_t, 6>& hardware, U32 user, U32 key_id) {
    const ByteView data(assets::sidb_class_key);
    std::array<std::uint8_t, 45> message{};
    std::copy_n(data.begin(), 17, message.begin());
    std::copy(hardware.begin(), hardware.end(), message.begin() + 17);
    store_be32(message.data() + 23, key_id);
    store_be32(message.data() + 27, user);
    message[31] = message[32] = 0xff;
    std::copy_n(data.begin() + 17, 12, message.begin() + 33);
    std::array<std::uint8_t, 20> digest{};
    const auto* sha1 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    require(sha1 && mbedtls_md(sha1, message.data(), message.size(), digest.data()) == 0,
            "Cannot hash SIDB class key");
    const auto encrypted = aes_ecb(data.subspan<29, 16>(), ByteView(digest).first<16>());
    std::array<std::uint8_t, 8> second{};
    for (std::size_t pass = 0; pass < 2; ++pass) {
        store_be32(
            second.data() + 4 * pass,
            workspace_word(std::uint16_t(digest[16 + 2 * pass]) << 8 | digest[17 + 2 * pass]));
    }
    Block result{};
    for (std::size_t i = 0; i < 8; ++i) {
        for (std::size_t j = 0; j < 8; ++j) {
            result[i] ^= galois(encrypted[(i + j) % 8], second[j]);
        }
        result[i + 8] = result[i];
    }
    mbedtls_platform_zeroize(message.data(), message.size());
    mbedtls_platform_zeroize(digest.data(), digest.size());
    return result;
}

SidbAccount extract_account(ByteView body, const std::array<std::uint8_t, 6>& hardware, int root) {
    auto nodes = tree_geometry(body, root);
    const auto codes = tag_codebook(hardware);
    std::vector<std::vector<std::size_t>> children(nodes.size());
    std::vector<std::size_t> stack;
    for (std::size_t index = 0; index < nodes.size(); ++index) {
        auto& node = nodes[index];
        while (!stack.empty() &&
               node.offset >= nodes[stack.back()].offset + nodes[stack.back()].length) {
            stack.pop_back();
        }
        const auto found = codes.find(raw_word(body, node.offset + 4));
        require(found != codes.end(), "Unknown SIDB tag code");
        node.tag = found->second;
        node.id = node.tag == "user" ? masked_word(body, node.offset + 8)
                                     : number(body, node.offset + 8, 4, 5);
        if (!stack.empty()) {
            children[stack.back()].push_back(index);
        }
        stack.push_back(index);
    }
    require(!nodes.empty() && nodes[0].tag == "sean", "Unsupported SIDB root");
    const auto unique = [&](std::size_t parent, std::string_view tag, const U32* id = nullptr) {
        std::size_t selected = nodes.size();
        for (const auto index : children[parent]) {
            if (nodes[index].tag == tag && (!id || nodes[index].id == *id)) {
                require(selected == nodes.size(), "Duplicate SIDB route");
                selected = index;
            }
        }
        require(selected != nodes.size(), "Missing SIDB route");
        return selected;
    };
    const U32 one = 1;
    (void)version(body, nodes[unique(0, "vers", &one)]);
    const auto group = unique(0, "grup");
    SidbAccount result;

    struct WipeAccount {
        SidbAccount& value;
        bool active = true;

        ~WipeAccount() {
            if (!active) {
                return;
            }
            for (auto& key : value.keys) {
                mbedtls_platform_zeroize(key.model.data(), key.model.size());
            }
        }
    } wipe{result};

    std::map<U32, std::size_t> seen;
    for (const auto user_index : children[group]) {
        const auto& user_node = nodes[user_index];
        if (user_node.tag != "user") {
            continue;
        }
        std::size_t account_version{};
        try {
            account_version = unique(user_index, "vers", &one);
        } catch (const std::runtime_error&) {
            continue;
        }
        require(version(body, nodes[account_version]) == 0x10002,
                "Unsupported SIDB account version");
        for (const auto key_index : children[user_index]) {
            const auto& key_node = nodes[key_index];
            if (key_node.tag != "key ") {
                continue;
            }
            U32 type = 0;
            bool has_type = false;
            std::size_t value = body.size();
            for (const auto leaf_index : children[key_index]) {
                const auto& leaf = nodes[leaf_index];
                if (leaf.tag == "type" && leaf.children == 0 && leaf.length == 24) {
                    type = number(body, leaf.offset + 20, 4, 5);
                    has_type = true;
                } else if (leaf.tag == "valu" && leaf.children == 0 && leaf.length == 36) {
                    value = leaf.offset + 20;
                }
            }
            if (!has_type || type != 110 || value == body.size()) {
                continue;
            }
            if (result.user == 0) {
                result.user = user_node.id;
            } else {
                require(result.user == user_node.id, "Multiple users inside SIDB");
            }
            Block encrypted{};
            for (std::size_t word = 0; word < 4; ++word) {
                store_be32(encrypted.data() + 4 * word, masked_word(body, value + 4 * word));
            }
            auto derived = class_key(hardware, user_node.id, key_node.id);
            auto model = aes_ecb(derived, encrypted, true);
            mbedtls_platform_zeroize(derived.data(), derived.size());
            mbedtls_platform_zeroize(encrypted.data(), encrypted.size());
            if (const auto found = seen.find(key_node.id); found != seen.end()) {
                result.keys[found->second].model = model;
            } else {
                seen.emplace(key_node.id, result.keys.size());
                result.keys.push_back({key_node.id, model});
            }
            mbedtls_platform_zeroize(model.data(), model.size());
        }
    }
    require(result.user != 0 && !result.keys.empty(), "No type-110 SIDB account key found");
    std::sort(result.keys.begin(), result.keys.end(), [](const auto& a, const auto& b) {
        return a.id < b.id;
    });
    wipe.active = false;
    return result;
}
} // namespace

SidbAccount decode_sidb(ByteView container, std::span<const std::uint8_t, 6> hardware_view) {
    std::array<std::uint8_t, 6> hardware{};
    std::copy(hardware_view.begin(), hardware_view.end(), hardware.begin());
    auto outer = derive_sidb_outer(container, hardware_view);
    WipeBytes wipe_outer{outer.source};
    auto body = decode_body(container, outer);
    WipeBytes wipe_body{body};
    return extract_account(body, hardware, outer.layout.root_cursor);
}

} // namespace apple_auth::fairplaydetail
