#include "fairplay/keybag.hpp"
#include "fairplay/data/assets.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <cstring>
#include <mbedtls/aes.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <stdexcept>

namespace apple_auth::fairplaydetail {
namespace {
void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

template <std::size_t N>
std::array<std::uint8_t, N> asset_slice(ByteView source, std::size_t offset) {
    require(offset <= source.size() && source.size() - offset >= N,
            "Truncated FairPlay keybag parameters");
    std::array<std::uint8_t, N> result{};
    std::copy_n(source.begin() + std::ptrdiff_t(offset), N, result.begin());
    return result;
}

std::uint8_t rot(std::uint8_t value, int amount) {
    return std::rotl(value, amount);
}

std::uint8_t maj(std::uint8_t a, std::uint8_t b, std::uint8_t c) {
    return std::uint8_t((a & b) | (c & (a | b)));
}

std::uint8_t cube(std::uint8_t value) {
    return std::uint8_t(std::uint8_t(value * value) * value);
}

std::uint8_t xor_rot(std::uint8_t value, std::uint8_t amount) {
    amount &= 7;
    return std::uint8_t((value << amount) ^ (value >> ((8 - amount) & 7)));
}

Block hardware_block(std::array<std::uint8_t, 14> input) {
    const ByteView params(assets::keybag_kdf);
    auto head = asset_slice<64>(params, 14);
    auto mid = asset_slice<64>(params, 78);
    auto tail = asset_slice<64>(params, 142);
    std::array<std::uint8_t, 319> buf{};
    for (std::size_t i = 0; i < buf.size(); ++i) {
        buf[i] = input[i % input.size()];
    }
    for (std::uint32_t k = 0; k < 1276; ++k) {
        const auto i = k % 319;
        // The reference indices intentionally underflow as uint32 before the
        // modulus; this is not ordinary circular indexing for the first pass.
        const auto a = rot(buf[std::uint32_t(k - 13u) % 319], -5);
        const auto b = rot(buf[std::uint32_t(k - 57u) % 319], -3);
        const auto d = rot(buf[std::uint32_t(k - 155u) % 319], -1);
        buf[i] = std::uint8_t((((a ^ buf[i]) ^ 0x52) + (b ^ 0x75) - (d ^ 0x57)) ^ 0x2f);
    }
    for (auto& value : buf) {
        value ^= 0x2f;
    }
    const auto hd = [&](std::uint8_t i) {
        return head[i & 0x3f];
    };
    const auto md = [&](std::uint8_t i) {
        return mid[i & 0x3f];
    };
    const auto tl = [&](std::uint8_t i) {
        return tail[i & 0x3f];
    };

    tail[0x34] = std::uint8_t(((rot(buf[0xa3], 7) ^ 0xc0) + 0xc6) ^ 0x67);
    mid[0x24] = std::uint8_t(md(buf[0x5c]) + 0x45);
    buf[0x40] = 0xef;
    const auto v0 = std::uint8_t(maj(tl(buf[0x5d]), head[0x0c], head[0x0b]) ^ 0xab);
    const auto v1 = std::uint8_t((tl(buf[0x34]) & 0xf2) * head[0x2f]);
    const auto v2 = std::uint8_t(maj(std::uint8_t(md(buf[0xcf]) + 0x47) ^ 0xff,
                                     maj(md(buf[0xbd]), head[0x21], 0x2d),
                                     head[0x18]) +
                                 0x8c);
    const auto v3 = maj(md(buf[0xaa]), head[0x09], 0x73);
    buf[0x2e] = std::uint8_t(buf[0x2e] - hd(std::uint8_t(~md(buf[0x5b]))));
    const auto v4 = std::uint8_t(maj(xor_rot(0x04, buf[0xc7]), tl(buf[0xe1]), 0xbd) + 0x8c);
    mid[0x0a] = std::uint8_t(0x17 + head[0x21] / 5 + ((md(buf[0xc3]) | 0x20) & 0x30));
    const auto v5 = std::uint8_t(rot(buf[0x09], 1) ^ 1);
    const auto v6 =
        std::uint8_t(0x8c - hd(std::uint8_t((tl(buf[0x54]) ^ 0x40) * (hd(buf[0xcc]) ^ 0x40))));
    tail[0x2d] = std::uint8_t(0xb3 - head[0x21]);
    buf[0x8c] ^= std::uint8_t(((buf[0xd4] ^ 0x80) / 3) * hd(std::uint8_t(hd(buf[0xbb]) ^ 0x40)));
    buf[0xe8] =
        std::uint8_t(((tl(v4) | (mid[0x24] & 0x7e)) & std::uint8_t(~(mid[0x24] & 0x81))) + 0x73);
    const auto v7 = std::uint8_t(((tl(buf[0xaf]) >> 1) & 0x62) | (tl(buf[0xee]) & 0x90) | 0x09);
    const auto v8 = std::uint8_t((std::uint8_t(~head[0x3a]) & 0x41) | (head[0x3a] & v4 & 0x47) |
                                 (std::uint8_t(0x73 - hd(std::uint8_t(v3 + 0x21))) & 0xb8));
    buf[0xa4] = std::uint8_t(
        buf[0xa4] + ((std::uint8_t(0x91 - hd(buf[0x79])) & std::uint8_t(~tl(buf[0x59]))) + 1));
    buf[0xaf] = std::uint8_t(buf[0x99] * buf[0x99] + buf[0x59]);
    buf[0xb2] ^= std::uint8_t((head[0x3d] & (buf[0x65] ^ 0xa0)) | (buf[0x65] & 0x20));
    const auto v9 = std::uint8_t(
        ((md(buf[0x58]) + 0x6f) & 0xeb) +
        ((0x1e - ((buf[0x5b] ^ 0x2f) & 0x1f) - ((tl(buf[0x1d]) ^ 0xaf) & 0x1f)) & 0x14) +
        (0xd9 ^ ((hd(std::uint8_t(v0 ^ 0x02)) ^ 0x4c) >> 1)) - 0x73);
    const auto sq = maj(md(buf[0xd4]), std::uint8_t(buf[0x14] ^ 0x80), head[0x0b]);
    tail[0x1a] = std::uint8_t(sq * sq);
    const auto v10 = std::uint8_t((head[0x33] / 5) * 0x5f);
    buf[0x59] = std::uint8_t(buf[0x59] + maj(hd(v8), v2, head[0x02]) * 3);
    auto m = std::uint8_t((md(v4) & 0x8c) | (md(buf[0x3c]) & 0x73));
    buf[0x42] = std::uint8_t((((m & 0xfd) | v0) & std::uint8_t(~(m & 0x02))) ^ 0x82);
    mid[0x21] = std::uint8_t((tl(buf[0x85]) & 0xd9) ^ 0x79);
    mid[0x27] = 0xcb;
    buf[0x26] ^= 0xfb;
    buf[0xea] = std::uint8_t(buf[0xea] - (((tl(buf[0x71]) ^ 0x24) * 0x64) & 0xa4));
    mid[0x1a] = std::uint8_t(~v5);
    const auto v11 = std::uint8_t(xor_rot(tl(buf[0xcf]), md(buf[0xf0])) + v2);
    buf[0x5f] =
        std::uint8_t((((tl(mid[0x1a]) ^ 0xaf) >> 1) & 0x66) ^ 0xc7 ^ (md(buf[0x29]) & 0x08));
    tail[0x18] = 0xf0;
    mid[0x2d] = std::uint8_t(maj(tl(std::uint8_t(v0 ^ 0x02)), v8, head[0x2b]) / 5);
    const auto h1 = hd(buf[0x6e]);
    const auto h2 = hd(md(std::uint8_t(v0 ^ 0x02)));
    mid[0x3e] = std::uint8_t((((h1 | h2 | (buf[0xdd] ^ 0x80)) ^ 0x1e) & 0xdf) |
                             ((h2 & (h1 | buf[0xdd])) & 0x20));
    buf[0x7f] ^= maj(0x5c, std::uint8_t(tl(buf[0xa9]) & md(v7 + 0x33)), head[0]);
    tail[0x2a] = std::uint8_t(v7 * 0x7c + 0xe4);
    mid[0x26] = std::uint8_t((((buf[0x4f] & 0x11) ^ 0x80) | ((md(buf[0xe3]) >> 1) & 0x66)) + 0x23);
    mid[0x2c] =
        std::uint8_t(0x74 - xor_rot(std::uint8_t(md(buf[0xce]) / 5), std::uint8_t(-head[0x33])));
    buf[0xe3] = std::uint8_t(buf[0xe3] + tl(buf[0x49]));
    const auto v12 =
        std::uint8_t(cube(maj(std::uint8_t(buf[0x73] ^ 0x80), hd(buf[0xf8]), 0x33)) ^ (0x1c - v5));
    const auto v13 = std::uint8_t(hd(buf[0xec]) - 0x4c);
    tail[0x14] = std::uint8_t(buf[0x39] ^ 0x80);
    tail[0x06] = std::uint8_t(3 * (md(buf[0x5d]) / 3));
    const auto v14 = cube(std::uint8_t(hd(v1) ^ buf[1] ^ 0x80));
    tail[0x11] = std::uint8_t(
        xor_rot(std::uint8_t(3 * buf[0xd1]) ^ 0x80, std::uint8_t(-hd(buf[0xf5]))) ^ 0xe8);
    buf[0x6a] = std::uint8_t(buf[0x6a] - ((((hd(v6) ^ 0x4c) & 0xe1) ^ 0x20) + 0x80));
    const auto s = std::uint8_t((md(v10) & 0xf1) | ((v13 ^ 0x08) & 0x0e));
    tail[0x0c] = std::uint8_t(
        ((maj(tl(v14), v9, mid[0x2c]) & std::uint8_t(~head[0x23])) | (s & head[0x23])) + 0x9f);
    const auto old3a = buf[0x3a];
    buf[0x3a] = std::uint8_t(xor_rot(maj(tl(buf[0x5e]), std::uint8_t(buf[0x85] ^ 0x80), head[0x18]),
                                     std::uint8_t(-((2 * v11) & 6))) ^
                             0x80);
    tail[0x23] = 0x43;
    Block out{std::uint8_t(v13 + (buf[0xbd] << 1) - 0x10),
              std::uint8_t(v4 + 0x18),
              std::uint8_t((head[0] ^ 0x2b) + 0x35),
              std::uint8_t(v3 - 7),
              std::uint8_t(old3a - 0x4b),
              std::uint8_t((v6 ^ 0x42) + 0x18),
              std::uint8_t(v11 + 0x35),
              std::uint8_t(v9 + 0x18),
              std::uint8_t(hd(buf[0x41]) * 0x48 + v14 + 0x8a),
              std::uint8_t(v8 + 0x6b),
              0xfd,
              std::uint8_t(0xfd - (cube(buf[0xdd]) << 6)),
              std::uint8_t(v12 + 0x1c),
              std::uint8_t(v10 + (v0 ^ 2) + 0xa9),
              0xfd,
              std::uint8_t(v1 + v7 + 0x9c)};
    for (auto& value : out) {
        value ^= 0x2f;
    }
    for (std::size_t i = 0; i < 64; ++i) {
        out[i % 16] ^= mid[i] ^ tail[i];
    }
    for (std::size_t i = 0; i < buf.size(); ++i) {
        out[i % 16] ^= buf[i];
    }
    for (std::size_t i = 0; i < 256; ++i) {
        out[i & 15] = std::uint8_t(out[i & 15] ^ rot(out[(i + 9) & 15], 1) ^
                                   rot(out[(i + 11) & 15], 6) ^ rot(out[(i + 15) & 15], 5) ^ 0x41);
    }
    mbedtls_platform_zeroize(buf.data(), buf.size());
    return out;
}

Block session_key(std::span<const std::uint8_t, 52> logical,
                  std::span<const std::uint8_t, 6> hardware,
                  std::uint64_t dsid) {
    const ByteView kdf(assets::keybag_kdf);
    std::array<std::uint8_t, 14> seed_input{};
    for (std::size_t i = 0; i < 6; ++i) {
        seed_input[i] =
            std::uint8_t(((kdf[i] ^ hardware[i] ^ 0xaf) + std::uint8_t(4 * (i / 2) - 12)) ^ 0xaf ^
                         logical[4 + i]);
    }
    for (std::size_t i = 6; i < 14; ++i) {
        seed_input[i] = kdf[6 + i - 6] ^ logical[4 + i];
    }
    auto hardware_seed = hardware_block(seed_input);
    for (auto& value : hardware_seed) {
        value ^= 0xaf;
    }
    std::array<std::uint8_t, 263> message{};
    for (unsigned i = 0; i < 8; ++i) {
        message[i] = std::uint8_t(dsid >> (56 - 8 * i));
    }
    std::copy(hardware_seed.begin(), hardware_seed.end(), message.begin() + 8);
    for (std::size_t i = 0; i < 32; ++i) {
        message[24 + i] = logical[20 + i] ^ kdf[206 + i];
    }
    std::copy_n(kdf.begin() + 238, 200, message.begin() + 56);
    std::copy_n(kdf.begin() + 438, 7, message.begin() + 256);
    Block digest{};
    const auto* md5 = mbedtls_md_info_from_type(MBEDTLS_MD_MD5);
    require(md5 && mbedtls_md(md5, message.data(), message.size(), digest.data()) == 0,
            "Cannot derive FairPlay keybag seed");
    for (std::size_t i = 0; i < 16; ++i) {
        digest[i] ^= kdf[445 + i] ^ 0xaf;
    }
    Block result{};
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    require(mbedtls_aes_setkey_enc(&aes, assets::keybag_crypto.data(), 128) == 0 &&
                mbedtls_aes_crypt_ecb(&aes, MBEDTLS_AES_ENCRYPT, digest.data(), result.data()) == 0,
            "Cannot derive FairPlay keybag session key");
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(message.data(), message.size());
    mbedtls_platform_zeroize(hardware_seed.data(), hardware_seed.size());
    mbedtls_platform_zeroize(digest.data(), digest.size());
    return result;
}

std::uint32_t be32(ByteView value, std::size_t offset) {
    require(offset <= value.size() && value.size() - offset >= 4, "Truncated FairPlay keybag");
    return std::uint32_t(value[offset]) << 24 | std::uint32_t(value[offset + 1]) << 16 |
           std::uint32_t(value[offset + 2]) << 8 | value[offset + 3];
}
} // namespace

Bytes import_keybag(ByteView keybag,
                    std::span<const std::uint8_t, 52> logical,
                    std::span<const std::uint8_t, 6> hardware,
                    std::uint64_t dsid) {
    require(
        dsid != 0 && keybag.size() >= 24 &&
            std::equal(keybag.begin(), keybag.begin() + 4, assets::keybag_crypto.begin() + 56) &&
            (keybag.size() - 8) % 16 == 0,
        "Invalid FairPlay keybag framing");
    auto key = session_key(logical, hardware, dsid);
    Bytes plain(keybag.size() - 8);
    auto iv = asset_slice<16>(assets::keybag_crypto, 16);
    mbedtls_aes_context aes;
    mbedtls_aes_init(&aes);
    require(mbedtls_aes_setkey_dec(&aes, key.data(), 128) == 0 &&
                mbedtls_aes_crypt_cbc(&aes,
                                      MBEDTLS_AES_DECRYPT,
                                      plain.size(),
                                      iv.data(),
                                      keybag.data() + 8,
                                      plain.data()) == 0,
            "Cannot decrypt FairPlay keybag");
    mbedtls_aes_free(&aes);
    mbedtls_platform_zeroize(key.data(), key.size());
    require(plain.size() >= 33, "Truncated FairPlay keybag inner container");
    const auto padding = std::size_t(plain[0]);
    const auto body_size = std::size_t(be32(plain, 9));
    require(std::equal(plain.begin() + 1, plain.begin() + 5, assets::keybag_crypto.begin() + 48) &&
                be32(plain, 5) == 0 && body_size >= 4 && plain.size() >= 33 + padding &&
                plain.size() - 33 - padding == body_size,
            "Invalid FairPlay keybag inner framing");
    const auto digest_offset = 13 + body_size;
    require(std::all_of(plain.begin() + std::ptrdiff_t(digest_offset + 20),
                        plain.end(),
                        [](std::uint8_t value) {
                            return value == 0;
                        }),
            "Nonzero FairPlay keybag padding");
    std::array<std::uint8_t, 20> expected{};
    const auto* sha1 = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    require(sha1 &&
                mbedtls_md_hmac(sha1,
                                assets::keybag_crypto.data() + 32,
                                16,
                                plain.data() + 1,
                                12 + body_size,
                                expected.data()) == 0 &&
                std::equal(expected.begin(),
                           expected.end(),
                           plain.begin() + std::ptrdiff_t(digest_offset)),
            "FairPlay keybag authentication failed");
    Bytes sidb(plain.begin() + 13, plain.begin() + std::ptrdiff_t(13 + body_size));
    require(std::equal(sidb.begin(), sidb.begin() + 4, assets::keybag_crypto.begin() + 52),
            "Unsupported FairPlay SIDB version");
    mbedtls_platform_zeroize(plain.data(), plain.size());
    return sidb;
}

} // namespace apple_auth::fairplaydetail
