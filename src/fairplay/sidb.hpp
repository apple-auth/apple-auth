#pragma once

#include <apple_auth/core.hpp>

namespace apple_auth::fairplaydetail {

struct SidbKey {
    std::uint32_t id{};
    Block model{};
};

struct SidbAccount {
    std::uint32_t user{};
    std::vector<SidbKey> keys;
};

SidbAccount decode_sidb(ByteView container, std::span<const std::uint8_t, 6> hardware);

} // namespace apple_auth::fairplaydetail
