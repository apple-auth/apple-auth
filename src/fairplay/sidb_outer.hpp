#pragma once

#include <apple_auth/core.hpp>

namespace apple_auth::fairplaydetail {

struct SidbLayout {
    std::size_t codec_bytes{}, payload_bytes{}, source_bytes{}, selector_modulus{}, selected_slot{};
    int root_cursor{};
    std::size_t outer_iterations{};
};

struct SidbOuter {
    Bytes source;
    SidbLayout layout;
};

SidbOuter derive_sidb_outer(ByteView container, std::span<const std::uint8_t, 6> hardware);

} // namespace apple_auth::fairplaydetail
