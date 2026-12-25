#pragma once

#include <apple_auth/core.hpp>

namespace apple_auth::fairplaydetail {

Bytes import_keybag(ByteView keybag,
                    std::span<const std::uint8_t, 52> logical,
                    std::span<const std::uint8_t, 6> hardware,
                    std::uint64_t dsid);

} // namespace apple_auth::fairplaydetail
