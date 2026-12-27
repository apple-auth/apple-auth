#pragma once

#include "data_mask.hpp"
#include <array>
#include <cstdint>

namespace apple_auth::detail::ios_hash_data {

inline const auto feed_forward_constant =
    data_mask::decode(std::uint32_t{0x1AEA2542U}, 0x789ECBA8U);

inline const auto initial_state = data_mask::decode(
    std::array<std::uint32_t, 8>{
        0xE58E63EBU,
        0xF0D71BCCU,
        0xBAD7D68DU,
        0x2814FF12U,
        0x8FF91FB8U,
        0x0D86C13CU,
        0x6703C98EU,
        0x60BBD81EU,
    },
    0x6D09324DU);

inline const auto round_constants = data_mask::decode(
    std::array<std::uint32_t, 64>{
        0x636F306CU, 0xC12A0F44U, 0x0EA59AAFU, 0x6887F806U, 0x8A4D8479U, 0xD9648E80U, 0xC0AC359CU,
        0xB6D91B51U, 0xE2F4A720U, 0x5F872E89U, 0x5C323960U, 0x7481562AU, 0xC9DEDD8BU, 0x1AAAF9A3U,
        0xF4B397C6U, 0x338DBFD5U, 0xC1BF7391U, 0x87519557U, 0x73157B5BU, 0x38262D00U, 0xC83F11C6U,
        0xCDF6C528U, 0xC2DD8785U, 0x6A90B415U, 0xB370F0A2U, 0xC6AF841DU, 0x5F440CF1U, 0x6DEC378EU,
        0xEB39D848U, 0x135F5AC0U, 0x9C1E53F9U, 0x362E450DU, 0x1258D994U, 0x1DFEDB19U, 0xE8DE0998U,
        0x19C40B7AU, 0xC2874CABU, 0xCA33EE88U, 0xF485ACC7U, 0xDD8A6D41U, 0x0A01970DU, 0xAE1B01A4U,
        0x57E64412U, 0x2E7CE5F7U, 0x3AC95363U, 0x9611A755U, 0xA2CC72A5U, 0x3F6D908CU, 0xDB71C127U,
        0x37C9F7C0U, 0x22226555U, 0x3CF30660U, 0x700DC3E9U, 0x8811C9C8U, 0xD985F8DBU, 0x676042E7U,
        0x61C52192U, 0x547D8E46U, 0x08113912U, 0xB007746EU, 0xF918752BU, 0xE936CACAU, 0xC6CBCD59U,
        0x249C77F3U,
    },
    0xEE0925A7U);

} // namespace apple_auth::detail::ios_hash_data
