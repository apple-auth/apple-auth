#pragma once
#include "crypto/aes128.hpp"
#include "crypto.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <span>
#include <stdexcept>
#include <vector>

namespace apple_auth::detail::sap {
using Bytes = std::vector<std::uint8_t>;
using Block = std::array<std::uint8_t, 16>;
using View = std::span<const std::uint8_t>;

inline bool valid_session_blob_size(View session_blob) noexcept {
    const auto size = session_blob.size();
    if ((size % 16) != 0) {
        return false;
    }
    if (size == 448 || size == 464 || size == 480) {
        return true;
    }
    return size >= 496 && size <= 4608 && session_blob[0] == 4;
}

// SAP 200 signs SHA1(session_blob || HTTP_body).
// SAP 210 signs SHA1(session_blob || payload) with V3 (464/480) or primed V4 (512/528+) blobs.
inline ::apple_auth::detail::Sha1Digest request_digest(View session_blob, View body) {
    if (!valid_session_blob_size(session_blob) || body.size() > 1024 * 1024) {
        throw std::invalid_argument("Unsupported SAP session blob or request length");
    }
    Bytes message(session_blob.begin(), session_blob.end());
    message.insert(message.end(), body.begin(), body.end());
    return ::apple_auth::detail::sha1(message);
}

// Zero-pad the 20-byte digest to two AES blocks.
inline std::array<std::uint8_t, 32> authenticator_message(View session_blob, View body) {
    const auto digest = request_digest(session_blob, body);
    std::array<std::uint8_t, 32> result{};
    std::copy(digest.begin(), digest.end(), result.begin());
    return result;
}

inline Bytes assemble_signature(const Block& nonce, const Block& authenticator, View session_blob) {
    if (!valid_session_blob_size(session_blob)) {
        throw std::invalid_argument("Unsupported SAP session blob length");
    }
    Bytes result(37 + session_blob.size());
    result[0] = 2;
    std::copy(nonce.begin(), nonce.end(), result.begin() + 1);
    std::copy(authenticator.begin(), authenticator.end(), result.begin() + 17);
    for (unsigned byte = 0; byte < 4; ++byte) {
        result[33 + byte] = static_cast<std::uint8_t>(session_blob.size() >> (24 - 8 * byte));
    }
    std::copy(session_blob.begin(), session_blob.end(), result.begin() + 37);
    return result;
}

// Inverse AES CBC-MAC:
// previous = AES_decrypt(key, message_block XOR previous), starting with nonce.
inline Block
request_authenticator(const Block& session_key, const Block& nonce, View session_blob, View body) {
    const auto message = authenticator_message(session_blob, body);
    ::apple_auth::detail::Aes128Cipher cipher(session_key, false);
    Block previous = nonce;
    for (std::size_t offset = 0; offset < message.size(); offset += 16) {
        for (std::size_t byte = 0; byte < 16; ++byte) {
            previous[byte] ^= message[offset + byte];
        }
        previous = cipher.process(previous);
    }
    return previous;
}

inline Bytes
sign_request(const Block& session_key, const Block& nonce, View session_blob, View body) {
    return assemble_signature(
        nonce, request_authenticator(session_key, nonce, session_blob, body), session_blob);
}

// SAP 210 prime response verification state:
// state = AES_decrypt(profile_key, response[70:86]) XOR profile_info[0:16].
inline Block
derive_prime_state_v210(const Block& profile_key, View profile_info, View encrypted_state) {
    if (profile_info.size() < 16 || encrypted_state.size() != 16) {
        throw std::invalid_argument("Invalid SAP 210 prime state derivation inputs");
    }
    ::apple_auth::detail::Aes128Cipher cipher(profile_key, false);
    Block block{};
    std::copy_n(encrypted_state.begin(), 16, block.begin());
    auto state = cipher.process(block);
    for (std::size_t byte = 0; byte < 16; ++byte) {
        state[byte] ^= profile_info[byte];
    }
    return state;
}

// SAP 210 authenticator:
// stage1 = inverse AES CBC-MAC with IV = nonce XOR iv_mask XOR prime_state;
// auth = AES_encrypt(final_key, stage1 XOR prime_state).
// Pre-prime requests use prime_state = 0 and payload = prime_action_suffix.
inline Block request_authenticator_v210(const Block& session_key,
                                        const Block& nonce,
                                        View session_blob,
                                        View body,
                                        const Block& prime_state,
                                        const Block& iv_mask,
                                        const Block& final_key) {
    const auto message = authenticator_message(session_blob, body);
    ::apple_auth::detail::Aes128Cipher stage1(session_key, false);
    Block state{};
    for (std::size_t byte = 0; byte < 16; ++byte) {
        state[byte] = nonce[byte] ^ iv_mask[byte] ^ prime_state[byte];
    }
    for (std::size_t offset = 0; offset < message.size(); offset += 16) {
        for (std::size_t byte = 0; byte < 16; ++byte) {
            state[byte] ^= message[offset + byte];
        }
        state = stage1.process(state);
    }
    for (std::size_t byte = 0; byte < 16; ++byte) {
        state[byte] ^= prime_state[byte];
    }
    ::apple_auth::detail::Aes128Cipher stage2(final_key, true);
    return stage2.process(state);
}

inline Bytes sign_request_v210(const Block& session_key,
                               const Block& nonce,
                               View session_blob,
                               View body,
                               const Block& prime_state,
                               const Block& iv_mask,
                               const Block& final_key) {
    return assemble_signature(nonce,
                              request_authenticator_v210(session_key,
                                                         nonce,
                                                         session_blob,
                                                         body,
                                                         prime_state,
                                                         iv_mask,
                                                         final_key),
                              session_blob);
}
} // namespace apple_auth::detail::sap
