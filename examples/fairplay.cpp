#include <apple_auth/fairplay.hpp>

#include <charconv>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>

namespace {
apple_auth::Bytes read(const std::filesystem::path& path) {
    std::ifstream input(path, std::ios::binary | std::ios::ate);
    if (!input) {
        throw std::runtime_error("cannot open input file: " + path.string());
    }
    const auto size = input.tellg();
    if (size < 0 || size > 16 * 1024 * 1024) {
        throw std::runtime_error("input file is too large: " + path.string());
    }
    apple_auth::Bytes result(static_cast<std::size_t>(size), std::uint8_t{});
    input.seekg(0);
    if (!input.read(reinterpret_cast<char*>(result.data()), size)) {
        throw std::runtime_error("cannot read input file: " + path.string());
    }
    return result;
}

std::uint64_t decimal(std::string_view text) {
    std::uint64_t result{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), result);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || result == 0) {
        throw std::runtime_error("invalid DSID");
    }
    return result;
}

apple_auth::FairPlayAccount import_keybag(std::uint64_t dsid,
                                          apple_auth::ByteView keybag,
                                          apple_auth::ByteView logical,
                                          apple_auth::ByteView hardware) {
    if (logical.size() == 52) {
        return apple_auth::FairPlayAccount::from_keybag(dsid, keybag, logical, hardware);
    }
    for (std::size_t offset = 0; offset + 52 <= logical.size(); ++offset) {
        try {
            return apple_auth::FairPlayAccount::from_keybag(
                dsid, keybag, logical.subspan(offset, 52), hardware);
        } catch (const std::exception&) {
        }
    }
    throw std::runtime_error("logical input contains no payload matching the keybag");
}
} // namespace

int main(int argc, char** argv) try {
    if (argc == 4 && std::string_view(argv[1]) == "--verify-signatures") {
        const auto result = apple_auth::verify_fairplay_signature_preservation(argv[2], argv[3]);
        std::cout << "binaries=" << result.binaries << " signed_binaries=" << result.signed_binaries
                  << '\n';
        return 0;
    }
    if (argc == 8 && std::string_view(argv[1]) == "--decrypt-keybag") {
        const auto dsid = decimal(argv[2]);
        auto keybag = read(argv[3]);
        auto logical = read(argv[4]);
        auto hardware = read(argv[5]);
        auto account = import_keybag(dsid, keybag, logical, hardware);
        const auto result =
            apple_auth::decrypt_fairplay_ipa(argv[6], argv[7], account.enrollment());
        std::cout << "user=" << std::hex << account.user() << " preferred_key=" << std::dec
                  << account.preferred_key_id() << " binaries=" << result.binaries
                  << " pages=" << result.pages << " members=" << result.members << '\n';
        return 0;
    }
    if (argc == 8 && std::string_view(argv[1]) == "--rebind") {
        std::uint32_t user{}, key_id{};
        std::uint64_t dsid{};
        const std::string_view user_text(argv[2]), key_text(argv[3]), dsid_text(argv[5]);
        if (std::from_chars(user_text.data(), user_text.data() + user_text.size(), user, 16).ec !=
                std::errc{} ||
            std::from_chars(key_text.data(), key_text.data() + key_text.size(), key_id).ec !=
                std::errc{} ||
            std::from_chars(dsid_text.data(), dsid_text.data() + dsid_text.size(), dsid).ec !=
                std::errc{}) {
            throw std::runtime_error("invalid rebind selector");
        }
        auto model = read(argv[4]);
        apple_auth::FairPlayEnrollment enrollment(user);
        enrollment.add_model_key(key_id, model);
        const auto result =
            apple_auth::rebind_fairplay_ipa(argv[6], argv[7], enrollment, dsid, enrollment, key_id);
        std::cout << "sinfs=" << result.sinfs
                  << " signed_binaries=" << result.signatures.signed_binaries << '\n';
        return 0;
    }
    if (argc != 5 && argc != 7) {
        std::cerr << "usage:\n"
                     "  apple-auth-fairplay --decrypt-keybag <dsid> <keybag> <logical52>"
                     " <hardware6> <encrypted-ipa> <decrypted-ipa>\n"
                     "  apple-auth-fairplay <user-hex> <key-id> <model-key> <sinf>"
                     " [encrypted-ipa decrypted-ipa]\n";
        return 2;
    }
    std::uint32_t user{}, key_id{};
    const std::string_view user_text(argv[1]), key_text(argv[2]);
    if (std::from_chars(user_text.data(), user_text.data() + user_text.size(), user, 16).ec !=
            std::errc{} ||
        std::from_chars(key_text.data(), key_text.data() + key_text.size(), key_id).ec !=
            std::errc{}) {
        throw std::runtime_error("invalid selector");
    }
    auto model = read(argv[3]);
    auto sinf = read(argv[4]);
    apple_auth::FairPlayEnrollment enrollment(user);
    enrollment.add_model_key(key_id, model);
    const auto key = enrollment.content_key(sinf);
    for (const auto value : key) {
        std::cout << std::hex << std::setfill('0') << std::setw(2) << unsigned(value);
    }
    std::cout << '\n';
    if (argc == 7) {
        const auto result = apple_auth::decrypt_fairplay_ipa(argv[5], argv[6], enrollment, sinf);
        std::cout << "binaries=" << std::dec << result.binaries << " pages=" << result.pages
                  << " members=" << result.members << '\n';
    }
} catch (const std::exception& error) {
    std::cerr << "error: " << error.what() << '\n';
    return 1;
}
