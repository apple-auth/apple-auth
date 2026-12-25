#include "fairplay/sidb_outer.hpp"
#include "fairplay/data/assets.hpp"

#include <algorithm>
#include <array>
#include <bit>
#include <stdexcept>

namespace apple_auth::fairplaydetail {
namespace {
using U32 = std::uint32_t;
constexpr U32 table_words = 167, initial_base = 5, writer_seed_base = 0x0a782f77;
constexpr U32 tap_mask = 0x224ea33b;

void require(bool condition, const char* message) {
    if (!condition) {
        throw std::runtime_error(message);
    }
}

U32 le32(ByteView raw, std::size_t offset) {
    require(offset <= raw.size() && raw.size() - offset >= 4, "Truncated SIDB asset");
    return U32(raw[offset]) | U32(raw[offset + 1]) << 8 | U32(raw[offset + 2]) << 16 |
           U32(raw[offset + 3]) << 24;
}

U32 be32(ByteView raw, std::size_t offset) {
    require(offset <= raw.size() && raw.size() - offset >= 4, "Truncated SIDB container");
    return U32(raw[offset]) << 24 | U32(raw[offset + 1]) << 16 | U32(raw[offset + 2]) << 8 |
           U32(raw[offset + 3]);
}

U32 circuit(std::size_t index, U32 x0, U32 x1, U32 x2, U32 x3) {
    const ByteView raw(assets::sidb_outer_circuits);
    const auto offset = index * 36;
    const std::array<U32, 4> x{x0, x1, x2, x3};
    U32 result = 0xffffffffu;
    for (std::size_t i = 0; i < 4; ++i) {
        result &= (x[i] ^ le32(raw, offset + 4 * i)) | le32(raw, offset + 16 + 4 * i);
    }
    return result ^ le32(raw, offset + 32);
}

std::array<U32, table_words> initial_table() {
    std::array<U32, table_words> result{};
    for (std::size_t i = 0; i < result.size(); ++i) {
        result[i] = le32(assets::sidb_outer_state, 4 * i);
    }
    return result;
}

struct Digest {
    U32 x0{}, x4{}, x10{}, x27{}, x28{};
};

struct State {
    std::array<U32, 5> words{};
    std::array<std::uint8_t, 6> hardware{};
    std::uint8_t hardware_index{};
    std::array<std::uint8_t, 13> codec{};
    std::array<std::uint8_t, 320> source{};
    U32 modulus{};
};

struct Control {
    U32 seed_phase{};
    bool after_cycle{};
};

struct Hooks {
    U32 even{}, odd{}, tail{};
};

int root_cursor(const std::array<std::uint8_t, 6>& hardware) {
    constexpr std::array<U32, 6> factors{0, 13, 15, 11, 19, 9};
    U32 multiplier = 0x5f64ac89, hash = 0, polynomial = 0;
    for (std::size_t i = 0; i < hardware.size(); ++i) {
        const auto value = U32(hardware[i]);
        hash ^= value * multiplier + 0x1b4591cd;
        polynomial = polynomial * factors[i] + value;
        multiplier += 0x34139;
    }
    return 1 + int((hash ^ polynomial) % 12);
}

bool apply_digest(
    Digest& state, const State& source, U32 hardware_base, U32 seed_phase, bool after_cycle) {
    if (hardware_base >= 6) {
        return false;
    }
    std::array<U32, 6> h{};
    for (std::size_t i = 0; i < h.size(); ++i) {
        h[i] = source.hardware[(hardware_base + i) % 6];
    }
    const auto hw_x4 = h[2] << 7 ^ h[3] << 9 ^ std::rotl(h[4], 25);
    const auto hw_x10 = std::rotl(h[0], 28) ^ h[4] << 6 ^ h[5] << 8;
    const auto hw_x28 =
        h[0] << 11 ^ h[1] << 1 ^ h[1] << 16 ^ h[2] << 14 ^ std::rotl(h[3], 30) ^ h[5] << 2;
    const auto hw_x27 = h[0] << 18 ^ h[1] << 18 ^ std::rotl(h[2], 27) ^ std::rotl(h[2], 31) ^
                        h[3] << 2 ^ h[3] << 15 ^ std::rotl(h[3], 29) ^ std::rotl(h[4], 28) ^
                        h[5] << 19 ^ std::rotl(h[5], 30);
    const auto hw_x0 = h[0] << 3 ^ h[1] << 12 ^ std::rotl(h[2], 30);
    auto x0 = state.x0, x4 = state.x4, x10 = state.x10, x27 = state.x27, x28 = state.x28;
    int phase = 1;
    const auto rounds = 9 + int(seed_phase % 7) + (after_cycle ? 4 : 0);
    for (int round = 0; round < rounds; ++round) {
        const auto c = [&](int offset) {
            return U32(source.codec[(phase + offset) % 13]);
        };
        const auto next_x4 = x4 ^ hw_x4 ^ c(6) << 21 ^ c(8) << 14 ^ c(10) << 8;
        const auto next_x10 = x10 ^ hw_x10 ^ std::rotl(c(3), 26) ^ c(5) << 14 ^ c(7) << 9;
        const auto next_x28 = x28 ^ hw_x28 ^ c(1) << 24 ^ c(3) << 19 ^ c(5) << 6;
        const auto next_x27 = x0 ^ std::rotl(x4, 20) ^ std::rotl(x10, 22) ^ std::rotl(x28, 17) ^
                              0x4ff57b2b ^ hw_x27 ^ c(0) << 21 ^ c(1) << 9 ^ c(2) << 11 ^
                              c(3) << 4 ^ c(3) << 16 ^ c(5) << 4 ^ c(5) << 23 ^ c(6) << 9 ^
                              std::rotl(c(7), 31) ^ c(8) << 2 ^ std::rotl(c(10), 28) ^ c(11) << 23;
        x0 = x27 ^ (next_x27 & 0xc7a9ffef) ^ (next_x4 & 0xfff7bfff) ^ (next_x10 & 0xfffffdff) ^
             0xe11c7ff6 ^ hw_x0 ^ c(0) << 10 ^ c(9) << 23 ^ c(11) << 18;
        x4 = next_x4;
        x10 = next_x10;
        x27 = next_x27;
        x28 = next_x28;
        phase = phase == 0 ? 12 : phase - 1;
    }
    state = {x0, x4, x10, x27, x28};
    return true;
}

bool apply_cycle(State& state, std::uint8_t current_byte) {
    if (state.hardware_index >= 6) {
        return false;
    }
    const auto h = [&](int offset) {
        return U32(state.hardware[(state.hardware_index + offset) % 6]);
    };
    const auto c = [&](int offset) {
        return U32(state.codec[offset]);
    };
    const auto current = U32(current_byte);
    state.words[0] ^=
        h(0) << 5 ^ h(1) << 8 ^ std::rotl(h(2), 30) ^ current << 3 ^ current << 9 ^ current << 20;
    state.words[1] ^= h(3) << 4 ^ h(4) << 14 ^ h(5) << 18 ^ current << 3 ^ current << 10 ^
                      std::rotl(current, 30) ^ std::rotl(c(4), 26) ^ c(6) << 14 ^ c(8) << 10;
    state.words[2] ^= h(1) << 7 ^ h(2) << 2 ^ h(2) << 15 ^ h(3) << 12 ^ h(3) << 18 ^
                      std::rotl(h(4), 28) ^ current << 5 ^ current << 6 ^ current << 13 ^
                      current << 16 ^ std::rotl(current, 28) ^ c(1) << 16 ^ c(3) << 5 ^
                      std::rotl(c(6), 25) ^ c(8) << 17 ^ c(10) << 7 ^ c(12) << 23;
    state.words[3] ^= h(0) << 12 ^ h(1) << 22 ^ h(5) << 1 ^ current << 2 ^ current << 3 ^
                      current << 15 ^ current << 21 ^ current << 23 ^ std::rotl(c(1), 28) ^
                      c(3) << 19 ^ c(5) << 4;
    state.words[4] ^= std::rotl(h(0), 26) ^ h(4) << 1 ^ h(5) << 11 ^ current << 7 ^ current << 11 ^
                      current << 16 ^ current << 18 ^ std::rotl(current, 28) ^ c(0) << 3 ^
                      std::rotl(c(9), 28) ^ c(11) << 14;
    return true;
}

U32 pivot_mix(U32 a, U32 b, U32 pivot, U32 mask) {
    return (a & ~tap_mask) ^ (b & tap_mask) ^ (pivot & (a ^ b ^ mask));
}

U32 pair_mix(U32 a, U32 b, U32 third, U32 mask) {
    return ((a ^ tap_mask) & ~(b ^ tap_mask)) ^ (third & mask);
}

U32 selector_modulus(U32 word) {
    auto remainder = (-std::int64_t(word & 0xddb15cc4) + std::int64_t(word & ~0xddb15cc4)) % 300;
    if (remainder < 0) {
        remainder += 300;
    }
    if (remainder < 11) {
        return 8;
    }
    if (remainder < 140) {
        return U32(16 - (remainder + 2) / 16);
    }
    return U32(18 - (remainder - 136) / 16);
}

std::array<std::uint8_t, 100> pair_transform(const std::array<U32, table_words>& table,
                                             U32 even_seed,
                                             U32 odd_seed,
                                             U32 even_index,
                                             U32 odd_index) {
    std::array<std::uint8_t, 100> output{};
    require(even_index < table_words && odd_index < table_words, "Invalid SIDB pair transform");
    for (std::size_t index = 0; index < 50; ++index) {
        auto a = even_index, b = (a + 42) % table_words, c = (a + 41) % table_words;
        output[index * 2] =
            std::uint8_t(even_seed ^ (table[a] >> 9) ^ table[b] ^ (table[c] >> 23) ^ 0x6d);
        even_index = c;
        a = odd_index;
        b = (a + 42) % table_words;
        c = (a + 82) % table_words;
        output[index * 2 + 1] =
            std::uint8_t(odd_seed ^ (table[a] >> 19) ^ table[b] ^ (table[c] >> 13) ^ 0x87);
        odd_index = (2 * a + 41) % table_words;
    }
    return output;
}

std::array<std::uint8_t, 140>
tail_transform(const std::array<U32, table_words>& table, U32 seed, U32 table_index) {
    std::array<std::uint8_t, 140> output{};
    require(table_index < table_words, "Invalid SIDB tail transform");
    for (auto& value : output) {
        const auto a = table_index, b = (a + 42) % table_words, c = (a + 83) % table_words;
        value = std::uint8_t(seed ^ (table[a] >> 18) ^ table[b] ^ (table[c] >> 2) ^ 0xb8);
        table_index = (table_index + table_words - 1) % table_words;
    }
    return output;
}

std::array<std::uint8_t, 140> writer_transform(const std::array<U32, table_words>& table,
                                               const std::array<U32, 140>& controls,
                                               U32 seed,
                                               U32 table_index) {
    std::array<std::uint8_t, 140> output{};
    require(table_index < table_words, "Invalid SIDB writer transform");
    for (std::size_t i = 0; i < output.size(); ++i) {
        output[i] = std::uint8_t(controls[i] >> 11) ^ std::uint8_t(seed) ^
                    std::uint8_t(table[table_index] >> 19) ^
                    std::uint8_t(table[(table_index + 42) % table_words]) ^
                    std::uint8_t(table[(table_index + 82) % table_words] >> 17) ^ 0xd2;
        table_index = (table_index + 36) % table_words;
    }
    return output;
}

std::pair<std::array<U32, 5>, U32>
front_words(const std::array<U32, table_words>& table, U32 base, const Digest& digest) {
    const auto tap1 = [&](U32 off) {
        return table[(base + off) % table_words];
    };
    const auto tap14 = [&](U32 off) {
        return table[(14 * base + off) % table_words];
    };
    const auto t106 = tap1(106), t127 = tap1(127), t148 = tap1(148), t2 = tap1(2), t23 = tap1(23),
               t44 = tap1(44), t64 = tap1(64);
    const auto t126 = tap1(126), t84 = tap1(84), t6 = tap1(6);
    const auto t134 = tap14(134), t141 = tap14(141), t51 = tap14(51), t57 = tap14(57),
               t9 = tap14(9), t93 = tap14(93), t99 = tap14(99);
    const auto word0 = circuit(0, t106, t148, t23, t64) ^ circuit(1, t134, t51, t9, t93) ^
                       (t127 & tap_mask) ^ (t44 & ~tap_mask) ^ (t2 & (t127 ^ t44 ^ 0x7187de73)) ^
                       t141 ^ t57 ^ t99 ^ digest.x0;
    const std::array<U32, 34> x{
        tap1(104), tap1(125),  tap1(131),  tap1(132),  tap1(20),  tap1(41),  tap1(49),
        t6,        tap1(62),   tap1(7),    tap1(83),   tap1(89),  tap1(90),  tap14(10),
        tap14(13), tap14(136), tap14(138), tap14(14),  tap14(52), tap14(55), tap14(56),
        tap14(94), tap14(98),  t134,       t141,       t51,       t57,       t9,
        t93,       t99,        digest.x10, digest.x27, digest.x4, digest.x0};
    const auto word1 =
        circuit(2, x[3], x[6], x[9], x[12]) ^ circuit(3, x[13], x[15], x[18], x[21]) ^
        circuit(4, x[23], x[25], x[27], x[28]) ^ pivot_mix(x[0], x[4], x[8], 0x667f336b) ^
        (x[17] & 0x2246a33b) ^ (x[22] & 0xddb15c44) ^
        (x[20] & (((x[17] ^ x[22]) & 0xfff7ff7f) ^ 0x15852c0f)) ^
        ((x[1] ^ ~tap_mask) & (x[10] ^ tap_mask)) ^ x[2] ^ (x[5] & 0xb1e73fd9) ^ x[7] ^ x[11] ^
        x[14] ^ x[16] ^ x[19] ^ ((x[24] ^ x[26] ^ x[29] ^ x[33]) & 0xffff3f7f) ^
        (x[30] & 0xfff7ff7f) ^ x[31] ^ (x[32] & 0xbfffffff);
    const auto word2_core = circuit(5, x[3], x[9], x[12], x[6]) ^
                            pivot_mix(x[22], x[17], x[20], 0x158d2c0f) ^ tap1(1) ^ t126 ^ t84 ^
                            digest.x10;
    const auto word2 = word2_core ^ circuit(6, tap1(105), tap1(147), tap1(21), tap1(63));
    const auto word3 = circuit(7, tap1(107), tap1(149), tap1(24), tap1(66)) ^
                       circuit(8, tap1(128), tap1(3), tap1(45), tap1(87)) ^
                       circuit(9, x[13], x[15], x[18], x[21]) ^ digest.x4;
    const auto word4 = circuit(10, tap14(12), tap14(137), tap14(53), tap14(95)) ^
                       ((tap1(109) ^ ~tap_mask) & (tap1(67) ^ tap_mask)) ^ tap1(130) ^
                       (tap1(25) & 0xef7becfb) ^ tap1(46) ^ tap1(88) ^ digest.x28;
    return {{word0, word1, word2, word3, word4}, word2_core};
}

Hooks hook_seeds(const std::array<U32, table_words>& table,
                 U32 base,
                 const Digest& digest,
                 U32 word2_core) {
    const auto tapr = [&](U32 off) {
        return std::rotl(table[(14 * base + off) % table_words], 27);
    };
    return {digest.x28 ^ digest.x0 >> 15,
            circuit(11, tapr(134), tapr(9), tapr(93), tapr(51)) ^
                table[(14 * base + 55) % table_words] ^ table[(14 * base + 13) % table_words] ^
                table[(14 * base + 138) % table_words] ^ digest.x27 ^
                ((tapr(141) ^ tapr(99) ^ tapr(57) ^ std::rotl(digest.x0, 27)) & 0x07ffffff),
            word2_core ^ word2_core >> 21 ^ 0xea794ee0};
}

bool apply_front(const std::array<U32, table_words>& table,
                 U32 base,
                 State& state,
                 U32 seed_phase,
                 bool after_cycle,
                 Hooks& hooks) {
    if (base >= table_words || state.hardware_index >= 6) {
        return false;
    }
    Digest digest{state.words[0], state.words[3], state.words[2], state.words[1], state.words[4]};
    if (!apply_digest(digest, state, (state.hardware_index + 2) % 6, seed_phase, after_cycle)) {
        return false;
    }
    const auto old1 = state.words[1], old4 = state.words[4];
    const auto [words, core] = front_words(table, base, digest);
    hooks = hook_seeds(table, base, digest, core);
    const auto common = words[1] ^ (words[4] >> 11) ^ 0x3b;
    constexpr std::array<std::array<U32, 3>, 12> extras{{{103, 60, 143},
                                                         {58, 15, 98},
                                                         {13, 137, 53},
                                                         {135, 92, 8},
                                                         {90, 47, 130},
                                                         {45, 2, 85},
                                                         {0, 124, 40},
                                                         {122, 79, 162},
                                                         {77, 34, 117},
                                                         {32, 156, 72},
                                                         {154, 111, 27},
                                                         {109, 66, 149}}};
    for (std::size_t i = 0; i < extras.size(); ++i) {
        state.source[i] = std::uint8_t(common ^ table[(base + extras[i][0]) % table_words] ^
                                       (table[(base + extras[i][1]) % table_words] >> 9) ^
                                       (table[(base + extras[i][2]) % table_words] >> 22));
    }
    constexpr std::array<std::array<U32, 3>, 4> pairs{
        {{36, 160, 118}, {159, 116, 74}, {115, 72, 30}, {71, 28, 153}}};
    for (std::size_t i = 0; i < pairs.size(); ++i) {
        state.source[12 + i] = std::uint8_t(table[(7 * base + pairs[i][0]) % table_words]) ^
                               std::uint8_t(old1) ^ std::uint8_t(old4 >> 13) ^
                               std::uint8_t(table[(7 * base + pairs[i][1]) % table_words] >> 17) ^
                               std::uint8_t(table[(7 * base + pairs[i][2]) % table_words] >> 7) ^
                               0xd3;
    }
    state.words = words;
    return true;
}

bool apply_pre_round(const std::array<U32, table_words>& table, U32 base, State& state);
bool apply_table_round(std::array<U32, table_words>& table, U32 base, State& state, U32& next);

bool apply_pre_round(const std::array<U32, table_words>& table, U32 base, State& state) {
    if (base >= table_words || state.hardware_index >= 6) {
        return false;
    }
    const auto tap = [&](U32 offset) {
        return table[(base + offset) % table_words];
    };
    const auto h = [&](int offset) {
        return U32(state.hardware[(state.hardware_index + offset) % 6]);
    };
    const auto cv = [&](int offset) {
        return U32(state.codec[std::size_t(offset - 4)]);
    };
    const auto w0 = state.words[0], w1 = state.words[1], w2 = state.words[2], w3 = state.words[3],
               w4 = state.words[4];
    const auto c1 = circuit(12, tap(20), tap(62), tap(104), tap(146)) ^
                    circuit(13, tap(22), tap(63), tap(105), tap(147)) ^ (w1 & 0xfdffb7bf) ^
                    (w2 & 0xffffdf37) ^ w3 ^ (w4 & 0xdfd6ffff);
    const auto c2 = 0x16812fc0 ^ w2;
    const auto c3 = circuit(14, tap(19), tap(61), tap(103), tap(144)) ^ w0;
    const auto c5 =
        circuit(15, tap(22), tap(63), tap(105), tap(147)) ^ w4 ^ tap(18) ^ tap(60) ^ tap(143);
    const auto c6 = 0x80f13aff ^ w1 ^ tap(17) ^ tap(100) ^ tap(142);
    const auto c7 = c2 ^ 0x525c4637 ^ pivot_mix(tap(141), tap(57), tap(99), 0x28001aef);
    const auto c8 = 0x7d32827c ^ c1 ^ tap(14) ^ tap(56) ^ tap(98);
    const auto c9 = c3 ^ (h(2) << 7) ^ (cv(14) << 8) ^ (h(3) << 14) ^ (cv(12) << 16) ^
                    std::rotl(h(4), -7) ^ (cv(10) << 21);
    const auto c10 = c5 ^ (h(3) << 6) ^ (cv(6) << 3) ^ (h(4) << 11) ^ (cv(4) << 17) ^ (h(5) << 24) ^
                     std::rotl(cv(15), -2);
    const auto c11 = c6 ^ (h(4) << 1) ^ (cv(11) << 9) ^ (h(5) << 9) ^ (cv(9) << 19) ^
                     std::rotl(h(0), -3) ^ std::rotl(cv(7), -1);
    const auto c12 = c7 ^ (h(5) << 4) ^ (cv(16) << 11) ^ (h(0) << 12) ^ (cv(14) << 20) ^
                     (h(1) << 20) ^ std::rotl(cv(12), -6);
    const auto c13 = ((((std::rotl(c10, -2) ^ 0x2c500048) & (std::rotl(c9, 3) ^ 0x8c600008)) |
                       ((std::rotl(c8, 2) ^ 0xac000008) & (std::rotl(c9, -15) ^ 0x04700080))) &
                      0xec7000c8) ^
                     c8 ^ 0x138fff37;
    const auto c14 = 0x8865aa8f ^ c10;
    const auto c17 = c9 ^ 0xdd3114c4 ^ pair_mix(tap(13), tap(55), tap(138), 0xfd7fb7cf);
    const auto c16 = circuit(16, tap(12), tap(53), tap(95), tap(137)) ^ c11 ^ 0xca5d9698 ^
                     (c10 & 0x9f3df483) ^ (c12 & 0x54ba980d) ^ (c17 & 0x41010c94) ^
                     (c10 & c12 & 0x7cfcff77) ^ (c10 & c17 & 0x236907a1) ^
                     (c12 & c17 & 0x4517ecd6) ^ (c10 & c12 & c17 & 0xaf6b07e1);
    const auto c18 = circuit(17, tap(10), tap(52), tap(94), tap(136)) ^ c14;
    const auto c20 = 0x5071deaf ^ c12 ^ (c14 & 0xbfffffff) ^ (c16 & 0xb1399a06) ^
                     (c17 & 0xce64d3f6) ^ (c16 & c17 & 0xf3fbbeef) ^
                     ((tap(51) ^ tap_mask) & (tap(93) ^ ~tap_mask)) ^ (tap(9) & 0xfb667fd7);
    const auto c21 = circuit(18, tap(8), tap(50), tap(91), tap(133)) ^ c13;
    const auto c22 = circuit(19, tap(7), tap(48), tap(90), tap(132)) ^ c17;
    const auto c26 = 0xfbd326d7 ^ c21 ^ tap(2) ^ tap(85) ^ tap(127);
    const auto t3 = tap(3), t45 = tap(45), t128 = tap(128), t46 = tap(46), t88 = tap(88);
    const auto c28 = 0xcd579428 ^ (c18 & 0xbffdfffe) ^ (c20 & 0xfffffffd) ^ (c21 & 0xf3ffffff) ^
                     c22 ^ (tap(4) & 0x2ff4ffca) ^ tap(42) ^ tap(84) ^ tap(126) ^
                     (t46 & 0x9db15cc4) ^ (t88 & 0x224ca33a) ^ (t46 & t88 & 0xbffdfffe) ^
                     (t128 & 0x224ea339) ^ (t45 & ~tap_mask) ^
                     (t3 & (((t45 ^ t128) & 0xfffffffd) ^ 0xb4757415));
    const auto c30 = c18 ^ 0xd8010444 ^ pair_mix(t46, t88, tap(4), 0x2ff6ffcb) ^
                     pair_mix(tap(165), tap(40), tap(123), 0xf7fffb9f);
    const auto c31 =
        c20 ^ 0xa6499ec5 ^ tap(164) ^ tap(80) ^ tap(122) ^ pivot_mix(t45, t128, t3, 0xb4757417);
    const auto c32 = circuit(20, tap(162), tap(37), tap(79), tap(121)) ^ c26;
    const auto c33 = c28 ^ 0x51b15c84 ^ pair_mix(tap(36), tap(78), tap(161), 0x73b9dfae);
    const auto c34 = c16 ^ 0x21440c1c ^ pivot_mix(tap(131), tap(47), tap(89), 0x20741d9d) ^
                     pair_mix(tap(41), tap(83), tap(166), 0xed4af7e9) ^
                     pivot_mix(tap(35), tap(118), tap(160), 0x6c24fc61);
    const auto c35 = circuit(21, tap(33), tap(75), tap(117), tap(159)) ^ c30;
    const auto c36 = circuit(22, tap(32), tap(74), tap(116), tap(157)) ^ c31;
    const auto c37 = c32 ^ 0x7ae11e0b ^ pivot_mix(tap(73), tap(156), tap(31), 0x45ce9fb5);
    const auto c38 = circuit(23, tap(30), tap(71), tap(113), tap(155)) ^ c33;
    state.words = {c38, c35, c34, c37, c36};
    return true;
}

U32 lane2_mask(U32 s1, U32 s2, U32 s3, U32 s0, U32 s4) {
    const auto combined = s0 ^ std::rotl(s2, -1) ^ std::rotl(s1, -9) ^ std::rotl(s3, -18);
    const auto parts = ((s4 & 0x0a213609) ^ 0x0a211601) | ((combined & 0x3d838485) ^ 0x0d830085) |
                       ((s2 & 0x1dc2642c) ^ 0x09006424) | ((s4 & 0x111d4a54) ^ 0x00000210);
    return ~parts & 0x7fffffff;
}

U32 lane5_s2(U32 s2, U32 a, U32 b, U32 c, U32 c0, U32 c1, U32 c2) {
    return s2 ^ ((c0 >> 3) & 0x1f) ^ ((c0 & 7) << 29) ^ ((a & 0xff) << 6) ^ ((c2 & 0xff) << 10) ^
           ((b & 0xff) << 14) ^ ((c1 & 0xff) << 19) ^ ((c & 0xff) << 22);
}

U32 lane8_s1(U32 s1, U32 s2, U32 s3, U32 s4) {
    const auto left = ((s2 & 0xfd9fffff) ^ 0xc404d3f6) | (s3 ^ 0x48d4e698);
    const auto right = ((s3 & 0x7ffc7654) ^ 0x7b006204) | (s4 ^ 0x71aae24b);
    return s1 ^ ~(left & right);
}

U32 lane15_s4(U32 s1, U32 s4, U32 s2, U32 s0) {
    constexpr U32 mask = 0x9c2cbf46;
    const auto from2 = (std::rotl(s2, -4) & mask) ^ 0x9008b240;
    const auto from0 = (std::rotl(s0, 21) & mask) ^ 0x98283706;
    return s4 ^ std::rotl(s1, -17) ^ 0x57417d47 ^ (from2 | from0);
}

U32 lane19_mask(U32 mix, U32 s1, U32 s4, U32 t2, U32 t44, U32 t86) {
    const auto combined = mix ^ t2 ^ t44 ^ t86 ^ 0x0e0ca003;
    const auto parts = ((s1 & 0x0813cd04) ^ 0x08030900) | ((s4 & 0x2b680826) ^ 0x2b600000) |
                       ((combined & 0x486a2a10) ^ 0x402a2800) |
                       ((combined & 0x39628612) ^ 0x28428610);
    return (~parts & 0x7fffffff) | (~s1 & 0x80000000);
}

bool apply_table_round(std::array<U32, table_words>& table, U32 base, State& state, U32& next) {
    if (base >= table_words || state.hardware_index >= 6) {
        return false;
    }
    constexpr std::array<U32, 21> offsets{68, 25, 149, 106, 63, 20, 144, 101, 58, 15, 139,
                                          96, 53, 10,  134, 91, 48, 5,   129, 43, 0};
    std::array<U32, 21> indexes{};
    for (std::size_t i = 0; i < indexes.size(); ++i) {
        indexes[i] = (base + offsets[i]) % table_words;
    }
    auto s0 = state.words[0], s1 = state.words[1], s2 = state.words[2], s3 = state.words[3],
         s4 = state.words[4];
    const auto tap = [&](U32 offset) {
        return table[(base + offset) % table_words];
    };
    const auto pending2 = s2 ^ (tap(70) & 0x224ea33b) ^ (tap(112) & 0x0e054c0f) ^
                          (tap(70) & tap(112)) ^ (tap(154) & 0xddb15cc4) ^ (tap(112) & tap(154)) ^
                          0x739060ae;
    const auto t27 = tap(27), t69 = tap(69), t111 = tap(111), t152 = tap(152);
    const auto p1 = 0x569c3294 ^ (pending2 & 0xf7fedfef) ^ (s0 & 0x50e8c30c) ^ s1 ^
                    (s3 & 0xffbffcd7) ^ (s0 & s3 & 0x51e9e7af) ^ (t27 & 0x10612130) ^
                    (t69 & 0x0a048000) ^ (t27 & t69 & 0x08402000) ^ (t111 & 0x20a00002) ^
                    (t27 & t111 & 0x00200000);
    const auto pending1 = p1 ^ (t152 & 0xc0081008) ^ (t27 & t152 & 0x00001000) ^
                          (t69 & t152 & ~t27 & ~t111 & 0x00000004);
    const auto pending3 = (pending2 & 0xefffefef) ^ (s0 & 0xf87ff72b) ^ s3 ^ (s4 & 0x0e09cd90) ^
                          (s0 & s4 & 0x1fbdfdf7) ^ 0x2e6f04e6;
    table[indexes[0]] ^= circuit(24, pending2, p1, pending3, s4);
    table[indexes[1]] ^= circuit(25, pending1, pending2, pending3, s4);
    s2 = pending2;
    table[indexes[2]] ^= lane2_mask(pending1, pending2, pending3, s0, s4);
    s0 = s0 ^ std::rotl(pending2, -1) ^ std::rotl(pending1, -9) ^ std::rotl(pending3, -18) ^
         0x5de927cd;
    table[indexes[3]] ^= s0 ^ pending3 ^ 0x5d0bebe6;
    s3 = pending3;
    table[indexes[4]] ^= ~(table[4] ^ table[101] ^ table[115] ^ table[119]);
    table[indexes[5]] ^= circuit(26, pending1, s3, s0, 0);
    s1 = pending1;
    std::array<U32, 3> source{};
    for (std::size_t i = 0; i < source.size(); ++i) {
        source[i] = state.hardware[(state.hardware_index + i) % 6];
    }
    s2 = lane5_s2(
        s2, source[0], source[1], source[2], state.codec[0], state.codec[2], state.codec[4]);
    const auto pending4 =
        s4 ^ (s0 & 0x6dedf7dd) ^ (pending1 & 0xf3ffefff) ^ (s3 & 0xdfdfeffb) ^ 0xd6113160;
    table[indexes[6]] ^= circuit(27, s1, pending4, s0, 0);
    s4 = pending4;
    table[indexes[7]] ^=
        s0 ^ (s1 & 0x00010000) ^ (s3 & 0x80000c00) ^ (s4 & 0xffff6f7f) ^ 0xcac4ea7e;
    s0 = s0 ^ (s1 & 0xfffeffff) ^ (s3 & 0x7ffff3ff) ^ (s4 & 0xffff6f7f) ^ 0xb9b2aaa4;
    table[indexes[8]] ^= ~(table[28] ^ table[72] ^ table[76] ^ table[123]);
    s1 = lane8_s1(s1, s2, s3, s4);
    table[indexes[9]] ^=
        0x17a2bee8 ^ ((s2 ^ s0) & s4) ^ (s2 & 0x383df723) ^ (s0 & 0xc7c208dc) ^ (s4 & 0x30cd3dc4);
    table[indexes[10]] ^= s2 ^ s3 ^ s4 ^ 0x389cbd17;
    table[indexes[11]] ^= circuit(28, s2, s0, s3, s1);
    table[indexes[12]] ^= circuit(29, s1, s0, s3, s4);
    table[indexes[13]] ^= circuit(30, s3, s2, s4, 0);
    table[indexes[14]] ^= circuit(31, s0, s2, s3, s4);
    table[indexes[15]] ^= ~(table[27] ^ table[56] ^ table[88] ^ table[141]);
    s4 = lane15_s4(s1, s4, s2, s0);
    table[indexes[16]] ^= s1 ^ s2 ^ s3 ^ 0xeb1c4c71;
    table[indexes[17]] ^= s0 ^ s1 ^ s3 ^ 0x5d1651a0;
    table[indexes[18]] ^= s0 ^ (s1 & 0x69fff7ff) ^ (s3 & 0xee9cbd97) ^ (s2 & 0xc4ff9cfa) ^
                          (s3 & s2 & 0x3ffbf77f) ^ 0x3182dfbf;
    const auto mix = s0 ^ (s2 & 0xc4ff9cfa) ^ (s1 & 0x69fff7ff) ^ (s3 & 0x11634268) ^
                     (s2 & s3 & 0x3ffbf77f) ^ 0x3f98f797;
    table[indexes[19]] ^= lane19_mask(mix, s1, s4, tap(2), tap(44), tap(86));
    const auto late = mix ^ tap(2) ^ tap(44) ^ tap(86) ^ 0xf0820e81;
    table[indexes[20]] ^=
        0x59e1dc21 ^ (s1 & (s3 ^ late ^ 0x3c2ce757)) ^ (s3 & 0xfa8eae82) ^ (late & 0x0571517d);
    s0 = late ^ 0x71563c28;
    state.words = {s0, s1, s2, s3, s4};
    state.hardware_index = std::uint8_t((state.hardware_index + 5) % 6);
    next = (24 * base + 58) % table_words;
    return true;
}

bool apply_post_round(const std::array<U32, table_words>& table,
                      U32 base,
                      State& state,
                      U32 writer_index) {
    if (base >= table_words || writer_index >= table_words) {
        return false;
    }
    auto x14 = state.words[2], x16 = state.words[0];
    const auto seed = state.words[4];
    std::array<U32, 140> controls{};
    std::array<U32, 4> indexes{(base + 77) % table_words,
                               (base + 36) % table_words,
                               (base + 119) % table_words,
                               (base + 161) % table_words};
    for (std::size_t i = 0; i < controls.size(); ++i) {
        controls[i] = x16;
        const auto next_x16 =
            x16 ^
            circuit(32, table[indexes[0]], table[indexes[1]], table[indexes[2]], table[indexes[3]]);
        x14 ^= next_x16 ^ 0x0f015c57;
        x16 = next_x16;
        for (auto& index : indexes) {
            index = (index + 36) % table_words;
        }
    }
    state.words[0] = x16;
    state.words[2] = x14;
    const auto output = writer_transform(table, controls, seed, writer_index);
    std::copy(output.begin(), output.end(), state.source.begin() + 92);
    return true;
}

bool apply_iteration(
    std::array<U32, table_words>& table, U32 base, State& state, Control& control, U32& next) {
    const auto initial = control.seed_phase;
    state.modulus =
        selector_modulus(table[(table[(initial + 70) % table_words] ^ tap_mask) % table_words]);
    Hooks hooks{};
    if (!apply_front(table, base, state, control.seed_phase, control.after_cycle, hooks)) {
        return false;
    }
    const auto pair = pair_transform(table,
                                     hooks.even,
                                     hooks.odd,
                                     (initial + 7 * base + 13) % table_words,
                                     (initial + 7 * base + 135) % table_words);
    std::copy(pair.begin(), pair.end(), state.source.begin() + 32);
    const auto tail = tail_transform(table, hooks.tail, (initial + 161 * base) % table_words);
    std::copy(tail.begin() + 40, tail.begin() + 128, state.source.begin() + 232);
    if (!apply_pre_round(table, base, state) || !apply_table_round(table, base, state, next)) {
        return false;
    }
    const auto writer = (initial + 161 * base + 42) % table_words;
    if (!apply_post_round(table, base, state, writer)) {
        return false;
    }
    control.seed_phase = (writer + 30) % table_words;
    control.after_cycle = false;
    return true;
}
} // namespace

SidbOuter derive_sidb_outer(ByteView container, std::span<const std::uint8_t, 6> hardware) {
    require(container.size() >= 33 && be32(container, 0) == 0x0007000b,
            "Unsupported or truncated SIDB container");
    auto table = initial_table();
    State state{};
    const ByteView outer_state(assets::sidb_outer_state);
    for (std::size_t i = 0; i < 5; ++i) {
        state.words[i] = le32(outer_state, 668 + 4 * i);
    }
    std::copy(hardware.begin(), hardware.end(), state.hardware.begin());
    std::copy_n(container.begin() + 4, 13, state.codec.begin());
    Control control{(le32(outer_state, 696) - writer_seed_base) % table_words,
                    le32(outer_state, 692) == 0x60319d87};
    U32 base = initial_base, stop_mask = 0xbffeffff;
    std::size_t cycles = 0;
    const auto available = std::min<std::size_t>(373, container.size() - 20);
    for (std::size_t iteration = 1; iteration <= 11 * available - 2; ++iteration) {
        U32 next{};
        require(apply_iteration(table, base, state, control, next), "SIDB outer stage failed");
        base = next;
        if (iteration >= 9 && (iteration - 9) % 11 == 0) {
            ++cycles;
            require(cycles <= container.size() - 20 &&
                        apply_cycle(state, container[4 + cycles - 1]),
                    "SIDB outer cycle failed");
            control.after_cycle = true;
            if (cycles >= 14) {
                const auto probe = (state.words[3] ^ state.words[2] ^ 0x189c788b) |
                                   (state.words[1] ^ 0xdc6e37ea) |
                                   ((state.words[1] ^ 0xfa8eae82) & (state.words[4] ^ 0xc7c208dc) &
                                    (std::rotl(state.words[2], 19) ^ 0x6049ccd9));
                stop_mask &= probe;
                if (stop_mask == 0) {
                    SidbOuter result;
                    result.layout.codec_bytes = cycles;
                    result.layout.outer_iterations = iteration;
                    result.layout.root_cursor = root_cursor(state.hardware);
                    result.layout.payload_bytes = container.size() - 4 - cycles - 16;
                    require(result.layout.payload_bytes > 0 &&
                                result.layout.payload_bytes % 16 == 0,
                            "Invalid SIDB body geometry");
                    require(state.modulus > 0 && state.modulus <= 18,
                            "Invalid SIDB selector modulus");
                    result.layout.selector_modulus = state.modulus;
                    result.layout.source_bytes = 32 + 16 * state.modulus;
                    result.layout.selected_slot = container[4 + cycles - 1] % state.modulus;
                    result.source.assign(state.source.begin(),
                                         state.source.begin() +
                                             std::ptrdiff_t(result.layout.source_bytes));
                    return result;
                }
            }
        }
    }
    throw std::runtime_error("SIDB codec did not reach bounded exit");
}

} // namespace apple_auth::fairplaydetail
