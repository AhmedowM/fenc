#include <fenc/armor.hpp>
#include <fenc/secret.hpp>

#include "codec.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define FENC_ARMOR_X86 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#elif defined(__GNUC__) || defined(__clang__)
#include <cpuid.h>
#endif
#elif defined(__aarch64__) || defined(_M_ARM64)
#define FENC_ARMOR_ARM64_NEON 1
#include <arm_neon.h>
#endif

namespace fenc::armor {

namespace {
namespace armor_detail {

constexpr std::string_view BeginPrefix = "-----BEGIN ";
constexpr std::string_view EndPrefix = "-----END ";
constexpr std::string_view BoundarySuffix = "-----";

[[nodiscard]] constexpr std::uint8_t ct_gt_u8(std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(
        0U - ((static_cast<unsigned>(b) - static_cast<unsigned>(a)) >> 31U));
}

[[nodiscard]] constexpr std::uint8_t ct_eq_u8(std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(~ct_gt_u8(a, b) & ~ct_gt_u8(b, a));
}

[[nodiscard]] constexpr std::uint8_t ct_in_range_u8(std::uint8_t c, std::uint8_t lo,
                                                    std::uint8_t hi) noexcept {
    return static_cast<std::uint8_t>(ct_gt_u8(c, static_cast<std::uint8_t>(lo - 1U)) &
                                     ct_gt_u8(static_cast<std::uint8_t>(hi + 1U), c));
}

// Constant-time, branchless, table-free RFC 4648 Base64 sextet encoder (0..63 -> ASCII).
[[nodiscard]] constexpr char encode_sextet_ct(std::uint8_t v) noexcept {
    std::int32_t res = static_cast<std::int32_t>(v) + 65;
    res += static_cast<std::int32_t>(ct_gt_u8(v, 25U) & 1U) * 6;
    res -= static_cast<std::int32_t>(ct_gt_u8(v, 51U) & 1U) * 75;
    res -= static_cast<std::int32_t>(ct_gt_u8(v, 61U) & 1U) * 15;
    res += static_cast<std::int32_t>(ct_gt_u8(v, 62U) & 1U) * 3;
    return static_cast<char>(res);
}

[[nodiscard]] constexpr bool is_valid_label(std::string_view label) noexcept {
    if (label.empty() || label.size() > 64U) {
        return false;
    }
    for (const char ch : label) {
        const bool upper = (ch >= 'A' && ch <= 'Z');
        const bool digit = (ch >= '0' && ch <= '9');
        const bool extra = (ch == ' ' || ch == '-' || ch == '_');
        if (!upper && !digit && !extra) {
            return false;
        }
    }
    return true;
}

// Constant-time, branchless, table-free RFC 4648 Base64 character decoder (returns 0..63 or -1).
[[nodiscard]] constexpr int decode_char(char ch) noexcept {
    const auto c = static_cast<std::uint8_t>(ch);
    const std::uint8_t is_upper =
        ct_in_range_u8(c, static_cast<std::uint8_t>('A'), static_cast<std::uint8_t>('Z'));
    const std::uint8_t is_lower =
        ct_in_range_u8(c, static_cast<std::uint8_t>('a'), static_cast<std::uint8_t>('z'));
    const std::uint8_t is_digit =
        ct_in_range_u8(c, static_cast<std::uint8_t>('0'), static_cast<std::uint8_t>('9'));
    const std::uint8_t is_plus = ct_eq_u8(c, static_cast<std::uint8_t>('+'));
    const std::uint8_t is_slash = ct_eq_u8(c, static_cast<std::uint8_t>('/'));
    const std::uint8_t valid =
        static_cast<std::uint8_t>(is_upper | is_lower | is_digit | is_plus | is_slash);
    const std::uint8_t val = static_cast<std::uint8_t>(
        (is_upper & static_cast<std::uint8_t>(c - 65U)) |
        (is_lower & static_cast<std::uint8_t>(c - 71U)) |
        (is_digit & static_cast<std::uint8_t>(c + 4U)) | (is_plus & 62U) | (is_slash & 63U));
    const int invalid_mask = ~static_cast<int>(static_cast<std::int8_t>(valid));
    return static_cast<int>(val) | invalid_mask;
}

[[nodiscard]] constexpr bool is_outer_ws(char ch) noexcept {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

#if defined(FENC_ARMOR_X86)

struct ArmorX86Caps {
    bool ssse3 = false;
    bool avx2 = false;
};

[[nodiscard]] ArmorX86Caps detect_armor_x86() noexcept {
    ArmorX86Caps caps{};
#if defined(_MSC_VER)
    int info[4]{};
    __cpuid(info, 0);
    const int max_leaf = info[0];
    if (max_leaf >= 1) {
        __cpuid(info, 1);
        const bool has_ssse3 = (info[2] & (1 << 9)) != 0;
        const bool has_osxsave = (info[2] & (1 << 27)) != 0;
        const bool has_avx = (info[2] & (1 << 28)) != 0;
        caps.ssse3 = has_ssse3;
        if (has_osxsave && has_avx && max_leaf >= 7) {
            const unsigned long long xcr0 = _xgetbv(0);
            if ((xcr0 & 0x6ULL) == 0x6ULL) {
                __cpuidex(info, 7, 0);
                caps.avx2 = (info[1] & (1 << 5)) != 0;
            }
        }
    }
#elif defined(__GNUC__) || defined(__clang__)
    unsigned int eax = 0U;
    unsigned int ebx = 0U;
    unsigned int ecx = 0U;
    unsigned int edx = 0U;
    const unsigned int max_leaf = __get_cpuid_max(0U, nullptr);
    if (max_leaf >= 1U && __get_cpuid(1U, &eax, &ebx, &ecx, &edx) != 0) {
        const bool has_ssse3 = (ecx & (1U << 9U)) != 0U;
        const bool has_osxsave = (ecx & (1U << 27U)) != 0U;
        const bool has_avx = (ecx & (1U << 28U)) != 0U;
        caps.ssse3 = has_ssse3;
        if (has_osxsave && has_avx && max_leaf >= 7U) {
            std::uint32_t xcr0_lo = 0U;
            std::uint32_t xcr0_hi = 0U;
            __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0U));
            if ((xcr0_lo & 0x6U) == 0x6U &&
                __get_cpuid_count(7U, 0U, &eax, &ebx, &ecx, &edx) != 0) {
                caps.avx2 = (ebx & (1U << 5U)) != 0U;
            }
        }
    }
#endif
    return caps;
}

[[nodiscard]] const ArmorX86Caps& armor_x86_caps() noexcept {
    static const ArmorX86Caps caps = detect_armor_x86();
    return caps;
}

// Constant-time Muła-Lemire Base64 encode (12 -> 16 bytes per iteration, zero branches/LUTs).
#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline, target("ssse3")))
#endif
void encode_b64_ssse3(const std::uint8_t* in, std::size_t in_len, char* out, std::size_t& i,
                      std::size_t& oi) noexcept {
    const __m128i shuf = _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
    const __m128i mask0 = _mm_set1_epi32(0x0FC0FC00);
    const __m128i mul0 = _mm_set1_epi32(0x04000040);
    const __m128i mask1 = _mm_set1_epi32(0x003F03F0);
    const __m128i mul1 = _mm_set1_epi32(0x01000010);
    const __m128i c51 = _mm_set1_epi8(51);
    const __m128i c26 = _mm_set1_epi8(26);
    const __m128i c13 = _mm_set1_epi8(13);
    const __m128i lut =
        _mm_setr_epi8(71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0);

    while (i + 16U <= in_len) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + i));
        const __m128i s = _mm_shuffle_epi8(v, shuf);
        const __m128i t0 = _mm_and_si128(s, mask0);
        const __m128i t1 = _mm_mulhi_epu16(t0, mul0);
        const __m128i t2 = _mm_and_si128(s, mask1);
        const __m128i t3 = _mm_mullo_epi16(t2, mul1);
        const __m128i idx = _mm_or_si128(t1, t3);

        const __m128i sub = _mm_subs_epu8(idx, c51);
        const __m128i lt26 = _mm_and_si128(_mm_cmpgt_epi8(c26, idx), c13);
        const __m128i ascii = _mm_add_epi8(idx, _mm_shuffle_epi8(lut, _mm_or_si128(sub, lt26)));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + oi), ascii);
        i += 12U;
        oi += 16U;
    }
}

#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline, target("avx2")))
#endif
void encode_b64_avx2(const std::uint8_t* in, std::size_t in_len, char* out, std::size_t& i,
                     std::size_t& oi) noexcept {
    const __m256i shuf = _mm256_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10, 1, 0,
                                          2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
    const __m256i mask0 = _mm256_set1_epi32(0x0FC0FC00);
    const __m256i mul0 = _mm256_set1_epi32(0x04000040);
    const __m256i mask1 = _mm256_set1_epi32(0x003F03F0);
    const __m256i mul1 = _mm256_set1_epi32(0x01000010);
    const __m256i c51 = _mm256_set1_epi8(51);
    const __m256i c26 = _mm256_set1_epi8(26);
    const __m256i c13 = _mm256_set1_epi8(13);
    const __m256i lut =
        _mm256_setr_epi8(71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0, 71, -4, -4,
                         -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0);

    // Load two 16-byte halves at +0 and +12 (requires i + 28 <= in_len; zero over-read).
    while (i + 28U <= in_len) {
        const __m128i lo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + i));
        const __m128i hi = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + i + 12U));
        const __m256i v = _mm256_inserti128_si256(_mm256_castsi128_si256(lo), hi, 1);

        const __m256i s = _mm256_shuffle_epi8(v, shuf);
        const __m256i t0 = _mm256_and_si256(s, mask0);
        const __m256i t1 = _mm256_mulhi_epu16(t0, mul0);
        const __m256i t2 = _mm256_and_si256(s, mask1);
        const __m256i t3 = _mm256_mullo_epi16(t2, mul1);
        const __m256i idx = _mm256_or_si256(t1, t3);

        const __m256i sub = _mm256_subs_epu8(idx, c51);
        const __m256i lt26 = _mm256_and_si256(_mm256_cmpgt_epi8(c26, idx), c13);
        const __m256i ascii =
            _mm256_add_epi8(idx, _mm256_shuffle_epi8(lut, _mm256_or_si256(sub, lt26)));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(out + oi), ascii);
        i += 24U;
        oi += 32U;
    }
}

// Constant-time Muła-Lemire Base64 decode with strict RFC 4648 validation.
#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline, target("ssse3")))
#endif
bool decode_b64_ssse3(const char* in, std::size_t limit, std::uint8_t* out, std::size_t out_cap,
                      std::size_t& i, std::size_t& oi) noexcept {
    const __m128i mask0f = _mm_set1_epi8(0x0F);
    const __m128i lut_lo = _mm_setr_epi8(0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                                         0x04, 0x18, 0x08, 0x08, 0x08, 0x28);
    const __m128i lut_hi = _mm_setr_epi8(0x00, 0x00, 0x30, 0x03, 0x0D, 0x07, 0x0D, 0x07, 0x00, 0x00,
                                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
    const __m128i lut_shift =
        _mm_setr_epi8(0, 0, 19, 4, -65, -65, -71, -71, 0, 0, 16, 0, 0, 0, 0, 0);
    const __m128i slash_ch = _mm_set1_epi8('/');
    const __m128i bit8 = _mm_set1_epi8(8);
    const __m128i zero = _mm_setzero_si128();
    const __m128i mul_ab = _mm_set1_epi32(0x01400140);
    const __m128i mul_cd = _mm_set1_epi32(0x00011000);
    const __m128i pack = _mm_setr_epi8(2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1);

    __m128i err = zero;
    while (i + 16U <= limit && oi + 16U <= out_cap) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(in + i));
        const __m128i lo = _mm_and_si128(v, mask0f);
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask0f);
        const __m128i valid =
            _mm_and_si128(_mm_shuffle_epi8(lut_lo, lo), _mm_shuffle_epi8(lut_hi, hi));
        err = _mm_or_si128(err, _mm_cmpeq_epi8(valid, zero));

        const __m128i is_slash = _mm_and_si128(_mm_cmpeq_epi8(v, slash_ch), bit8);
        const __m128i sextets =
            _mm_add_epi8(v, _mm_shuffle_epi8(lut_shift, _mm_or_si128(hi, is_slash)));
        const __m128i merged_ab = _mm_maddubs_epi16(sextets, mul_ab);
        const __m128i merged = _mm_madd_epi16(merged_ab, mul_cd);
        const __m128i packed = _mm_shuffle_epi8(merged, pack);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + oi), packed);
        i += 16U;
        oi += 12U;
    }
    return _mm_movemask_epi8(err) == 0;
}

#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline, target("avx2")))
#endif
bool decode_b64_avx2(const char* in, std::size_t limit, std::uint8_t* out, std::size_t out_cap,
                     std::size_t& i, std::size_t& oi) noexcept {
    const __m256i mask0f = _mm256_set1_epi8(0x0F);
    const __m256i lut_lo =
        _mm256_setr_epi8(0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x04, 0x18,
                         0x08, 0x08, 0x08, 0x28, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                         0x01, 0x01, 0x04, 0x18, 0x08, 0x08, 0x08, 0x28);
    const __m256i lut_hi =
        _mm256_setr_epi8(0x00, 0x00, 0x30, 0x03, 0x0D, 0x07, 0x0D, 0x07, 0x00, 0x00, 0x00, 0x00,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x03, 0x0D, 0x07, 0x0D, 0x07,
                         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00);
    const __m256i lut_shift =
        _mm256_setr_epi8(0, 0, 19, 4, -65, -65, -71, -71, 0, 0, 16, 0, 0, 0, 0, 0, 0, 0, 19, 4, -65,
                         -65, -71, -71, 0, 0, 16, 0, 0, 0, 0, 0);
    const __m256i slash_ch = _mm256_set1_epi8('/');
    const __m256i bit8 = _mm256_set1_epi8(8);
    const __m256i zero = _mm256_setzero_si256();
    const __m256i mul_ab = _mm256_set1_epi32(0x01400140);
    const __m256i mul_cd = _mm256_set1_epi32(0x00011000);
    const __m256i pack = _mm256_setr_epi8(2, 1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1, 2,
                                          1, 0, 6, 5, 4, 10, 9, 8, 14, 13, 12, -1, -1, -1, -1);

    __m256i err = zero;
    // Stores 16 bytes at out+oi and 16 bytes at out+oi+12 (requires oi + 28 <= out_cap).
    while (i + 32U <= limit && oi + 28U <= out_cap) {
        const __m256i v = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(in + i));
        const __m256i lo = _mm256_and_si256(v, mask0f);
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(v, 4), mask0f);
        const __m256i valid =
            _mm256_and_si256(_mm256_shuffle_epi8(lut_lo, lo), _mm256_shuffle_epi8(lut_hi, hi));
        err = _mm256_or_si256(err, _mm256_cmpeq_epi8(valid, zero));

        const __m256i is_slash = _mm256_and_si256(_mm256_cmpeq_epi8(v, slash_ch), bit8);
        const __m256i sextets =
            _mm256_add_epi8(v, _mm256_shuffle_epi8(lut_shift, _mm256_or_si256(hi, is_slash)));
        const __m256i merged_ab = _mm256_maddubs_epi16(sextets, mul_ab);
        const __m256i merged = _mm256_madd_epi16(merged_ab, mul_cd);
        const __m256i packed = _mm256_shuffle_epi8(merged, pack);
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + oi), _mm256_castsi256_si128(packed));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(out + oi + 12U),
                         _mm256_extracti128_si256(packed, 1));
        i += 32U;
        oi += 24U;
    }
    return _mm256_movemask_epi8(err) == 0;
}

#elif defined(FENC_ARMOR_ARM64_NEON)

void encode_b64_neon(const std::uint8_t* in, std::size_t in_len, char* out, std::size_t& i,
                     std::size_t& oi) noexcept {
    static constexpr std::array<std::uint8_t, 64> Alphabet = {
        'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
        'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
        'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
        'w', 'x', 'y', 'z', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '+', '/'};
    const uint8x16x4_t tbl = {
        vld1q_u8(Alphabet.data() + 0U),
        vld1q_u8(Alphabet.data() + 16U),
        vld1q_u8(Alphabet.data() + 32U),
        vld1q_u8(Alphabet.data() + 48U),
    };
    const uint8x16_t mask63 = vdupq_n_u8(0x3FU);

    while (i + 48U <= in_len) {
        const uint8x16x3_t src = vld3q_u8(in + i);
        const uint8x16_t i0 = vshrq_n_u8(src.val[0], 2);
        const uint8x16_t i1 =
            vandq_u8(vorrq_u8(vshlq_n_u8(src.val[0], 4), vshrq_n_u8(src.val[1], 4)), mask63);
        const uint8x16_t i2 =
            vandq_u8(vorrq_u8(vshlq_n_u8(src.val[1], 2), vshrq_n_u8(src.val[2], 6)), mask63);
        const uint8x16_t i3 = vandq_u8(src.val[2], mask63);

        const uint8x16x4_t dst = {
            vqtbl4q_u8(tbl, i0),
            vqtbl4q_u8(tbl, i1),
            vqtbl4q_u8(tbl, i2),
            vqtbl4q_u8(tbl, i3),
        };
        vst4q_u8(reinterpret_cast<std::uint8_t*>(out + oi), dst);
        i += 48U;
        oi += 64U;
    }
}

bool decode_b64_neon(const char* in, std::size_t limit, std::uint8_t* out, std::size_t out_cap,
                     std::size_t& i, std::size_t& oi) noexcept {
    static constexpr std::array<std::uint8_t, 16> LutLoData = {0x02, 0x01, 0x01, 0x01, 0x01, 0x01,
                                                               0x01, 0x01, 0x01, 0x01, 0x04, 0x18,
                                                               0x08, 0x08, 0x08, 0x28};
    static constexpr std::array<std::uint8_t, 16> LutHiData = {0x00, 0x00, 0x30, 0x03, 0x0D, 0x07,
                                                               0x0D, 0x07, 0x00, 0x00, 0x00, 0x00,
                                                               0x00, 0x00, 0x00, 0x00};
    static constexpr std::array<std::uint8_t, 16> LutShiftData = {0U,
                                                                  0U,
                                                                  19U,
                                                                  4U,
                                                                  static_cast<std::uint8_t>(-65),
                                                                  static_cast<std::uint8_t>(-65),
                                                                  static_cast<std::uint8_t>(-71),
                                                                  static_cast<std::uint8_t>(-71),
                                                                  0U,
                                                                  0U,
                                                                  16U,
                                                                  0U,
                                                                  0U,
                                                                  0U,
                                                                  0U,
                                                                  0U};

    const uint8x16_t mask0f = vdupq_n_u8(0x0FU);
    const uint8x16_t lut_lo = vld1q_u8(LutLoData.data());
    const uint8x16_t lut_hi = vld1q_u8(LutHiData.data());
    const uint8x16_t lut_shift = vld1q_u8(LutShiftData.data());
    const uint8x16_t slash_ch = vdupq_n_u8('/');
    const uint8x16_t bit8 = vdupq_n_u8(8U);
    const uint8x16_t zero = vdupq_n_u8(0U);

    auto decode_vec = [&](uint8x16_t v, uint8x16_t& err_acc) noexcept -> uint8x16_t {
        const uint8x16_t lo = vandq_u8(v, mask0f);
        const uint8x16_t hi = vshrq_n_u8(v, 4);
        const uint8x16_t valid = vandq_u8(vqtbl1q_u8(lut_lo, lo), vqtbl1q_u8(lut_hi, hi));
        err_acc = vorrq_u8(err_acc, vceqq_u8(valid, zero));
        const uint8x16_t is_slash = vandq_u8(vceqq_u8(v, slash_ch), bit8);
        return vaddq_u8(v, vqtbl1q_u8(lut_shift, vorrq_u8(hi, is_slash)));
    };

    uint8x16_t err = zero;
    while (i + 64U <= limit && oi + 48U <= out_cap) {
        const uint8x16x4_t src = vld4q_u8(reinterpret_cast<const std::uint8_t*>(in + i));
        const uint8x16_t s0 = decode_vec(src.val[0], err);
        const uint8x16_t s1 = decode_vec(src.val[1], err);
        const uint8x16_t s2 = decode_vec(src.val[2], err);
        const uint8x16_t s3 = decode_vec(src.val[3], err);

        const uint8x16x3_t dst = {
            vorrq_u8(vshlq_n_u8(s0, 2), vshrq_n_u8(s1, 4)),
            vorrq_u8(vshlq_n_u8(s1, 4), vshrq_n_u8(s2, 2)),
            vorrq_u8(vshlq_n_u8(s2, 6), s3),
        };
        vst3q_u8(out + oi, dst);
        i += 64U;
        oi += 48U;
    }
    return vmaxvq_u8(err) == 0U;
}

#endif

} // namespace armor_detail
} // namespace

Result<std::size_t> encode_base64(std::span<const std::uint8_t> in, std::span<char> out) noexcept {
    if (in.empty()) {
        return std::size_t{0U};
    }
    const std::size_t needed = base64_encoded_size(in.size());
    if (needed == 0U) {
        return std::unexpected(Error::Format);
    }
    if (out.size() < needed) {
        return std::unexpected(Error::NoMem);
    }

    std::size_t oi = 0U;
    std::size_t i = 0U;
#if defined(FENC_ARMOR_X86)
    const armor_detail::ArmorX86Caps& caps = armor_detail::armor_x86_caps();
    if (caps.avx2 && in.size() >= 28U) {
        armor_detail::encode_b64_avx2(in.data(), in.size(), out.data(), i, oi);
    }
    if (caps.ssse3 && i + 16U <= in.size()) {
        armor_detail::encode_b64_ssse3(in.data(), in.size(), out.data(), i, oi);
    }
#elif defined(FENC_ARMOR_ARM64_NEON)
    if (in.size() >= 48U) {
        armor_detail::encode_b64_neon(in.data(), in.size(), out.data(), i, oi);
    }
#endif
    while (i + 3U <= in.size()) {
        const std::uint32_t v = (static_cast<std::uint32_t>(in[i]) << 16U) |
                                (static_cast<std::uint32_t>(in[i + 1U]) << 8U) |
                                static_cast<std::uint32_t>(in[i + 2U]);
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 18U) & 0x3FU));
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 12U) & 0x3FU));
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 6U) & 0x3FU));
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>(v & 0x3FU));
        i += 3U;
    }

    const std::size_t rem = in.size() - i;
    if (rem == 1U) {
        const std::uint32_t v = static_cast<std::uint32_t>(in[i]) << 16U;
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 18U) & 0x3FU));
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 12U) & 0x3FU));
        out[oi++] = '=';
        out[oi++] = '=';
    } else if (rem == 2U) {
        const std::uint32_t v = (static_cast<std::uint32_t>(in[i]) << 16U) |
                                (static_cast<std::uint32_t>(in[i + 1U]) << 8U);
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 18U) & 0x3FU));
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 12U) & 0x3FU));
        out[oi++] = armor_detail::encode_sextet_ct(static_cast<std::uint8_t>((v >> 6U) & 0x3FU));
        out[oi++] = '=';
    }
    return oi;
}

Result<std::size_t> decode_base64(std::string_view in, std::span<std::uint8_t> out) noexcept {
    if (in.empty()) {
        return std::size_t{0U};
    }
    if ((in.size() % 4U) != 0U) {
        return std::unexpected(Error::Format);
    }

    std::size_t pad = 0U;
    if (in[in.size() - 1U] == '=') {
        ++pad;
        if (in[in.size() - 2U] == '=') {
            ++pad;
        }
    }
    const std::size_t decoded_len = (in.size() / 4U) * 3U - pad;
    if (out.size() < decoded_len) {
        return std::unexpected(Error::NoMem);
    }

    std::size_t oi = 0U;
    std::size_t i = 0U;
    const std::size_t n = in.size();

#if defined(FENC_ARMOR_X86)
    const std::size_t simd_limit = (pad > 0U) ? (n - 4U) : n;
    const armor_detail::ArmorX86Caps& caps = armor_detail::armor_x86_caps();
    if (caps.avx2 && simd_limit >= 32U && out.size() >= 28U) {
        if (!armor_detail::decode_b64_avx2(in.data(), simd_limit, out.data(), out.size(), i, oi)) {
            detail::fallback_secure_zero(out.first(oi));
            return std::unexpected(Error::Format);
        }
    }
    if (caps.ssse3 && i + 16U <= simd_limit && oi + 16U <= out.size()) {
        if (!armor_detail::decode_b64_ssse3(in.data(), simd_limit, out.data(), out.size(), i, oi)) {
            detail::fallback_secure_zero(out.first(oi));
            return std::unexpected(Error::Format);
        }
    }
#elif defined(FENC_ARMOR_ARM64_NEON)
    const std::size_t simd_limit = (pad > 0U) ? (n - 4U) : n;
    if (simd_limit >= 64U && out.size() >= 48U) {
        if (!armor_detail::decode_b64_neon(in.data(), simd_limit, out.data(), out.size(), i, oi)) {
            detail::fallback_secure_zero(out.first(oi));
            return std::unexpected(Error::Format);
        }
    }
#endif

    for (; i < n; i += 4U) {
        const bool is_last = (i + 4U == n);
        const char c0 = in[i];
        const char c1 = in[i + 1U];
        const char c2 = in[i + 2U];
        const char c3 = in[i + 3U];

        const int v0 = armor_detail::decode_char(c0);
        const int v1 = armor_detail::decode_char(c1);
        if (v0 < 0 || v1 < 0) {
            detail::fallback_secure_zero(out.first(oi));
            return std::unexpected(Error::Format);
        }

        if (is_last && pad == 2U) {
            if (c2 != '=' || c3 != '=') {
                detail::fallback_secure_zero(out.first(oi));
                return std::unexpected(Error::Format);
            }
            // Low 4 bits of v1 must be zero (canonical RFC 4648 encoding).
            if ((v1 & 0x0F) != 0) {
                detail::fallback_secure_zero(out.first(oi));
                return std::unexpected(Error::Format);
            }
            const std::uint32_t v =
                (static_cast<std::uint32_t>(v0) << 18U) | (static_cast<std::uint32_t>(v1) << 12U);
            out[oi++] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
        } else if (is_last && pad == 1U) {
            const int v2 = armor_detail::decode_char(c2);
            if (v2 < 0 || c3 != '=') {
                detail::fallback_secure_zero(out.first(oi));
                return std::unexpected(Error::Format);
            }
            // Low 2 bits of v2 must be zero (canonical RFC 4648 encoding).
            if ((v2 & 0x03) != 0) {
                detail::fallback_secure_zero(out.first(oi));
                return std::unexpected(Error::Format);
            }
            const std::uint32_t v = (static_cast<std::uint32_t>(v0) << 18U) |
                                    (static_cast<std::uint32_t>(v1) << 12U) |
                                    (static_cast<std::uint32_t>(v2) << 6U);
            out[oi++] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
            out[oi++] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
        } else {
            const int v2 = armor_detail::decode_char(c2);
            const int v3 = armor_detail::decode_char(c3);
            if (v2 < 0 || v3 < 0) {
                detail::fallback_secure_zero(out.first(oi));
                return std::unexpected(Error::Format);
            }
            const std::uint32_t v =
                (static_cast<std::uint32_t>(v0) << 18U) | (static_cast<std::uint32_t>(v1) << 12U) |
                (static_cast<std::uint32_t>(v2) << 6U) | static_cast<std::uint32_t>(v3);
            out[oi++] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
            out[oi++] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
            out[oi++] = static_cast<std::uint8_t>(v & 0xFFU);
        }
    }
    return oi;
}

Result<std::size_t> armor_encoded_size(std::string_view label, std::size_t raw_len) noexcept {
    if (!armor_detail::is_valid_label(label)) {
        return std::unexpected(Error::Usage);
    }
    const std::size_t b64_len = base64_encoded_size(raw_len);
    if (raw_len > 0U && b64_len == 0U) {
        return std::unexpected(Error::Format);
    }
    const std::size_t lines = (b64_len == 0U) ? 0U : ((b64_len - 1U) / ArmorWrapColumns + 1U);
    const std::size_t hdr_len =
        armor_detail::BeginPrefix.size() + label.size() + armor_detail::BoundarySuffix.size() + 1U;
    const std::size_t ftr_len =
        armor_detail::EndPrefix.size() + label.size() + armor_detail::BoundarySuffix.size() + 1U;
    std::size_t total = 0U;
    if (!codec::checked_add(hdr_len, ftr_len, total) ||
        !codec::checked_add(total, b64_len, total) || !codec::checked_add(total, lines, total)) {
        return std::unexpected(Error::Format);
    }
    return total;
}

Result<std::size_t> encode_armor(std::string_view label, std::span<const std::uint8_t> in,
                                 std::span<char> out) noexcept {
    auto needed = armor_encoded_size(label, in.size());
    if (!needed.has_value()) {
        return std::unexpected(needed.error());
    }
    if (out.size() < *needed) {
        return std::unexpected(Error::NoMem);
    }

    std::size_t pos = 0U;
    auto append = [&](std::string_view sv) noexcept {
        std::copy(sv.begin(), sv.end(), out.begin() + static_cast<std::ptrdiff_t>(pos));
        pos += sv.size();
    };

    append(armor_detail::BeginPrefix);
    append(label);
    append(armor_detail::BoundarySuffix);
    out[pos++] = '\n';

    // Encode in 48-byte raw blocks -> 64-character Base64 lines.
    constexpr std::size_t RawPerLine = (ArmorWrapColumns / 4U) * 3U; // 48
    std::size_t offset = 0U;
    while (offset < in.size()) {
        const std::size_t take = std::min(RawPerLine, in.size() - offset);
        auto enc = encode_base64(in.subspan(offset, take), out.subspan(pos));
        if (!enc.has_value()) {
            return std::unexpected(enc.error());
        }
        pos += *enc;
        out[pos++] = '\n';
        offset += take;
    }

    append(armor_detail::EndPrefix);
    append(label);
    append(armor_detail::BoundarySuffix);
    out[pos++] = '\n';
    return pos;
}

Result<std::size_t> decode_armor(std::string_view label, std::string_view in,
                                 std::span<std::uint8_t> out) noexcept {
    if (!armor_detail::is_valid_label(label)) {
        return std::unexpected(Error::Usage);
    }

    // Trim leading/trailing ASCII whitespace only.
    while (!in.empty() && armor_detail::is_outer_ws(in.front())) {
        in.remove_prefix(1U);
    }
    while (!in.empty() && armor_detail::is_outer_ws(in.back())) {
        in.remove_suffix(1U);
    }

    const std::size_t begin_len =
        armor_detail::BeginPrefix.size() + label.size() + armor_detail::BoundarySuffix.size();
    const std::size_t end_len =
        armor_detail::EndPrefix.size() + label.size() + armor_detail::BoundarySuffix.size();
    if (in.size() < begin_len + end_len) {
        return std::unexpected(Error::Format);
    }

    if (!in.starts_with(armor_detail::BeginPrefix) ||
        in.substr(armor_detail::BeginPrefix.size(), label.size()) != label ||
        in.substr(armor_detail::BeginPrefix.size() + label.size(),
                  armor_detail::BoundarySuffix.size()) != armor_detail::BoundarySuffix) {
        return std::unexpected(Error::Format);
    }
    in.remove_prefix(begin_len);
    if (in.starts_with("\r\n")) {
        in.remove_prefix(2U);
    } else if (in.starts_with("\n")) {
        in.remove_prefix(1U);
    } else {
        return std::unexpected(Error::Format);
    }

    if (in.size() < end_len ||
        in.substr(in.size() - end_len, armor_detail::EndPrefix.size()) != armor_detail::EndPrefix ||
        in.substr(in.size() - end_len + armor_detail::EndPrefix.size(), label.size()) != label ||
        in.substr(in.size() - armor_detail::BoundarySuffix.size()) !=
            armor_detail::BoundarySuffix) {
        return std::unexpected(Error::Format);
    }
    in.remove_suffix(end_len);

    // Non-empty armored body must end with a line break before -----END <LABEL>-----.
    if (!in.empty() && in.back() != '\n') {
        return std::unexpected(Error::Format);
    }

    // Decode body in 4-character quanta while skipping '\r' and '\n'.
    std::array<char, 4> quantum{};
    std::size_t qlen = 0U;
    std::size_t written = 0U;
    bool seen_pad = false;
    std::size_t idx = 0U;

    for (; idx < in.size(); ++idx) {
        const char ch = in[idx];
        if (ch == '\r' || ch == '\n') {
            continue;
        }
        if (seen_pad && ch != '=') {
            return std::unexpected(Error::Format);
        }
        if (ch == '=') {
            seen_pad = true;
        }
        quantum[qlen++] = ch;
        if (qlen == 4U) {
            const auto dec =
                decode_base64(std::string_view{quantum.data(), 4U}, out.subspan(written));
            if (!dec.has_value()) {
                return std::unexpected(dec.error());
            }
            written += *dec;
            qlen = 0U;
            if (seen_pad) {
                ++idx;
                break;
            }
        }
    }

    if (qlen != 0U) {
        return std::unexpected(Error::Format);
    }
    // Reject any non-newline trailing characters after a padded final quantum in a single pass.
    for (; idx < in.size(); ++idx) {
        if (in[idx] != '\r' && in[idx] != '\n') {
            return std::unexpected(Error::Format);
        }
    }
    return written;
}

} // namespace fenc::armor
