#include <fenc/ecc.hpp>

#include <fenc/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#define FENC_ECC_X86 1
#include <immintrin.h>
#if defined(_MSC_VER)
#include <intrin.h>
#elif defined(__GNUC__) || defined(__clang__)
#include <cpuid.h>
#endif
#elif defined(__aarch64__) || defined(_M_ARM64)
#define FENC_ECC_ARM64_NEON 1
#include <arm_neon.h>
#endif

namespace fenc::ecc {

namespace {
namespace ecc_detail {

// GF(2^8) with AES/QR primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D).
struct Gf256Tables {
    std::array<std::uint8_t, 512> exp{};
    std::array<std::uint8_t, 256> log{};

    constexpr Gf256Tables() noexcept {
        std::uint16_t x = 1U;
        for (std::size_t i = 0; i < 255U; ++i) {
            exp[i] = static_cast<std::uint8_t>(x);
            exp[i + 255U] = static_cast<std::uint8_t>(x);
            log[x] = static_cast<std::uint8_t>(i);
            x <<= 1U;
            if ((x & 0x100U) != 0U) {
                x ^= 0x11DU;
            }
        }
        exp[510] = exp[0];
        exp[511] = exp[1];
    }
};

constexpr Gf256Tables Gf{};

[[nodiscard]] constexpr std::uint8_t gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
    if (a == 0U || b == 0U) {
        return 0U;
    }
    return Gf.exp[static_cast<std::size_t>(Gf.log[a]) + static_cast<std::size_t>(Gf.log[b])];
}

[[nodiscard]] constexpr std::uint8_t gf_inv(std::uint8_t a) noexcept {
    if (a == 0U) {
        return 0U;
    }
    return Gf.exp[255U - static_cast<std::size_t>(Gf.log[a])];
}

// Cauchy parity row element: 1 / ((data_shards + p) ^ d).
// Guaranteed MDS: every data_shards x data_shards submatrix of [I; C] is invertible.
[[nodiscard]] constexpr std::uint8_t cauchy_entry(
    std::size_t data_shards,
    std::size_t parity_idx,
    std::size_t data_idx
) noexcept {
    const std::uint8_t denom =
        static_cast<std::uint8_t>((data_shards + parity_idx) ^ data_idx);
    return gf_inv(denom);
}

[[nodiscard]] bool validate_params(std::size_t data_shards, std::size_t parity_shards,
                                   std::size_t shard_size) noexcept {
    if (data_shards == 0U || parity_shards == 0U || shard_size == 0U) {
        return false;
    }
    if (data_shards > MaxTotalShards || parity_shards > MaxTotalShards) {
        return false;
    }
    return data_shards + parity_shards <= MaxTotalShards;
}

[[nodiscard]] bool checked_mul(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (a != 0U && b > (static_cast<std::size_t>(-1) / a)) {
        return false;
    }
    out = a * b;
    return true;
}

// Inverts an n x n matrix over GF(2^8) in-place using Gauss-Jordan elimination.
// `aug` has n rows and 2*n columns: [A | I] -> [I | A^-1].
[[nodiscard]] bool invert_matrix(std::size_t n, std::span<std::uint8_t> aug) noexcept {
    const std::size_t cols = 2U * n;
    for (std::size_t col = 0U; col < n; ++col) {
        std::size_t pivot = col;
        while (pivot < n && aug[pivot * cols + col] == 0U) {
            ++pivot;
        }
        if (pivot == n) {
            return false;
        }
        if (pivot != col) {
            for (std::size_t c = 0U; c < cols; ++c) {
                const std::uint8_t tmp = aug[col * cols + c];
                aug[col * cols + c] = aug[pivot * cols + c];
                aug[pivot * cols + c] = tmp;
            }
        }

        const std::uint8_t inv_p = gf_inv(aug[col * cols + col]);
        for (std::size_t c = 0U; c < cols; ++c) {
            aug[col * cols + c] = gf_mul(aug[col * cols + c], inv_p);
        }

        for (std::size_t r = 0U; r < n; ++r) {
            if (r == col) {
                continue;
            }
            const std::uint8_t factor = aug[r * cols + col];
            if (factor == 0U) {
                continue;
            }
            for (std::size_t c = 0U; c < cols; ++c) {
                aug[r * cols + c] ^= gf_mul(factor, aug[col * cols + c]);
            }
        }
    }
    return true;
}

// Build 4-bit nibble multiply tables for GF(2^8) SIMD shuffle kernels:
// for any byte x = (hi << 4) | lo, coeff * x == lo_tbl[lo] ^ hi_tbl[hi].
void build_nibble_tables(std::uint8_t coeff,
                         std::array<std::uint8_t, 16>& lo_tbl,
                         std::array<std::uint8_t, 16>& hi_tbl) noexcept {
    lo_tbl[0] = 0U;
    hi_tbl[0] = 0U;
    for (std::size_t i = 1U; i < 16U; ++i) {
        lo_tbl[i] = gf_mul(coeff, static_cast<std::uint8_t>(i));
        hi_tbl[i] = gf_mul(coeff, static_cast<std::uint8_t>(i << 4U));
    }
}

void gf_mul_add_tail(std::uint8_t* d, const std::uint8_t* s, std::size_t n,
                     const std::array<std::uint8_t, 16>& lo_tbl,
                     const std::array<std::uint8_t, 16>& hi_tbl) noexcept {
    for (std::size_t i = 0U; i < n; ++i) {
        const std::uint8_t x = s[i];
        d[i] ^= static_cast<std::uint8_t>(lo_tbl[x & 0x0FU] ^ hi_tbl[x >> 4U]);
    }
}

#if defined(FENC_ECC_X86)

struct X86SimdCaps {
    bool ssse3 = false;
    bool avx2 = false;
};

[[nodiscard]] X86SimdCaps detect_x86_simd() noexcept {
    X86SimdCaps caps{};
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
            __asm__ __volatile__(".byte 0x0f, 0x01, 0xd0"
                                 : "=a"(xcr0_lo), "=d"(xcr0_hi)
                                 : "c"(0U));
            if ((xcr0_lo & 0x6U) == 0x6U &&
                __get_cpuid_count(7U, 0U, &eax, &ebx, &ecx, &edx) != 0) {
                caps.avx2 = (ebx & (1U << 5U)) != 0U;
            }
        }
    }
#endif
    return caps;
}

[[nodiscard]] const X86SimdCaps& x86_simd_caps() noexcept {
    static const X86SimdCaps caps = detect_x86_simd();
    return caps;
}

#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline, target("ssse3")))
#endif
void gf_mul_add_ssse3(std::uint8_t* d, const std::uint8_t* s, std::size_t n,
                      const std::array<std::uint8_t, 16>& lo_tbl,
                      const std::array<std::uint8_t, 16>& hi_tbl) noexcept {
    const __m128i v_lo = _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo_tbl.data()));
    const __m128i v_hi = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi_tbl.data()));
    const __m128i mask = _mm_set1_epi8(0x0F);

    std::size_t i = 0U;
    for (; i + 16U <= n; i += 16U) {
        const __m128i src = _mm_loadu_si128(reinterpret_cast<const __m128i*>(s + i));
        const __m128i dst = _mm_loadu_si128(reinterpret_cast<const __m128i*>(d + i));
        const __m128i lo = _mm_and_si128(src, mask);
        const __m128i hi = _mm_and_si128(_mm_srli_epi16(src, 4), mask);
        const __m128i prod = _mm_xor_si128(_mm_shuffle_epi8(v_lo, lo), _mm_shuffle_epi8(v_hi, hi));
        _mm_storeu_si128(reinterpret_cast<__m128i*>(d + i), _mm_xor_si128(dst, prod));
    }
    if (i < n) {
        gf_mul_add_tail(d + i, s + i, n - i, lo_tbl, hi_tbl);
    }
}

#if defined(_MSC_VER)
__declspec(noinline)
#elif defined(__GNUC__) || defined(__clang__)
__attribute__((noinline, target("avx2")))
#endif
void gf_mul_add_avx2(std::uint8_t* d, const std::uint8_t* s, std::size_t n,
                     const std::array<std::uint8_t, 16>& lo_tbl,
                     const std::array<std::uint8_t, 16>& hi_tbl) noexcept {
    const __m128i lo128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(lo_tbl.data()));
    const __m128i hi128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(hi_tbl.data()));
    const __m256i v_lo = _mm256_broadcastsi128_si256(lo128);
    const __m256i v_hi = _mm256_broadcastsi128_si256(hi128);
    const __m256i mask = _mm256_set1_epi8(0x0F);

    std::size_t i = 0U;
    for (; i + 64U <= n; i += 64U) {
        const __m256i s0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s + i));
        const __m256i s1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s + i + 32U));
        const __m256i d0 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(d + i));
        const __m256i d1 = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(d + i + 32U));

        const __m256i lo0 = _mm256_and_si256(s0, mask);
        const __m256i hi0 = _mm256_and_si256(_mm256_srli_epi16(s0, 4), mask);
        const __m256i lo1 = _mm256_and_si256(s1, mask);
        const __m256i hi1 = _mm256_and_si256(_mm256_srli_epi16(s1, 4), mask);

        const __m256i p0 =
            _mm256_xor_si256(_mm256_shuffle_epi8(v_lo, lo0), _mm256_shuffle_epi8(v_hi, hi0));
        const __m256i p1 =
            _mm256_xor_si256(_mm256_shuffle_epi8(v_lo, lo1), _mm256_shuffle_epi8(v_hi, hi1));

        _mm256_storeu_si256(reinterpret_cast<__m256i*>(d + i), _mm256_xor_si256(d0, p0));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(d + i + 32U), _mm256_xor_si256(d1, p1));
    }
    for (; i + 32U <= n; i += 32U) {
        const __m256i src = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(s + i));
        const __m256i dst = _mm256_loadu_si256(reinterpret_cast<const __m256i*>(d + i));
        const __m256i lo = _mm256_and_si256(src, mask);
        const __m256i hi = _mm256_and_si256(_mm256_srli_epi16(src, 4), mask);
        const __m256i prod =
            _mm256_xor_si256(_mm256_shuffle_epi8(v_lo, lo), _mm256_shuffle_epi8(v_hi, hi));
        _mm256_storeu_si256(reinterpret_cast<__m256i*>(d + i), _mm256_xor_si256(dst, prod));
    }
    if (i < n) {
        gf_mul_add_tail(d + i, s + i, n - i, lo_tbl, hi_tbl);
    }
}

#elif defined(FENC_ECC_ARM64_NEON)

void gf_mul_add_neon(std::uint8_t* d, const std::uint8_t* s, std::size_t n,
                     const std::array<std::uint8_t, 16>& lo_tbl,
                     const std::array<std::uint8_t, 16>& hi_tbl) noexcept {
    const uint8x16_t v_lo = vld1q_u8(lo_tbl.data());
    const uint8x16_t v_hi = vld1q_u8(hi_tbl.data());
    const uint8x16_t mask = vdupq_n_u8(0x0FU);

    std::size_t i = 0U;
    for (; i + 32U <= n; i += 32U) {
        const uint8x16_t s0 = vld1q_u8(s + i);
        const uint8x16_t s1 = vld1q_u8(s + i + 16U);
        const uint8x16_t d0 = vld1q_u8(d + i);
        const uint8x16_t d1 = vld1q_u8(d + i + 16U);

        const uint8x16_t p0 =
            veorq_u8(vqtbl1q_u8(v_lo, vandq_u8(s0, mask)), vqtbl1q_u8(v_hi, vshrq_n_u8(s0, 4)));
        const uint8x16_t p1 =
            veorq_u8(vqtbl1q_u8(v_lo, vandq_u8(s1, mask)), vqtbl1q_u8(v_hi, vshrq_n_u8(s1, 4)));

        vst1q_u8(d + i, veorq_u8(d0, p0));
        vst1q_u8(d + i + 16U, veorq_u8(d1, p1));
    }
    for (; i + 16U <= n; i += 16U) {
        const uint8x16_t src = vld1q_u8(s + i);
        const uint8x16_t dst = vld1q_u8(d + i);
        const uint8x16_t prod =
            veorq_u8(vqtbl1q_u8(v_lo, vandq_u8(src, mask)), vqtbl1q_u8(v_hi, vshrq_n_u8(src, 4)));
        vst1q_u8(d + i, veorq_u8(dst, prod));
    }
    if (i < n) {
        gf_mul_add_tail(d + i, s + i, n - i, lo_tbl, hi_tbl);
    }
}

#endif

void gf_mul_add_scalar(std::uint8_t* d, const std::uint8_t* s, std::size_t n,
                       std::uint8_t coeff) noexcept {
    std::array<std::uint8_t, 256> mul_tbl{};
    mul_tbl[0] = 0U;
    const std::size_t log_c = static_cast<std::size_t>(Gf.log[coeff]);
    for (std::size_t x = 1U; x < 256U; ++x) {
        mul_tbl[x] = Gf.exp[log_c + static_cast<std::size_t>(Gf.log[x])];
    }
    for (std::size_t i = 0U; i < n; ++i) {
        d[i] ^= mul_tbl[s[i]];
    }
}

// GF(2^8) multiply-accumulate: dst[i] ^= coeff * src[i].
// Uses runtime-dispatched AVX2/SSSE3 or compile-time ARM64 NEON nibble shuffles,
// with fast-paths for coeff == 0 (no-op) and coeff == 1 (auto-vectorizable XOR).
void gf_mul_add_row(std::span<std::uint8_t> dst, std::span<const std::uint8_t> src,
                    std::uint8_t coeff) noexcept {
    if (coeff == 0U) {
        return;
    }
    const std::size_t n = dst.size();
    std::uint8_t* d = dst.data();
    const std::uint8_t* s = src.data();
    if (coeff == 1U) {
        for (std::size_t i = 0U; i < n; ++i) {
            d[i] ^= s[i];
        }
        return;
    }

#if defined(FENC_ECC_X86)
    const X86SimdCaps& caps = x86_simd_caps();
    if (caps.avx2 && n >= 32U) {
        std::array<std::uint8_t, 16> lo_tbl{};
        std::array<std::uint8_t, 16> hi_tbl{};
        build_nibble_tables(coeff, lo_tbl, hi_tbl);
        gf_mul_add_avx2(d, s, n, lo_tbl, hi_tbl);
        return;
    }
    if (caps.ssse3 && n >= 16U) {
        std::array<std::uint8_t, 16> lo_tbl{};
        std::array<std::uint8_t, 16> hi_tbl{};
        build_nibble_tables(coeff, lo_tbl, hi_tbl);
        gf_mul_add_ssse3(d, s, n, lo_tbl, hi_tbl);
        return;
    }
#elif defined(FENC_ECC_ARM64_NEON)
    if (n >= 16U) {
        std::array<std::uint8_t, 16> lo_tbl{};
        std::array<std::uint8_t, 16> hi_tbl{};
        build_nibble_tables(coeff, lo_tbl, hi_tbl);
        gf_mul_add_neon(d, s, n, lo_tbl, hi_tbl);
        return;
    }
#endif
    gf_mul_add_scalar(d, s, n, coeff);
}

} // namespace ecc_detail
} // namespace

Status ReedSolomon::encode(
    std::size_t shard_size,
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t> out_parity
) const noexcept {
    const std::size_t data_shards = data_shards_;
    const std::size_t parity_shards = parity_shards_;
    if (!ecc_detail::validate_params(data_shards, parity_shards, shard_size)) {
        return std::unexpected(Error::Usage);
    }
    std::size_t data_bytes = 0U;
    std::size_t parity_bytes = 0U;
    if (!ecc_detail::checked_mul(data_shards, shard_size, data_bytes) ||
        !ecc_detail::checked_mul(parity_shards, shard_size, parity_bytes)) {
        return std::unexpected(Error::Usage);
    }
    if (data.size() != data_bytes || out_parity.size() != parity_bytes) {
        return std::unexpected(Error::Usage);
    }

    constexpr std::size_t StripeBytes = 65536U;
    const std::size_t stripes = (shard_size + StripeBytes - 1U) / StripeBytes;

    auto encode_stripe = [&](std::size_t stripe_idx) noexcept {
        const std::size_t off = stripe_idx * StripeBytes;
        const std::size_t len = std::min(StripeBytes, shard_size - off);
        for (std::size_t p = 0U; p < parity_shards; ++p) {
            auto p_slice = out_parity.subspan(p * shard_size + off, len);
            std::fill(p_slice.begin(), p_slice.end(), std::uint8_t{0});
            for (std::size_t d = 0U; d < data_shards; ++d) {
                const std::uint8_t coeff = ecc_detail::cauchy_entry(data_shards, p, d);
                const auto d_slice = data.subspan(d * shard_size + off, len);
                ecc_detail::gf_mul_add_row(p_slice, d_slice, coeff);
            }
        }
    };

    if (executor_.is_valid() && stripes >= 2U) {
        struct DispatchCtx {
            decltype(encode_stripe)* fn;
        } dctx{&encode_stripe};
        executor_.parallel_for(
            executor_.ctx, stripes,
            [](void* raw, std::size_t s) noexcept { (*static_cast<DispatchCtx*>(raw)->fn)(s); },
            &dctx);
    } else {
        for (std::size_t s = 0U; s < stripes; ++s) {
            encode_stripe(s);
        }
    }
    return {};
}

Status ReedSolomon::reconstruct(
    std::size_t shard_size,
    std::span<std::uint8_t> shards,
    std::span<const bool> present
) const noexcept {
    const std::size_t data_shards = data_shards_;
    const std::size_t parity_shards = parity_shards_;
    const AllocatorPort alloc = alloc_;
    if (!ecc_detail::validate_params(data_shards, parity_shards, shard_size) || !alloc.is_valid()) {
        return std::unexpected(Error::Usage);
    }
    const std::size_t total_shards = data_shards + parity_shards;
    std::size_t total_bytes = 0U;
    if (!ecc_detail::checked_mul(total_shards, shard_size, total_bytes)) {
        return std::unexpected(Error::Usage);
    }
    if (shards.size() != total_bytes || present.size() != total_shards) {
        return std::unexpected(Error::Usage);
    }

    std::array<std::size_t, MaxTotalShards> chosen{};
    std::size_t present_count = 0U;
    bool any_missing_data = false;
    bool any_missing_parity = false;
    for (std::size_t i = 0U; i < total_shards; ++i) {
        if (present[i]) {
            if (present_count < data_shards) {
                chosen[present_count] = i;
            }
            ++present_count;
        } else if (i < data_shards) {
            any_missing_data = true;
        } else {
            any_missing_parity = true;
        }
    }

    if (!any_missing_data && !any_missing_parity) {
        return {};
    }
    if (present_count < data_shards) {
        return std::unexpected(Error::Format);
    }

    // Reconstruct missing data shards first (if any) by inverting the k x k present submatrix.
    if (any_missing_data) {
        const std::size_t aug_cols = 2U * data_shards;
        const std::size_t aug_bytes = data_shards * aug_cols;
        auto aug_buf = SecretBuffer::create(aug_bytes, alloc);
        if (!aug_buf.has_value()) {
            return std::unexpected(aug_buf.error());
        }
        auto aug = aug_buf->span();

        for (std::size_t r = 0U; r < data_shards; ++r) {
            const std::size_t shard_idx = chosen[r];
            for (std::size_t c = 0U; c < data_shards; ++c) {
                if (shard_idx < data_shards) {
                    aug[r * aug_cols + c] = (shard_idx == c) ? std::uint8_t{1} : std::uint8_t{0};
                } else {
                    aug[r * aug_cols + c] =
                        ecc_detail::cauchy_entry(data_shards, shard_idx - data_shards, c);
                }
            }
            aug[r * aug_cols + data_shards + r] = std::uint8_t{1};
        }

        if (!ecc_detail::invert_matrix(data_shards, aug)) {
            return std::unexpected(Error::Internal);
        }

        // Reconstruct missing data shards directly in-place: every missing index `d` is
        // disjoint from every present source index `chosen[c]`, eliminating temp allocation.
        constexpr std::size_t StripeBytes = 65536U;
        const std::size_t stripes = (shard_size + StripeBytes - 1U) / StripeBytes;
        auto rec_data_stripe = [&](std::size_t stripe_idx) noexcept {
            const std::size_t off = stripe_idx * StripeBytes;
            const std::size_t len = std::min(StripeBytes, shard_size - off);
            for (std::size_t d = 0U; d < data_shards; ++d) {
                if (present[d]) {
                    continue;
                }
                auto out_slice = shards.subspan(d * shard_size + off, len);
                std::fill(out_slice.begin(), out_slice.end(), std::uint8_t{0});
                for (std::size_t c = 0U; c < data_shards; ++c) {
                    const std::uint8_t coeff = aug[d * aug_cols + data_shards + c];
                    if (coeff == 0U) {
                        continue;
                    }
                    const auto src_slice = shards.subspan(chosen[c] * shard_size + off, len);
                    ecc_detail::gf_mul_add_row(out_slice, src_slice, coeff);
                }
            }
        };

        if (executor_.is_valid() && stripes >= 2U) {
            struct DispatchCtx {
                decltype(rec_data_stripe)* fn;
            } dctx{&rec_data_stripe};
            executor_.parallel_for(
                executor_.ctx, stripes,
                [](void* raw, std::size_t s) noexcept { (*static_cast<DispatchCtx*>(raw)->fn)(s); },
                &dctx);
        } else {
            for (std::size_t s = 0U; s < stripes; ++s) {
                rec_data_stripe(s);
            }
        }
    }

    // Recompute any missing parity shards directly from the now-complete data shards.
    if (any_missing_parity) {
        constexpr std::size_t StripeBytes = 65536U;
        const std::size_t stripes = (shard_size + StripeBytes - 1U) / StripeBytes;
        const auto data_view = shards.first(data_shards * shard_size);
        auto rec_parity_stripe = [&](std::size_t stripe_idx) noexcept {
            const std::size_t off = stripe_idx * StripeBytes;
            const std::size_t len = std::min(StripeBytes, shard_size - off);
            for (std::size_t p = 0U; p < parity_shards; ++p) {
                if (present[data_shards + p]) {
                    continue;
                }
                auto p_slice = shards.subspan((data_shards + p) * shard_size + off, len);
                std::fill(p_slice.begin(), p_slice.end(), std::uint8_t{0});
                for (std::size_t d = 0U; d < data_shards; ++d) {
                    const std::uint8_t coeff = ecc_detail::cauchy_entry(data_shards, p, d);
                    const auto d_slice = data_view.subspan(d * shard_size + off, len);
                    ecc_detail::gf_mul_add_row(p_slice, d_slice, coeff);
                }
            }
        };

        if (executor_.is_valid() && stripes >= 2U) {
            struct DispatchCtx {
                decltype(rec_parity_stripe)* fn;
            } dctx{&rec_parity_stripe};
            executor_.parallel_for(
                executor_.ctx, stripes,
                [](void* raw, std::size_t s) noexcept { (*static_cast<DispatchCtx*>(raw)->fn)(s); },
                &dctx);
        } else {
            for (std::size_t s = 0U; s < stripes; ++s) {
                rec_parity_stripe(s);
            }
        }
    }

    return {};
}

} // namespace fenc::ecc
