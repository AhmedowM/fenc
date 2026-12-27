#include <fenc/ecc.hpp>

#include <fenc/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::ecc {

namespace {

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

// Branchless single-lookup GF(2^8) multiply-accumulate: dst[i] ^= coeff * src[i].
// Fast-paths coeff == 0 (no-op) and coeff == 1 (auto-vectorizable XOR).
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

} // namespace

Status ReedSolomon::encode(
    std::size_t shard_size,
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t> out_parity
) const noexcept {
    const std::size_t data_shards = data_shards_;
    const std::size_t parity_shards = parity_shards_;
    if (!validate_params(data_shards, parity_shards, shard_size)) {
        return std::unexpected(Error::Usage);
    }
    std::size_t data_bytes = 0U;
    std::size_t parity_bytes = 0U;
    if (!checked_mul(data_shards, shard_size, data_bytes) ||
        !checked_mul(parity_shards, shard_size, parity_bytes)) {
        return std::unexpected(Error::Usage);
    }
    if (data.size() != data_bytes || out_parity.size() != parity_bytes) {
        return std::unexpected(Error::Usage);
    }

    std::fill(out_parity.begin(), out_parity.end(), std::uint8_t{0});
    for (std::size_t p = 0U; p < parity_shards; ++p) {
        auto p_row = out_parity.subspan(p * shard_size, shard_size);
        for (std::size_t d = 0U; d < data_shards; ++d) {
            const std::uint8_t coeff = cauchy_entry(data_shards, p, d);
            const auto d_row = data.subspan(d * shard_size, shard_size);
            gf_mul_add_row(p_row, d_row, coeff);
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
    if (!validate_params(data_shards, parity_shards, shard_size) || !alloc.is_valid()) {
        return std::unexpected(Error::Usage);
    }
    const std::size_t total_shards = data_shards + parity_shards;
    std::size_t total_bytes = 0U;
    if (!checked_mul(total_shards, shard_size, total_bytes)) {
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
                        cauchy_entry(data_shards, shard_idx - data_shards, c);
                }
            }
            aug[r * aug_cols + data_shards + r] = std::uint8_t{1};
        }

        if (!invert_matrix(data_shards, aug)) {
            return std::unexpected(Error::Internal);
        }

        // Reconstruct missing data shards directly in-place: every missing index `d` is
        // disjoint from every present source index `chosen[c]`, eliminating temp allocation.
        for (std::size_t d = 0U; d < data_shards; ++d) {
            if (present[d]) {
                continue;
            }
            auto out_row = shards.subspan(d * shard_size, shard_size);
            std::fill(out_row.begin(), out_row.end(), std::uint8_t{0});
            for (std::size_t c = 0U; c < data_shards; ++c) {
                const std::uint8_t coeff = aug[d * aug_cols + data_shards + c];
                if (coeff == 0U) {
                    continue;
                }
                const auto src_row = shards.subspan(chosen[c] * shard_size, shard_size);
                gf_mul_add_row(out_row, src_row, coeff);
            }
        }
    }

    // Recompute any missing parity shards directly from the now-complete data shards.
    if (any_missing_parity) {
        const auto data_view = shards.first(data_shards * shard_size);
        for (std::size_t p = 0U; p < parity_shards; ++p) {
            if (present[data_shards + p]) {
                continue;
            }
            auto p_row = shards.subspan((data_shards + p) * shard_size, shard_size);
            std::fill(p_row.begin(), p_row.end(), std::uint8_t{0});
            for (std::size_t d = 0U; d < data_shards; ++d) {
                const std::uint8_t coeff = cauchy_entry(data_shards, p, d);
                const auto d_row = data_view.subspan(d * shard_size, shard_size);
                gf_mul_add_row(p_row, d_row, coeff);
            }
        }
    }

    return {};
}

// Branchless single-lookup GF(2^8) multiply-accumulate: dst[i] ^= coeff * src[i].
// Fast-paths coeff == 0 (no-op) and coeff == 1 (auto-vectorizable XOR).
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

} // namespace fenc::ecc
