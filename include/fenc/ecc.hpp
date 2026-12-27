/**
 * @file ecc.hpp
 * @brief Optional pure C++23 GF(2^8) Reed-Solomon erasure-coding facade (`FENC_BUILD_ECC=ON`).
 *
 * Strictly outside `fenc_core` with zero external, OS, or I/O dependencies.
 * Provides a systematic Cauchy Reed-Solomon codec over `GF(2^8)` (polynomial `0x11D`)
 * capable of reconstructing up to `parity_shards` erased shards out of
 * `data_shards + parity_shards` total shards (`<= 255`).
 */
#ifndef FENC_ECC_HPP
#define FENC_ECC_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::ecc {

/** @brief Maximum combined `data_shards + parity_shards` supported by `GF(2^8)`. */
inline constexpr std::size_t MaxTotalShards = 255U;

/**
 * @brief Systematic Cauchy Reed-Solomon erasure codec over `GF(2^8)`.
 *
 * Binds shard counts and @ref AllocatorPort once so callers avoid repeating geometry
 * on every encode/reconstruct call.
 */
class ReedSolomon {
  public:
    /**
     * @brief Constructs a codec with @p data_shards data and @p parity_shards parity shards.
     * @param data_shards Number of systematic data shards (`>= 1`).
     * @param parity_shards Number of Cauchy parity shards (`>= 1`, `data + parity <= 255`).
     * @param alloc Allocator callbacks for temporary inversion matrix storage.
     * @param executor Optional reusable parallel work dispatcher for large shard stripes.
     */
    ReedSolomon(std::size_t data_shards, std::size_t parity_shards, AllocatorPort alloc,
                ExecutorPort executor = {}) noexcept
        : data_shards_(data_shards),
          parity_shards_(parity_shards),
          alloc_(alloc),
          executor_(executor) {}

    /**
     * @brief Computes `parity_shards` parity shards from `data_shards` data shards.
     */
    [[nodiscard]] Status encode(
        std::size_t shard_size,
        std::span<const std::uint8_t> data,
        std::span<std::uint8_t> out_parity
    ) const noexcept;

    /**
     * @brief Reconstructs missing/erased shards in-place using any `data_shards()` intact shards.
     */
    [[nodiscard]] Status reconstruct(
        std::size_t shard_size,
        std::span<std::uint8_t> shards,
        std::span<const bool> present
    ) const noexcept;

  private:
    std::size_t data_shards_;
    std::size_t parity_shards_;
    AllocatorPort alloc_;
    ExecutorPort executor_{};
};

} // namespace fenc::ecc

#endif // FENC_ECC_HPP
