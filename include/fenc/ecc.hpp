/**
 * @file ecc.hpp
 * @brief Optional pure C++23 GF(2^8) Reed-Solomon erasure-coding layer (`FENC_BUILD_ECC=ON`).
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
 * @brief Computes @p parity_shards Reed-Solomon parity shards from @p data_shards data shards.
 *
 * @param data_shards Number of input data shards (`>= 1`).
 * @param parity_shards Number of parity shards to produce (`>= 1`).
 * @param shard_size Exact byte length of each shard (`>= 1`).
 * @param data Input buffer holding `data_shards * shard_size` contiguous bytes.
 * @param out_parity Output buffer receiving `parity_shards * shard_size` contiguous bytes.
 * @return Empty @ref Status on success, or @ref Error::Usage on invalid dimensions.
 */
[[nodiscard]] Status encode_shards(
    std::size_t data_shards,
    std::size_t parity_shards,
    std::size_t shard_size,
    std::span<const std::uint8_t> data,
    std::span<std::uint8_t> out_parity
) noexcept;

/**
 * @brief Reconstructs missing/erased shards in-place using any @p data_shards surviving shards.
 *
 * @param data_shards Number of data shards (`>= 1`).
 * @param parity_shards Number of parity shards (`>= 1`).
 * @param shard_size Exact byte length of each shard (`>= 1`).
 * @param shards Contiguous buffer of `(data_shards + parity_shards) * shard_size` bytes.
 * @param present Boolean array of length `data_shards + parity_shards`; `true` marks intact
 *                shards, `false` marks erased shards to reconstruct.
 * @param alloc Allocator used for temporary small decoding matrices.
 * @return Empty @ref Status on success, @ref Error::Usage on invalid arguments,
 *         @ref Error::Format if fewer than @p data_shards shards are present,
 *         or @ref Error::NoMem if temporary allocation fails.
 */
[[nodiscard]] Status reconstruct_shards(
    std::size_t data_shards,
    std::size_t parity_shards,
    std::size_t shard_size,
    std::span<std::uint8_t> shards,
    std::span<const bool> present,
    AllocatorPort alloc
) noexcept;

} // namespace fenc::ecc

#endif // FENC_ECC_HPP
