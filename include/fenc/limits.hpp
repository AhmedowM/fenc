/**
 * @file limits.hpp
 * @brief Compile-time portability assertions and v1 container format constants.
 */
#ifndef FENC_LIMITS_HPP
#define FENC_LIMITS_HPP

#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>

namespace fenc {

// Compile-time portability contract (docs/SPEC.md L10).
static_assert(CHAR_BIT == 8, "fenc requires 8-bit bytes");
static_assert(sizeof(std::uint64_t) == 8, "fenc requires 64-bit uint64_t");
static_assert(sizeof(std::size_t) >= 4, "fenc requires at least 32-bit size_t");

/**
 * @brief Normative byte-length and parameter bounds for the `fenc` v1 container format.
 */
namespace limits {

inline constexpr std::array<std::uint8_t, 4> kMagic = {0x46, 0x45, 0x4E, 0x43}; ///< ASCII `"FENC"`.
inline constexpr std::uint8_t kFormatVersion = 1; ///< Current container wire-format version.

inline constexpr std::size_t kMetadataHeaderBytes =
    64; ///< Fixed little-endian metadata header size.
inline constexpr std::size_t kStreamHeaderBytes =
    24; ///< AEAD streaming header size (`secretstream`).
inline constexpr std::size_t kFullHeaderBytes =
    kMetadataHeaderBytes + kStreamHeaderBytes; ///< Combined AAD header size (88 bytes).

inline constexpr std::size_t kSaltBytes = 16;   ///< Argon2id salt length in bytes.
inline constexpr std::size_t kKeyBytes = 32;    ///< Symmetric AEAD key length in bytes (256-bit).
inline constexpr std::size_t kDigestBytes = 32; ///< BLAKE2b-256 stream digest length in bytes.
inline constexpr std::size_t kAeadTagBytes =
    17; ///< Per-record `secretstream` authentication overhead.
inline constexpr std::size_t kTrailerBytes =
    kDigestBytes + sizeof(std::uint64_t); ///< Final integrity trailer (`digest || u64 length`).

inline constexpr std::uint32_t kMinChunkSize =
    64U * 1024U; ///< Minimum plaintext chunk size (64 KiB).
inline constexpr std::uint32_t kDefaultChunkSize =
    1024U * 1024U; ///< Default plaintext chunk size (1 MiB).
inline constexpr std::uint32_t kMaxChunkSize =
    8U * 1024U * 1024U; ///< Maximum plaintext chunk size (8 MiB).

inline constexpr std::uint32_t kDefaultKdfMemKiB =
    262144U; ///< Desktop Argon2id memory default (256 MiB).
inline constexpr std::uint32_t kDefaultKdfIterations = 3U; ///< Desktop Argon2id iteration default.
inline constexpr std::uint32_t kDefaultKdfParallelism =
    1U; ///< Default Argon2id parallelism (`p=1`).
inline constexpr std::uint32_t kMinKdfMemKiB =
    8U * 1024U; ///< Minimum allowed Argon2id memory (8 MiB).

} // namespace limits

} // namespace fenc

#endif // FENC_LIMITS_HPP
