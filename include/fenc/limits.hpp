#ifndef FENC_LIMITS_HPP
#define FENC_LIMITS_HPP

#include <array>
#include <climits>
#include <cstddef>
#include <cstdint>

namespace fenc {

// Compile-time portability contract (SPEC L10).
static_assert(CHAR_BIT == 8, "fenc requires 8-bit bytes");
static_assert(sizeof(std::uint64_t) == 8, "fenc requires 64-bit uint64_t");
static_assert(sizeof(std::size_t) >= 4, "fenc requires at least 32-bit size_t");

namespace limits {

inline constexpr std::array<std::uint8_t, 4> kMagic = {0x46, 0x45, 0x4E, 0x43}; // "FENC"
inline constexpr std::uint8_t kFormatVersion = 1;

inline constexpr std::size_t kMetadataHeaderBytes = 64;
inline constexpr std::size_t kStreamHeaderBytes = 24; // secretstream_xchacha20poly1305
inline constexpr std::size_t kFullHeaderBytes = kMetadataHeaderBytes + kStreamHeaderBytes;

inline constexpr std::size_t kSaltBytes = 16;
inline constexpr std::size_t kKeyBytes = 32;
inline constexpr std::size_t kDigestBytes = 32;   // BLAKE2b-256
inline constexpr std::size_t kAeadTagBytes = 17;  // secretstream ABYTES
inline constexpr std::size_t kTrailerBytes = kDigestBytes + sizeof(std::uint64_t);

inline constexpr std::uint32_t kMinChunkSize = 64U * 1024U;           // 64 KiB
inline constexpr std::uint32_t kDefaultChunkSize = 1024U * 1024U;     // 1 MiB
inline constexpr std::uint32_t kMaxChunkSize = 8U * 1024U * 1024U;    // 8 MiB

// Argon2id defaults (desktop). Constrained callers may pass smaller mem_kib.
inline constexpr std::uint32_t kDefaultKdfMemKiB = 262144U; // 256 MiB
inline constexpr std::uint32_t kDefaultKdfIterations = 3U;
inline constexpr std::uint32_t kDefaultKdfParallelism = 1U;
inline constexpr std::uint32_t kMinKdfMemKiB = 8U * 1024U;  // 8 MiB

} // namespace limits

} // namespace fenc

#endif // FENC_LIMITS_HPP
