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

inline constexpr std::array<std::uint8_t, 4> Magic = {0x46, 0x45, 0x4E, 0x43}; ///< ASCII `"FENC"`.
inline constexpr std::uint8_t FormatVersion = 1; ///< Current container wire-format version.

inline constexpr std::size_t MetadataHeaderBytes =
    64; ///< Fixed little-endian metadata header size.
inline constexpr std::size_t StreamHeaderBytes =
    24; ///< AEAD streaming header size (`secretstream`).
inline constexpr std::size_t FullHeaderBytes =
    MetadataHeaderBytes + StreamHeaderBytes; ///< Combined AAD header size (88 bytes).

inline constexpr std::size_t SaltBytes = 16;   ///< Argon2id salt length in bytes.
inline constexpr std::size_t KeyBytes = 32;    ///< Symmetric AEAD key length in bytes (256-bit).
inline constexpr std::size_t DigestBytes = 32; ///< BLAKE2b-256 stream digest length in bytes.
inline constexpr std::size_t AeadTagBytes =
    17; ///< Per-record `secretstream` authentication overhead.
inline constexpr std::size_t PacketTagBytes =
    16; ///< Detached one-shot AEAD tag length in bytes (`fenc::packet`).
inline constexpr std::size_t XChaCha20NonceBytes =
    24; ///< `XChaCha20-Poly1305` nonce length in bytes (192-bit).
inline constexpr std::size_t Aes256GcmNonceBytes =
    12; ///< `AES-256-GCM` nonce length in bytes (96-bit).
inline constexpr std::size_t TrailerBytes =
    DigestBytes + sizeof(std::uint64_t); ///< Final integrity trailer (`digest || u64 length`).

inline constexpr std::uint32_t MinChunkSize =
    64U * 1024U; ///< Minimum plaintext chunk size (64 KiB).
inline constexpr std::uint32_t DefaultChunkSize =
    1024U * 1024U; ///< Default plaintext chunk size (1 MiB).
inline constexpr std::uint32_t MaxChunkSize =
    8U * 1024U * 1024U; ///< Maximum plaintext chunk size (8 MiB).

inline constexpr std::uint32_t DefaultKdfMemKiB =
    262144U; ///< Desktop Argon2id memory default (256 MiB).
inline constexpr std::uint32_t DefaultKdfIterations = 3U; ///< Desktop Argon2id iteration default.
inline constexpr std::uint32_t DefaultKdfParallelism =
    1U; ///< Default Argon2id parallelism (`p=1`).
inline constexpr std::uint32_t MinKdfMemKiB =
    8U * 1024U; ///< Minimum allowed Argon2id memory (8 MiB).
inline constexpr std::uint32_t MaxKdfMemKiB =
    64U * 1024U * 1024U; ///< Maximum sanity-capped Argon2id memory (64 GiB).
inline constexpr std::uint32_t MaxKdfIterations =
    64U; ///< Maximum allowed Argon2id iterations (prevents pre-auth CPU DoS).
inline constexpr std::uint32_t MaxKdfParallelism =
    16U; ///< Maximum allowed Argon2id parallelism lanes.

inline constexpr std::size_t XWingPublicKeyBytes =
    1216U; ///< X-Wing (`X25519 + ML-KEM-768`) recipient public key size.
inline constexpr std::size_t XWingSecretKeyBytes =
    32U; ///< X-Wing compact seed-based recipient secret key size.
inline constexpr std::size_t XWingCiphertextBytes =
    1120U; ///< X-Wing KEM encapsulation ciphertext size.
inline constexpr std::size_t XWingSharedSecretBytes =
    32U; ///< X-Wing derived shared secret size (256-bit).

} // namespace limits

} // namespace fenc

#endif // FENC_LIMITS_HPP
