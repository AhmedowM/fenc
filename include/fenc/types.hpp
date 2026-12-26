/**
 * @file types.hpp
 * @brief Strongly typed container header identifiers and KDF configuration structs.
 */
#ifndef FENC_TYPES_HPP
#define FENC_TYPES_HPP

#include <fenc/limits.hpp>

#include <cstdint>

namespace fenc {

/**
 * @brief Identifies the container payload framing mode recorded in the authenticated header.
 */
enum class PayloadMode : std::uint8_t {
    RawBlob = 1, ///< Unstructured byte stream (v1 default; directory archives use `fenc::archive`).
};

/**
 * @brief Identifies how the 256-bit data encryption key is derived or supplied.
 */
enum class KeyMode : std::uint8_t {
    Password = 1,    ///< Derived from passphrase bytes via Argon2id.
    RawKey256 = 2,   ///< Caller-supplied 32-byte symmetric key.
    HybridXWing = 3, ///< Hybrid post-quantum KEM (`X25519 + ML-KEM-768`).
};

/**
 * @brief Identifies the authenticated streaming cipher recorded in the header.
 */
enum class AeadId : std::uint8_t {
    XChaCha20Poly1305 = 1, ///< `secretstream_xchacha20poly1305` (256-bit key, 192-bit nonce).
    Aes256Gcm = 2,         ///< `AES-256-GCM` streaming AEAD (256-bit key, 96-bit nonce).
};

/**
 * @brief Identifies the external compression layer applied before encryption.
 * @note Compression is performed outside `fenc_core`; this tag prevents silent mismatch.
 */
enum class CompressionId : std::uint8_t {
    None = 0, ///< No compression applied (external streaming `zstd` uses `fenc::compress`).
};

/**
 * @brief Identifies the digital signature algorithm associated with an archive.
 */
enum class SignatureId : std::uint8_t {
    None = 0,            ///< Unsigned container.
    MlDsa65 = 1,         ///< FIPS 204 `ML-DSA-65` post-quantum signature (OpenSSL 3.5+).
    SlhDsaSha2_128f = 2, ///< FIPS 205 `SLH-DSA-SHA2-128f` stateless hash-based PQ signature (OpenSSL 3.5+).
    MlDsa44 = 3,         ///< FIPS 204 `ML-DSA-44` post-quantum signature (OpenSSL 3.5+).
    MlDsa87 = 4,         ///< FIPS 204 `ML-DSA-87` post-quantum signature (OpenSSL 3.5+).
    SlhDsaSha2_128s = 5, ///< FIPS 205 `SLH-DSA-SHA2-128s` compact hash-based PQ signature (OpenSSL 3.5+).
};

/**
 * @brief Argon2id key-derivation parameters stored in the authenticated metadata header.
 */
struct KdfParams {
    std::uint32_t mem_kib = limits::DefaultKdfMemKiB; ///< Memory cost in KiB (must be >=
                                                       ///< `MinKdfMemKiB` in Password mode).
    std::uint32_t iterations = limits::DefaultKdfIterations;   ///< Time cost (number of passes).
    std::uint32_t parallelism = limits::DefaultKdfParallelism; ///< Degree of parallelism (must be
                                                                ///< `1` with libsodium backend).

    /** @brief Returns the desktop default Argon2id parameters. */
    [[nodiscard]] static constexpr KdfParams defaults() noexcept { return {}; }

    /** @brief Returns all-zero parameters required for @ref KeyMode::RawKey256. */
    [[nodiscard]] static constexpr KdfParams none() noexcept {
        return {.mem_kib = 0U, .iterations = 0U, .parallelism = 0U};
    }

    /** @brief Returns true if all parameter fields are zero. */
    [[nodiscard]] constexpr bool is_zero() const noexcept {
        return mem_kib == 0U && iterations == 0U && parallelism == 0U;
    }

    constexpr bool operator==(const KdfParams&) const noexcept = default;
};

/**
 * @brief Decoded public metadata from a container's 64-byte authenticated header.
 *
 * Inspecting this struct requires neither a secret nor large memory allocations.
 */
struct HeaderInfo {
    std::uint8_t version = limits::FormatVersion;      ///< Container format version.
    PayloadMode payload_mode = PayloadMode::RawBlob;    ///< Payload framing mode.
    KeyMode key_mode = KeyMode::Password;               ///< Key derivation or supply mode.
    AeadId aead_id = AeadId::XChaCha20Poly1305;         ///< Streaming AEAD identifier.
    CompressionId compression_id = CompressionId::None; ///< Pre-encryption compression identifier.
    SignatureId signature_id = SignatureId::None;       ///< Signature algorithm identifier.
    std::uint32_t chunk_size = limits::DefaultChunkSize; ///< Plaintext record size in bytes.
    KdfParams kdf{}; ///< Argon2id parameters (zero in RawKey256 mode).

    constexpr bool operator==(const HeaderInfo&) const noexcept = default;
};

} // namespace fenc

#endif // FENC_TYPES_HPP
