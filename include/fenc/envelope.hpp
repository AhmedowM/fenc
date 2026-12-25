/**
 * @file envelope.hpp
 * @brief Optional multi-recipient hybrid PQ `X-Wing` envelope layer (`FENC_BUILD_ENVELOPE=ON`).
 *
 * Strictly outside `fenc_core`: generates a random 256-bit data encryption key (DEK),
 * wraps it once per recipient using `X-Wing` (`X25519 + ML-KEM-768`) + AEAD, and encrypts
 * the payload stream a single time using @ref fenc::Engine.
 */
#ifndef FENC_ENVELOPE_HPP
#define FENC_ENVELOPE_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::envelope {

/** @brief Fixed magic bytes identifying a multi-recipient envelope (`"FENV"`). */
inline constexpr std::array<std::uint8_t, 4> Magic = {0x46, 0x45, 0x4E, 0x56};

/** @brief Multi-recipient envelope wire-format version. */
inline constexpr std::uint8_t FormatVersion = 1U;

/** @brief Hard upper bound on the number of recipients per envelope. */
inline constexpr std::size_t MaxRecipients = 64U;

/** @brief Recipient `X-Wing` public key byte array (1216 bytes). */
using PublicKey = std::array<std::uint8_t, limits::XWingPublicKeyBytes>;

/** @brief Recipient compact `X-Wing` RAII auto-wiping secret key (32 bytes). */
using SecretKey = SecretArray<limits::XWingSecretKeyBytes>;

/** @brief Single recipient slot header entry serialized in the envelope preamble. */
struct RecipientSlot {
    std::array<std::uint8_t, limits::XWingCiphertextBytes> kem_ct{}; ///< X-Wing KEM ciphertext.
    std::array<std::uint8_t, limits::StreamHeaderBytes>
        wrap_header{}; ///< Per-slot AEAD stream header.
    std::array<std::uint8_t, limits::KeyBytes + limits::AeadTagBytes>
        wrapped_dek{}; ///< Encrypted 256-bit DEK + AEAD tag.
};

/** @brief Options for @ref encrypt_multi_recipient. */
struct EncryptOptions {
    std::uint32_t chunk_size = limits::DefaultChunkSize; ///< Payload chunk size in bytes.
    CompressionId compression_id = CompressionId::None;  ///< Pre-encryption compression tag.
    std::span<std::uint8_t> scratch{}; ///< Optional caller-owned scratch buffer.
};

/** @brief Options for @ref decrypt_multi_recipient. */
struct DecryptOptions {
    std::span<std::uint8_t> scratch{}; ///< Optional caller-owned scratch buffer.
};

/**
 * @brief Encrypts @p reader once for 1..@ref MaxRecipients `X-Wing` recipients into @p writer.
 *
 * Each recipient slot derives an independent wrapping key via `X-Wing` encapsulation and
 * authenticates `Magic || FormatVersion || recipient_count || recipient_index` as AAD.
 */
[[nodiscard]] Status encrypt_multi_recipient(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    std::span<const PublicKey> recipients,
    Reader& reader,
    Writer& writer
) noexcept;

/**
 * @brief Decrypts a multi-recipient envelope using a matching recipient secret key.
 *
 * Attempts each slot in order until one decapsulates and authenticates the DEK, then
 * decrypts and verifies the embedded `fenc` payload stream. Returns @ref Error::Auth
 * if no recipient slot matches @p recipient_sk.
 */
[[nodiscard]] Status decrypt_multi_recipient(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    const SecretKey& recipient_sk,
    Reader& reader,
    Writer& writer
) noexcept;

} // namespace fenc::envelope

#endif // FENC_ENVELOPE_HPP
