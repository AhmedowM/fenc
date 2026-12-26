/**
 * @file packet.hpp
 * @brief One-shot, low-overhead AEAD packet API (`16`-byte tag, explicit nonce and AAD).
 *
 * Designed for end-to-end encrypted P2P messaging, RPC frames, WebRTC/QUIC data channels,
 * and encrypted database rows where the 88-byte streaming container header would be
 * unnecessarily large.
 */
#ifndef FENC_PACKET_HPP
#define FENC_PACKET_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/types.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::packet {

/**
 * @brief Returns the required nonce length in bytes for @p aead, or `0` if unsupported.
 */
[[nodiscard]] constexpr std::size_t nonce_bytes(AeadId aead) noexcept {
    switch (aead) {
    case AeadId::XChaCha20Poly1305:
        return limits::XChaCha20NonceBytes;
    case AeadId::Aes256Gcm:
        return limits::Aes256GcmNonceBytes;
    }
    return 0U;
}

/** @brief Returns the authentication tag overhead in bytes (`16`). */
[[nodiscard]] constexpr std::size_t tag_bytes() noexcept { return limits::PacketTagBytes; }

/**
 * @brief Encrypts and authenticates a single message with explicit @p nonce and @p aad.
 *
 * @warning Never reuse a `(key, nonce)` pair for two distinct messages under the same key.
 *          For `XChaCha20-Poly1305`, random 24-byte nonces are safe; for `AES-256-GCM`,
 *          use a strict monotonic counter or HKDF/ratchet per-message unique key.
 *
 * @param crypto Active cryptographic backend.
 * @param aead Cipher algorithm (`XChaCha20Poly1305` or `Aes256Gcm`).
 * @param key 256-bit symmetric key.
 * @param nonce Unique nonce of exact length @ref nonce_bytes(@p aead).
 * @param aad Optional associated data authenticated without encryption.
 * @param plaintext Input plaintext bytes (may be empty).
 * @param[out] out_ciphertext Output buffer (must hold `plaintext.size() + tag_bytes()`).
 * @return Exact number of ciphertext + tag bytes written on success.
 */
[[nodiscard]] Result<std::size_t> seal(CryptoPort& crypto, AeadId aead,
                                       std::span<const std::uint8_t, limits::KeyBytes> key,
                                       std::span<const std::uint8_t> nonce,
                                       std::span<const std::uint8_t> aad,
                                       std::span<const std::uint8_t> plaintext,
                                       std::span<std::uint8_t> out_ciphertext) noexcept;

/**
 * @brief Convenience overload of @ref seal using the backend bound to @p engine.
 */
[[nodiscard]] inline Result<std::size_t> seal(const Engine& engine, AeadId aead,
                                              std::span<const std::uint8_t, limits::KeyBytes> key,
                                              std::span<const std::uint8_t> nonce,
                                              std::span<const std::uint8_t> aad,
                                              std::span<const std::uint8_t> plaintext,
                                              std::span<std::uint8_t> out_ciphertext) noexcept {
    return seal(engine.crypto(), aead, key, nonce, aad, plaintext, out_ciphertext);
}

/**
 * @brief Authenticates and decrypts a single message sealed by @ref seal.
 *
 * @param crypto Active cryptographic backend.
 * @param aead Cipher algorithm (`XChaCha20Poly1305` or `Aes256Gcm`).
 * @param key 256-bit symmetric key.
 * @param nonce Nonce used when sealing (exact length @ref nonce_bytes(@p aead)).
 * @param aad Associated data passed when sealing.
 * @param ciphertext Input ciphertext + 16-byte authentication tag.
 * @param[out] out_plaintext Output buffer (must hold `ciphertext.size() - tag_bytes()`).
 * @return Exact number of plaintext bytes written on success, or @ref Error::Auth if
 *         authentication fails or @p ciphertext is shorter than @ref tag_bytes.
 */
[[nodiscard]] Result<std::size_t> open(CryptoPort& crypto, AeadId aead,
                                       std::span<const std::uint8_t, limits::KeyBytes> key,
                                       std::span<const std::uint8_t> nonce,
                                       std::span<const std::uint8_t> aad,
                                       std::span<const std::uint8_t> ciphertext,
                                       std::span<std::uint8_t> out_plaintext) noexcept;

/**
 * @brief Convenience overload of @ref open using the backend bound to @p engine.
 */
[[nodiscard]] inline Result<std::size_t> open(const Engine& engine, AeadId aead,
                                              std::span<const std::uint8_t, limits::KeyBytes> key,
                                              std::span<const std::uint8_t> nonce,
                                              std::span<const std::uint8_t> aad,
                                              std::span<const std::uint8_t> ciphertext,
                                              std::span<std::uint8_t> out_plaintext) noexcept {
    return open(engine.crypto(), aead, key, nonce, aad, ciphertext, out_plaintext);
}

} // namespace fenc::packet

#endif // FENC_PACKET_HPP
