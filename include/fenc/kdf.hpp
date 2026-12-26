/**
 * @file kdf.hpp
 * @brief Domain-separated subkey derivation and HKDF-style expansion over HMAC-BLAKE2b-256.
 *
 * Pure core module with zero OS, filesystem, or third-party dependencies. Suitable for
 * splitting a single KEM shared secret (`X-Wing` / `ML-KEM`) into independent directional,
 * authentication, chain, and storage keys.
 */
#ifndef FENC_KDF_HPP
#define FENC_KDF_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::kdf {

/** @brief Output size of @ref derive_subkey in bytes (256-bit). */
inline constexpr std::size_t SubkeyBytes = limits::KeyBytes;

/** @brief Maximum output byte count allowed by @ref expand (`255 * 32 = 8160` bytes). */
inline constexpr std::size_t MaxExpandBytes = 255U * limits::DigestBytes;

/**
 * @brief Derives a domain-separated 256-bit subkey using HMAC-BLAKE2b-256.
 *
 * Encodes `context` with an explicit 64-bit little-endian length prefix followed by
 * `id` (64-bit little-endian) under a versioned domain tag, guaranteeing collision-free
 * separation across distinct contexts and IDs.
 *
 * @param crypto Active cryptographic backend implementing BLAKE2b-256.
 * @param alloc Allocator callbacks used for temporary hash state.
 * @param ikm Input keying material (arbitrary non-empty byte span).
 * @param context Domain separation label (e.g. `"chat-send"`, `"storage"`).
 * @param id Numeric subkey identifier within @p context.
 * @param[out] out_key Destination 32-byte subkey buffer.
 * @return Empty @ref Status on success, or an error if @p ikm is empty or hashing fails.
 */
[[nodiscard]] Status derive_subkey(CryptoPort& crypto, AllocatorPort alloc,
                                   std::span<const std::uint8_t> ikm,
                                   std::span<const std::uint8_t> context, std::uint64_t id,
                                   std::span<std::uint8_t, SubkeyBytes> out_key) noexcept;

/**
 * @brief Convenience overload of @ref derive_subkey using the backend and allocator of @p engine.
 */
[[nodiscard]] inline Status derive_subkey(const Engine& engine,
                                          std::span<const std::uint8_t> ikm,
                                          std::span<const std::uint8_t> context, std::uint64_t id,
                                          std::span<std::uint8_t, SubkeyBytes> out_key) noexcept {
    return derive_subkey(engine.crypto(), engine.allocator(), ikm, context, id, out_key);
}

/**
 * @brief Expands a pseudorandom key into up to @ref MaxExpandBytes bytes (HKDF-Expand).
 *
 * Uses RFC 5869 §2.3 counter-mode expansion instantiated with HMAC-BLAKE2b-256:
 * `T(i) = HMAC-BLAKE2b-256(prk, T(i-1) || info || byte(i))`.
 *
 * @param crypto Active cryptographic backend implementing BLAKE2b-256.
 * @param alloc Allocator callbacks used for temporary hash state.
 * @param prk Pseudorandom key material (must not be empty).
 * @param info Optional context/application info string.
 * @param[out] out_bytes Destination buffer (`out_bytes.size() <= MaxExpandBytes`).
 * @return Empty @ref Status on success, or @ref Error::Usage on invalid lengths.
 */
[[nodiscard]] Status expand(CryptoPort& crypto, AllocatorPort alloc,
                            std::span<const std::uint8_t> prk,
                            std::span<const std::uint8_t> info,
                            std::span<std::uint8_t> out_bytes) noexcept;

/**
 * @brief Convenience overload of @ref expand using the backend and allocator of @p engine.
 */
[[nodiscard]] inline Status expand(const Engine& engine, std::span<const std::uint8_t> prk,
                                   std::span<const std::uint8_t> info,
                                   std::span<std::uint8_t> out_bytes) noexcept {
    return expand(engine.crypto(), engine.allocator(), prk, info, out_bytes);
}

} // namespace fenc::kdf

#endif // FENC_KDF_HPP
