/**
 * @file mlkem.hpp
 * @brief Optional post-quantum FIPS 203 `ML-KEM-1024` key encapsulation mechanism
 *        (`FENC_WITH_OPENSSL=ON`, target `fenc::mlkem`).
 *
 * Backed strictly by native OpenSSL 3.5+ (never `liboqs` or `oqs-provider`).
 * Strictly outside `fenc_core`.
 */
#ifndef FENC_MLKEM_HPP
#define FENC_MLKEM_HPP

#include <fenc/error.hpp>
#include <fenc/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>

namespace fenc::mlkem {

/** @brief FIPS 203 `ML-KEM-1024` encapsulation (public) key length in bytes. */
inline constexpr std::size_t PublicKeyBytes = 1568U;

/** @brief FIPS 203 `ML-KEM-1024` decapsulation (secret) key length in bytes. */
inline constexpr std::size_t SecretKeyBytes = 3168U;

/** @brief FIPS 203 `ML-KEM-1024` ciphertext length in bytes. */
inline constexpr std::size_t CiphertextBytes = 1568U;

/** @brief FIPS 203 `ML-KEM-1024` shared secret length in bytes (256-bit). */
inline constexpr std::size_t SharedSecretBytes = 32U;

/** @brief `ML-KEM-1024` public key byte array. */
using PublicKey = std::array<std::uint8_t, PublicKeyBytes>;

/** @brief `ML-KEM-1024` RAII auto-wiping secret key. */
using SecretKey = SecretArray<SecretKeyBytes>;

/** @brief `ML-KEM-1024` ciphertext byte array. */
using Ciphertext = std::array<std::uint8_t, CiphertextBytes>;

/** @brief `ML-KEM-1024` RAII auto-wiping shared secret. */
using SharedSecret = SecretArray<SharedSecretBytes>;

/**
 * @brief Generates a fresh FIPS 203 `ML-KEM-1024` keypair via native OpenSSL 3.5+.
 */
[[nodiscard]] Status generate_keypair(PublicKey& out_pk, SecretKey& out_sk) noexcept;

/**
 * @brief Encapsulates a fresh 256-bit shared secret to @p pk.
 */
[[nodiscard]] Status encapsulate(const PublicKey& pk, Ciphertext& out_ct,
                                 SharedSecret& out_ss) noexcept;

/**
 * @brief Decapsulates @p ct using @p sk into @p out_ss (implicit rejection per FIPS 203).
 */
[[nodiscard]] Status decapsulate(const SecretKey& sk, const Ciphertext& ct,
                                 SharedSecret& out_ss) noexcept;

} // namespace fenc::mlkem

#endif // FENC_MLKEM_HPP
