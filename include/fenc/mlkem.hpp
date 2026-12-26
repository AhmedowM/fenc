/**
 * @file mlkem.hpp
 * @brief Optional post-quantum FIPS 203 `ML-KEM` key encapsulation mechanism
 *        (`FENC_WITH_OPENSSL=ON`, target `fenc::mlkem`).
 *
 * Supports `ML-KEM-512`, `ML-KEM-768`, and `ML-KEM-1024` backed strictly by native
 * OpenSSL 3.5+ (never `liboqs` or `oqs-provider`). Strictly outside `fenc_core`.
 */
#ifndef FENC_MLKEM_HPP
#define FENC_MLKEM_HPP

#include <fenc/error.hpp>
#include <fenc/secret.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::mlkem {

/** @brief FIPS 203 `ML-KEM` parameter set identifier. */
enum class KemId : std::uint8_t {
    MlKem512 = 1,  ///< NIST Level 1 (`pk=800, sk=1632, ct=768, ss=32`).
    MlKem768 = 2,  ///< NIST Level 3 (`pk=1184, sk=2400, ct=1088, ss=32`).
    MlKem1024 = 3, ///< NIST Level 5 (`pk=1568, sk=3168, ct=1568, ss=32`).
};

/** @brief FIPS 203 `ML-KEM-1024` byte lengths. */
inline constexpr std::size_t PublicKeyBytes = 1568U;
inline constexpr std::size_t SecretKeyBytes = 3168U;
inline constexpr std::size_t CiphertextBytes = 1568U;
inline constexpr std::size_t SharedSecretBytes = 32U;

/** @brief `ML-KEM-1024` convenience aliases. */
using PublicKey = std::array<std::uint8_t, PublicKeyBytes>;
using SecretKey = SecretArray<SecretKeyBytes>;
using Ciphertext = std::array<std::uint8_t, CiphertextBytes>;
using SharedSecret = SecretArray<SharedSecretBytes>;

/** @brief Returns the public key byte length for @p id, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t public_key_bytes(KemId id) noexcept {
    switch (id) {
    case KemId::MlKem512:
        return 800U;
    case KemId::MlKem768:
        return 1184U;
    case KemId::MlKem1024:
        return 1568U;
    default:
        return 0U;
    }
}

/** @brief Returns the secret key byte length for @p id, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t secret_key_bytes(KemId id) noexcept {
    switch (id) {
    case KemId::MlKem512:
        return 1632U;
    case KemId::MlKem768:
        return 2400U;
    case KemId::MlKem1024:
        return 3168U;
    default:
        return 0U;
    }
}

/** @brief Returns the ciphertext byte length for @p id, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t ciphertext_bytes(KemId id) noexcept {
    switch (id) {
    case KemId::MlKem512:
        return 768U;
    case KemId::MlKem768:
        return 1088U;
    case KemId::MlKem1024:
        return 1568U;
    default:
        return 0U;
    }
}

/** @brief Returns the shared secret byte length for @p id (32 bytes), or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t shared_secret_bytes(KemId id) noexcept {
    return public_key_bytes(id) == 0U ? 0U : SharedSecretBytes;
}

/** @brief Generates a fresh FIPS 203 keypair for @p id via native OpenSSL 3.5+. */
[[nodiscard]] Status generate_keypair(KemId id, std::span<std::uint8_t> out_pk,
                                      std::span<std::uint8_t> out_sk) noexcept;

/** @brief Encapsulates a fresh 256-bit shared secret to @p pk using @p id. */
[[nodiscard]] Status encapsulate(KemId id, std::span<const std::uint8_t> pk,
                                 std::span<std::uint8_t> out_ct,
                                 std::span<std::uint8_t> out_ss) noexcept;

/** @brief Decapsulates @p ct using @p sk via @p id (implicit rejection per FIPS 203). */
[[nodiscard]] Status decapsulate(KemId id, std::span<const std::uint8_t> sk,
                                 std::span<const std::uint8_t> ct,
                                 std::span<std::uint8_t> out_ss) noexcept;

/** @brief Generates a fresh FIPS 203 `ML-KEM-1024` keypair via native OpenSSL 3.5+. */
[[nodiscard]] Status generate_keypair(PublicKey& out_pk, SecretKey& out_sk) noexcept;

/** @brief Encapsulates a fresh 256-bit shared secret to @p pk (`ML-KEM-1024`). */
[[nodiscard]] Status encapsulate(const PublicKey& pk, Ciphertext& out_ct,
                                 SharedSecret& out_ss) noexcept;

/** @brief Decapsulates @p ct using @p sk (`ML-KEM-1024`, implicit rejection per FIPS 203). */
[[nodiscard]] Status decapsulate(const SecretKey& sk, const Ciphertext& ct,
                                 SharedSecret& out_ss) noexcept;

} // namespace fenc::mlkem

#endif // FENC_MLKEM_HPP
