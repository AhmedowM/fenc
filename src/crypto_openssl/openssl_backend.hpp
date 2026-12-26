/**
 * @file openssl_backend.hpp
 * @brief Accessor for the optional native OpenSSL 3.5+ @ref fenc::CryptoPort backend
 *        (`FENC_WITH_OPENSSL=ON`, target `fenc::crypto_openssl`).
 *
 * Implements `AES-256-GCM` streaming AEAD, `Argon2id` KDF, and `BLAKE2b-256` hashing
 * using native OpenSSL 3.5+ without leaking OpenSSL headers into public headers.
 */
#ifndef FENC_OPENSSL_BACKEND_HPP
#define FENC_OPENSSL_BACKEND_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

namespace fenc {

/**
 * @brief Accessor for the stateless native OpenSSL 3.5+ @ref CryptoPort backend.
 */
class OpenSslBackend {
  public:
    OpenSslBackend() = delete;

    /**
     * @brief Returns the static OpenSSL 3.5+ @ref CryptoPort instance.
     */
    [[nodiscard]] static Result<CryptoPort*> get() noexcept;
};

} // namespace fenc

#endif // FENC_OPENSSL_BACKEND_HPP
