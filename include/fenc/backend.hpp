/**
 * @file backend.hpp
 * @brief Backend-agnostic factories for the built-in cryptographic backend, allocator, and
 *        @ref fenc::Engine::make_default.
 *
 * Concrete third-party backend details remain strictly private inside `src/`.
 */
#ifndef FENC_BACKEND_HPP
#define FENC_BACKEND_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/ports.hpp>

namespace fenc {

/**
 * @brief Selects which compiled-in cryptographic backend to initialize.
 */
enum class BackendKind : std::uint8_t {
    Auto = 0,    ///< Pick the default backend, routing across compiled-in streaming AEAD providers
                 ///< (`XChaCha20-Poly1305` and, when enabled, `AES-256-GCM`).
    Default = 1, ///< Primary streaming backend (`XChaCha20-Poly1305`, `Argon2id`, `X-Wing`).
};

/**
 * @brief Configuration for selecting the built-in cryptographic backend.
 */
struct BackendConfig {
    BackendKind backend = BackendKind::Auto; ///< Requested cryptographic backend.
};

/**
 * @brief Accessor for the built-in stateless cryptographic backend.
 */
class Backend {
  public:
    Backend() = delete;

    /**
     * @brief Initializes (idempotent, thread-safe) and returns the default @ref CryptoPort.
     * @param cfg Optional backend configuration.
     * @return Pointer to the static backend instance, or @ref Error::Internal on init failure.
     */
    [[nodiscard]] static Result<CryptoPort*> get_default(const BackendConfig& cfg = {}) noexcept;
};

/**
 * @brief Accessor for the built-in standard memory allocator port.
 */
class Allocator {
  public:
    Allocator() = delete;

    /**
     * @brief Returns an @ref AllocatorPort backed by standard `malloc`/`free`.
     */
    [[nodiscard]] static AllocatorPort system() noexcept;
};

} // namespace fenc

#endif // FENC_BACKEND_HPP
