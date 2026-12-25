/**
 * @file backend.hpp
 * @brief Backend-agnostic factories for the built-in cryptographic backend, allocator, and @ref
 * fenc::Engine.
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
    Auto = 0,   ///< Pick the default compiled-in backend.
    Sodium = 1, ///< `libsodium` backend (`XChaCha20-Poly1305`, `Argon2id`, `X-Wing`).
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

/**
 * @brief Convenience factory constructing an @ref Engine with default dependencies.
 */
class EngineFactory {
  public:
    EngineFactory() = delete;

    /**
     * @brief Creates an @ref Engine bound to @ref Backend::get_default and @p alloc.
     * @param cfg Optional backend configuration.
     * @param alloc Allocator port (defaults to @ref Allocator::system).
     * @return Ready-to-use @ref Engine instance, or backend initialization error.
     */
    [[nodiscard]] static Result<Engine>
    make_default(const BackendConfig& cfg = {},
                 AllocatorPort alloc = Allocator::system()) noexcept {
        auto crypto = Backend::get_default(cfg);
        if (!crypto.has_value()) {
            return std::unexpected(crypto.error());
        }
        return Engine{**crypto, alloc};
    }
};

} // namespace fenc

#endif // FENC_BACKEND_HPP
