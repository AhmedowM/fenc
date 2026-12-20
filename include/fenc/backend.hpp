#ifndef FENC_BACKEND_HPP
#define FENC_BACKEND_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/ports.hpp>

namespace fenc {

// Configuration for selecting the built-in cryptographic backend.
// Future backends (e.g. hardware AES-GCM) extend this struct cleanly.
struct BackendConfig {
    // Reserved for future backend preference selection.
};

// Built-in cryptographic backend access (implementation details stay private).
class Backend {
public:
    Backend() = delete;

    // Initializes the default backend (idempotent, thread-safe) and returns a
    // stateless, reentrant CryptoPort.
    [[nodiscard]] static Result<CryptoPort*> get_default(
        const BackendConfig& cfg = {}
    ) noexcept;
};

// Built-in allocator access.
class Allocator {
public:
    Allocator() = delete;

    // Standard allocator port (std::malloc / std::free) for desktop & mobile.
    [[nodiscard]] static AllocatorPort system() noexcept;
};

// Convenience factory creating an Engine bound to the default backend & allocator.
class EngineFactory {
public:
    EngineFactory() = delete;

    [[nodiscard]] static Result<Engine> make_default(
        const BackendConfig& cfg = {},
        AllocatorPort alloc = Allocator::system()
    ) noexcept {
        auto crypto = Backend::get_default(cfg);
        if (!crypto.has_value()) {
            return std::unexpected(crypto.error());
        }
        return Engine{**crypto, alloc};
    }
};

} // namespace fenc

#endif // FENC_BACKEND_HPP
