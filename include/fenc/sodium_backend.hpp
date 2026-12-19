#ifndef FENC_SODIUM_BACKEND_HPP
#define FENC_SODIUM_BACKEND_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

namespace fenc::sodium {

// Initializes libsodium (idempotent, thread-safe) and returns a stateless,
// reentrant CryptoPort backed by libsodium:
//   - AEAD:   crypto_secretstream_xchacha20poly1305
//   - KDF:    crypto_pwhash (Argon2id13)
//   - Hash:   crypto_generichash_blake2b (256-bit)
//   - Wipe:   sodium_memzero
//   - CSPRNG: randombytes_buf
//
// Zero third-party headers are leaked into this header or src/core/.
[[nodiscard]] Result<CryptoPort*> backend() noexcept;

// Default standard allocator port (std::malloc / std::free) convenient for
// desktop/mobile callers using the libsodium backend.
[[nodiscard]] AllocatorPort default_allocator() noexcept;

} // namespace fenc::sodium

#endif // FENC_SODIUM_BACKEND_HPP
