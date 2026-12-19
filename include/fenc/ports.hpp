#ifndef FENC_PORTS_HPP
#define FENC_PORTS_HPP

#include <fenc/error.hpp>
#include <fenc/types.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc {

// Optional allocator port. Passing nullptr defaults to standard allocation
// in the concrete backend/facade; embedded/WASM callers may plug custom arenas.
struct AllocatorPort {
    void* (*alloc)(void* ctx, std::size_t size) noexcept = nullptr;
    void (*free)(void* ctx, void* ptr, std::size_t size) noexcept = nullptr;
    void* ctx = nullptr;

    [[nodiscard]] constexpr bool is_valid() const noexcept {
        return alloc != nullptr && free != nullptr;
    }
};

// Pull-based byte stream reader (constant memory across desktop/mobile/WASM).
class Reader {
public:
    virtual ~Reader() = default;
    [[nodiscard]] virtual Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept = 0;
};

// Push-based byte stream writer.
class Writer {
public:
    virtual ~Writer() = default;
    [[nodiscard]] virtual Status write(std::span<const std::uint8_t> src) noexcept = 0;
};

// Abstract cryptographic backend port (implemented by src/crypto_sodium in v1).
// Keeps third-party crypto headers strictly out of public headers and src/core/.
class CryptoPort {
public:
    virtual ~CryptoPort() = default;

    // Guaranteed non-elidable memory wipe.
    virtual void secure_zero(std::span<std::uint8_t> buf) noexcept = 0;

    // CSPRNG bytes.
    [[nodiscard]] virtual Status random_bytes(std::span<std::uint8_t> out) noexcept = 0;

    // Argon2id key derivation. Must reject mem_kib > max_mem_kib with Error::NoMem.
    [[nodiscard]] virtual Status derive_key_argon2id(
        std::span<const std::uint8_t> password,
        std::span<const std::uint8_t> salt,
        const KdfParams& params,
        std::uint32_t max_mem_kib,
        std::span<std::uint8_t> out_key
    ) noexcept = 0;

    // BLAKE2b-256 one-shot hash (used for trailer verification and tests).
    [[nodiscard]] virtual Status hash_blake2b_256(
        std::span<const std::uint8_t> input,
        std::span<std::uint8_t> out_digest
    ) noexcept = 0;

    // Constant-time byte comparison.
    [[nodiscard]] virtual bool constant_time_equal(
        std::span<const std::uint8_t> a,
        std::span<const std::uint8_t> b
    ) noexcept = 0;
};

} // namespace fenc

#endif // FENC_PORTS_HPP
