#ifndef FENC_PORTS_HPP
#define FENC_PORTS_HPP

#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/types.hpp>

#include <cstddef>
#include <cstdint>
#include <span>
#include <utility>

namespace fenc {

// Optional allocator port. Embedded/WASM callers may plug custom arenas.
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

// Incremental BLAKE2b-256 hash state.
class HashState {
public:
    virtual ~HashState() = default;
    [[nodiscard]] virtual Status update(std::span<const std::uint8_t> data) noexcept = 0;
    [[nodiscard]] virtual Status finalize(
        std::span<std::uint8_t, limits::kDigestBytes> out_digest
    ) noexcept = 0;
};

// Sequential AEAD streaming encryptor (e.g. secretstream_xchacha20poly1305).
class StreamEncryptor {
public:
    virtual ~StreamEncryptor() = default;
    [[nodiscard]] virtual Result<std::size_t> push(
        std::span<const std::uint8_t> plaintext,
        std::span<const std::uint8_t> aad,
        bool is_final,
        std::span<std::uint8_t> out_ciphertext
    ) noexcept = 0;
};

// Sequential AEAD streaming decryptor.
class StreamDecryptor {
public:
    virtual ~StreamDecryptor() = default;
    [[nodiscard]] virtual Result<std::size_t> pull(
        std::span<const std::uint8_t> ciphertext,
        std::span<const std::uint8_t> aad,
        std::span<std::uint8_t> out_plaintext,
        bool& out_is_final
    ) noexcept = 0;
};

// Non-copyable RAII handle for objects created via CryptoPort factories.
template <typename T>
class OwnedHandle {
public:
    using DestroyFn = void (*)(void* ctx, T* obj) noexcept;

    OwnedHandle() noexcept = default;
    OwnedHandle(T* ptr, DestroyFn destroy, void* ctx) noexcept
        : ptr_(ptr), destroy_(destroy), ctx_(ctx) {}

    OwnedHandle(const OwnedHandle&) = delete;
    OwnedHandle& operator=(const OwnedHandle&) = delete;

    OwnedHandle(OwnedHandle&& other) noexcept
        : ptr_(std::exchange(other.ptr_, nullptr)),
          destroy_(std::exchange(other.destroy_, nullptr)),
          ctx_(std::exchange(other.ctx_, nullptr)) {}

    OwnedHandle& operator=(OwnedHandle&& other) noexcept {
        if (this != &other) {
            reset();
            ptr_ = std::exchange(other.ptr_, nullptr);
            destroy_ = std::exchange(other.destroy_, nullptr);
            ctx_ = std::exchange(other.ctx_, nullptr);
        }
        return *this;
    }

    ~OwnedHandle() noexcept { reset(); }

    void reset() noexcept {
        if (ptr_ != nullptr && destroy_ != nullptr) {
            destroy_(ctx_, ptr_);
        }
        ptr_ = nullptr;
        destroy_ = nullptr;
        ctx_ = nullptr;
    }

    [[nodiscard]] T* get() noexcept { return ptr_; }
    [[nodiscard]] const T* get() const noexcept { return ptr_; }
    [[nodiscard]] T* operator->() noexcept { return ptr_; }
    [[nodiscard]] const T* operator->() const noexcept { return ptr_; }
    [[nodiscard]] explicit operator bool() const noexcept { return ptr_ != nullptr; }

private:
    T* ptr_ = nullptr;
    DestroyFn destroy_ = nullptr;
    void* ctx_ = nullptr;
};

// Abstract cryptographic backend port (implemented by src/crypto_sodium in v1).
// Stateless & reentrant; keeps third-party crypto headers out of public API and src/core/.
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

    // Constant-time byte comparison.
    [[nodiscard]] virtual bool constant_time_equal(
        std::span<const std::uint8_t> a,
        std::span<const std::uint8_t> b
    ) noexcept = 0;

    // Incremental BLAKE2b-256 factory.
    [[nodiscard]] virtual Result<OwnedHandle<HashState>> create_blake2b_256(
        AllocatorPort alloc
    ) noexcept = 0;

    // Streaming AEAD encryptor factory (writes 24-byte stream header).
    [[nodiscard]] virtual Result<OwnedHandle<StreamEncryptor>> create_stream_encryptor(
        AeadId aead,
        std::span<const std::uint8_t, limits::kKeyBytes> key,
        std::span<std::uint8_t, limits::kStreamHeaderBytes> out_stream_header,
        AllocatorPort alloc
    ) noexcept = 0;

    // Streaming AEAD decryptor factory (reads 24-byte stream header).
    [[nodiscard]] virtual Result<OwnedHandle<StreamDecryptor>> create_stream_decryptor(
        AeadId aead,
        std::span<const std::uint8_t, limits::kKeyBytes> key,
        std::span<const std::uint8_t, limits::kStreamHeaderBytes> stream_header,
        AllocatorPort alloc
    ) noexcept = 0;
};

} // namespace fenc

#endif // FENC_PORTS_HPP
