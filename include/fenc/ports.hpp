/**
 * @file ports.hpp
 * @brief Abstract Dependency-Inversion ports for memory allocation, streaming I/O, and crypto
 * backends.
 */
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

/**
 * @brief Caller-provided allocator callbacks used by `fenc_core` and @ref SecretBuffer.
 *
 * Allows desktop, mobile, WASM, and embedded callers to plug custom arenas or
 * bounded heaps without global state.
 */
struct AllocatorPort {
    void* (*alloc)(void* ctx, std::size_t size) noexcept =
        nullptr; ///< Allocates @p size bytes, or returns `nullptr` on failure.
    void (*free)(void* ctx, void* ptr, std::size_t size) noexcept =
        nullptr;         ///< Releases @p ptr previously allocated with @p size.
    void* ctx = nullptr; ///< Opaque caller-owned context passed to @ref alloc and @ref free.

    /** @brief Returns true if both @ref alloc and @ref free callbacks are non-null. */
    [[nodiscard]] constexpr bool is_valid() const noexcept {
        return alloc != nullptr && free != nullptr;
    }
};

/**
 * @brief Caller-provided parallel work-dispatch port (zero OS/thread dependencies in `fenc_core`).
 *
 * Allows callers to inject an existing thread pool (Win32 threadpool, Grand Central Dispatch,
 * Boost.Asio, Tokio, TBB, or `fenc::async::ThreadPoolExecutor`) into parallel-capable layers
 * (`SeekableContainer`, `ReedSolomon`, `Envelope`) without spawning transient OS threads per call.
 */
struct ExecutorPort {
    /**
     * @brief Invokes `task(task_ctx, i)` for every `i` in `[0, count)` and blocks until all
     *        invocations complete.
     */
    void (*parallel_for)(void* ctx, std::size_t count,
                         void (*task)(void* task_ctx, std::size_t index) noexcept,
                         void* task_ctx) noexcept = nullptr;
    void* ctx = nullptr; ///< Opaque caller-owned context passed to @ref parallel_for.

    /** @brief Returns true if @ref parallel_for is non-null. */
    [[nodiscard]] constexpr bool is_valid() const noexcept { return parallel_for != nullptr; }
};

/**
 * @brief Pull-based sequential byte stream reader.
 */
class Reader {
  public:
    virtual ~Reader() = default;

    /**
     * @brief Reads up to `dst.size()` bytes into @p dst.
     * @param dst Destination buffer.
     * @return Number of bytes read (`0` signals EOF), or an error on I/O failure.
     */
    [[nodiscard]] virtual Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept = 0;
};

/**
 * @brief Push-based sequential byte stream writer.
 */
class Writer {
  public:
    virtual ~Writer() = default;

    /**
     * @brief Writes all bytes in @p src to the destination stream.
     * @param src Bytes to emit.
     * @return Empty @ref Status on success, or an error on failure.
     */
    [[nodiscard]] virtual Status write(std::span<const std::uint8_t> src) noexcept = 0;
};

/**
 * @brief Incremental BLAKE2b-256 hash state created by @ref CryptoPort::create_blake2b_256.
 */
class HashState {
  public:
    virtual ~HashState() = default;

    /**
     * @brief Feeds additional plaintext bytes into the running digest.
     * @param data Input bytes to hash.
     */
    [[nodiscard]] virtual Status update(std::span<const std::uint8_t> data) noexcept = 0;

    /**
     * @brief Finalizes the hash and writes the 32-byte digest to @p out_digest.
     * @param out_digest Output span receiving the BLAKE2b-256 digest.
     */
    [[nodiscard]] virtual Status
    finalize(std::span<std::uint8_t, limits::DigestBytes> out_digest) noexcept = 0;
};

/**
 * @brief Sequential AEAD streaming encryptor created by @ref CryptoPort::create_stream_encryptor.
 */
class StreamEncryptor {
  public:
    virtual ~StreamEncryptor() = default;

    /**
     * @brief Encrypts one plaintext record and authenticates @p aad.
     * @param plaintext Input plaintext chunk.
     * @param aad Associated data bound to this record (full 88-byte container header).
     * @param is_final When true, tags this record with `TAG_FINAL`.
     * @param out_ciphertext Destination buffer (must hold `plaintext.size() + AeadTagBytes`).
     * @return Number of ciphertext bytes written.
     */
    [[nodiscard]] virtual Result<std::size_t>
    push(std::span<const std::uint8_t> plaintext, std::span<const std::uint8_t> aad, bool is_final,
         std::span<std::uint8_t> out_ciphertext) noexcept = 0;
};

/**
 * @brief Sequential AEAD streaming decryptor created by @ref CryptoPort::create_stream_decryptor.
 */
class StreamDecryptor {
  public:
    virtual ~StreamDecryptor() = default;

    /**
     * @brief Decrypts and authenticates one ciphertext record against @p aad.
     * @param ciphertext Input ciphertext record (including AEAD tag).
     * @param aad Associated data bound to this record (full 88-byte container header).
     * @param out_plaintext Destination buffer (must hold `ciphertext.size() - AeadTagBytes`).
     * @param[out] out_is_final Set to true if this record carried `TAG_FINAL`.
     * @return Number of plaintext bytes written, or @ref Error::Auth on authentication failure.
     */
    [[nodiscard]] virtual Result<std::size_t> pull(std::span<const std::uint8_t> ciphertext,
                                                   std::span<const std::uint8_t> aad,
                                                   std::span<std::uint8_t> out_plaintext,
                                                   bool& out_is_final) noexcept = 0;
};

/**
 * @brief Non-copyable, movable RAII handle for objects created via @ref CryptoPort factories.
 * @tparam T Managed interface type.
 */
template <typename T> class OwnedHandle {
  public:
    /** @brief Custom destruction callback invoked when the handle is reset or destroyed. */
    using DestroyFn = void (*)(void* ctx, T* obj) noexcept;

    OwnedHandle() noexcept = default;

    /**
     * @brief Takes ownership of @p ptr using @p destroy and @p ctx.
     */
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

    /** @brief Destroys the managed object (if any) and leaves the handle empty. */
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

/**
 * @brief Stateless, reentrant cryptographic backend port.
 *
 * Implementations isolate third-party crypto libraries strictly outside
 * `include/fenc/` and `src/core/`.
 */
class CryptoPort {
  public:
    virtual ~CryptoPort() = default;

    /**
     * @brief Securely zeroes @p buf in a way the compiler cannot optimize away.
     */
    virtual void secure_zero(std::span<std::uint8_t> buf) noexcept = 0;

    /**
     * @brief Fills @p out with cryptographically secure random bytes.
     */
    [[nodiscard]] virtual Status random_bytes(std::span<std::uint8_t> out) noexcept = 0;

    /**
     * @brief Derives a key from @p password and @p salt using Argon2id.
     * @warning Must reject `params.mem_kib > max_mem_kib` (when `max_mem_kib > 0`)
     *          with @ref Error::NoMem before allocating; never downgrade parameters.
     */
    [[nodiscard]] virtual Status derive_key_argon2id(std::span<const std::uint8_t> password,
                                                     std::span<const std::uint8_t> salt,
                                                     const KdfParams& params,
                                                     std::uint32_t max_mem_kib,
                                                     std::span<std::uint8_t> out_key) noexcept = 0;

    /**
     * @brief Compares @p a and @p b in constant time.
     * @return True if both spans have equal length and identical contents.
     */
    [[nodiscard]] virtual bool constant_time_equal(std::span<const std::uint8_t> a,
                                                   std::span<const std::uint8_t> b) noexcept = 0;

    /**
     * @brief Creates an incremental BLAKE2b-256 hash state using @p alloc.
     */
    [[nodiscard]] virtual Result<OwnedHandle<HashState>>
    create_blake2b_256(AllocatorPort alloc) noexcept = 0;

    /**
     * @brief Creates a streaming AEAD encryptor and writes the 24-byte stream header.
     */
    [[nodiscard]] virtual Result<OwnedHandle<StreamEncryptor>>
    create_stream_encryptor(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
                            std::span<std::uint8_t, limits::StreamHeaderBytes> out_stream_header,
                            AllocatorPort alloc) noexcept = 0;

    /**
     * @brief Creates a streaming AEAD decryptor initialized from @p stream_header.
     */
    [[nodiscard]] virtual Result<OwnedHandle<StreamDecryptor>>
    create_stream_decryptor(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
                            std::span<const std::uint8_t, limits::StreamHeaderBytes> stream_header,
                            AllocatorPort alloc) noexcept = 0;

    /**
     * @brief Generates a hybrid post-quantum X-Wing (`X25519 + ML-KEM-768`) keypair.
     * @return @ref Error::Unsupported if the backend does not implement X-Wing.
     */
    [[nodiscard]] virtual Status
    xwing_keypair(std::span<std::uint8_t, limits::XWingPublicKeyBytes> out_pk,
                  std::span<std::uint8_t, limits::XWingSecretKeyBytes> out_sk) noexcept {
        (void)out_pk;
        (void)out_sk;
        return std::unexpected(Error::Unsupported);
    }

    /**
     * @brief Encapsulates a 256-bit shared secret to @p pk using X-Wing.
     * @return @ref Error::Unsupported if the backend does not implement X-Wing.
     */
    [[nodiscard]] virtual Status
    xwing_enc(std::span<std::uint8_t, limits::XWingCiphertextBytes> out_ct,
              std::span<std::uint8_t, limits::XWingSharedSecretBytes> out_ss,
              std::span<const std::uint8_t, limits::XWingPublicKeyBytes> pk) noexcept {
        (void)out_ct;
        (void)out_ss;
        (void)pk;
        return std::unexpected(Error::Unsupported);
    }

    /**
     * @brief Decapsulates a 256-bit shared secret from @p ct using @p sk via X-Wing.
     * @return @ref Error::Unsupported if the backend does not implement X-Wing.
     */
    [[nodiscard]] virtual Status
    xwing_dec(std::span<std::uint8_t, limits::XWingSharedSecretBytes> out_ss,
              std::span<const std::uint8_t, limits::XWingCiphertextBytes> ct,
              std::span<const std::uint8_t, limits::XWingSecretKeyBytes> sk) noexcept {
        (void)out_ss;
        (void)ct;
        (void)sk;
        return std::unexpected(Error::Unsupported);
    }

    /**
     * @brief Encrypts and authenticates a single message with explicit @p nonce and @p aad.
     * @param aead AEAD algorithm identifier.
     * @param key 256-bit symmetric encryption key.
     * @param nonce Algorithm-specific nonce (`24` bytes for `XChaCha20-Poly1305`, `12` for
     *        `AES-256-GCM`).
     * @param aad Optional associated data authenticated alongside the ciphertext.
     * @param plaintext Input plaintext bytes.
     * @param out_ciphertext Output buffer (must hold `plaintext.size() + PacketTagBytes`).
     * @return Exact number of ciphertext + tag bytes written, or @ref Error::Unsupported.
     */
    [[nodiscard]] virtual Result<std::size_t>
    aead_seal(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
              std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
              std::span<const std::uint8_t> plaintext,
              std::span<std::uint8_t> out_ciphertext) noexcept {
        (void)aead;
        (void)key;
        (void)nonce;
        (void)aad;
        (void)plaintext;
        (void)out_ciphertext;
        return std::unexpected(Error::Unsupported);
    }

    /**
     * @brief Authenticates and decrypts a single message with explicit @p nonce and @p aad.
     * @param aead AEAD algorithm identifier.
     * @param key 256-bit symmetric encryption key.
     * @param nonce Algorithm-specific nonce (`24` bytes for `XChaCha20-Poly1305`, `12` for
     *        `AES-256-GCM`).
     * @param aad Optional associated data authenticated alongside the ciphertext.
     * @param ciphertext Input ciphertext + 16-byte authentication tag.
     * @param out_plaintext Output buffer (must hold `ciphertext.size() - PacketTagBytes`).
     * @return Exact number of plaintext bytes written, @ref Error::Auth on verification failure,
     *         or @ref Error::Unsupported.
     */
    [[nodiscard]] virtual Result<std::size_t>
    aead_open(AeadId aead, std::span<const std::uint8_t, limits::KeyBytes> key,
              std::span<const std::uint8_t> nonce, std::span<const std::uint8_t> aad,
              std::span<const std::uint8_t> ciphertext,
              std::span<std::uint8_t> out_plaintext) noexcept {
        (void)aead;
        (void)key;
        (void)nonce;
        (void)aad;
        (void)ciphertext;
        (void)out_plaintext;
        return std::unexpected(Error::Unsupported);
    }
};

} // namespace fenc

#endif // FENC_PORTS_HPP
