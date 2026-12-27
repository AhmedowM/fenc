/**
 * @file session.hpp
 * @brief Sans-I/O incremental push/pull streaming sessions (`EncryptSession` / `DecryptSession`).
 *
 * Pure `fenc_core` state machines with zero OS, filesystem, or thread dependencies.
 * Designed for non-blocking integration with C++23 coroutines, Boost.Asio, libuv,
 * Tokio/Rust FFI, WebAssembly `TransformStream`, and Swift `async/await`.
 * Produces and consumes the exact same `"FENC"` v1 wire format as @ref fenc::Engine.
 */
#ifndef FENC_SESSION_HPP
#define FENC_SESSION_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/secret.hpp>
#include <fenc/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc {

/**
 * @brief Progress counts and state flags returned by @ref EncryptSession and @ref DecryptSession.
 */
struct SessionProgress {
    std::size_t consumed = 0U;      ///< Number of input bytes consumed from caller's span.
    std::size_t produced = 0U;      ///< Number of output bytes written into caller's span.
    bool needs_more_output = false; ///< True if internal output bytes still need to be drained.
    bool done = false;              ///< True once `TAG_FINAL` has been emitted or verified.
};

/**
 * @brief Non-blocking, sans-I/O incremental encryptor for the `"FENC"` v1 container format.
 *
 * Call @ref update repeatedly with arbitrary plaintext and output slices (even 1 byte at a time),
 * then call @ref finish until @ref SessionProgress::done is true.
 * All internal plaintext and staging buffers are stored in @ref SecretBuffer and wiped on drop.
 */
class EncryptSession {
  public:
    EncryptSession() noexcept = default;
    EncryptSession(const EncryptSession&) = delete;
    EncryptSession& operator=(const EncryptSession&) = delete;

    EncryptSession(EncryptSession&& other) noexcept;
    EncryptSession& operator=(EncryptSession&& other) noexcept;
    ~EncryptSession() noexcept;

    /**
     * @brief Initializes an incremental encryption session bound to @p engine.
     * @param engine Active engine whose crypto backend and allocator must outlive this session.
     * @param opts Encryption options (password/MFA, raw 256-bit key, or hybrid PQ X-Wing).
     * @return Initialized @ref EncryptSession ready to emit header bytes on the first @ref update
     *         or @ref finish call, or an error on invalid options / allocation failure.
     */
    [[nodiscard]] static Result<EncryptSession> create(const Engine& engine,
                                                       const EncryptOptions& opts) noexcept;

    /**
     * @brief Feeds up to `in_plain.size()` plaintext bytes and drains ciphertext into @p out_cipher.
     * @param in_plain Input plaintext slice (may be empty to drain buffered ciphertext).
     * @param out_cipher Destination ciphertext slice (may be arbitrarily small).
     * @return Progress counters and status flags, or an error if the session is finalized/failed.
     */
    [[nodiscard]] Result<SessionProgress> update(std::span<const std::uint8_t> in_plain,
                                                 std::span<std::uint8_t> out_cipher) noexcept;

    /**
     * @brief Flushes any buffered plaintext and emits the authenticated `TAG_FINAL` integrity
     *        trailer into @p out_cipher.
     *
     * If @p out_cipher is smaller than the remaining trailer/record bytes, @ref finish returns
     * `needs_more_output = true, done = false`; call @ref finish again with more output space
     * until `done == true`.
     */
    [[nodiscard]] Result<SessionProgress> finish(std::span<std::uint8_t> out_cipher) noexcept;

    /** @brief Returns true once @ref finish has drained all output bytes including `TAG_FINAL`. */
    [[nodiscard]] bool is_done() const noexcept { return state_ == State::Done; }

  private:
    enum class State : std::uint8_t {
        Uninitialized = 0,
        Streaming,
        FlushingLastChunk,
        EmittingTrailer,
        DrainingTrailer,
        Done,
        Failed,
    };

    void fail_and_wipe() noexcept;
    std::size_t drain_output(std::span<std::uint8_t> out_cipher) noexcept;
    [[nodiscard]] Status seal_current_plain_chunk() noexcept;
    [[nodiscard]] Status seal_trailer() noexcept;

    CryptoPort* crypto_ = nullptr;
    OwnedHandle<StreamEncryptor> enc_{};
    OwnedHandle<HashState> hasher_{};
    SecretBuffer plain_buf_{};
    SecretBuffer out_buf_{};
    std::array<std::uint8_t, limits::FullHeaderBytes> full_header_{};
    std::uint32_t chunk_size_ = 0U;
    std::size_t plain_len_ = 0U;
    std::size_t out_pos_ = 0U;
    std::size_t out_len_ = 0U;
    std::uint64_t total_plain_ = 0U;
    State state_ = State::Uninitialized;
};

/**
 * @brief Non-blocking, sans-I/O incremental decryptor for the `"FENC"` v1 container format.
 *
 * Call @ref update repeatedly with arbitrary ciphertext and plaintext slices (even 1 byte at a
 * time), then call @ref finish once input reaches EOF to assert that `TAG_FINAL` and the full
 * BLAKE2b-256 integrity trailer were verified.
 *
 * @warning Do not treat emitted plaintext as final/trusted until @ref finish returns `Ok`.
 *          All internal key copies and plaintext buffers are wiped on drop or failure.
 */
class DecryptSession {
  public:
    DecryptSession() noexcept = default;
    DecryptSession(const DecryptSession&) = delete;
    DecryptSession& operator=(const DecryptSession&) = delete;

    DecryptSession(DecryptSession&& other) noexcept;
    DecryptSession& operator=(DecryptSession&& other) noexcept;
    ~DecryptSession() noexcept;

    /**
     * @brief Initializes an incremental decryption session bound to @p engine.
     * @param engine Active engine whose crypto backend and allocator must outlive this session.
     * @param opts Decryption options (`secret` and `keyfile` are copied into internal
     *             auto-wiping @ref SecretBuffer storage and released immediately after header
     *             key derivation/decapsulation).
     */
    [[nodiscard]] static Result<DecryptSession> create(const Engine& engine,
                                                       const DecryptOptions& opts) noexcept;

    /**
     * @brief Feeds up to `in_cipher.size()` ciphertext bytes and drains verified per-record
     *        plaintext into @p out_plain.
     * @note Rejects any trailing bytes after `TAG_FINAL` with @ref Error::Format.
     */
    [[nodiscard]] Result<SessionProgress> update(std::span<const std::uint8_t> in_cipher,
                                                 std::span<std::uint8_t> out_plain) noexcept;

    /**
     * @brief Asserts that `TAG_FINAL` and the integrity trailer were verified and all plaintext
     *        has been drained.
     * @return Empty @ref Status on success, or @ref Error::Format if the stream was truncated.
     */
    [[nodiscard]] Status finish() noexcept;

    /**
     * @brief Returns the parsed metadata header once the first 88 bytes have been consumed.
     * @return Decoded @ref HeaderInfo, or @ref Error::Usage if the header has not arrived yet.
     */
    [[nodiscard]] Result<HeaderInfo> header_info() const noexcept;

    /** @brief Returns true once `TAG_FINAL` and the integrity trailer have been verified. */
    [[nodiscard]] bool is_done() const noexcept { return state_ == State::Done; }

  private:
    enum class State : std::uint8_t {
        Uninitialized = 0,
        ReadingHeader,
        ReadingKemCt,
        ReadingRecordLen,
        ReadingRecordBody,
        DrainingPlain,
        Done,
        Failed,
    };

    void fail_and_wipe() noexcept;
    void wipe_credentials() noexcept;
    [[nodiscard]] Status init_crypto_from_key(std::span<const std::uint8_t, limits::KeyBytes> key,
                                              std::span<const std::uint8_t, limits::StreamHeaderBytes>
                                                  stream_hdr) noexcept;
    [[nodiscard]] Status process_header() noexcept;
    [[nodiscard]] Status process_kem_ct() noexcept;
    [[nodiscard]] Status process_record_body() noexcept;
    std::size_t drain_plain(std::span<std::uint8_t> out_plain) noexcept;

    CryptoPort* crypto_ = nullptr;
    AllocatorPort alloc_{};
    KeyMode expected_key_mode_ = KeyMode::Password;
    std::uint32_t max_mem_kib_ = 0U;
    SecretBuffer secret_buf_{};
    SecretBuffer keyfile_buf_{};
    OwnedHandle<StreamDecryptor> dec_{};
    OwnedHandle<HashState> hasher_{};
    SecretBuffer record_buf_{};
    SecretBuffer plain_buf_{};
    SecretBuffer kem_buf_{};
    std::array<std::uint8_t, limits::FullHeaderBytes> full_header_{};
    std::array<std::uint8_t, 4> len_buf_{};
    HeaderInfo info_{};
    bool has_header_info_ = false;
    std::size_t header_got_ = 0U;
    std::size_t kem_got_ = 0U;
    std::size_t len_got_ = 0U;
    std::size_t record_expected_ = 0U;
    std::size_t record_got_ = 0U;
    std::size_t plain_pos_ = 0U;
    std::size_t plain_len_ = 0U;
    std::uint64_t total_plain_ = 0U;
    State state_ = State::Uninitialized;
};

} // namespace fenc

#endif // FENC_SESSION_HPP
