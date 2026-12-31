/**
 * @file seekable.hpp
 * @brief Optional seekable / random-access and parallel chunked AEAD layer
 * (`FENC_BUILD_SEEKABLE=ON`).
 *
 * Strictly outside `fenc_core`. Provides fixed-offset random-access decryption (O(1) per chunk)
 * and multi-threaded chunk encryption/decryption over the `"FSK2"` v1 format.
 * Every chunk carries its own 24-byte stream header and authenticates
 * `header(64) || chunk_index(u64 LE)` as AAD, preventing reordering, swapping, or truncation.
 */
#ifndef FENC_SEEKABLE_HPP
#define FENC_SEEKABLE_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::seekable {

/** @brief Fixed magic bytes identifying a seekable container (`"FSK2"`). */
inline constexpr std::array<std::uint8_t, 4> Magic = {0x46, 0x53, 0x4B, 0x32};

/** @brief Seekable container wire-format version. */
inline constexpr std::uint8_t FormatVersion = 1U;

/** @brief Fixed byte length of the authenticated seekable container header. */
inline constexpr std::size_t HeaderBytes = 64U;

/** @brief Per-chunk overhead bytes (`StreamHeaderBytes(24) + AeadTagBytes(17)`). */
inline constexpr std::size_t ChunkOverheadBytes = limits::StreamHeaderBytes + limits::AeadTagBytes;

/** @brief Maximum worker threads allowed for parallel chunk processing. */
inline constexpr std::size_t MaxThreads = 64U;

/** @brief Decoded public metadata from a 64-byte `"FSK2"` header. */
struct SeekableInfo {
    std::uint8_t version = FormatVersion;                ///< Wire-format version (`1`).
    AeadId aead_id = AeadId::XChaCha20Poly1305;          ///< Chunk AEAD algorithm identifier.
    std::uint32_t chunk_size = limits::DefaultChunkSize; ///< Plaintext chunk size in bytes.
    std::uint64_t total_plaintext_bytes = 0U;            ///< Exact total plaintext length.
};

/**
 * @brief Seekable / parallel chunked AEAD facade bound to a @ref fenc::Engine.
 */
class SeekableContainer {
  public:
    /** @brief Constructs a seekable facade referencing @p engine (must outlive this object). */
    explicit SeekableContainer(const Engine& engine) noexcept : engine_(engine) {}

    /**
     * @brief Constructs a seekable facade referencing @p engine and a reusable @p executor.
     *
     * When @p executor is valid and `threads != 1` (or `threads == 0`), chunks are dispatched
     * through @p executor without spawning transient OS threads per call.
     */
    SeekableContainer(const Engine& engine, ExecutorPort executor) noexcept
        : engine_(engine), executor_(executor) {}

    /** @brief Computes exact ciphertext byte size for @p plain_len and @p chunk_size. */
    [[nodiscard]] static Result<std::size_t>
    encrypted_size(std::size_t plain_len,
                   std::uint32_t chunk_size = limits::DefaultChunkSize) noexcept;

    /**
     * @brief Computes exact number of authenticated chunks required for @p total_bytes.
     * @note Empty containers (`total_bytes == 0`) still emit 1 authenticated 0-byte chunk so
     *       the 64-byte header and symmetric key are always cryptographically verified.
     */
    [[nodiscard]] static constexpr std::uint64_t chunk_count(std::uint64_t total_bytes,
                                                             std::uint32_t chunk_size) noexcept {
        if (chunk_size == 0U) {
            return 0U;
        }
        return total_bytes == 0U ? 1U : ((total_bytes - 1U) / chunk_size) + 1U;
    }

    /** @brief Computes the exact byte offset of chunk @p index within the container. */
    [[nodiscard]] static constexpr std::size_t chunk_offset(std::uint64_t index,
                                                            std::uint32_t chunk_size) noexcept {
        return HeaderBytes + static_cast<std::size_t>(index) *
                                 (static_cast<std::size_t>(chunk_size) + ChunkOverheadBytes);
    }

    /** @brief Decodes and validates a 64-byte `"FSK2"` header. */
    [[nodiscard]] static Result<SeekableInfo>
    inspect_header(std::span<const std::uint8_t> header_bytes) noexcept;

    /**
     * @brief Encrypts @p plain into @p out_cipher in `"FSK2"` v1 format using @p threads workers.
     * @param key 256-bit symmetric key.
     * @param aead Chunk AEAD algorithm (`XChaCha20Poly1305` or `Aes256Gcm`).
     * @param chunk_size Plaintext chunk size (`[MinChunkSize .. MaxChunkSize]`).
     * @param plain Input plaintext bytes.
     * @param out_cipher Destination buffer (at least @ref encrypted_size bytes).
     * @param threads Worker count (`1` = sequential, clamped to `[1 .. MaxThreads]`).
     * @return Exact number of ciphertext bytes written.
     */
    [[nodiscard]] Result<std::size_t>
    encrypt_buffer(std::span<const std::uint8_t, limits::KeyBytes> key, AeadId aead,
                   std::uint32_t chunk_size, std::span<const std::uint8_t> plain,
                   std::span<std::uint8_t> out_cipher, std::size_t threads = 1U) const noexcept;

    /**
     * @brief Decrypts an entire `"FSK2"` v1 container into @p out_plain using @p threads workers.
     * @return Exact number of plaintext bytes written, or @ref Error::Auth on tamper.
     */
    [[nodiscard]] Result<std::size_t>
    decrypt_buffer(std::span<const std::uint8_t, limits::KeyBytes> key,
                   std::span<const std::uint8_t> cipher, std::span<std::uint8_t> out_plain,
                   std::size_t threads = 1U) const noexcept;

    /**
     * @brief Decrypts a single chunk @p chunk_index in O(1) without touching other chunks.
     * @param key 256-bit symmetric key.
     * @param container Complete or header-accessible `"FSK2"` container bytes.
     * @param chunk_index Zero-based chunk index (`< chunk_count`).
     * @param out_plain Destination buffer sized at least for this chunk's plaintext length.
     * @return Exact plaintext bytes written for this chunk, or @ref Error::Auth on tamper.
     */
    [[nodiscard]] Result<std::size_t>
    decrypt_chunk(std::span<const std::uint8_t, limits::KeyBytes> key,
                  std::span<const std::uint8_t> container, std::uint64_t chunk_index,
                  std::span<std::uint8_t> out_plain) const noexcept;

    /**
     * @brief Decrypts a single chunk @p chunk_index in O(1) using a caller-supplied random-access
     *        callback (e.g. `pread`/`SetFilePointerEx` or HTTP range requests), avoiding loading
     *        multi-GB `"FSK2"` containers into memory.
     * @param key 256-bit symmetric key.
     * @param read_at Callback reading @p dst.size() bytes starting at byte offset @p offset.
     * @param ctx Opaque caller context forwarded to @p read_at.
     * @param chunk_index Zero-based chunk index (`< chunk_count`).
     * @param out_plain Destination buffer sized at least for this chunk's plaintext length.
     * @return Exact plaintext bytes written for @p chunk_index, or @ref Error::Auth on tamper.
     */
    [[nodiscard]] Result<std::size_t> decrypt_chunk_at(
        std::span<const std::uint8_t, limits::KeyBytes> key,
        Status (*read_at)(void* ctx, std::uint64_t offset, std::span<std::uint8_t> dst) noexcept,
        void* ctx, std::uint64_t chunk_index, std::span<std::uint8_t> out_plain) const noexcept;

    /**
     * @brief Streams @p total_plaintext_bytes from @p reader into @p writer in `"FSK2"` v1 format
     *        using constant `O(chunk_size)` memory (zero buffering of whole files).
     */
    [[nodiscard]] Status encrypt_stream(std::span<const std::uint8_t, limits::KeyBytes> key,
                                        AeadId aead, std::uint32_t chunk_size,
                                        std::uint64_t total_plaintext_bytes, Reader& reader,
                                        Writer& writer) const noexcept;

    /**
     * @brief Streams an entire `"FSK2"` v1 container from @p reader into @p writer using constant
     *        `O(chunk_size)` memory, rejecting truncation and trailing bytes.
     */
    [[nodiscard]] Status decrypt_stream(std::span<const std::uint8_t, limits::KeyBytes> key,
                                        Reader& reader, Writer& writer) const noexcept;

  private:
    const Engine& engine_;
    ExecutorPort executor_{};
};

} // namespace fenc::seekable

#endif // FENC_SEEKABLE_HPP
