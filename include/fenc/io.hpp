/**
 * @file io.hpp
 * @brief Optional atomic, non-overwriting filesystem facade (`FENC_BUILD_FS=ON`).
 *
 * Strictly outside `fenc_core`: implemented with platform-native Win32 and POSIX
 * APIs to guarantee durable flushes, `0600` temp-file permissions on POSIX,
 * symlink protection, and atomic no-replace publication.
 */
#ifndef FENC_IO_HPP
#define FENC_IO_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <string_view>

namespace fenc::io {

/**
 * @brief Atomic, non-overwriting filesystem facade bound to a @ref fenc::Engine.
 */
class FileEngine {
  public:
    /**
     * @brief Constructs a file engine referencing @p engine (must outlive this object).
     * @param engine Streaming encryption engine reference (must outlive this object).
     * @param fsync When `true` (default), durably flushes temporary files (`FlushFileBuffers` /
     *              `fsync` + parent dir sync) before atomic publication. Setting `false` skips
     *              the flush syscall only; atomic no-replace publication and crypto are unchanged.
     */
    explicit FileEngine(const Engine& engine, bool fsync = true) noexcept
        : engine_(engine), fsync_(fsync) {}

    /**
     * @brief Encrypts @p src_path to @p dst_path atomically without overwriting.
     *
     * Writes to a unique sibling temporary file, flushes durably (`FlushFileBuffers` /
     * `fsync` + `F_FULLFSYNC` on macOS), and publishes atomically without replacement.
     */
    [[nodiscard]] Status encrypt(const EncryptOptions& opts, std::string_view src_path,
                                 std::string_view dst_path) const noexcept;

    /**
     * @brief Decrypts @p src_path to @p dst_path atomically without overwriting.
     */
    [[nodiscard]] Status decrypt(const DecryptOptions& opts, std::string_view src_path,
                                 std::string_view dst_path) const noexcept;

    /**
     * @brief Encrypts @p src_path to @p dst_path atomically using double-buffered async I/O
     *        to overlap disk reads/writes with streaming AEAD and BLAKE2b-256 computation.
     *
     * Produces the exact same `"FENC"` v1 container as @ref encrypt with identical symlink
     * protection, durable flush, and atomic no-replace publication.
     */
    [[nodiscard]] Status encrypt_pipelined(const EncryptOptions& opts, std::string_view src_path,
                                           std::string_view dst_path) const noexcept;

    /**
     * @brief Decrypts @p src_path to @p dst_path atomically using double-buffered async I/O
     *        to overlap disk reads/writes with streaming AEAD and BLAKE2b-256 verification.
     */
    [[nodiscard]] Status decrypt_pipelined(const DecryptOptions& opts, std::string_view src_path,
                                           std::string_view dst_path) const noexcept;

    /**
     * @brief Authenticates an encrypted file end-to-end without writing plaintext to disk.
     */
    [[nodiscard]] Status verify(const DecryptOptions& opts,
                                std::string_view src_path) const noexcept;

    /**
     * @brief Reads and validates only the 64-byte metadata header from @p path.
     */
    [[nodiscard]] static Result<HeaderInfo> inspect(std::string_view path) noexcept;

    /**
     * @brief Atomically transforms @p src_path into @p dst_path via caller callback @p fn.
     *
     * Opens @p src_path safely (rejecting symlinks/reparse points), creates a unique sibling
     * temporary file (`0600` on POSIX), invokes `fn(ctx, reader, writer)`, durably flushes,
     * and publishes atomically without replacement. On any failure, removes the temporary file
     * and leaves @p dst_path untouched.
     *
     * Decouples `fenc::io` from optional layers such as `Envelope`, `SeekableContainer`,
     * `Signer`, `Archive`, and `compress`.
     */
    [[nodiscard]] Status transform(std::string_view src_path, std::string_view dst_path,
                                   Status (*fn)(void* ctx, Reader& reader, Writer& writer) noexcept,
                                   void* ctx) const noexcept;

    /**
     * @brief Opens @p src_path safely and invokes read-only callback @p fn.
     */
    [[nodiscard]] static Status with_reader(std::string_view src_path,
                                            Status (*fn)(void* ctx, Reader& reader) noexcept,
                                            void* ctx) noexcept;

  private:
    const Engine& engine_;
    bool fsync_ = true;
};

} // namespace fenc::io

#endif // FENC_IO_HPP
