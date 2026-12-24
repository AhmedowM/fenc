/**
 * @file io.hpp
 * @brief Optional atomic, non-overwriting filesystem helpers (`FENC_BUILD_FS=ON`).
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

#include <cstdint>
#include <string_view>

namespace fenc::io {

/**
 * @brief Encrypts @p src_path to @p dst_path atomically without overwriting.
 *
 * Writes to a unique sibling temporary file, flushes durably (`FlushFileBuffers` /
 * `fsync` + `F_FULLFSYNC` on macOS), and publishes atomically without replacement.
 * Deletes the temporary file on any failure.
 *
 * @param crypto Cryptographic backend used for encryption and temp-name randomness.
 * @param alloc Allocator callbacks for internal buffers.
 * @param opts Encryption options.
 * @param src_path UTF-8 path to the input plaintext file.
 * @param dst_path UTF-8 path to the destination file (must not already exist).
 * @return Empty @ref Status on success, @ref Error::Exists if @p dst_path exists,
 *         or another @ref Error code on failure.
 */
[[nodiscard]] Status encrypt_file(CryptoPort& crypto, AllocatorPort alloc,
                                  const EncryptOptions& opts, std::string_view src_path,
                                  std::string_view dst_path) noexcept;

/**
 * @brief Decrypts @p src_path to @p dst_path atomically without overwriting.
 * @return Empty @ref Status on success, @ref Error::Exists if @p dst_path exists,
 *         @ref Error::Auth on authentication failure (no destination file created),
 *         or another @ref Error code on failure.
 */
[[nodiscard]] Status decrypt_file(CryptoPort& crypto, AllocatorPort alloc,
                                  const DecryptOptions& opts, std::string_view src_path,
                                  std::string_view dst_path) noexcept;

/**
 * @brief Reads and validates only the 64-byte metadata header from @p path.
 * @param path UTF-8 path to an encrypted container file.
 * @return Decoded @ref HeaderInfo, or @ref Error::Io / @ref Error::Format / @ref
 * Error::Unsupported.
 */
[[nodiscard]] Result<HeaderInfo> inspect_file(std::string_view path) noexcept;

/**
 * @brief Authenticates an encrypted file end-to-end without writing plaintext to disk.
 * @param crypto Cryptographic backend.
 * @param alloc Allocator callbacks.
 * @param opts Decryption options (secret and `max_mem_kib`).
 * @param src_path UTF-8 path to the encrypted container file.
 * @return Empty @ref Status if authentic, or an error describing why verification failed.
 */
[[nodiscard]] Status verify_file(CryptoPort& crypto, AllocatorPort alloc,
                                 const DecryptOptions& opts, std::string_view src_path) noexcept;

} // namespace fenc::io

#endif // FENC_IO_HPP
