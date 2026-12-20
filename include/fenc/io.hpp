#ifndef FENC_IO_HPP
#define FENC_IO_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <cstdint>
#include <string_view>

namespace fenc::io {

// Encrypts src_path to dst_path atomically (temp file in destination dir + fsync +
// no-replace publish). Never overwrites dst_path (returns Error::Exists if present)
// and cleans up the temp file on any error.
[[nodiscard]] Status encrypt_file(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    std::string_view src_path,
    std::string_view dst_path
) noexcept;

// Decrypts src_path to dst_path atomically with identical no-overwrite guarantees.
[[nodiscard]] Status decrypt_file(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    std::string_view src_path,
    std::string_view dst_path
) noexcept;

// Reads and validates only the 64-byte metadata header from a file.
[[nodiscard]] Result<HeaderInfo> inspect_file(std::string_view path) noexcept;

// Authenticates an encrypted file end-to-end (AAD, TAG_FINAL, BLAKE2b-256 digest,
// total plaintext length, and no trailing garbage) without writing plaintext to disk.
[[nodiscard]] Status verify_file(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    std::string_view src_path
) noexcept;

} // namespace fenc::io

#endif // FENC_IO_HPP
