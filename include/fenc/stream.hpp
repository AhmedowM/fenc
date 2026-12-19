#ifndef FENC_STREAM_HPP
#define FENC_STREAM_HPP

#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/types.hpp>

#include <cstdint>
#include <span>

namespace fenc {

struct EncryptOptions {
    KeyMode key_mode = KeyMode::Password;
    AeadId aead_id = AeadId::XChaCha20Poly1305;
    CompressionId compression_id = CompressionId::None;
    std::uint32_t chunk_size = limits::kDefaultChunkSize;
    KdfParams kdf{};
    std::uint32_t max_mem_kib = 0U; // 0 => no extra cap beyond KDF itself
    std::span<const std::uint8_t> secret{};
    std::span<std::uint8_t> scratch{}; // optional caller-owned scratch (>= 2*chunk + tag)
};

struct DecryptOptions {
    KeyMode key_mode = KeyMode::Password;
    std::uint32_t max_mem_kib = 0U; // hard cap before Argon2id alloc; 0 => unlimited
    std::span<const std::uint8_t> secret{};
    std::span<std::uint8_t> scratch{}; // optional caller-owned scratch (>= 2*chunk + tag)
};

// Reads and validates only the 64-byte metadata header (no secret or large alloc needed).
[[nodiscard]] Result<HeaderInfo> inspect_header(Reader& reader) noexcept;

// Sequential streaming encryption:
// [64-byte meta hdr][24-byte stream hdr][records...][TAG_FINAL 40-byte trailer record]
// Full 88-byte header is authenticated as AAD on every record.
[[nodiscard]] Status encrypt_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    Reader& reader,
    Writer& writer
) noexcept;

// Sequential streaming decryption with strict AAD, TAG_FINAL, trailer digest/length,
// and trailing-garbage rejection.
[[nodiscard]] Status decrypt_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    Reader& reader,
    Writer& writer
) noexcept;

} // namespace fenc

#endif // FENC_STREAM_HPP
