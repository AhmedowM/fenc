#ifndef FENC_ENGINE_HPP
#define FENC_ENGINE_HPP

#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/types.hpp>

#include <cstddef>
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

// Single public C++23 API for streaming and in-memory encryption/decryption.
// Pure core class: binds any CryptoPort and AllocatorPort with zero OS/IO deps.
class Engine {
public:
    Engine(CryptoPort& crypto, AllocatorPort alloc) noexcept
        : crypto_(crypto), alloc_(alloc) {}

    // Computes exact upper-bound output size for encrypt_buffer (overflow-safe).
    [[nodiscard]] static Result<std::size_t> max_encrypted_size(
        std::size_t plain_len,
        std::uint32_t chunk_size = limits::kDefaultChunkSize
    ) noexcept;

    // Reads and validates only the 64-byte metadata header (no secret required).
    [[nodiscard]] static Result<HeaderInfo> inspect_header(Reader& reader) noexcept;

    // Sequential streaming encryption:
    // [64-byte meta hdr][24-byte stream hdr][records...][TAG_FINAL 40-byte trailer record]
    // Full 88-byte header is authenticated as AAD on every record.
    [[nodiscard]] Status encrypt_stream(
        const EncryptOptions& opts,
        Reader& reader,
        Writer& writer
    ) const noexcept;

    // Sequential streaming decryption with strict AAD, TAG_FINAL, trailer digest/length,
    // and trailing-garbage rejection.
    [[nodiscard]] Status decrypt_stream(
        const DecryptOptions& opts,
        Reader& reader,
        Writer& writer
    ) const noexcept;

    // Verifies an encrypted stream end-to-end without emitting plaintext.
    [[nodiscard]] Status verify_stream(
        const DecryptOptions& opts,
        Reader& reader
    ) const noexcept;

    // One-shot in-memory encryption (thin wrapper over encrypt_stream).
    [[nodiscard]] Result<std::size_t> encrypt_buffer(
        const EncryptOptions& opts,
        std::span<const std::uint8_t> plain,
        std::span<std::uint8_t> out_cipher
    ) const noexcept;

    // One-shot in-memory decryption (thin wrapper over decrypt_stream).
    [[nodiscard]] Result<std::size_t> decrypt_buffer(
        const DecryptOptions& opts,
        std::span<const std::uint8_t> cipher,
        std::span<std::uint8_t> out_plain
    ) const noexcept;

    [[nodiscard]] CryptoPort& crypto() const noexcept { return crypto_; }
    [[nodiscard]] AllocatorPort allocator() const noexcept { return alloc_; }

private:
    CryptoPort& crypto_;
    AllocatorPort alloc_;
};

} // namespace fenc

#endif // FENC_ENGINE_HPP
