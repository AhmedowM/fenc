#ifndef FENC_BUFFER_HPP
#define FENC_BUFFER_HPP

#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/stream.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc {

// Adapter reading sequentially from an immutable byte span.
class SpanReader final : public Reader {
public:
    explicit SpanReader(std::span<const std::uint8_t> data) noexcept : data_(data) {}
    [[nodiscard]] Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override;

private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0;
};

// Adapter writing sequentially into a bounded caller-owned byte span.
class SpanWriter final : public Writer {
public:
    explicit SpanWriter(std::span<std::uint8_t> dst) noexcept : dst_(dst) {}
    [[nodiscard]] Status write(std::span<const std::uint8_t> src) noexcept override;
    [[nodiscard]] std::size_t bytes_written() const noexcept { return pos_; }

private:
    std::span<std::uint8_t> dst_;
    std::size_t pos_ = 0;
};

// Computes exact upper-bound output size for encrypt_buffer (overflow-safe).
[[nodiscard]] Result<std::size_t> encrypt_max_size(
    std::size_t plain_len,
    std::uint32_t chunk_size = limits::kDefaultChunkSize
) noexcept;

// One-shot in-memory encryption (thin wrapper over encrypt_stream).
[[nodiscard]] Result<std::size_t> encrypt_buffer(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    std::span<const std::uint8_t> plain,
    std::span<std::uint8_t> out_cipher
) noexcept;

// One-shot in-memory decryption (thin wrapper over decrypt_stream).
[[nodiscard]] Result<std::size_t> decrypt_buffer(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    std::span<const std::uint8_t> cipher,
    std::span<std::uint8_t> out_plain
) noexcept;

} // namespace fenc

#endif // FENC_BUFFER_HPP
