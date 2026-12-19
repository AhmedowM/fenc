#include <fenc/buffer.hpp>

#include <fenc/codec.hpp>

#include <algorithm>

namespace fenc {

Result<std::size_t> SpanReader::read(std::span<std::uint8_t> dst) noexcept {
    const std::size_t remaining = data_.size() - pos_;
    if (remaining == 0U) {
        return std::size_t{0};
    }
    const std::size_t n = std::min(remaining, dst.size());
    std::copy_n(data_.begin() + static_cast<std::ptrdiff_t>(pos_), n, dst.begin());
    pos_ += n;
    return n;
}

Status SpanWriter::write(std::span<const std::uint8_t> src) noexcept {
    if (src.size() > dst_.size() - pos_) {
        return std::unexpected(Error::NoMem);
    }
    std::copy(src.begin(), src.end(), dst_.begin() + static_cast<std::ptrdiff_t>(pos_));
    pos_ += src.size();
    return {};
}

Result<std::size_t> encrypt_max_size(
    std::size_t plain_len,
    std::uint32_t chunk_size
) noexcept {
    if (chunk_size < limits::kMinChunkSize || chunk_size > limits::kMaxChunkSize) {
        return std::unexpected(Error::Format);
    }

    const std::size_t chunk_count =
        plain_len == 0U ? 0U : ((plain_len - 1U) / chunk_size) + 1U;
    const std::size_t per_record_overhead = 4U + limits::kAeadTagBytes;
    const std::size_t trailer_record_size = 4U + limits::kTrailerBytes + limits::kAeadTagBytes;

    std::size_t total = 0;
    if (!codec::checked_add(limits::kFullHeaderBytes, trailer_record_size, total)) {
        return std::unexpected(Error::Format);
    }
    if (!codec::checked_add(total, plain_len, total)) {
        return std::unexpected(Error::Format);
    }
    if (chunk_count > (static_cast<std::size_t>(-1) - total) / per_record_overhead) {
        return std::unexpected(Error::Format);
    }
    total += chunk_count * per_record_overhead;
    return total;
}

Result<std::size_t> encrypt_buffer(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    std::span<const std::uint8_t> plain,
    std::span<std::uint8_t> out_cipher
) noexcept {
    SpanReader reader{plain};
    SpanWriter writer{out_cipher};
    if (auto st = encrypt_stream(crypto, alloc, opts, reader, writer); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return writer.bytes_written();
}

Result<std::size_t> decrypt_buffer(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    std::span<const std::uint8_t> cipher,
    std::span<std::uint8_t> out_plain
) noexcept {
    SpanReader reader{cipher};
    SpanWriter writer{out_plain};
    if (auto st = decrypt_stream(crypto, alloc, opts, reader, writer); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return writer.bytes_written();
}

} // namespace fenc
