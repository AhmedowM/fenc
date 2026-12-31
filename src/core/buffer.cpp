#include <fenc/buffer.hpp>
#include <fenc/engine.hpp>

#include "codec.hpp"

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

Result<std::size_t> Engine::max_encrypted_size(std::size_t plain_len, std::uint32_t chunk_size,
                                               KeyMode key_mode) noexcept {
    if (chunk_size < limits::MinChunkSize || chunk_size > limits::MaxChunkSize) {
        return std::unexpected(Error::Format);
    }

    const std::size_t chunk_count = plain_len == 0U ? 0U : ((plain_len - 1U) / chunk_size) + 1U;
    const std::size_t per_record_overhead = 4U + limits::AeadTagBytes;
    const std::size_t trailer_record_size = 4U + limits::TrailerBytes + limits::AeadTagBytes;

    std::size_t total = 0;
    if (!codec::checked_add(limits::FullHeaderBytes, trailer_record_size, total)) {
        return std::unexpected(Error::Format);
    }
    if (key_mode == KeyMode::HybridXWing) {
        if (!codec::checked_add(total, limits::XWingCiphertextBytes, total)) {
            return std::unexpected(Error::Format);
        }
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

Result<std::size_t> Engine::encrypt_buffer(const EncryptOptions& opts,
                                           std::span<const std::uint8_t> plain,
                                           std::span<std::uint8_t> out_cipher) const noexcept {
    SpanReader reader{plain};
    SpanWriter writer{out_cipher};
    if (auto st = encrypt_stream(opts, reader, writer); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return writer.bytes_written();
}

Result<std::size_t> Engine::decrypt_buffer(const DecryptOptions& opts,
                                           std::span<const std::uint8_t> cipher,
                                           std::span<std::uint8_t> out_plain) const noexcept {
    SpanReader reader{cipher};
    SpanWriter writer{out_plain};
    if (auto st = decrypt_stream(opts, reader, writer); !st.has_value()) {
        if (writer.bytes_written() > 0U) {
            crypto_.secure_zero(out_plain.first(writer.bytes_written()));
        }
        return std::unexpected(st.error());
    }
    return writer.bytes_written();
}

} // namespace fenc
