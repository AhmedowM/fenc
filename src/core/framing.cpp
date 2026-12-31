#include "framing.hpp"

#include "codec.hpp"

#include <algorithm>
#include <array>

namespace fenc {

Status write_record(Writer& writer, std::span<const std::uint8_t> ciphertext,
                    std::uint32_t max_chunk_size) noexcept {
    if (max_chunk_size < limits::MinChunkSize || max_chunk_size > limits::MaxChunkSize) {
        return std::unexpected(Error::Usage);
    }
    const std::size_t max_ct_len = static_cast<std::size_t>(max_chunk_size) + limits::AeadTagBytes;
    if (ciphertext.empty() || ciphertext.size() > max_ct_len) {
        return std::unexpected(Error::Format);
    }

    std::array<std::uint8_t, 4> len_buf{};
    codec::write_u32_le(len_buf, static_cast<std::uint32_t>(ciphertext.size()));
    if (auto st = writer.write(len_buf); !st.has_value()) {
        return st;
    }
    return writer.write(ciphertext);
}

Result<std::size_t> read_record(Reader& reader, std::span<std::uint8_t> dst,
                                std::uint32_t max_chunk_size) noexcept {
    if (max_chunk_size < limits::MinChunkSize || max_chunk_size > limits::MaxChunkSize) {
        return std::unexpected(Error::Usage);
    }

    std::array<std::uint8_t, 4> len_buf{};
    if (auto st = codec::read_exact(reader, len_buf); !st.has_value()) {
        return std::unexpected(st.error());
    }

    const std::size_t ct_len = codec::read_u32_le(len_buf);
    const std::size_t max_ct_len = static_cast<std::size_t>(max_chunk_size) + limits::AeadTagBytes;
    if (ct_len < limits::AeadTagBytes || ct_len > max_ct_len || ct_len > dst.size()) {
        return std::unexpected(Error::Format);
    }

    if (auto st = codec::read_exact(reader, dst.first(ct_len)); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return ct_len;
}

void encode_trailer(const StreamTrailer& trailer,
                    std::span<std::uint8_t, limits::TrailerBytes> out) noexcept {
    std::copy(trailer.digest.begin(), trailer.digest.end(), out.begin());
    codec::write_u64_le(out.subspan<limits::DigestBytes, 8>(), trailer.total_plaintext_bytes);
}

StreamTrailer decode_trailer(std::span<const std::uint8_t, limits::TrailerBytes> in) noexcept {
    StreamTrailer trailer{};
    std::copy_n(in.begin(), limits::DigestBytes, trailer.digest.begin());
    trailer.total_plaintext_bytes = codec::read_u64_le(in.subspan<limits::DigestBytes, 8>());
    return trailer;
}

} // namespace fenc
