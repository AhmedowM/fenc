#ifndef FENC_FRAMING_HPP
#define FENC_FRAMING_HPP

#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace fenc {

// Decoded stream integrity trailer (BLAKE2b-256 digest + u64 LE total plaintext length).
struct StreamTrailer {
    std::array<std::uint8_t, limits::DigestBytes> digest{};
    std::uint64_t total_plaintext_bytes = 0;
};

// Writes one length-prefixed ciphertext record: [u32 LE ct_len][ciphertext].
// Rejects ct_len == 0 or ct_len > max_chunk_size + AeadTagBytes.
[[nodiscard]] Status write_record(Writer& writer, std::span<const std::uint8_t> ciphertext,
                                  std::uint32_t max_chunk_size) noexcept;

// Reads one length-prefixed ciphertext record into dst.
// Caps length read from untrusted input before reading into dst.
// Returns Error::Format on EOF, zero length, length > cap, or length > max_chunk_size +
// AeadTagBytes.
[[nodiscard]] Result<std::size_t> read_record(Reader& reader, std::span<std::uint8_t> dst,
                                              std::uint32_t max_chunk_size) noexcept;

// Encodes and decodes the 40-byte stream trailer.
void encode_trailer(const StreamTrailer& trailer,
                    std::span<std::uint8_t, limits::TrailerBytes> out) noexcept;

[[nodiscard]] StreamTrailer
decode_trailer(std::span<const std::uint8_t, limits::TrailerBytes> in) noexcept;

} // namespace fenc

#endif // FENC_FRAMING_HPP
