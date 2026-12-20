#ifndef FENC_HEADER_HPP
#define FENC_HEADER_HPP

#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/types.hpp>

#include <array>
#include <cstdint>
#include <span>

namespace fenc {

struct ParsedHeader {
    HeaderInfo info{};
    std::array<std::uint8_t, limits::kSaltBytes> salt{};
};

// Validates HeaderInfo and salt rules according to SPEC v1.
[[nodiscard]] Status validate_header(const HeaderInfo& info,
                                     std::span<const std::uint8_t, limits::kSaltBytes> salt) noexcept;

// Encodes the fixed 64-byte little-endian metadata header.
[[nodiscard]] Status encode_metadata_header(
    const HeaderInfo& info,
    std::span<const std::uint8_t, limits::kSaltBytes> salt,
    std::span<std::uint8_t, limits::kMetadataHeaderBytes> out
) noexcept;

// Decodes and strictly validates a 64-byte little-endian metadata header.
[[nodiscard]] Result<ParsedHeader> decode_metadata_header(
    std::span<const std::uint8_t, limits::kMetadataHeaderBytes> in
) noexcept;

} // namespace fenc

#endif // FENC_HEADER_HPP
