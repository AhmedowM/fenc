#ifndef FENC_CODEC_HPP
#define FENC_CODEC_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace fenc::codec {

[[nodiscard]] constexpr std::uint16_t read_u16_le(std::span<const std::uint8_t, 2> src) noexcept {
    return static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(src[0]) |
        static_cast<std::uint16_t>(static_cast<std::uint16_t>(src[1]) << 8U));
}

constexpr void write_u16_le(std::span<std::uint8_t, 2> dst, std::uint16_t value) noexcept {
    dst[0] = static_cast<std::uint8_t>(value & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
}

[[nodiscard]] constexpr std::uint32_t read_u32_le(std::span<const std::uint8_t, 4> src) noexcept {
    return static_cast<std::uint32_t>(src[0]) | (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

constexpr void write_u32_le(std::span<std::uint8_t, 4> dst, std::uint32_t value) noexcept {
    dst[0] = static_cast<std::uint8_t>(value & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
}

[[nodiscard]] constexpr std::uint64_t read_u64_le(std::span<const std::uint8_t, 8> src) noexcept {
    return static_cast<std::uint64_t>(src[0]) | (static_cast<std::uint64_t>(src[1]) << 8U) |
           (static_cast<std::uint64_t>(src[2]) << 16U) |
           (static_cast<std::uint64_t>(src[3]) << 24U) |
           (static_cast<std::uint64_t>(src[4]) << 32U) |
           (static_cast<std::uint64_t>(src[5]) << 40U) |
           (static_cast<std::uint64_t>(src[6]) << 48U) |
           (static_cast<std::uint64_t>(src[7]) << 56U);
}

constexpr void write_u64_le(std::span<std::uint8_t, 8> dst, std::uint64_t value) noexcept {
    dst[0] = static_cast<std::uint8_t>(value & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((value >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((value >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((value >> 24U) & 0xFFU);
    dst[4] = static_cast<std::uint8_t>((value >> 32U) & 0xFFU);
    dst[5] = static_cast<std::uint8_t>((value >> 40U) & 0xFFU);
    dst[6] = static_cast<std::uint8_t>((value >> 48U) & 0xFFU);
    dst[7] = static_cast<std::uint8_t>((value >> 56U) & 0xFFU);
}

[[nodiscard]] constexpr bool checked_add(std::size_t a, std::size_t b, std::size_t& out) noexcept {
    if (b > std::numeric_limits<std::size_t>::max() - a) {
        return false;
    }
    out = a + b;
    return true;
}

// Reads exactly dst.size() bytes unless EOF is hit.
// Returns total bytes read; if < dst.size(), EOF occurred before filling dst.
[[nodiscard]] inline Result<std::size_t> read_up_to(Reader& reader,
                                                    std::span<std::uint8_t> dst) noexcept {
    std::size_t total = 0;
    while (total < dst.size()) {
        auto got = reader.read(dst.subspan(total));
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            break;
        }
        if (*got > dst.size() - total) {
            return std::unexpected(Error::Io);
        }
        total += *got;
    }
    return total;
}

// Reads exactly dst.size() bytes, returning Error::Format on premature EOF.
[[nodiscard]] inline Status read_exact(Reader& reader, std::span<std::uint8_t> dst) noexcept {
    auto got = read_up_to(reader, dst);
    if (!got.has_value()) {
        return std::unexpected(got.error());
    }
    if (*got != dst.size()) {
        return std::unexpected(Error::Format);
    }
    return {};
}

} // namespace fenc::codec

#endif // FENC_CODEC_HPP
