#ifndef FENC_COMMON_WIRE_HPP
#define FENC_COMMON_WIRE_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::wire {

inline constexpr std::size_t IoChunkBytes = 65536U;

struct KeyWiper {
    CryptoPort& crypto;
    std::span<std::uint8_t> buf;
    ~KeyWiper() noexcept { crypto.secure_zero(buf); }
};

inline void put_u16_le(std::span<std::uint8_t, 2> dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
}

inline void put_u32_le(std::span<std::uint8_t, 4> dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

inline void put_u64_le(std::span<std::uint8_t, 8> dst, std::uint64_t v) noexcept {
    for (std::size_t i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

[[nodiscard]] inline std::uint16_t get_u16_le(std::span<const std::uint8_t, 2> src) noexcept {
    return static_cast<std::uint16_t>(src[0]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(src[1]) << 8U);
}

[[nodiscard]] inline std::uint32_t get_u32_le(std::span<const std::uint8_t, 4> src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

[[nodiscard]] inline std::uint64_t get_u64_le(std::span<const std::uint8_t, 8> src) noexcept {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) {
        v |= static_cast<std::uint64_t>(src[i]) << (i * 8U);
    }
    return v;
}

[[nodiscard]] inline Status read_exact(Reader& r, std::span<std::uint8_t> dst) noexcept {
    std::size_t off = 0U;
    while (off < dst.size()) {
        auto got = r.read(dst.subspan(off));
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            return std::unexpected(Error::Format);
        }
        if (*got > dst.size() - off) {
            return std::unexpected(Error::Io);
        }
        off += *got;
    }
    return {};
}

} // namespace fenc::wire

#endif // FENC_COMMON_WIRE_HPP
