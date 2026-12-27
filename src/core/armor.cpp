#include <fenc/armor.hpp>

#include "codec.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <string_view>

namespace fenc::armor {

namespace {

constexpr std::string_view BeginPrefix = "-----BEGIN ";
constexpr std::string_view EndPrefix = "-----END ";
constexpr std::string_view BoundarySuffix = "-----";

[[nodiscard]] constexpr std::uint8_t ct_gt_u8(std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(
        0U - ((static_cast<unsigned>(b) - static_cast<unsigned>(a)) >> 31U));
}

[[nodiscard]] constexpr std::uint8_t ct_eq_u8(std::uint8_t a, std::uint8_t b) noexcept {
    return static_cast<std::uint8_t>(~ct_gt_u8(a, b) & ~ct_gt_u8(b, a));
}

[[nodiscard]] constexpr std::uint8_t ct_in_range_u8(std::uint8_t c, std::uint8_t lo,
                                                    std::uint8_t hi) noexcept {
    return static_cast<std::uint8_t>(ct_gt_u8(c, static_cast<std::uint8_t>(lo - 1U)) &
                                     ct_gt_u8(static_cast<std::uint8_t>(hi + 1U), c));
}

// Constant-time, branchless, table-free RFC 4648 Base64 sextet encoder (0..63 -> ASCII).
[[nodiscard]] constexpr char encode_sextet_ct(std::uint8_t v) noexcept {
    std::int32_t res = static_cast<std::int32_t>(v) + 65;
    res += static_cast<std::int32_t>(ct_gt_u8(v, 25U) & 1U) * 6;
    res -= static_cast<std::int32_t>(ct_gt_u8(v, 51U) & 1U) * 75;
    res -= static_cast<std::int32_t>(ct_gt_u8(v, 61U) & 1U) * 15;
    res += static_cast<std::int32_t>(ct_gt_u8(v, 62U) & 1U) * 3;
    return static_cast<char>(res);
}

[[nodiscard]] constexpr bool is_valid_label(std::string_view label) noexcept {
    if (label.empty() || label.size() > 64U) {
        return false;
    }
    for (const char ch : label) {
        const bool upper = (ch >= 'A' && ch <= 'Z');
        const bool digit = (ch >= '0' && ch <= '9');
        const bool extra = (ch == ' ' || ch == '-' || ch == '_');
        if (!upper && !digit && !extra) {
            return false;
        }
    }
    return true;
}

// Constant-time, branchless, table-free RFC 4648 Base64 character decoder (returns 0..63 or -1).
[[nodiscard]] constexpr int decode_char(char ch) noexcept {
    const auto c = static_cast<std::uint8_t>(ch);
    const std::uint8_t is_upper = ct_in_range_u8(c, static_cast<std::uint8_t>('A'),
                                                 static_cast<std::uint8_t>('Z'));
    const std::uint8_t is_lower = ct_in_range_u8(c, static_cast<std::uint8_t>('a'),
                                                 static_cast<std::uint8_t>('z'));
    const std::uint8_t is_digit = ct_in_range_u8(c, static_cast<std::uint8_t>('0'),
                                                 static_cast<std::uint8_t>('9'));
    const std::uint8_t is_plus = ct_eq_u8(c, static_cast<std::uint8_t>('+'));
    const std::uint8_t is_slash = ct_eq_u8(c, static_cast<std::uint8_t>('/'));
    const std::uint8_t valid =
        static_cast<std::uint8_t>(is_upper | is_lower | is_digit | is_plus | is_slash);
    const std::uint8_t val = static_cast<std::uint8_t>(
        (is_upper & static_cast<std::uint8_t>(c - 65U)) |
        (is_lower & static_cast<std::uint8_t>(c - 71U)) |
        (is_digit & static_cast<std::uint8_t>(c + 4U)) |
        (is_plus & 62U) |
        (is_slash & 63U));
    const int invalid_mask = ~static_cast<int>(static_cast<std::int8_t>(valid));
    return static_cast<int>(val) | invalid_mask;
}

[[nodiscard]] constexpr bool is_outer_ws(char ch) noexcept {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

} // namespace

Result<std::size_t> encode_base64(std::span<const std::uint8_t> in,
                                  std::span<char> out) noexcept {
    if (in.empty()) {
        return std::size_t{0U};
    }
    const std::size_t needed = base64_encoded_size(in.size());
    if (needed == 0U) {
        return std::unexpected(Error::Format);
    }
    if (out.size() < needed) {
        return std::unexpected(Error::NoMem);
    }

    std::size_t oi = 0U;
    std::size_t i = 0U;
    while (i + 3U <= in.size()) {
        const std::uint32_t v = (static_cast<std::uint32_t>(in[i]) << 16U) |
                                (static_cast<std::uint32_t>(in[i + 1U]) << 8U) |
                                static_cast<std::uint32_t>(in[i + 2U]);
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 18U) & 0x3FU));
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 12U) & 0x3FU));
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 6U) & 0x3FU));
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>(v & 0x3FU));
        i += 3U;
    }

    const std::size_t rem = in.size() - i;
    if (rem == 1U) {
        const std::uint32_t v = static_cast<std::uint32_t>(in[i]) << 16U;
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 18U) & 0x3FU));
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 12U) & 0x3FU));
        out[oi++] = '=';
        out[oi++] = '=';
    } else if (rem == 2U) {
        const std::uint32_t v = (static_cast<std::uint32_t>(in[i]) << 16U) |
                                (static_cast<std::uint32_t>(in[i + 1U]) << 8U);
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 18U) & 0x3FU));
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 12U) & 0x3FU));
        out[oi++] = encode_sextet_ct(static_cast<std::uint8_t>((v >> 6U) & 0x3FU));
        out[oi++] = '=';
    }
    return oi;
}

Result<std::size_t> decode_base64(std::string_view in,
                                  std::span<std::uint8_t> out) noexcept {
    if (in.empty()) {
        return std::size_t{0U};
    }
    if ((in.size() % 4U) != 0U) {
        return std::unexpected(Error::Format);
    }

    std::size_t pad = 0U;
    if (in[in.size() - 1U] == '=') {
        ++pad;
        if (in[in.size() - 2U] == '=') {
            ++pad;
        }
    }
    const std::size_t decoded_len = (in.size() / 4U) * 3U - pad;
    if (out.size() < decoded_len) {
        return std::unexpected(Error::NoMem);
    }

    std::size_t oi = 0U;
    const std::size_t n = in.size();
    for (std::size_t i = 0U; i < n; i += 4U) {
        const bool is_last = (i + 4U == n);
        const char c0 = in[i];
        const char c1 = in[i + 1U];
        const char c2 = in[i + 2U];
        const char c3 = in[i + 3U];

        const int v0 = decode_char(c0);
        const int v1 = decode_char(c1);
        if (v0 < 0 || v1 < 0) {
            return std::unexpected(Error::Format);
        }

        if (is_last && pad == 2U) {
            if (c2 != '=' || c3 != '=') {
                return std::unexpected(Error::Format);
            }
            // Low 4 bits of v1 must be zero (canonical RFC 4648 encoding).
            if ((v1 & 0x0F) != 0) {
                return std::unexpected(Error::Format);
            }
            const std::uint32_t v = (static_cast<std::uint32_t>(v0) << 18U) |
                                    (static_cast<std::uint32_t>(v1) << 12U);
            out[oi++] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
        } else if (is_last && pad == 1U) {
            const int v2 = decode_char(c2);
            if (v2 < 0 || c3 != '=') {
                return std::unexpected(Error::Format);
            }
            // Low 2 bits of v2 must be zero (canonical RFC 4648 encoding).
            if ((v2 & 0x03) != 0) {
                return std::unexpected(Error::Format);
            }
            const std::uint32_t v = (static_cast<std::uint32_t>(v0) << 18U) |
                                    (static_cast<std::uint32_t>(v1) << 12U) |
                                    (static_cast<std::uint32_t>(v2) << 6U);
            out[oi++] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
            out[oi++] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
        } else {
            const int v2 = decode_char(c2);
            const int v3 = decode_char(c3);
            if (v2 < 0 || v3 < 0) {
                return std::unexpected(Error::Format);
            }
            const std::uint32_t v = (static_cast<std::uint32_t>(v0) << 18U) |
                                    (static_cast<std::uint32_t>(v1) << 12U) |
                                    (static_cast<std::uint32_t>(v2) << 6U) |
                                    static_cast<std::uint32_t>(v3);
            out[oi++] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
            out[oi++] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
            out[oi++] = static_cast<std::uint8_t>(v & 0xFFU);
        }
    }
    return oi;
}

Result<std::size_t> armor_encoded_size(std::string_view label, std::size_t raw_len) noexcept {
    if (!is_valid_label(label)) {
        return std::unexpected(Error::Usage);
    }
    const std::size_t b64_len = base64_encoded_size(raw_len);
    if (raw_len > 0U && b64_len == 0U) {
        return std::unexpected(Error::Format);
    }
    const std::size_t lines = (b64_len == 0U) ? 0U : ((b64_len - 1U) / ArmorWrapColumns + 1U);
    const std::size_t hdr_len = BeginPrefix.size() + label.size() + BoundarySuffix.size() + 1U;
    const std::size_t ftr_len = EndPrefix.size() + label.size() + BoundarySuffix.size() + 1U;
    std::size_t total = 0U;
    if (!codec::checked_add(hdr_len, ftr_len, total) ||
        !codec::checked_add(total, b64_len, total) ||
        !codec::checked_add(total, lines, total)) {
        return std::unexpected(Error::Format);
    }
    return total;
}

Result<std::size_t> encode_armor(std::string_view label, std::span<const std::uint8_t> in,
                                 std::span<char> out) noexcept {
    auto needed = armor_encoded_size(label, in.size());
    if (!needed.has_value()) {
        return std::unexpected(needed.error());
    }
    if (out.size() < *needed) {
        return std::unexpected(Error::NoMem);
    }

    std::size_t pos = 0U;
    auto append = [&](std::string_view sv) noexcept {
        std::copy(sv.begin(), sv.end(), out.begin() + static_cast<std::ptrdiff_t>(pos));
        pos += sv.size();
    };

    append(BeginPrefix);
    append(label);
    append(BoundarySuffix);
    out[pos++] = '\n';

    // Encode in 48-byte raw blocks -> 64-character Base64 lines.
    constexpr std::size_t RawPerLine = (ArmorWrapColumns / 4U) * 3U; // 48
    std::size_t offset = 0U;
    while (offset < in.size()) {
        const std::size_t take = std::min(RawPerLine, in.size() - offset);
        auto enc = encode_base64(in.subspan(offset, take), out.subspan(pos));
        if (!enc.has_value()) {
            return std::unexpected(enc.error());
        }
        pos += *enc;
        out[pos++] = '\n';
        offset += take;
    }

    append(EndPrefix);
    append(label);
    append(BoundarySuffix);
    out[pos++] = '\n';
    return pos;
}

Result<std::size_t> decode_armor(std::string_view label, std::string_view in,
                                 std::span<std::uint8_t> out) noexcept {
    if (!is_valid_label(label)) {
        return std::unexpected(Error::Usage);
    }

    // Trim leading/trailing ASCII whitespace only.
    while (!in.empty() && is_outer_ws(in.front())) {
        in.remove_prefix(1U);
    }
    while (!in.empty() && is_outer_ws(in.back())) {
        in.remove_suffix(1U);
    }

    const std::size_t begin_len = BeginPrefix.size() + label.size() + BoundarySuffix.size();
    const std::size_t end_len = EndPrefix.size() + label.size() + BoundarySuffix.size();
    if (in.size() < begin_len + end_len) {
        return std::unexpected(Error::Format);
    }

    if (!in.starts_with(BeginPrefix) ||
        in.substr(BeginPrefix.size(), label.size()) != label ||
        in.substr(BeginPrefix.size() + label.size(), BoundarySuffix.size()) != BoundarySuffix) {
        return std::unexpected(Error::Format);
    }
    in.remove_prefix(begin_len);
    if (in.starts_with("\r\n")) {
        in.remove_prefix(2U);
    } else if (in.starts_with("\n")) {
        in.remove_prefix(1U);
    } else {
        return std::unexpected(Error::Format);
    }

    if (in.size() < end_len ||
        in.substr(in.size() - end_len, EndPrefix.size()) != EndPrefix ||
        in.substr(in.size() - end_len + EndPrefix.size(), label.size()) != label ||
        in.substr(in.size() - BoundarySuffix.size()) != BoundarySuffix) {
        return std::unexpected(Error::Format);
    }
    in.remove_suffix(end_len);

    // Non-empty armored body must end with a line break before -----END <LABEL>-----.
    if (!in.empty() && in.back() != '\n') {
        return std::unexpected(Error::Format);
    }

    // Decode body in 4-character quanta while skipping '\r' and '\n'.
    std::array<char, 4> quantum{};
    std::size_t qlen = 0U;
    std::size_t written = 0U;
    bool seen_pad = false;
    std::size_t idx = 0U;

    for (; idx < in.size(); ++idx) {
        const char ch = in[idx];
        if (ch == '\r' || ch == '\n') {
            continue;
        }
        if (seen_pad && ch != '=') {
            return std::unexpected(Error::Format);
        }
        if (ch == '=') {
            seen_pad = true;
        }
        quantum[qlen++] = ch;
        if (qlen == 4U) {
            const auto dec =
                decode_base64(std::string_view{quantum.data(), 4U}, out.subspan(written));
            if (!dec.has_value()) {
                return std::unexpected(dec.error());
            }
            written += *dec;
            qlen = 0U;
            if (seen_pad) {
                ++idx;
                break;
            }
        }
    }

    if (qlen != 0U) {
        return std::unexpected(Error::Format);
    }
    // Reject any non-newline trailing characters after a padded final quantum in a single pass.
    for (; idx < in.size(); ++idx) {
        if (in[idx] != '\r' && in[idx] != '\n') {
            return std::unexpected(Error::Format);
        }
    }
    return written;
}

} // namespace fenc::armor
