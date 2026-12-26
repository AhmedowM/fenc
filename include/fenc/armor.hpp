/**
 * @file armor.hpp
 * @brief Strict RFC 4648 Base64 and PEM-style ASCII armor encoding/decoding.
 *
 * Pure core module with zero OS, filesystem, or third-party dependencies. Suitable for
 * copy-pasteable transport of public keys, detached signatures, and small encrypted blobs
 * over text channels.
 */
#ifndef FENC_ARMOR_HPP
#define FENC_ARMOR_HPP

#include <fenc/error.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>
#include <string_view>

namespace fenc::armor {

/** @brief Line wrap width used by @ref encode_armor (64 Base64 characters per line). */
inline constexpr std::size_t ArmorWrapColumns = 64U;

/**
 * @brief Computes the exact RFC 4648 Base64 encoded length for @p raw_len bytes.
 * @return Encoded byte count, or `0` on overflow (when @p raw_len > 0).
 */
[[nodiscard]] constexpr std::size_t base64_encoded_size(std::size_t raw_len) noexcept {
    if (raw_len == 0U) {
        return 0U;
    }
    const std::size_t max_groups = std::numeric_limits<std::size_t>::max() / 4U;
    const std::size_t groups = (raw_len - 1U) / 3U + 1U;
    if (groups > max_groups) {
        return 0U;
    }
    return groups * 4U;
}

/**
 * @brief Computes an upper bound on the decoded length of a @p b64_len-character Base64 string.
 */
[[nodiscard]] constexpr std::size_t base64_max_decoded_size(std::size_t b64_len) noexcept {
    return (b64_len / 4U) * 3U;
}

/**
 * @brief Encodes @p in as canonical RFC 4648 standard Base64 with `=` padding.
 * @param in Input raw bytes (may be empty).
 * @param[out] out Output character span (must hold at least @ref base64_encoded_size bytes).
 * @return Exact number of characters written, or @ref Error::NoMem if @p out is too small.
 */
[[nodiscard]] Result<std::size_t> encode_base64(std::span<const std::uint8_t> in,
                                                std::span<char> out) noexcept;

/**
 * @brief Strictly decodes canonical RFC 4648 standard Base64 into @p out.
 *
 * Rejects non-multiple-of-4 lengths, invalid alphabet characters, whitespace, misplaced `=`
 * padding, and non-zero trailing padding bits.
 *
 * @param in Base64 input string view (may be empty).
 * @param[out] out Destination byte span.
 * @return Exact number of bytes written, @ref Error::Format on invalid input,
 *         or @ref Error::NoMem if @p out is too small.
 */
[[nodiscard]] Result<std::size_t> decode_base64(std::string_view in,
                                                std::span<std::uint8_t> out) noexcept;

/**
 * @brief Computes an exact upper bound for @ref encode_armor output length.
 * @return Output character count, or `0` if @p label is invalid or length overflows.
 */
[[nodiscard]] Result<std::size_t> armor_encoded_size(std::string_view label,
                                                     std::size_t raw_len) noexcept;

/**
 * @brief Wraps @p in as PEM-style ASCII armor with 64-column Base64 lines:
 *        `-----BEGIN <label>-----\n...\n-----END <label>-----\n`.
 * @param label Non-empty label containing only `[A-Z0-9 -_]`.
 * @param in Raw bytes to encode.
 * @param[out] out Output character span.
 * @return Exact number of characters written into @p out.
 */
[[nodiscard]] Result<std::size_t> encode_armor(std::string_view label,
                                               std::span<const std::uint8_t> in,
                                               std::span<char> out) noexcept;

/**
 * @brief Parses and strictly decodes a PEM-style ASCII armor block produced by @ref encode_armor.
 *
 * Requires exact matching `BEGIN`/`END` @p label lines with no unexpected leading/trailing
 * content outside optional outer ASCII whitespace (` `, `\t`, `\r`, `\n`). Strips `\r`/`\n`
 * inside the Base64 body before strict RFC 4648 decoding.
 *
 * @param label Expected armor label.
 * @param in Armored text input.
 * @param[out] out Destination byte span.
 * @return Exact number of decoded bytes written into @p out.
 */
[[nodiscard]] Result<std::size_t> decode_armor(std::string_view label, std::string_view in,
                                               std::span<std::uint8_t> out) noexcept;

} // namespace fenc::armor

#endif // FENC_ARMOR_HPP
