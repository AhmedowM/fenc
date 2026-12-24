/**
 * @file error.hpp
 * @brief Error codes, `std::expected` result aliases, and human-readable diagnostics.
 */
#ifndef FENC_ERROR_HPP
#define FENC_ERROR_HPP

#include <expected>
#include <string_view>

namespace fenc {

/**
 * @brief Status and error codes returned by all `fenc` operations.
 *
 * The library is compiled with `-fno-exceptions` (`/EHs-c-`); all fallible
 * functions report failures exclusively through @ref Result or @ref Status.
 */
enum class Error {
    Ok = 0,      ///< Operation succeeded.
    Usage,       ///< Invalid argument, null pointer, or invalid caller configuration.
    Auth,        ///< Authentication tag, password, key, or integrity trailer check failed.
    Format,      ///< Malformed header, truncated stream, oversized length, or trailing bytes.
    Io,          ///< Underlying reader, writer, or filesystem operation failed.
    Unsupported, ///< Unknown format version, mode, algorithm ID, or unsupported KDF setting.
    NoMem,       ///< Allocation failed or KDF memory exceeded `max_mem_kib`.
    Exists,      ///< Destination file already exists (atomic no-overwrite policy).
    Cancelled,   ///< Operation was cancelled by the caller.
    Internal,    ///< Unexpected cryptographic backend or internal failure.
};

/**
 * @brief Value-or-error return type used by fallible `fenc` APIs.
 * @tparam T Value type produced on success.
 */
template <typename T> using Result = std::expected<T, Error>;

/**
 * @brief Void-or-error return type used by fallible operations without a payload.
 */
using Status = std::expected<void, Error>;

/**
 * @brief Returns a static, null-terminated human-readable description for @p err.
 * @param err Error code to describe.
 * @return Non-empty static string view describing @p err.
 */
[[nodiscard]] std::string_view error_message(Error err) noexcept;

} // namespace fenc

#endif // FENC_ERROR_HPP
