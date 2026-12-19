#ifndef FENC_ERROR_HPP
#define FENC_ERROR_HPP

#include <expected>
#include <string_view>

namespace fenc {

enum class Error {
    Ok = 0,
    Usage,
    Auth,
    Format,
    Io,
    Unsupported,
    NoMem,
    Exists,
    Cancelled,
    Internal,
};

template <typename T>
using Result = std::expected<T, Error>;

using Status = std::expected<void, Error>;

[[nodiscard]] std::string_view error_message(Error err) noexcept;

} // namespace fenc

#endif // FENC_ERROR_HPP
