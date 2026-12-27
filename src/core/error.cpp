#include <fenc/error.hpp>
#include <fenc/secret.hpp>

#include <cstdint>
#include <cstring>

namespace fenc {

namespace detail {

void fallback_secure_zero(std::span<std::uint8_t> buf) noexcept {
    if (buf.empty()) {
        return;
    }
    using MemsetFn = void* (*)(void*, int, std::size_t);
    static volatile MemsetFn kVolatileMemset = &std::memset;
    kVolatileMemset(buf.data(), 0, buf.size());
}

bool constant_time_equal(std::span<const std::uint8_t> a,
                         std::span<const std::uint8_t> b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    volatile std::uint8_t diff = 0U;
    for (std::size_t i = 0U; i < a.size(); ++i) {
        diff = static_cast<std::uint8_t>(diff | static_cast<std::uint8_t>(a[i] ^ b[i]));
    }
    return diff == 0U;
}

} // namespace detail

std::string_view error_message(Error err) noexcept {
    switch (err) {
    case Error::Ok:
        return "ok";
    case Error::Usage:
        return "invalid usage or argument";
    case Error::Auth:
        return "authentication failed";
    case Error::Format:
        return "invalid container format";
    case Error::Io:
        return "i/o error";
    case Error::Unsupported:
        return "unsupported version or algorithm";
    case Error::NoMem:
        return "insufficient memory or budget exceeded";
    case Error::Exists:
        return "destination already exists";
    case Error::Cancelled:
        return "operation cancelled";
    case Error::Internal:
        return "internal error";
    }
    return "unknown error";
}

} // namespace fenc
