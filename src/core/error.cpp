#include <fenc/error.hpp>
#include <fenc/secret.hpp>

#include <cstdint>

namespace fenc {

namespace detail {

void fallback_secure_zero(std::span<std::uint8_t> buf) noexcept {
    volatile std::uint8_t* p = buf.data();
    std::size_t n = buf.size();
    while (n > 0U && (reinterpret_cast<std::uintptr_t>(p) & (alignof(std::uint64_t) - 1U)) != 0U) {
        *p++ = 0U;
        --n;
    }
    auto* pw = reinterpret_cast<volatile std::uint64_t*>(p);
    while (n >= sizeof(std::uint64_t)) {
        *pw++ = 0ULL;
        n -= sizeof(std::uint64_t);
    }
    p = reinterpret_cast<volatile std::uint8_t*>(pw);
    while (n > 0U) {
        *p++ = 0U;
        --n;
    }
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
