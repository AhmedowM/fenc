#include <fenc/error.hpp>

namespace fenc {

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
