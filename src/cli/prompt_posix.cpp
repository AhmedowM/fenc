#include "prompt.hpp"

#include <cerrno>
#include <cstdio>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

namespace fenc::cli {

namespace {

class EchoGuard {
  public:
    EchoGuard() noexcept {
        if (::tcgetattr(STDIN_FILENO, &saved_) == 0) {
            termios no_echo = saved_;
            no_echo.c_lflag &= ~static_cast<tcflag_t>(ECHO);
            if (::tcsetattr(STDIN_FILENO, TCSANOW, &no_echo) == 0) {
                active_ = true;
            }
        }
    }

    ~EchoGuard() noexcept {
        if (active_) {
            ::tcsetattr(STDIN_FILENO, TCSANOW, &saved_);
        }
    }

    EchoGuard(const EchoGuard&) = delete;
    EchoGuard& operator=(const EchoGuard&) = delete;

  private:
    termios saved_{};
    bool active_ = false;
};

} // namespace

Result<SecretBuffer> read_password(std::string_view prompt, CryptoPort& crypto, AllocatorPort alloc,
                                   std::size_t& out_len) noexcept {
    out_len = 0;
    auto buf = SecretBuffer::create(MaxPasswordBytes, alloc);
    if (!buf.has_value()) {
        return std::unexpected(buf.error());
    }

    std::fwrite(prompt.data(), 1U, prompt.size(), stderr);
    std::fflush(stderr);

    std::size_t len = 0;
    bool overflow = false;
    {
        EchoGuard guard;
        std::uint8_t byte = 0U;
        for (;;) {
            const ssize_t n = ::read(STDIN_FILENO, &byte, 1U);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                crypto.secure_zero(buf->span());
                std::fputc('\n', stderr);
                return std::unexpected(Error::Io);
            }
            if (n == 0 || byte == '\n' || byte == '\r') {
                break;
            }
            if (len >= MaxPasswordBytes) {
                overflow = true;
                break;
            }
            buf->span()[len++] = byte;
        }
        crypto.secure_zero(std::span<std::uint8_t>{&byte, 1U});
    }
    std::fputc('\n', stderr);

    if (overflow) {
        crypto.secure_zero(buf->span());
        return std::unexpected(Error::Format);
    }
    if (len == 0U) {
        crypto.secure_zero(buf->span());
        return std::unexpected(Error::Usage);
    }
    out_len = len;
    return buf;
}

Result<SecretBuffer> read_key_file(std::string_view path, std::size_t max_bytes, CryptoPort& crypto,
                                   AllocatorPort alloc, std::size_t& out_len) noexcept {
    out_len = 0;
    const std::string path_str{path};
    const int fd = ::open(path_str.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return std::unexpected(Error::Io);
    }
    struct stat st{};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return std::unexpected(Error::Io);
    }

    auto buf = SecretBuffer::create(max_bytes + 1U, alloc);
    if (!buf.has_value()) {
        ::close(fd);
        return std::unexpected(buf.error());
    }

    std::size_t got = 0U;
    while (got < max_bytes + 1U) {
        const ssize_t n = ::read(fd, buf->data() + got, (max_bytes + 1U) - got);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            ::close(fd);
            crypto.secure_zero(buf->span());
            return std::unexpected(Error::Io);
        }
        if (n == 0) {
            break;
        }
        got += static_cast<std::size_t>(n);
    }
    ::close(fd);

    if (got == 0U || got > max_bytes) {
        crypto.secure_zero(buf->span());
        return std::unexpected(Error::Format);
    }
    out_len = got;
    return buf;
}

} // namespace fenc::cli
