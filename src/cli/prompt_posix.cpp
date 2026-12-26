#include "prompt.hpp"

#include <cstdio>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <termios.h>
#include <unistd.h>

namespace fenc::cli {

namespace {

void set_terminal_echo(bool enabled) noexcept {
    termios t{};
    if (tcgetattr(STDIN_FILENO, &t) == 0) {
        if (enabled) {
            t.c_lflag |= static_cast<tcflag_t>(ECHO);
        } else {
            t.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        }
        tcsetattr(STDIN_FILENO, TCSANOW, &t);
    }
}

} // namespace

Result<SecretBuffer> read_password(
    std::string_view prompt,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::size_t& out_len
) noexcept {
    out_len = 0;
    auto buf = SecretBuffer::create(MaxPasswordBytes, alloc);
    if (!buf.has_value()) {
        return std::unexpected(buf.error());
    }

    std::fwrite(prompt.data(), 1U, prompt.size(), stderr);
    std::fflush(stderr);

    set_terminal_echo(false);
    std::size_t len = 0;
    int ch = 0;
    while ((ch = std::fgetc(stdin)) != EOF && ch != '\n' && ch != '\r') {
        if (len >= MaxPasswordBytes) {
            set_terminal_echo(true);
            std::fputc('\n', stderr);
            crypto.secure_zero(buf->span());
            return std::unexpected(Error::Format);
        }
        buf->span()[len++] = static_cast<std::uint8_t>(ch);
    }
    set_terminal_echo(true);
    std::fputc('\n', stderr);

    if (len == 0U) {
        crypto.secure_zero(buf->span());
        return std::unexpected(Error::Usage);
    }
    out_len = len;
    return buf;
}

Result<SecretBuffer> read_key_file(
    std::string_view path,
    std::size_t max_bytes,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::size_t& out_len
) noexcept {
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
    std::FILE* fp = ::fdopen(fd, "rb");
    if (fp == nullptr) {
        ::close(fd);
        return std::unexpected(Error::Io);
    }

    auto buf = SecretBuffer::create(max_bytes + 1U, alloc);
    if (!buf.has_value()) {
        std::fclose(fp);
        return std::unexpected(buf.error());
    }

    const std::size_t got = std::fread(buf->data(), 1U, max_bytes + 1U, fp);
    const bool read_err = std::ferror(fp) != 0;
    std::fclose(fp);

    if (read_err) {
        crypto.secure_zero(buf->span());
        return std::unexpected(Error::Io);
    }
    if (got == 0U || got > max_bytes) {
        crypto.secure_zero(buf->span());
        return std::unexpected(Error::Format);
    }
    out_len = got;
    return buf;
}

} // namespace fenc::cli
