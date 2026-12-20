#include "prompt.hpp"

#include <cstdio>
#include <cstring>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

namespace fenc::cli {

namespace {

void set_terminal_echo(bool enabled) noexcept {
#ifdef _WIN32
    HANDLE h = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    if (h != INVALID_HANDLE_VALUE && GetConsoleMode(h, &mode) != 0) {
        if (enabled) {
            mode |= ENABLE_ECHO_INPUT;
        } else {
            mode &= ~static_cast<DWORD>(ENABLE_ECHO_INPUT);
        }
        SetConsoleMode(h, mode);
    }
#else
    termios t{};
    if (tcgetattr(STDIN_FILENO, &t) == 0) {
        if (enabled) {
            t.c_lflag |= static_cast<tcflag_t>(ECHO);
        } else {
            t.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        }
        tcsetattr(STDIN_FILENO, TCSANOW, &t);
    }
#endif
}

} // namespace

Result<SecretBuffer> read_password(
    std::string_view prompt,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::size_t& out_len
) noexcept {
    out_len = 0;
    auto buf = SecretBuffer::create(kMaxPasswordBytes, alloc);
    if (!buf.has_value()) {
        return std::unexpected(buf.error());
    }

    std::fwrite(prompt.data(), 1U, prompt.size(), stderr);
    std::fflush(stderr);

    set_terminal_echo(false);
    std::size_t len = 0;
    int ch = 0;
    while ((ch = std::fgetc(stdin)) != EOF && ch != '\n' && ch != '\r') {
        if (len >= kMaxPasswordBytes) {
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
    std::string path_str{path};
    std::FILE* fp = nullptr;
#ifdef _WIN32
    if (fopen_s(&fp, path_str.c_str(), "rb") != 0) {
        fp = nullptr;
    }
#else
    fp = std::fopen(path_str.c_str(), "rb");
#endif
    if (fp == nullptr) {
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
