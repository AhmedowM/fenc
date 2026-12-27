#include "prompt.hpp"

#include <cstdio>
#include <limits>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace fenc::cli {

namespace {

[[nodiscard]] std::wstring to_wide(std::string_view utf8) noexcept {
    if (utf8.empty() ||
        utf8.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return {};
    }
    const int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0
    );
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
        out.data(), needed
    );
    return out;
}

class EchoGuard {
  public:
    EchoGuard() noexcept : handle_(GetStdHandle(STD_INPUT_HANDLE)) {
        if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr &&
            GetConsoleMode(handle_, &saved_) != 0) {
            const DWORD no_echo = saved_ & ~static_cast<DWORD>(ENABLE_ECHO_INPUT);
            if (SetConsoleMode(handle_, no_echo) != 0) {
                active_ = true;
            }
        }
    }

    ~EchoGuard() noexcept {
        if (active_) {
            SetConsoleMode(handle_, saved_);
        }
    }

    EchoGuard(const EchoGuard&) = delete;
    EchoGuard& operator=(const EchoGuard&) = delete;

  private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    DWORD saved_ = 0U;
    bool active_ = false;
};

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

    HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
    if (h_in == INVALID_HANDLE_VALUE || h_in == nullptr) {
        return std::unexpected(Error::Io);
    }

    std::size_t len = 0;
    bool overflow = false;
    {
        EchoGuard guard;
        std::uint8_t byte = 0U;
        for (;;) {
            DWORD n = 0U;
            if (ReadFile(h_in, &byte, 1U, &n, nullptr) == 0) {
                const DWORD err = GetLastError();
                if (err == ERROR_BROKEN_PIPE || err == ERROR_HANDLE_EOF) {
                    break;
                }
                crypto.secure_zero(buf->span());
                std::fputc('\n', stderr);
                return std::unexpected(Error::Io);
            }
            if (n == 0U || byte == '\n' || byte == '\r') {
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

Result<SecretBuffer> read_key_file(
    std::string_view path,
    std::size_t max_bytes,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::size_t& out_len
) noexcept {
    out_len = 0;
    const std::wstring wpath = to_wide(path);
    if (wpath.empty()) {
        return std::unexpected(Error::Usage);
    }
    HANDLE h = CreateFileW(
        wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr
    );
    if (h == INVALID_HANDLE_VALUE) {
        return std::unexpected(Error::Io);
    }

    BY_HANDLE_FILE_INFORMATION fi{};
    if (GetFileInformationByHandle(h, &fi) == 0 ||
        GetFileType(h) != FILE_TYPE_DISK ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
        CloseHandle(h);
        return std::unexpected(Error::Io);
    }

    auto buf = SecretBuffer::create(max_bytes + 1U, alloc);
    if (!buf.has_value()) {
        CloseHandle(h);
        return std::unexpected(buf.error());
    }

    std::size_t got = 0U;
    const std::size_t cap = max_bytes + 1U;
    while (got < cap) {
        const std::size_t rem = cap - got;
        const DWORD want = rem > static_cast<std::size_t>(MAXDWORD)
                               ? MAXDWORD
                               : static_cast<DWORD>(rem);
        DWORD n = 0U;
        if (ReadFile(h, buf->data() + got, want, &n, nullptr) == 0) {
            CloseHandle(h);
            crypto.secure_zero(buf->span());
            return std::unexpected(Error::Io);
        }
        if (n == 0U) {
            break;
        }
        got += static_cast<std::size_t>(n);
    }
    CloseHandle(h);

    if (got == 0U || got > max_bytes) {
        crypto.secure_zero(buf->span());
        return std::unexpected(Error::Format);
    }
    out_len = got;
    return buf;
}

} // namespace fenc::cli
