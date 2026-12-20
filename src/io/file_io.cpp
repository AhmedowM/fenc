#include <fenc/io.hpp>

#include <fenc/limits.hpp>

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <cerrno>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fenc::io {

namespace {

#ifdef _WIN32

[[nodiscard]] std::wstring to_wide(std::string_view utf8) noexcept {
    if (utf8.empty()) {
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

class WinFileReader final : public Reader {
public:
    WinFileReader() noexcept = default;
    ~WinFileReader() noexcept override { close(); }

    WinFileReader(const WinFileReader&) = delete;
    WinFileReader& operator=(const WinFileReader&) = delete;

    [[nodiscard]] Status open(std::string_view path) noexcept {
        const std::wstring wpath = to_wide(path);
        if (wpath.empty()) {
            return std::unexpected(Error::Usage);
        }
        handle_ = CreateFileW(
            wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, nullptr
        );
        if (handle_ == INVALID_HANDLE_VALUE) {
            return std::unexpected(Error::Io);
        }
        return {};
    }

    Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        if (handle_ == INVALID_HANDLE_VALUE) {
            return std::unexpected(Error::Io);
        }
        if (dst.empty()) {
            return std::size_t{0};
        }
        const DWORD chunk =
            dst.size() > static_cast<std::size_t>(MAXDWORD) ? MAXDWORD : static_cast<DWORD>(dst.size());
        DWORD read_bytes = 0;
        if (ReadFile(handle_, dst.data(), chunk, &read_bytes, nullptr) == 0) {
            return std::unexpected(Error::Io);
        }
        return static_cast<std::size_t>(read_bytes);
    }

    void close() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
};

// Atomic temp-file writer: creates a unique sibling temp file, flushes via
// FlushFileBuffers, and publishes with MoveFileExW (no MOVEFILE_REPLACE_EXISTING).
class AtomicFileWriter final : public Writer {
public:
    AtomicFileWriter() noexcept = default;
    ~AtomicFileWriter() noexcept override { abort(); }

    AtomicFileWriter(const AtomicFileWriter&) = delete;
    AtomicFileWriter& operator=(const AtomicFileWriter&) = delete;

    [[nodiscard]] Status open(CryptoPort& crypto, std::string_view dst_path) noexcept {
        dst_w_ = to_wide(dst_path);
        if (dst_w_.empty()) {
            return std::unexpected(Error::Usage);
        }

        // Fail fast if destination already exists.
        if (GetFileAttributesW(dst_w_.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return std::unexpected(Error::Exists);
        }

        std::uint8_t rnd[8]{};
        if (auto st = crypto.random_bytes(rnd); !st.has_value()) {
            return st;
        }
        static constexpr wchar_t kHex[] = L"0123456789abcdef";
        tmp_w_ = dst_w_ + L".fenc-tmp-";
        for (const auto b : rnd) {
            tmp_w_.push_back(kHex[(b >> 4U) & 0x0FU]);
            tmp_w_.push_back(kHex[b & 0x0FU]);
        }

        handle_ = CreateFileW(
            tmp_w_.c_str(), GENERIC_WRITE, 0, nullptr,
            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr
        );
        if (handle_ == INVALID_HANDLE_VALUE) {
            tmp_w_.clear();
            return std::unexpected(Error::Io);
        }
        return {};
    }

    Status write(std::span<const std::uint8_t> src) noexcept override {
        if (handle_ == INVALID_HANDLE_VALUE) {
            return std::unexpected(Error::Io);
        }
        std::size_t offset = 0;
        while (offset < src.size()) {
            const std::size_t rem = src.size() - offset;
            const DWORD chunk = rem > static_cast<std::size_t>(MAXDWORD) ? MAXDWORD : static_cast<DWORD>(rem);
            DWORD written = 0;
            if (WriteFile(handle_, src.data() + offset, chunk, &written, nullptr) == 0 ||
                written == 0) {
                return std::unexpected(Error::Io);
            }
            offset += static_cast<std::size_t>(written);
        }
        return {};
    }

    [[nodiscard]] Status commit() noexcept {
        if (handle_ == INVALID_HANDLE_VALUE) {
            return std::unexpected(Error::Io);
        }
        if (FlushFileBuffers(handle_) == 0) {
            abort();
            return std::unexpected(Error::Io);
        }
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;

        // No MOVEFILE_REPLACE_EXISTING: never overwrite an existing file.
        if (MoveFileExW(tmp_w_.c_str(), dst_w_.c_str(), MOVEFILE_WRITE_THROUGH) == 0) {
            const DWORD err = GetLastError();
            DeleteFileW(tmp_w_.c_str());
            tmp_w_.clear();
            if (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS) {
                return std::unexpected(Error::Exists);
            }
            return std::unexpected(Error::Io);
        }
        tmp_w_.clear();
        return {};
    }

    void abort() noexcept {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
        if (!tmp_w_.empty()) {
            DeleteFileW(tmp_w_.c_str());
            tmp_w_.clear();
        }
    }

private:
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    std::wstring dst_w_;
    std::wstring tmp_w_;
};

#else // POSIX

class PosixFileReader final : public Reader {
public:
    PosixFileReader() noexcept = default;
    ~PosixFileReader() noexcept override { close(); }

    PosixFileReader(const PosixFileReader&) = delete;
    PosixFileReader& operator=(const PosixFileReader&) = delete;

    [[nodiscard]] Status open(std::string_view path) noexcept {
        const std::string p{path};
        fd_ = ::open(p.c_str(), O_RDONLY | O_CLOEXEC);
        if (fd_ < 0) {
            return std::unexpected(Error::Io);
        }
        return {};
    }

    Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        if (fd_ < 0) {
            return std::unexpected(Error::Io);
        }
        for (;;) {
            const ssize_t n = ::read(fd_, dst.data(), dst.size());
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(Error::Io);
            }
            return static_cast<std::size_t>(n);
        }
    }

    void close() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
    }

private:
    int fd_ = -1;
};

class AtomicFileWriter final : public Writer {
public:
    AtomicFileWriter() noexcept = default;
    ~AtomicFileWriter() noexcept override { abort(); }

    AtomicFileWriter(const AtomicFileWriter&) = delete;
    AtomicFileWriter& operator=(const AtomicFileWriter&) = delete;

    [[nodiscard]] Status open(CryptoPort& crypto, std::string_view dst_path) noexcept {
        dst_ = std::string{dst_path};
        struct stat st{};
        if (::lstat(dst_.c_str(), &st) == 0) {
            return std::unexpected(Error::Exists);
        }
        std::uint8_t rnd[8]{};
        if (auto res = crypto.random_bytes(rnd); !res.has_value()) {
            return res;
        }
        static constexpr char kHex[] = "0123456789abcdef";
        tmp_ = dst_ + ".fenc-tmp-";
        for (const auto b : rnd) {
            tmp_.push_back(kHex[(b >> 4U) & 0x0FU]);
            tmp_.push_back(kHex[b & 0x0FU]);
        }
        fd_ = ::open(tmp_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        if (fd_ < 0) {
            tmp_.clear();
            return std::unexpected(Error::Io);
        }
        return {};
    }

    Status write(std::span<const std::uint8_t> src) noexcept override {
        if (fd_ < 0) {
            return std::unexpected(Error::Io);
        }
        std::size_t offset = 0;
        while (offset < src.size()) {
            const ssize_t n = ::write(fd_, src.data() + offset, src.size() - offset);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                return std::unexpected(Error::Io);
            }
            offset += static_cast<std::size_t>(n);
        }
        return {};
    }

    [[nodiscard]] Status commit() noexcept {
        if (fd_ < 0) {
            return std::unexpected(Error::Io);
        }
        if (::fsync(fd_) != 0) {
            abort();
            return std::unexpected(Error::Io);
        }
        ::close(fd_);
        fd_ = -1;

        // link() fails with EEXIST if dst_ already exists (never overwrites).
        if (::link(tmp_.c_str(), dst_.c_str()) != 0) {
            const int err = errno;
            ::unlink(tmp_.c_str());
            tmp_.clear();
            return std::unexpected(err == EEXIST ? Error::Exists : Error::Io);
        }
        ::unlink(tmp_.c_str());
        tmp_.clear();
        return {};
    }

    void abort() noexcept {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        if (!tmp_.empty()) {
            ::unlink(tmp_.c_str());
            tmp_.clear();
        }
    }

private:
    int fd_ = -1;
    std::string dst_;
    std::string tmp_;
};

using WinFileReader = PosixFileReader;

#endif // _WIN32

} // namespace

Status encrypt_file(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    std::string_view src_path,
    std::string_view dst_path
) noexcept {
    WinFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    AtomicFileWriter writer;
    if (auto st = writer.open(crypto, dst_path); !st.has_value()) {
        return st;
    }
    if (auto st = encrypt_stream(crypto, alloc, opts, reader, writer); !st.has_value()) {
        writer.abort();
        return st;
    }
    return writer.commit();
}

Status decrypt_file(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    std::string_view src_path,
    std::string_view dst_path
) noexcept {
    WinFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    AtomicFileWriter writer;
    if (auto st = writer.open(crypto, dst_path); !st.has_value()) {
        return st;
    }
    if (auto st = decrypt_stream(crypto, alloc, opts, reader, writer); !st.has_value()) {
        writer.abort();
        return st;
    }
    return writer.commit();
}

Result<HeaderInfo> inspect_file(std::string_view path) noexcept {
    WinFileReader reader;
    if (auto st = reader.open(path); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return inspect_header(reader);
}

} // namespace fenc::io
