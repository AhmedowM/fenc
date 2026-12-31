#include <fenc/io.hpp>

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

namespace fenc::io {

namespace {

[[nodiscard]] std::wstring to_wide(std::string_view utf8) noexcept {
    if (utf8.empty() || utf8.size() > static_cast<std::size_t>((std::numeric_limits<int>::max)())) {
        return {};
    }
    const int needed = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(),
                                           static_cast<int>(utf8.size()), nullptr, 0);
    if (needed <= 0) {
        return {};
    }
    std::wstring out(static_cast<std::size_t>(needed), L'\0');
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8.data(), static_cast<int>(utf8.size()),
                        out.data(), needed);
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
        handle_ = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN |
                                  FILE_FLAG_OPEN_REPARSE_POINT,
                              nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            return std::unexpected(Error::Io);
        }
        BY_HANDLE_FILE_INFORMATION fi{};
        if (GetFileInformationByHandle(handle_, &fi) == 0 ||
            GetFileType(handle_) != FILE_TYPE_DISK ||
            (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U ||
            (fi.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) {
            close();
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
        const DWORD chunk = dst.size() > static_cast<std::size_t>(MAXDWORD)
                                ? MAXDWORD
                                : static_cast<DWORD>(dst.size());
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
class WinAtomicFileWriter final : public Writer {
  public:
    WinAtomicFileWriter() noexcept = default;
    ~WinAtomicFileWriter() noexcept override { abort(); }

    WinAtomicFileWriter(const WinAtomicFileWriter&) = delete;
    WinAtomicFileWriter& operator=(const WinAtomicFileWriter&) = delete;

    [[nodiscard]] Status open(CryptoPort& crypto, std::string_view dst_path) noexcept {
        dst_w_ = to_wide(dst_path);
        if (dst_w_.empty()) {
            return std::unexpected(Error::Usage);
        }
        if (GetFileAttributesW(dst_w_.c_str()) != INVALID_FILE_ATTRIBUTES) {
            return std::unexpected(Error::Exists);
        }

        std::uint8_t rnd[8]{};
        if (auto st = crypto.random_bytes(rnd); !st.has_value()) {
            return st;
        }
        static constexpr wchar_t Hex[] = L"0123456789abcdef";
        tmp_w_ = dst_w_ + L".fenc-tmp-";
        for (const auto b : rnd) {
            tmp_w_.push_back(Hex[(b >> 4U) & 0x0FU]);
            tmp_w_.push_back(Hex[b & 0x0FU]);
        }

        handle_ = CreateFileW(tmp_w_.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                              FILE_ATTRIBUTE_NORMAL, nullptr);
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
            const DWORD chunk =
                rem > static_cast<std::size_t>(MAXDWORD) ? MAXDWORD : static_cast<DWORD>(rem);
            DWORD written = 0;
            if (WriteFile(handle_, src.data() + offset, chunk, &written, nullptr) == 0 ||
                written == 0) {
                return std::unexpected(Error::Io);
            }
            offset += static_cast<std::size_t>(written);
        }
        return {};
    }

    [[nodiscard]] Status commit(bool fsync) noexcept {
        if (handle_ == INVALID_HANDLE_VALUE) {
            return std::unexpected(Error::Io);
        }
        if (fsync && FlushFileBuffers(handle_) == 0) {
            abort();
            return std::unexpected(Error::Io);
        }
        CloseHandle(handle_);
        handle_ = INVALID_HANDLE_VALUE;

        // No MOVEFILE_REPLACE_EXISTING: never overwrite an existing file.
        const DWORD move_flags = fsync ? MOVEFILE_WRITE_THROUGH : 0U;
        if (MoveFileExW(tmp_w_.c_str(), dst_w_.c_str(), move_flags) == 0) {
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

} // namespace

Status FileEngine::encrypt(const EncryptOptions& opts, std::string_view src_path,
                           std::string_view dst_path) const noexcept {
    WinFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    WinAtomicFileWriter writer;
    if (auto st = writer.open(engine_.crypto(), dst_path); !st.has_value()) {
        return st;
    }
    if (auto st = engine_.encrypt_stream(opts, reader, writer); !st.has_value()) {
        writer.abort();
        return st;
    }
    return writer.commit(fsync_);
}

Status FileEngine::decrypt(const DecryptOptions& opts, std::string_view src_path,
                           std::string_view dst_path) const noexcept {
    WinFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    WinAtomicFileWriter writer;
    if (auto st = writer.open(engine_.crypto(), dst_path); !st.has_value()) {
        return st;
    }
    if (auto st = engine_.decrypt_stream(opts, reader, writer); !st.has_value()) {
        writer.abort();
        return st;
    }
    return writer.commit(fsync_);
}

Result<HeaderInfo> FileEngine::inspect(std::string_view path) noexcept {
    WinFileReader reader;
    if (auto st = reader.open(path); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return Engine::inspect_header(reader);
}

Status FileEngine::verify(const DecryptOptions& opts, std::string_view src_path) const noexcept {
    WinFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    return engine_.verify_stream(opts, reader);
}

Status FileEngine::transform(std::string_view src_path, std::string_view dst_path,
                             Status (*fn)(void* ctx, Reader& reader, Writer& writer) noexcept,
                             void* ctx) const noexcept {
    if (fn == nullptr) {
        return std::unexpected(Error::Usage);
    }
    WinFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    WinAtomicFileWriter writer;
    if (auto st = writer.open(engine_.crypto(), dst_path); !st.has_value()) {
        return st;
    }
    if (auto st = fn(ctx, reader, writer); !st.has_value()) {
        writer.abort();
        return st;
    }
    return writer.commit(fsync_);
}

Status FileEngine::with_reader(std::string_view src_path,
                               Status (*fn)(void* ctx, Reader& reader) noexcept,
                               void* ctx) noexcept {
    if (fn == nullptr) {
        return std::unexpected(Error::Usage);
    }
    WinFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    return fn(ctx, reader);
}

} // namespace fenc::io
