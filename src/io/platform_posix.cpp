#include <fenc/io.hpp>

#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace fenc::io {

namespace {

[[nodiscard]] int sync_fd(int fd) noexcept {
#ifdef F_FULLFSYNC
    if (::fcntl(fd, F_FULLFSYNC) == 0) {
        return 0;
    }
#endif
    return ::fsync(fd);
}

void sync_parent_dir(const std::string& path) noexcept {
    const std::size_t slash = path.find_last_of('/');
    const std::string dir = (slash == std::string::npos) ? "." : (slash == 0 ? "/" : path.substr(0, slash));
    const int dir_fd = ::open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dir_fd >= 0) {
        (void)sync_fd(dir_fd);
        ::close(dir_fd);
    }
}

class PosixFileReader final : public Reader {
public:
    PosixFileReader() noexcept = default;
    ~PosixFileReader() noexcept override { close(); }

    PosixFileReader(const PosixFileReader&) = delete;
    PosixFileReader& operator=(const PosixFileReader&) = delete;

    [[nodiscard]] Status open(std::string_view path) noexcept {
        const std::string p{path};
        fd_ = ::open(p.c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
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

// Atomic temp-file writer: O_CREAT | O_EXCL | O_NOFOLLOW | 0600, durable fsync
// (F_FULLFSYNC on macOS), link()-based no-replace publish, and parent-dir fsync.
class PosixAtomicFileWriter final : public Writer {
public:
    PosixAtomicFileWriter() noexcept = default;
    ~PosixAtomicFileWriter() noexcept override { abort(); }

    PosixAtomicFileWriter(const PosixAtomicFileWriter&) = delete;
    PosixAtomicFileWriter& operator=(const PosixAtomicFileWriter&) = delete;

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

        fd_ = ::open(tmp_.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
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
        if (sync_fd(fd_) != 0) {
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
        sync_parent_dir(dst_);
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

} // namespace

Status encrypt_file(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const EncryptOptions& opts,
    std::string_view src_path,
    std::string_view dst_path
) noexcept {
    PosixFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    PosixAtomicFileWriter writer;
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
    PosixFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    PosixAtomicFileWriter writer;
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
    PosixFileReader reader;
    if (auto st = reader.open(path); !st.has_value()) {
        return std::unexpected(st.error());
    }
    return inspect_header(reader);
}

Status verify_file(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const DecryptOptions& opts,
    std::string_view src_path
) noexcept {
    PosixFileReader reader;
    if (auto st = reader.open(src_path); !st.has_value()) {
        return st;
    }
    class NullWriter final : public Writer {
    public:
        Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
    } sink;
    return decrypt_stream(crypto, alloc, opts, reader, sink);
}

} // namespace fenc::io
