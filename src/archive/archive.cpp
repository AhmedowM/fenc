#include <fenc/archive.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <span>

namespace fenc::archive {

namespace {

constexpr std::size_t IoChunkBytes = 16384U;

void put_u16_le(std::span<std::uint8_t, 2> dst, std::uint16_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
}

void put_u32_le(std::span<std::uint8_t, 4> dst, std::uint32_t v) noexcept {
    dst[0] = static_cast<std::uint8_t>(v & 0xFFU);
    dst[1] = static_cast<std::uint8_t>((v >> 8U) & 0xFFU);
    dst[2] = static_cast<std::uint8_t>((v >> 16U) & 0xFFU);
    dst[3] = static_cast<std::uint8_t>((v >> 24U) & 0xFFU);
}

void put_u64_le(std::span<std::uint8_t, 8> dst, std::uint64_t v) noexcept {
    for (std::size_t i = 0; i < 8U; ++i) {
        dst[i] = static_cast<std::uint8_t>((v >> (i * 8U)) & 0xFFU);
    }
}

std::uint16_t get_u16_le(std::span<const std::uint8_t, 2> src) noexcept {
    return static_cast<std::uint16_t>(src[0]) |
           static_cast<std::uint16_t>(static_cast<std::uint16_t>(src[1]) << 8U);
}

std::uint32_t get_u32_le(std::span<const std::uint8_t, 4> src) noexcept {
    return static_cast<std::uint32_t>(src[0]) |
           (static_cast<std::uint32_t>(src[1]) << 8U) |
           (static_cast<std::uint32_t>(src[2]) << 16U) |
           (static_cast<std::uint32_t>(src[3]) << 24U);
}

std::uint64_t get_u64_le(std::span<const std::uint8_t, 8> src) noexcept {
    std::uint64_t v = 0U;
    for (std::size_t i = 0; i < 8U; ++i) {
        v |= static_cast<std::uint64_t>(src[i]) << (i * 8U);
    }
    return v;
}

Status read_exact(Reader& r, std::span<std::uint8_t> dst) noexcept {
    std::size_t off = 0U;
    while (off < dst.size()) {
        auto got = r.read(dst.subspan(off));
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            return std::unexpected(Error::Format);
        }
        off += *got;
    }
    return {};
}

bool is_ascii_alpha(char c) noexcept {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

} // namespace

Status validate_entry_path(std::string_view path) noexcept {
    if (path.empty() || path.size() > MaxPathBytes) {
        return std::unexpected(Error::Format);
    }
    if (path.front() == '/' || path.back() == '/') {
        return std::unexpected(Error::Format);
    }
    if (path.size() >= 2U && is_ascii_alpha(path[0]) && path[1] == ':') {
        return std::unexpected(Error::Format);
    }

    std::size_t seg_start = 0U;
    for (std::size_t i = 0U; i <= path.size(); ++i) {
        const bool at_end = (i == path.size());
        const char ch = at_end ? '/' : path[i];
        if (!at_end && (ch == '\0' || ch == '\\')) {
            return std::unexpected(Error::Format);
        }
        if (ch == '/') {
            const std::size_t seg_len = i - seg_start;
            if (seg_len == 0U) {
                return std::unexpected(Error::Format);
            }
            const std::string_view seg = path.substr(seg_start, seg_len);
            if (seg == "." || seg == "..") {
                return std::unexpected(Error::Format);
            }
            seg_start = i + 1U;
        }
    }
    return {};
}

Status ArchiveWriter::begin() noexcept {
    if (started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    std::array<std::uint8_t, 5> hdr{};
    std::copy(Magic.begin(), Magic.end(), hdr.begin());
    hdr[4] = FormatVersion;
    if (auto st = out_.write(hdr); !st.has_value()) {
        return st;
    }
    started_ = true;
    return {};
}

Status ArchiveWriter::add_directory(std::string_view path, std::uint32_t mode) noexcept {
    if (!started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    if (auto st = validate_entry_path(path); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, 15> hdr{};
    hdr[0] = static_cast<std::uint8_t>(EntryKind::Directory);
    put_u16_le(std::span<std::uint8_t, 2>{hdr.data() + 1U, 2U},
               static_cast<std::uint16_t>(path.size()));
    put_u32_le(std::span<std::uint8_t, 4>{hdr.data() + 3U, 4U}, mode & 0777U);
    put_u64_le(std::span<std::uint8_t, 8>{hdr.data() + 7U, 8U}, 0U);

    if (auto st = out_.write(hdr); !st.has_value()) {
        return st;
    }
    return out_.write(
        std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(path.data()),
                                      path.size()}
    );
}

Status ArchiveWriter::add_file(
    std::string_view path,
    std::uint64_t size,
    Reader& data,
    std::uint32_t mode
) noexcept {
    if (!started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    if (auto st = validate_entry_path(path); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, 15> hdr{};
    hdr[0] = static_cast<std::uint8_t>(EntryKind::File);
    put_u16_le(std::span<std::uint8_t, 2>{hdr.data() + 1U, 2U},
               static_cast<std::uint16_t>(path.size()));
    put_u32_le(std::span<std::uint8_t, 4>{hdr.data() + 3U, 4U}, mode & 0777U);
    put_u64_le(std::span<std::uint8_t, 8>{hdr.data() + 7U, 8U}, size);

    if (auto st = out_.write(hdr); !st.has_value()) {
        return st;
    }
    if (auto st = out_.write(
            std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(path.data()),
                                          path.size()}
        );
        !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, IoChunkBytes> buf{};
    std::uint64_t remaining = size;
    while (remaining > 0U) {
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining, buf.size())
        );
        auto got = data.read(std::span<std::uint8_t>{buf.data(), want});
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U || *got > want) {
            return std::unexpected(Error::Format);
        }
        if (auto st = out_.write(std::span<const std::uint8_t>{buf.data(), *got}); !st.has_value()) {
            return st;
        }
        remaining -= *got;
    }
    return {};
}

Status ArchiveWriter::finish() noexcept {
    if (!started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    const std::array<std::uint8_t, 1> eof = {static_cast<std::uint8_t>(EntryKind::EndOfArchive)};
    if (auto st = out_.write(eof); !st.has_value()) {
        return st;
    }
    finished_ = true;
    return {};
}

Status ArchiveReader::begin() noexcept {
    if (started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    std::array<std::uint8_t, 5> hdr{};
    if (auto st = read_exact(in_, hdr); !st.has_value()) {
        return st;
    }
    if (!std::equal(Magic.begin(), Magic.end(), hdr.begin())) {
        return std::unexpected(Error::Format);
    }
    if (hdr[4] != FormatVersion) {
        return std::unexpected(Error::Unsupported);
    }
    started_ = true;
    return {};
}

Status ArchiveReader::next_entry(std::span<char> path_buf, EntryMeta& out) noexcept {
    if (!started_ || finished_ || entry_remaining_ != 0U) {
        return std::unexpected(Error::Usage);
    }
    out = {};

    std::array<std::uint8_t, 1> kind_byte{};
    if (auto st = read_exact(in_, kind_byte); !st.has_value()) {
        return st;
    }
    const auto kind = static_cast<EntryKind>(kind_byte[0]);
    if (kind == EntryKind::EndOfArchive) {
        // Reject trailing bytes after EndOfArchive sentinel.
        std::array<std::uint8_t, 1> extra{};
        auto trailing = in_.read(extra);
        if (!trailing.has_value()) {
            return std::unexpected(trailing.error());
        }
        if (*trailing != 0U) {
            return std::unexpected(Error::Format);
        }
        finished_ = true;
        out.kind = EntryKind::EndOfArchive;
        return {};
    }
    if (kind != EntryKind::File && kind != EntryKind::Directory) {
        return std::unexpected(Error::Format);
    }

    if (entries_seen_ >= limits_.max_entries) {
        return std::unexpected(Error::NoMem);
    }
    entries_seen_ += 1U;

    std::array<std::uint8_t, 14> meta{};
    if (auto st = read_exact(in_, meta); !st.has_value()) {
        return st;
    }
    const std::uint16_t path_len = get_u16_le(std::span<const std::uint8_t, 2>{meta.data(), 2U});
    const std::uint32_t mode =
        get_u32_le(std::span<const std::uint8_t, 4>{meta.data() + 2U, 4U});
    const std::uint64_t size =
        get_u64_le(std::span<const std::uint8_t, 8>{meta.data() + 6U, 8U});

    if (path_len == 0U || path_len > MaxPathBytes || path_len > path_buf.size()) {
        return std::unexpected(Error::Format);
    }
    if (kind == EntryKind::Directory && size != 0U) {
        return std::unexpected(Error::Format);
    }
    if (size > limits_.max_entry_bytes ||
        total_bytes_seen_ > std::numeric_limits<std::uint64_t>::max() - size ||
        total_bytes_seen_ + size > limits_.max_total_bytes) {
        return std::unexpected(Error::NoMem);
    }

    auto path_bytes =
        std::span<std::uint8_t>{reinterpret_cast<std::uint8_t*>(path_buf.data()), path_len};
    if (auto st = read_exact(in_, path_bytes); !st.has_value()) {
        return st;
    }
    const std::string_view path{path_buf.data(), path_len};
    if (auto st = validate_entry_path(path); !st.has_value()) {
        return st;
    }

    total_bytes_seen_ += size;
    entry_remaining_ = size;
    out.kind = kind;
    out.path = path;
    out.mode = mode & 0777U;
    out.size = size;
    return {};
}

Status ArchiveReader::read_entry_data(Writer& dst) noexcept {
    if (!started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    std::array<std::uint8_t, IoChunkBytes> buf{};
    while (entry_remaining_ > 0U) {
        const std::size_t want = static_cast<std::size_t>(
            std::min<std::uint64_t>(entry_remaining_, buf.size())
        );
        auto got = in_.read(std::span<std::uint8_t>{buf.data(), want});
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U || *got > want) {
            return std::unexpected(Error::Format);
        }
        if (auto st = dst.write(std::span<const std::uint8_t>{buf.data(), *got}); !st.has_value()) {
            return st;
        }
        entry_remaining_ -= *got;
    }
    return {};
}

Status ArchiveReader::skip_entry_data() noexcept {
    class NullWriter final : public Writer {
      public:
        Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
    } sink;
    return read_entry_data(sink);
}

} // namespace fenc::archive
