/**
 * @file archive.hpp
 * @brief Optional Entry-Stream directory/archive framing layer (`FENC_BUILD_ARCHIVE=ON`).
 *
 * Strictly outside `fenc_core`: frames relative files and directories with strict
 * path-traversal, symlink-free, and size-cap validation directly over @ref fenc::Reader
 * and @ref fenc::Writer.
 */
#ifndef FENC_ARCHIVE_HPP
#define FENC_ARCHIVE_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace fenc::archive {

/** @brief Fixed magic bytes identifying an Entry-Stream v1 archive (`"FARC"`). */
inline constexpr std::array<std::uint8_t, 4> Magic = {0x46, 0x41, 0x52, 0x43};

/** @brief Entry-Stream archive wire-format version. */
inline constexpr std::uint8_t FormatVersion = 1U;

/** @brief Maximum UTF-8 byte length allowed for an entry relative path. */
inline constexpr std::size_t MaxPathBytes = 4096U;

/** @brief Type tag for an Entry-Stream record. */
enum class EntryKind : std::uint8_t {
    EndOfArchive = 0, ///< Terminating sentinel (must be followed by EOF).
    File = 1,         ///< Regular file entry with `size` payload bytes.
    Directory = 2,    ///< Directory entry (`size` must be `0`).
};

/** @brief Decoded metadata for a single archive entry. */
struct EntryMeta {
    EntryKind kind = EntryKind::EndOfArchive; ///< Entry type tag.
    std::string_view path{}; ///< Validated relative POSIX-style path (empty on EOF).
    std::uint32_t mode = 0U; ///< POSIX permission bits masked to `0777`.
    std::uint64_t size = 0U; ///< Payload byte length (`0` for directories / EOF).
};

/** @brief Hard safety caps enforced by @ref ArchiveReader on untrusted input. */
struct ArchiveLimits {
    std::uint64_t max_entry_bytes = 16ULL * 1024ULL * 1024ULL * 1024ULL; ///< Max single file size.
    std::uint64_t max_total_bytes =
        64ULL * 1024ULL * 1024ULL * 1024ULL; ///< Max cumulative payload bytes.
    std::uint64_t max_entries = 1000000ULL;  ///< Max number of entries per archive.
};

/**
 * @brief Validates a relative archive entry path against traversal and platform hazards.
 *
 * Rejects empty paths, paths longer than @ref MaxPathBytes, NUL bytes, backslashes,
 * leading slashes, Windows drive prefixes (`C:`), trailing slashes, and `.` / `..` segments.
 */
[[nodiscard]] Status validate_entry_path(std::string_view path) noexcept;

/**
 * @brief Sequential writer producing an Entry-Stream v1 archive over a @ref Writer.
 */
class ArchiveWriter {
  public:
    /** @brief Constructs an archive writer emitting to @p out. */
    explicit ArchiveWriter(Writer& out) noexcept : out_(out) {}

    /** @brief Writes the 5-byte archive header (`Magic || FormatVersion`). */
    [[nodiscard]] Status begin() noexcept;

    /** @brief Appends a validated directory entry. */
    [[nodiscard]] Status add_directory(std::string_view path, std::uint32_t mode = 0755U) noexcept;

    /** @brief Appends a validated regular file entry and streams exactly @p size bytes. */
    [[nodiscard]] Status add_file(std::string_view path, std::uint64_t size, Reader& data,
                                  std::uint32_t mode = 0644U) noexcept;

    /** @brief Writes the terminating `EndOfArchive` sentinel. */
    [[nodiscard]] Status finish() noexcept;

  private:
    Writer& out_;
    bool started_ = false;
    bool finished_ = false;
};

/**
 * @brief Sequential reader decoding an Entry-Stream v1 archive from a @ref Reader.
 */
class ArchiveReader {
  public:
    /** @brief Constructs an archive reader pulling from @p in with hard @p limits. */
    explicit ArchiveReader(Reader& in, ArchiveLimits limits = {}) noexcept
        : in_(in), limits_(limits) {}

    /** @brief Reads and validates the 5-byte archive header. */
    [[nodiscard]] Status begin() noexcept;

    /**
     * @brief Reads and validates the next entry header into @p out.
     *
     * The previous file entry's payload must be fully consumed via @ref read_entry_data
     * or @ref skip_entry_data before calling this method again.
     * @param path_buf Caller-owned buffer receiving the UTF-8 relative path bytes.
     * @param[out] out Populated entry metadata (`out.path` points into @p path_buf).
     */
    [[nodiscard]] Status next_entry(std::span<char> path_buf, EntryMeta& out) noexcept;

    /** @brief Streams the remaining payload bytes of the current file entry into @p dst. */
    [[nodiscard]] Status read_entry_data(Writer& dst) noexcept;

    /** @brief Discards the remaining payload bytes of the current file entry. */
    [[nodiscard]] Status skip_entry_data() noexcept;

  private:
    Reader& in_;
    ArchiveLimits limits_{};
    bool started_ = false;
    bool finished_ = false;
    std::uint64_t entries_seen_ = 0U;
    std::uint64_t total_bytes_seen_ = 0U;
    std::uint64_t entry_remaining_ = 0U;
};

} // namespace fenc::archive

#endif // FENC_ARCHIVE_HPP
