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

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/secret.hpp>
#include <fenc/types.hpp>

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

/** @brief Wire-format version for indexed random-access `"FARC"` v2 archives. */
inline constexpr std::uint8_t IndexedFormatVersion = 2U;

/** @brief Fixed trailing magic bytes marking the end of an indexed `"FARC"` v2 archive. */
inline constexpr std::array<std::uint8_t, 4> IndexedTrailerMagic = {0x46, 0x52, 0x43, 0x49};

/** @brief Fixed byte length of the `"FARC"` v2 EOF trailer
 * (`idx_off(8)+idx_len(4)+magic(4)+rsv(4)`). */
inline constexpr std::size_t IndexedTrailerBytes = 20U;

/** @brief Decoded metadata for a single entry inside an encrypted `"FARC"` v2 central directory. */
struct IndexedEntry {
    std::uint64_t entry_id = 0U;      ///< Unique monotonic entry identifier (binds AAD & subkey).
    EntryKind kind = EntryKind::File; ///< Entry type tag (`File` or `Directory`).
    std::uint32_t mode = 0U;          ///< POSIX permission bits masked to `0777`.
    std::uint64_t plain_size = 0U;    ///< Decrypted payload byte length (`0` for directories).
    std::uint64_t data_offset = 0U;   ///< Byte offset of encrypted entry payload in archive.
    std::uint64_t data_len = 0U;      ///< Encrypted entry payload byte length (`0` for dirs).
    std::string_view path{};          ///< Validated relative POSIX path (into caller buffer).
};

/** @brief Random-access callback reading exactly @p dst.size() bytes from byte @p offset. */
using ReadAtFn = Status (*)(void* ctx, std::uint64_t offset, std::span<std::uint8_t> dst) noexcept;

/**
 * @brief Writer producing an indexed, per-entry encrypted `"FARC"` v2 archive.
 *
 * Each file entry is encrypted with a domain-separated per-entry subkey derived from
 * the archive master key (`entry_id`). On @ref finish(), the full central directory
 * (paths, modes, sizes, offsets, and counts) is encrypted as a single AEAD packet followed
 * by a fixed 20-byte `"FRCI"` trailer. Zero OS or filesystem dependencies.
 */
class IndexedArchiveWriter {
  public:
    /** @brief Constructs an indexed writer bound to @p engine, 256-bit @p key, and @p out. */
    IndexedArchiveWriter(const Engine& engine, std::span<const std::uint8_t, limits::KeyBytes> key,
                         AeadId aead, Writer& out) noexcept;
    ~IndexedArchiveWriter() noexcept;

    IndexedArchiveWriter(const IndexedArchiveWriter&) = delete;
    IndexedArchiveWriter& operator=(const IndexedArchiveWriter&) = delete;

    /** @brief Writes the 6-byte `"FARC"` v2 header (`Magic(4) || Version(1) || AeadId(1)`). */
    [[nodiscard]] Status begin() noexcept;

    /** @brief Appends a validated directory entry to the encrypted central directory. */
    [[nodiscard]] Status add_directory(std::string_view path, std::uint32_t mode = 0755U) noexcept;

    /** @brief Encrypts @p size bytes from @p data under a unique per-entry subkey and records it.
     */
    [[nodiscard]] Status add_file(std::string_view path, std::uint64_t size, Reader& data,
                                  std::uint32_t mode = 0644U) noexcept;

    /** @brief Encrypts and writes the central directory index and 20-byte `"FRCI"` trailer. */
    [[nodiscard]] Status finish() noexcept;

  private:
    Status append_index_bytes(std::span<const std::uint8_t> src) noexcept;

    const Engine& engine_;
    SecretArray<limits::KeyBytes> key_{};
    AeadId aead_;
    Writer& out_;
    SecretBuffer index_buf_{};
    std::size_t index_len_ = 0U;
    std::uint64_t offset_ = 0U;
    std::uint64_t next_entry_id_ = 1U;
    std::uint32_t entry_count_ = 0U;
    bool started_ = false;
    bool finished_ = false;
};

/**
 * @brief Random-access O(1) reader for indexed, per-entry encrypted `"FARC"` v2 archives.
 *
 * Authenticates the encrypted central directory on @ref open(), enabling private entry
 * listing and single-file extraction without decrypting unrelated entries.
 */
class IndexedArchiveReader {
  public:
    /** @brief Constructs an indexed reader over @p read_at with hard @p limits. */
    IndexedArchiveReader(const Engine& engine, std::span<const std::uint8_t, limits::KeyBytes> key,
                         ReadAtFn read_at, void* ctx, std::uint64_t total_archive_bytes,
                         ArchiveLimits limits = {}) noexcept;
    ~IndexedArchiveReader() noexcept;

    IndexedArchiveReader(const IndexedArchiveReader&) = delete;
    IndexedArchiveReader& operator=(const IndexedArchiveReader&) = delete;

    /** @brief Validates header/trailer and decrypts the central directory index. */
    [[nodiscard]] Status open() noexcept;

    /** @brief Returns the authenticated number of entries in the archive. */
    [[nodiscard]] std::uint32_t entry_count() const noexcept { return entry_count_; }

    /** @brief Copies metadata and validated relative path for entry @p index into @p out. */
    [[nodiscard]] Status get_entry(std::uint32_t index, std::span<char> path_buf,
                                   IndexedEntry& out) const noexcept;

    /** @brief Extracts and authenticates a single file entry @p index into @p dst in O(1) seek. */
    [[nodiscard]] Status extract_entry(std::uint32_t index, Writer& dst) const noexcept;

  private:
    struct EntryRecord {
        std::uint64_t entry_id = 0U;
        EntryKind kind = EntryKind::File;
        std::uint32_t mode = 0U;
        std::uint64_t plain_size = 0U;
        std::uint64_t data_offset = 0U;
        std::uint64_t data_len = 0U;
        std::size_t path_offset = 0U;
        std::size_t path_len = 0U;
    };

    Status parse_entry_at(std::uint32_t index, EntryRecord& rec) const noexcept;

    const Engine& engine_;
    SecretArray<limits::KeyBytes> key_{};
    ReadAtFn read_at_;
    void* ctx_;
    std::uint64_t total_bytes_;
    ArchiveLimits limits_{};
    std::array<std::uint8_t, 6> header_{};
    AeadId aead_ = AeadId::XChaCha20Poly1305;
    SecretBuffer index_plain_{};
    SecretBuffer offsets_buf_{};
    std::uint32_t entry_count_ = 0U;
    bool opened_ = false;
};

} // namespace fenc::archive

#endif // FENC_ARCHIVE_HPP
