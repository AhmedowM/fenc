#include <fenc/archive.hpp>
#include <fenc/kdf.hpp>
#include <fenc/packet.hpp>

#include "../common/wire.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <span>

namespace fenc::archive {

namespace {

using wire::get_u32_le;
using wire::get_u64_le;
using wire::put_u32_le;
using wire::put_u64_le;
using wire::read_exact;

constexpr std::size_t HeaderV2Bytes = 6U;
constexpr std::size_t EntryFixedBytes = 8U + 1U + 4U + 4U + 8U + 8U + 8U; // 41 bytes
constexpr std::size_t MaxIndexPlainBytes = 64U * 1024U * 1024U;           // 64 MiB hard cap

constexpr std::array<std::uint8_t, 19> EntryKeyContext = {
    'f', 'e', 'n', 'c', '-', 'f', 'a', 'r', 'c', '-', 'e', 'n', 't', 'r', 'y', '-', 'v', '2', '\0',
};
constexpr std::array<std::uint8_t, 19> IndexKeyContext = {
    'f', 'e', 'n', 'c', '-', 'f', 'a', 'r', 'c', '-', 'i', 'n', 'd', 'e', 'x', '-', 'v', '2', '\0',
};
constexpr std::array<std::uint8_t, 13> EntryAadTag = {
    'F', 'A', 'R', 'C', '-', 'E', 'N', 'T', 'R', 'Y', '-', 'v', '2',
};
constexpr std::array<std::uint8_t, 11> IndexAadTag = {
    'F', 'A', 'R', 'C', '-', 'I', 'D', 'X', '-', 'v', '2',
};

[[nodiscard]] std::array<std::uint8_t, 6> make_header_v2(AeadId aead) noexcept {
    std::array<std::uint8_t, 6> h{};
    std::copy(Magic.begin(), Magic.end(), h.begin());
    h[4] = IndexedFormatVersion;
    h[5] = static_cast<std::uint8_t>(aead);
    return h;
}

[[nodiscard]] bool valid_aead(std::uint8_t v) noexcept {
    return v == static_cast<std::uint8_t>(AeadId::XChaCha20Poly1305) ||
           v == static_cast<std::uint8_t>(AeadId::Aes256Gcm);
}

[[nodiscard]] std::size_t nonce_bytes_for(AeadId aead) noexcept {
    return aead == AeadId::Aes256Gcm ? 12U : 24U;
}

// Builds a unique deterministic nonce under a unique per-entry subkey.
void fill_entry_nonce(std::uint64_t entry_id, std::span<std::uint8_t> nonce) noexcept {
    std::fill(nonce.begin(), nonce.end(), std::uint8_t{0});
    if (nonce.size() >= 8U) {
        put_u64_le(std::span<std::uint8_t, 8>{nonce.data(), 8U}, entry_id);
    }
}

[[nodiscard]] Status build_entry_aad(std::span<const std::uint8_t, 6> hdr, std::uint64_t entry_id,
                                     EntryKind kind, std::uint32_t mode, std::string_view path,
                                     AllocatorPort alloc, SecretBuffer& out_aad) noexcept {
    const std::size_t total = EntryAadTag.size() + hdr.size() + 8U + 1U + 4U + 4U + path.size();
    auto buf = SecretBuffer::create(total, alloc);
    if (!buf.has_value()) {
        return std::unexpected(buf.error());
    }
    auto dst = buf->span();
    std::size_t pos = 0U;
    std::memcpy(dst.data() + pos, EntryAadTag.data(), EntryAadTag.size());
    pos += EntryAadTag.size();
    std::memcpy(dst.data() + pos, hdr.data(), hdr.size());
    pos += hdr.size();
    put_u64_le(std::span<std::uint8_t, 8>{dst.data() + pos, 8U}, entry_id);
    pos += 8U;
    dst[pos++] = static_cast<std::uint8_t>(kind);
    put_u32_le(std::span<std::uint8_t, 4>{dst.data() + pos, 4U}, mode);
    pos += 4U;
    put_u32_le(std::span<std::uint8_t, 4>{dst.data() + pos, 4U},
               static_cast<std::uint32_t>(path.size()));
    pos += 4U;
    if (!path.empty()) {
        std::memcpy(dst.data() + pos, path.data(), path.size());
    }
    out_aad = std::move(*buf);
    return {};
}

[[nodiscard]] std::array<std::uint8_t, IndexAadTag.size() + 6U + 8U>
make_index_aad(std::span<const std::uint8_t, 6> hdr, std::uint64_t index_offset) noexcept {
    std::array<std::uint8_t, IndexAadTag.size() + 6U + 8U> aad{};
    std::size_t pos = 0U;
    std::memcpy(aad.data() + pos, IndexAadTag.data(), IndexAadTag.size());
    pos += IndexAadTag.size();
    std::memcpy(aad.data() + pos, hdr.data(), hdr.size());
    pos += hdr.size();
    put_u64_le(std::span<std::uint8_t, 8>{aad.data() + pos, 8U}, index_offset);
    return aad;
}

} // namespace

IndexedArchiveWriter::IndexedArchiveWriter(const Engine& engine,
                                           std::span<const std::uint8_t, limits::KeyBytes> key,
                                           AeadId aead, Writer& out) noexcept
    : engine_(engine), aead_(aead), out_(out) {
    std::copy(key.begin(), key.end(), key_.data());
}

IndexedArchiveWriter::~IndexedArchiveWriter() noexcept {
    engine_.crypto().secure_zero(key_.span());
}

Status IndexedArchiveWriter::append_index_bytes(std::span<const std::uint8_t> src) noexcept {
    if (src.empty()) {
        return {};
    }
    if (src.size() > MaxIndexPlainBytes || index_len_ > MaxIndexPlainBytes - src.size()) {
        return std::unexpected(Error::Format);
    }
    const std::size_t need = index_len_ + src.size();
    if (need > index_buf_.size()) {
        std::size_t new_cap = index_buf_.size() == 0U ? 1024U : index_buf_.size();
        while (new_cap < need) {
            if (new_cap > MaxIndexPlainBytes / 2U) {
                new_cap = MaxIndexPlainBytes;
                break;
            }
            new_cap *= 2U;
        }
        if (new_cap < need) {
            return std::unexpected(Error::Format);
        }
        auto nb = SecretBuffer::create(new_cap, engine_.allocator());
        if (!nb.has_value()) {
            return std::unexpected(nb.error());
        }
        if (index_len_ > 0U) {
            std::memcpy(nb->data(), index_buf_.data(), index_len_);
        }
        index_buf_ = std::move(*nb);
    }
    std::memcpy(index_buf_.data() + index_len_, src.data(), src.size());
    index_len_ += src.size();
    return {};
}

Status IndexedArchiveWriter::begin() noexcept {
    if (started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    if (!valid_aead(static_cast<std::uint8_t>(aead_))) {
        return std::unexpected(Error::Unsupported);
    }
    const auto hdr = make_header_v2(aead_);
    if (auto st = out_.write(hdr); !st.has_value()) {
        return st;
    }
    offset_ = HeaderV2Bytes;

    // Reserve 4 bytes at start of index for entry_count.
    std::array<std::uint8_t, 4> count_placeholder{};
    if (auto st = append_index_bytes(count_placeholder); !st.has_value()) {
        return st;
    }
    started_ = true;
    return {};
}

Status IndexedArchiveWriter::add_directory(std::string_view path, std::uint32_t mode) noexcept {
    if (!started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    if (auto st = validate_entry_path(path); !st.has_value()) {
        return st;
    }
    if (entry_count_ == (std::numeric_limits<std::uint32_t>::max)()) {
        return std::unexpected(Error::Format);
    }
    const std::uint64_t entry_id = next_entry_id_++;
    const std::uint32_t masked_mode = mode & 0777U;
    std::array<std::uint8_t, EntryFixedBytes> rec{};
    put_u64_le(std::span<std::uint8_t, 8>{rec.data(), 8U}, entry_id);
    rec[8] = static_cast<std::uint8_t>(EntryKind::Directory);
    put_u32_le(std::span<std::uint8_t, 4>{rec.data() + 9U, 4U}, masked_mode);
    put_u32_le(std::span<std::uint8_t, 4>{rec.data() + 13U, 4U},
               static_cast<std::uint32_t>(path.size()));
    put_u64_le(std::span<std::uint8_t, 8>{rec.data() + 17U, 8U}, 0U);
    put_u64_le(std::span<std::uint8_t, 8>{rec.data() + 25U, 8U}, 0U);
    put_u64_le(std::span<std::uint8_t, 8>{rec.data() + 33U, 8U}, 0U);
    if (auto st = append_index_bytes(rec); !st.has_value()) {
        return st;
    }
    if (auto st = append_index_bytes(std::span<const std::uint8_t>{
            reinterpret_cast<const std::uint8_t*>(path.data()), path.size()});
        !st.has_value()) {
        return st;
    }
    ++entry_count_;
    return {};
}

Status IndexedArchiveWriter::add_file(std::string_view path, std::uint64_t size, Reader& data,
                                      std::uint32_t mode) noexcept {
    if (!started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    if (auto st = validate_entry_path(path); !st.has_value()) {
        return st;
    }
    if (entry_count_ == (std::numeric_limits<std::uint32_t>::max)()) {
        return std::unexpected(Error::Format);
    }
    if (size > static_cast<std::uint64_t>((std::numeric_limits<std::size_t>::max)()) -
                   limits::PacketTagBytes) {
        return std::unexpected(Error::Format);
    }

    const std::size_t plain_len = static_cast<std::size_t>(size);
    const std::size_t ct_len = plain_len + limits::PacketTagBytes;
    const std::uint64_t entry_id = next_entry_id_++;
    const std::uint32_t masked_mode = mode & 0777U;
    const std::uint64_t data_offset = offset_;

    auto plain_buf = SecretBuffer::create(plain_len, engine_.allocator());
    if (!plain_buf.has_value()) {
        return std::unexpected(plain_buf.error());
    }
    if (plain_len > 0U) {
        if (auto st = read_exact(data, plain_buf->span()); !st.has_value()) {
            return st;
        }
    }

    SecretArray<limits::KeyBytes> subkey{};
    if (auto st = kdf::derive_subkey(engine_.crypto(), engine_.allocator(), key_.span(),
                                     EntryKeyContext, entry_id, subkey.span());
        !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, 24> nonce_storage{};
    const auto nonce = std::span<std::uint8_t>{nonce_storage.data(), nonce_bytes_for(aead_)};
    fill_entry_nonce(entry_id, nonce);

    const auto hdr = make_header_v2(aead_);
    SecretBuffer aad_buf{};
    if (auto st = build_entry_aad(hdr, entry_id, EntryKind::File, masked_mode, path,
                                  engine_.allocator(), aad_buf);
        !st.has_value()) {
        return st;
    }

    auto ct_buf = SecretBuffer::create(ct_len, engine_.allocator());
    if (!ct_buf.has_value()) {
        return std::unexpected(ct_buf.error());
    }
    auto sealed = packet::seal(engine_, aead_, subkey.span(), nonce, aad_buf.span(),
                               plain_buf->span(), ct_buf->span());
    if (!sealed.has_value()) {
        return std::unexpected(sealed.error());
    }
    if (auto st = out_.write(ct_buf->span().first(*sealed)); !st.has_value()) {
        return st;
    }
    offset_ += *sealed;

    std::array<std::uint8_t, EntryFixedBytes> rec{};
    put_u64_le(std::span<std::uint8_t, 8>{rec.data(), 8U}, entry_id);
    rec[8] = static_cast<std::uint8_t>(EntryKind::File);
    put_u32_le(std::span<std::uint8_t, 4>{rec.data() + 9U, 4U}, masked_mode);
    put_u32_le(std::span<std::uint8_t, 4>{rec.data() + 13U, 4U},
               static_cast<std::uint32_t>(path.size()));
    put_u64_le(std::span<std::uint8_t, 8>{rec.data() + 17U, 8U}, size);
    put_u64_le(std::span<std::uint8_t, 8>{rec.data() + 25U, 8U}, data_offset);
    put_u64_le(std::span<std::uint8_t, 8>{rec.data() + 33U, 8U}, *sealed);
    if (auto st = append_index_bytes(rec); !st.has_value()) {
        return st;
    }
    if (auto st = append_index_bytes(std::span<const std::uint8_t>{
            reinterpret_cast<const std::uint8_t*>(path.data()), path.size()});
        !st.has_value()) {
        return st;
    }
    ++entry_count_;
    return {};
}

Status IndexedArchiveWriter::finish() noexcept {
    if (!started_ || finished_) {
        return std::unexpected(Error::Usage);
    }
    put_u32_le(std::span<std::uint8_t, 4>{index_buf_.data(), 4U}, entry_count_);

    const std::uint64_t index_offset = offset_;
    const auto hdr = make_header_v2(aead_);
    SecretArray<limits::KeyBytes> idx_key{};
    if (auto st = kdf::derive_subkey(engine_.crypto(), engine_.allocator(), key_.span(),
                                     IndexKeyContext, 0U, idx_key.span());
        !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, 24> nonce_storage{};
    const auto nonce = std::span<std::uint8_t>{nonce_storage.data(), nonce_bytes_for(aead_)};
    fill_entry_nonce(0U, nonce);
    const auto aad = make_index_aad(hdr, index_offset);

    const std::size_t idx_ct_cap = index_len_ + limits::PacketTagBytes;
    auto idx_ct = SecretBuffer::create(idx_ct_cap, engine_.allocator());
    if (!idx_ct.has_value()) {
        return std::unexpected(idx_ct.error());
    }
    auto sealed = packet::seal(engine_, aead_, idx_key.span(), nonce, aad,
                               index_buf_.span().first(index_len_), idx_ct->span());
    if (!sealed.has_value()) {
        return std::unexpected(sealed.error());
    }
    if (*sealed > static_cast<std::size_t>((std::numeric_limits<std::uint32_t>::max)())) {
        return std::unexpected(Error::Format);
    }
    if (auto st = out_.write(idx_ct->span().first(*sealed)); !st.has_value()) {
        return st;
    }

    std::array<std::uint8_t, IndexedTrailerBytes> trailer{};
    put_u64_le(std::span<std::uint8_t, 8>{trailer.data(), 8U}, index_offset);
    put_u32_le(std::span<std::uint8_t, 4>{trailer.data() + 8U, 4U},
               static_cast<std::uint32_t>(*sealed));
    std::copy(IndexedTrailerMagic.begin(), IndexedTrailerMagic.end(), trailer.begin() + 12U);
    // trailer[16..19] reserved = 0.
    if (auto st = out_.write(trailer); !st.has_value()) {
        return st;
    }
    finished_ = true;
    return {};
}

IndexedArchiveReader::IndexedArchiveReader(const Engine& engine,
                                           std::span<const std::uint8_t, limits::KeyBytes> key,
                                           ReadAtFn read_at, void* ctx,
                                           std::uint64_t total_archive_bytes,
                                           ArchiveLimits limits) noexcept
    : engine_(engine), read_at_(read_at), ctx_(ctx), total_bytes_(total_archive_bytes),
      limits_(limits) {
    std::copy(key.begin(), key.end(), key_.data());
}

IndexedArchiveReader::~IndexedArchiveReader() noexcept {
    engine_.crypto().secure_zero(key_.span());
}

Status IndexedArchiveReader::open() noexcept {
    if (opened_ || read_at_ == nullptr) {
        return std::unexpected(Error::Usage);
    }
    if (total_bytes_ < HeaderV2Bytes + IndexedTrailerBytes + limits::PacketTagBytes + 4U) {
        return std::unexpected(Error::Format);
    }
    if (auto st = read_at_(ctx_, 0U, header_); !st.has_value()) {
        return st;
    }
    if (!std::equal(Magic.begin(), Magic.end(), header_.begin())) {
        return std::unexpected(Error::Format);
    }
    if (header_[4] != IndexedFormatVersion || !valid_aead(header_[5])) {
        return std::unexpected(Error::Unsupported);
    }
    aead_ = static_cast<AeadId>(header_[5]);

    std::array<std::uint8_t, IndexedTrailerBytes> trailer{};
    const std::uint64_t trailer_off = total_bytes_ - IndexedTrailerBytes;
    if (auto st = read_at_(ctx_, trailer_off, trailer); !st.has_value()) {
        return st;
    }
    if (!std::equal(IndexedTrailerMagic.begin(), IndexedTrailerMagic.end(),
                    trailer.begin() + 12U)) {
        return std::unexpected(Error::Format);
    }
    if (get_u32_le(std::span<const std::uint8_t, 4>{trailer.data() + 16U, 4U}) != 0U) {
        return std::unexpected(Error::Format);
    }

    const std::uint64_t idx_off = get_u64_le(std::span<const std::uint8_t, 8>{trailer.data(), 8U});
    const std::uint32_t idx_len =
        get_u32_le(std::span<const std::uint8_t, 4>{trailer.data() + 8U, 4U});
    if (idx_off < HeaderV2Bytes || idx_off > trailer_off || idx_len < limits::PacketTagBytes + 4U ||
        idx_len > trailer_off - idx_off || idx_off + idx_len != trailer_off ||
        idx_len > MaxIndexPlainBytes + limits::PacketTagBytes) {
        return std::unexpected(Error::Format);
    }

    auto idx_ct = SecretBuffer::create(idx_len, engine_.allocator());
    if (!idx_ct.has_value()) {
        return std::unexpected(idx_ct.error());
    }
    if (auto st = read_at_(ctx_, idx_off, idx_ct->span()); !st.has_value()) {
        return st;
    }

    SecretArray<limits::KeyBytes> idx_key{};
    if (auto st = kdf::derive_subkey(engine_.crypto(), engine_.allocator(), key_.span(),
                                     IndexKeyContext, 0U, idx_key.span());
        !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, 24> nonce_storage{};
    const auto nonce = std::span<std::uint8_t>{nonce_storage.data(), nonce_bytes_for(aead_)};
    fill_entry_nonce(0U, nonce);
    const auto aad = make_index_aad(header_, idx_off);

    const std::size_t plain_cap = idx_len - limits::PacketTagBytes;
    auto plain = SecretBuffer::create(plain_cap, engine_.allocator());
    if (!plain.has_value()) {
        return std::unexpected(plain.error());
    }
    auto opened_len =
        packet::open(engine_, aead_, idx_key.span(), nonce, aad, idx_ct->span(), plain->span());
    if (!opened_len.has_value()) {
        return std::unexpected(opened_len.error());
    }
    if (*opened_len < 4U) {
        return std::unexpected(Error::Format);
    }

    const std::uint32_t count = get_u32_le(std::span<const std::uint8_t, 4>{plain->data(), 4U});
    if (count > limits_.max_entries) {
        return std::unexpected(Error::Format);
    }

    auto offsets = SecretBuffer::create(static_cast<std::size_t>(count) * sizeof(std::size_t),
                                        engine_.allocator());
    if (!offsets.has_value()) {
        return std::unexpected(offsets.error());
    }
    auto* off_arr = reinterpret_cast<std::size_t*>(offsets->data());

    std::size_t pos = 4U;
    std::uint64_t total_plain = 0U;
    for (std::uint32_t i = 0U; i < count; ++i) {
        if (*opened_len - pos < EntryFixedBytes) {
            return std::unexpected(Error::Format);
        }
        off_arr[i] = pos;
        const auto kind_b = plain->data()[pos + 8U];
        const std::uint32_t path_len =
            get_u32_le(std::span<const std::uint8_t, 4>{plain->data() + pos + 13U, 4U});
        const std::uint64_t p_sz =
            get_u64_le(std::span<const std::uint8_t, 8>{plain->data() + pos + 17U, 8U});
        const std::uint64_t d_off =
            get_u64_le(std::span<const std::uint8_t, 8>{plain->data() + pos + 25U, 8U});
        const std::uint64_t d_len =
            get_u64_le(std::span<const std::uint8_t, 8>{plain->data() + pos + 33U, 8U});
        pos += EntryFixedBytes;
        if (path_len > *opened_len - pos || path_len > MaxPathBytes) {
            return std::unexpected(Error::Format);
        }
        const std::string_view p{reinterpret_cast<const char*>(plain->data() + pos), path_len};
        if (auto st = validate_entry_path(p); !st.has_value()) {
            return st;
        }
        pos += path_len;

        if (kind_b == static_cast<std::uint8_t>(EntryKind::Directory)) {
            if (p_sz != 0U || d_len != 0U) {
                return std::unexpected(Error::Format);
            }
        } else if (kind_b == static_cast<std::uint8_t>(EntryKind::File)) {
            if (p_sz > limits_.max_entry_bytes || total_plain > limits_.max_total_bytes - p_sz ||
                d_off < HeaderV2Bytes || d_off > idx_off || d_len > idx_off - d_off ||
                d_len != p_sz + limits::PacketTagBytes) {
                return std::unexpected(Error::Format);
            }
            total_plain += p_sz;
        } else {
            return std::unexpected(Error::Format);
        }
    }
    if (pos != *opened_len) {
        return std::unexpected(Error::Format);
    }

    index_plain_ = std::move(*plain);
    offsets_buf_ = std::move(*offsets);
    entry_count_ = count;
    opened_ = true;
    return {};
}

Status IndexedArchiveReader::parse_entry_at(std::uint32_t index, EntryRecord& rec) const noexcept {
    if (!opened_ || index >= entry_count_) {
        return std::unexpected(Error::Usage);
    }
    const auto* off_arr = reinterpret_cast<const std::size_t*>(offsets_buf_.data());
    const std::size_t pos = off_arr[index];
    const auto* base = index_plain_.data() + pos;
    rec.entry_id = get_u64_le(std::span<const std::uint8_t, 8>{base, 8U});
    rec.kind = static_cast<EntryKind>(base[8]);
    rec.mode = get_u32_le(std::span<const std::uint8_t, 4>{base + 9U, 4U});
    rec.path_len = get_u32_le(std::span<const std::uint8_t, 4>{base + 13U, 4U});
    rec.plain_size = get_u64_le(std::span<const std::uint8_t, 8>{base + 17U, 8U});
    rec.data_offset = get_u64_le(std::span<const std::uint8_t, 8>{base + 25U, 8U});
    rec.data_len = get_u64_le(std::span<const std::uint8_t, 8>{base + 33U, 8U});
    rec.path_offset = pos + EntryFixedBytes;
    return {};
}

Status IndexedArchiveReader::get_entry(std::uint32_t index, std::span<char> path_buf,
                                       IndexedEntry& out) const noexcept {
    EntryRecord rec{};
    if (auto st = parse_entry_at(index, rec); !st.has_value()) {
        return st;
    }
    if (rec.path_len > path_buf.size()) {
        return std::unexpected(Error::Usage);
    }
    if (rec.path_len > 0U) {
        std::memcpy(path_buf.data(), index_plain_.data() + rec.path_offset, rec.path_len);
    }
    out.entry_id = rec.entry_id;
    out.kind = rec.kind;
    out.mode = rec.mode;
    out.plain_size = rec.plain_size;
    out.data_offset = rec.data_offset;
    out.data_len = rec.data_len;
    out.path = std::string_view{path_buf.data(), rec.path_len};
    return {};
}

Status IndexedArchiveReader::extract_entry(std::uint32_t index, Writer& dst) const noexcept {
    EntryRecord rec{};
    if (auto st = parse_entry_at(index, rec); !st.has_value()) {
        return st;
    }
    if (rec.kind != EntryKind::File) {
        return std::unexpected(Error::Usage);
    }
    const std::string_view path{
        reinterpret_cast<const char*>(index_plain_.data() + rec.path_offset), rec.path_len};

    auto ct = SecretBuffer::create(static_cast<std::size_t>(rec.data_len), engine_.allocator());
    if (!ct.has_value()) {
        return std::unexpected(ct.error());
    }
    if (auto st = read_at_(ctx_, rec.data_offset, ct->span()); !st.has_value()) {
        return st;
    }

    SecretArray<limits::KeyBytes> subkey{};
    if (auto st = kdf::derive_subkey(engine_.crypto(), engine_.allocator(), key_.span(),
                                     EntryKeyContext, rec.entry_id, subkey.span());
        !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, 24> nonce_storage{};
    const auto nonce = std::span<std::uint8_t>{nonce_storage.data(), nonce_bytes_for(aead_)};
    fill_entry_nonce(rec.entry_id, nonce);

    SecretBuffer aad_buf{};
    if (auto st = build_entry_aad(header_, rec.entry_id, rec.kind, rec.mode, path,
                                  engine_.allocator(), aad_buf);
        !st.has_value()) {
        return st;
    }

    auto plain =
        SecretBuffer::create(static_cast<std::size_t>(rec.plain_size), engine_.allocator());
    if (!plain.has_value()) {
        return std::unexpected(plain.error());
    }
    auto opened = packet::open(engine_, aead_, subkey.span(), nonce, aad_buf.span(), ct->span(),
                               plain->span());
    if (!opened.has_value()) {
        return std::unexpected(opened.error());
    }
    if (*opened != rec.plain_size) {
        return std::unexpected(Error::Auth);
    }
    return dst.write(plain->span().first(*opened));
}

} // namespace fenc::archive
