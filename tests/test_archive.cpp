#include <fenc.hpp>
#include <fenc/archive.hpp>
#include <fenc/backend.hpp>
#include <fenc/buffer.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_archive failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

class VecWriter final : public fenc::Writer {
  public:
    std::vector<std::uint8_t> data{};
    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        data.insert(data.end(), src.begin(), src.end());
        return {};
    }
};

class VecReader final : public fenc::Reader {
  public:
    explicit VecReader(std::span<const std::uint8_t> src) noexcept : data_(src) {}
    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        const std::size_t rem = data_.size() - pos_;
        const std::size_t n = rem < dst.size() ? rem : dst.size();
        for (std::size_t i = 0; i < n; ++i) {
            dst[i] = data_[pos_ + i];
        }
        pos_ += n;
        return n;
    }

  private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0U;
};

void test_path_validation() noexcept {
    using fenc::archive::validate_entry_path;
    check(validate_entry_path("file.txt").has_value());
    check(validate_entry_path("dir/sub/file.bin").has_value());
    check(validate_entry_path(".hidden/config").has_value());

    check(!validate_entry_path("").has_value());
    check(!validate_entry_path("/etc/passwd").has_value());
    check(!validate_entry_path("dir/").has_value());
    check(!validate_entry_path("dir//file").has_value());
    check(!validate_entry_path("a\\b").has_value());
    check(!validate_entry_path("C:/Windows/win.ini").has_value());
    check(!validate_entry_path(".").has_value());
    check(!validate_entry_path("..").has_value());
    check(!validate_entry_path("dir/../secret").has_value());
    check(!validate_entry_path("dir/./file").has_value());
    check(!validate_entry_path(std::string_view{"a\0b", 3U}).has_value());
    // Windows ADS / colons, reserved device names, trailing dot/space, and control chars.
    check(!validate_entry_path("dir/file.txt:stream").has_value());
    check(!validate_entry_path("CON").has_value());
    check(!validate_entry_path("dir/nul.txt").has_value());
    check(!validate_entry_path("sub/Com1.dat").has_value());
    check(!validate_entry_path("sub/LPT9").has_value());
    check(!validate_entry_path("dir/trailing.").has_value());
    check(!validate_entry_path("dir/trailing ").has_value());
    check(!validate_entry_path("dir/esc\x1b[31m").has_value());
    check(!validate_entry_path("dir/nl\nname").has_value());
    check(!validate_entry_path("dir/del\x7f").has_value());
    // Valid names containing reserved prefixes as substrings remain allowed.
    check(validate_entry_path("dir/console.txt").has_value());
    check(validate_entry_path("dir/COM10.bin").has_value());
}

void test_round_trip_and_encrypted_compose() noexcept {
    VecWriter archive_buf{};
    fenc::archive::ArchiveWriter aw{archive_buf};
    check(aw.begin().has_value());
    check(aw.add_directory("docs", 0755U).has_value());

    const std::string_view small = "hello archive";
    VecReader r_small{std::span<const std::uint8_t>{
        reinterpret_cast<const std::uint8_t*>(small.data()), small.size()}};
    check(aw.add_file("docs/readme.txt", small.size(), r_small, 0644U).has_value());

    std::vector<std::uint8_t> big(40000U);
    for (std::size_t i = 0; i < big.size(); ++i) {
        big[i] = static_cast<std::uint8_t>((i * 29U + 3U) & 0xFFU);
    }
    VecReader r_big{big};
    check(aw.add_file("blob.bin", big.size(), r_big, 0600U).has_value());
    check(aw.finish().has_value());

    // Compose directly with fenc::Engine (encrypt -> decrypt).
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    const std::array<std::uint8_t, fenc::limits::KeyBytes> key = {5, 4, 3, 2, 1};
    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = fenc::limits::MinChunkSize;
    eopts.secret = key;

    auto max_ct = fenc::Engine::max_encrypted_size(archive_buf.data.size(), eopts.chunk_size);
    check(max_ct.has_value());
    std::vector<std::uint8_t> ct(*max_ct);
    auto ct_len = engine->encrypt_buffer(eopts, archive_buf.data, ct);
    check(ct_len.has_value());

    std::vector<std::uint8_t> pt(archive_buf.data.size());
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;
    auto pt_len =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *ct_len}, pt);
    check(pt_len.has_value() && *pt_len == archive_buf.data.size());

    // Read entries back.
    VecReader r_arch{std::span<const std::uint8_t>{pt.data(), *pt_len}};
    fenc::archive::ArchiveReader ar{r_arch};
    check(ar.begin().has_value());

    std::array<char, 256> path_buf{};
    fenc::archive::EntryMeta meta{};

    check(ar.next_entry(path_buf, meta).has_value());
    check(meta.kind == fenc::archive::EntryKind::Directory);
    check(meta.path == "docs");
    check(meta.mode == 0755U);

    check(ar.next_entry(path_buf, meta).has_value());
    check(meta.kind == fenc::archive::EntryKind::File);
    check(meta.path == "docs/readme.txt");
    check(meta.size == small.size());
    VecWriter out_small{};
    check(ar.read_entry_data(out_small).has_value());
    const std::string_view got_small{reinterpret_cast<const char*>(out_small.data.data()),
                                     out_small.data.size()};
    check(got_small == small);

    check(ar.next_entry(path_buf, meta).has_value());
    check(meta.kind == fenc::archive::EntryKind::File);
    check(meta.path == "blob.bin");
    check(meta.size == big.size());
    VecWriter out_big{};
    check(ar.read_entry_data(out_big).has_value());
    check(out_big.data == big);

    check(ar.next_entry(path_buf, meta).has_value());
    check(meta.kind == fenc::archive::EntryKind::EndOfArchive);
}

void test_limits_and_malformed() noexcept {
    // Trailing garbage after EndOfArchive must fail Format.
    std::vector<std::uint8_t> bad = {'F', 'A', 'R', 'C', 1, 0, 0xFF};
    VecReader r_bad{bad};
    fenc::archive::ArchiveReader ar_bad{r_bad};
    check(ar_bad.begin().has_value());
    std::array<char, 64> pbuf{};
    fenc::archive::EntryMeta meta{};
    auto st = ar_bad.next_entry(pbuf, meta);
    check(!st.has_value() && st.error() == fenc::Error::Format);

    // Bad magic must fail Format.
    std::vector<std::uint8_t> bad_magic = {'N', 'O', 'P', 'E', 1};
    VecReader r_magic{bad_magic};
    fenc::archive::ArchiveReader ar_magic{r_magic};
    auto m_st = ar_magic.begin();
    check(!m_st.has_value() && m_st.error() == fenc::Error::Format);

    // max_entries cap must reject.
    VecWriter w{};
    fenc::archive::ArchiveWriter aw{w};
    check(aw.begin().has_value());
    check(aw.add_directory("a").has_value());
    check(aw.add_directory("b").has_value());
    check(aw.finish().has_value());

    VecReader r_lim{w.data};
    fenc::archive::ArchiveLimits lim{};
    lim.max_entries = 1U;
    fenc::archive::ArchiveReader ar_lim{r_lim, lim};
    check(ar_lim.begin().has_value());
    check(ar_lim.next_entry(pbuf, meta).has_value());
    auto lim_st = ar_lim.next_entry(pbuf, meta);
    check(!lim_st.has_value() && lim_st.error() == fenc::Error::NoMem);

    // Path exceeding MaxPathBytes must be rejected.
    std::string too_long(fenc::archive::MaxPathBytes + 1U, 'a');
    check(!fenc::archive::validate_entry_path(too_long).has_value());

    // skip_entry_data discards payload and advances cleanly to next entry.
    VecWriter skip_w{};
    fenc::archive::ArchiveWriter skip_aw{skip_w};
    check(skip_aw.begin().has_value());
    const std::string_view skip_body = "skip these bytes please";
    VecReader r_skip_body{std::span<const std::uint8_t>{
        reinterpret_cast<const std::uint8_t*>(skip_body.data()), skip_body.size()}};
    check(skip_aw.add_file("skip.bin", skip_body.size(), r_skip_body).has_value());
    const std::string_view keep_body = "keep me";
    VecReader r_keep_body{std::span<const std::uint8_t>{
        reinterpret_cast<const std::uint8_t*>(keep_body.data()), keep_body.size()}};
    check(skip_aw.add_file("keep.txt", keep_body.size(), r_keep_body).has_value());
    check(skip_aw.finish().has_value());

    VecReader r_skip_arch{skip_w.data};
    fenc::archive::ArchiveReader ar_skip{r_skip_arch};
    check(ar_skip.begin().has_value());
    check(ar_skip.next_entry(pbuf, meta).has_value() && meta.path == "skip.bin");
    check(ar_skip.skip_entry_data().has_value());
    check(ar_skip.next_entry(pbuf, meta).has_value() && meta.path == "keep.txt");
    VecWriter keep_out{};
    check(ar_skip.read_entry_data(keep_out).has_value());
    const std::string_view got_keep{reinterpret_cast<const char*>(keep_out.data.data()),
                                    keep_out.data.size()};
    check(got_keep == keep_body);
    check(ar_skip.next_entry(pbuf, meta).has_value() &&
          meta.kind == fenc::archive::EntryKind::EndOfArchive);

    // max_entry_bytes cap rejects oversized entry.
    {
        VecReader r_cap{skip_w.data};
        fenc::archive::ArchiveLimits cap{};
        cap.max_entry_bytes = skip_body.size() - 1U;
        fenc::archive::ArchiveReader ar_cap{r_cap, cap};
        check(ar_cap.begin().has_value());
        auto st_cap = ar_cap.next_entry(pbuf, meta);
        check(!st_cap.has_value() && st_cap.error() == fenc::Error::NoMem);
    }

    // max_total_bytes cap rejects cumulative overflow across entries.
    {
        VecReader r_tot{skip_w.data};
        fenc::archive::ArchiveLimits tot{};
        tot.max_total_bytes = skip_body.size() + 1U;
        fenc::archive::ArchiveReader ar_tot{r_tot, tot};
        check(ar_tot.begin().has_value());
        check(ar_tot.next_entry(pbuf, meta).has_value());
        check(ar_tot.skip_entry_data().has_value());
        auto st_tot = ar_tot.next_entry(pbuf, meta);
        check(!st_tot.has_value() && st_tot.error() == fenc::Error::NoMem);
    }

    // Truncated header fails Format.
    {
        std::vector<std::uint8_t> trunc = {'F', 'A', 'R'};
        VecReader r_trunc{trunc};
        fenc::archive::ArchiveReader ar_trunc{r_trunc};
        auto st_trunc = ar_trunc.begin();
        check(!st_trunc.has_value() && st_trunc.error() == fenc::Error::Format);
    }

    // Truncated entry payload mid-stream fails Format.
    {
        auto trunc = skip_w.data;
        if (trunc.size() > 10U) {
            trunc.resize(trunc.size() / 2U);
        }
        VecReader r_mid{trunc};
        fenc::archive::ArchiveReader ar_mid{r_mid};
        check(ar_mid.begin().has_value());
        auto st_e = ar_mid.next_entry(pbuf, meta);
        if (st_e.has_value() && meta.kind == fenc::archive::EntryKind::File) {
            VecWriter drop{};
            auto st_d = ar_mid.read_entry_data(drop);
            check(!st_d.has_value() && st_d.error() == fenc::Error::Format);
        } else {
            check(!st_e.has_value() && st_e.error() == fenc::Error::Format);
        }
    }

    // Directory entry with non-zero size fails Format.
    {
        std::vector<std::uint8_t> bad_dir = {
            'F', 'A', 'R', 'C', 1,         // Magic + Version
            2,                             // EntryKind::Directory
            1,   0,                        // path_len = 1 (LE u16)
            'd',                           // path = "d"
            0,   0,   0,   0,              // mode = 0 (LE u32)
            1,   0,   0,   0,   0, 0, 0, 0 // size = 1 (INVALID for Directory)
        };
        VecReader r_dir{bad_dir};
        fenc::archive::ArchiveReader ar_dir{r_dir};
        check(ar_dir.begin().has_value());
        auto st_dir = ar_dir.next_entry(pbuf, meta);
        check(!st_dir.has_value() && st_dir.error() == fenc::Error::Format);
    }
}

void test_indexed_archive(fenc::AeadId aead) noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    if (!engine.has_value()) {
        return;
    }

    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    std::array<std::uint8_t, fenc::limits::KeyBytes> wrong_key{};
    key.fill(0x3AU);
    wrong_key.fill(0x7BU);

    VecWriter buf{};
    fenc::archive::IndexedArchiveWriter iw{*engine, key, aead, buf};
    check(iw.begin().has_value());
    check(iw.add_directory("assets", 0755U).has_value());

    const std::string_view empty_sv = "";
    VecReader r_empty{
        std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(empty_sv.data()), 0U}};
    check(iw.add_file("assets/empty.txt", 0U, r_empty, 0644U).has_value());

    const std::string_view msg = "indexed-farc-v2-entry";
    VecReader r_msg{std::span<const std::uint8_t>{reinterpret_cast<const std::uint8_t*>(msg.data()),
                                                  msg.size()}};
    check(iw.add_file("assets/note.txt", msg.size(), r_msg, 0600U).has_value());

    std::vector<std::uint8_t> big(128U * 1024U);
    for (std::size_t i = 0U; i < big.size(); ++i) {
        big[i] = static_cast<std::uint8_t>((i * 41U + 7U) & 0xFFU);
    }
    VecReader r_big{big};
    check(iw.add_file("big.bin", big.size(), r_big, 0644U).has_value());
    check(iw.finish().has_value());

    auto read_at = [](void* raw, std::uint64_t offset,
                      std::span<std::uint8_t> dst) noexcept -> fenc::Status {
        const auto* v = static_cast<const std::vector<std::uint8_t>*>(raw);
        if (offset > v->size() || dst.size() > v->size() - static_cast<std::size_t>(offset)) {
            return std::unexpected(fenc::Error::Format);
        }
        if (!dst.empty()) {
            std::memcpy(dst.data(), v->data() + static_cast<std::size_t>(offset), dst.size());
        }
        return {};
    };

    // Open and extract individual entries out-of-order (O(1) seek).
    fenc::archive::IndexedArchiveReader ir{*engine, key, read_at, &buf.data, buf.data.size()};
    check(ir.open().has_value());
    check(ir.entry_count() == 4U);

    std::array<char, 256> pbuf{};
    fenc::archive::IndexedEntry e{};
    check(ir.get_entry(0U, pbuf, e).has_value());
    check(e.kind == fenc::archive::EntryKind::Directory && e.path == "assets" && e.mode == 0755U);

    check(ir.get_entry(2U, pbuf, e).has_value());
    check(e.kind == fenc::archive::EntryKind::File && e.path == "assets/note.txt" &&
          e.plain_size == msg.size());
    VecWriter out_note{};
    check(ir.extract_entry(2U, out_note).has_value());
    const std::string_view got_note{reinterpret_cast<const char*>(out_note.data.data()),
                                    out_note.data.size()};
    check(got_note == msg);

    VecWriter out_big{};
    check(ir.extract_entry(3U, out_big).has_value());
    check(out_big.data == big);

    VecWriter out_empty{};
    check(ir.extract_entry(1U, out_empty).has_value());
    check(out_empty.data.empty());

    // Wrong key fails index authentication.
    {
        fenc::archive::IndexedArchiveReader bad{*engine, wrong_key, read_at, &buf.data,
                                                buf.data.size()};
        auto st = bad.open();
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Flipped byte in encrypted index fails open() with Auth.
    {
        auto tampered = buf.data;
        tampered[tampered.size() - fenc::archive::IndexedTrailerBytes - 1U] ^= 0x01U;
        fenc::archive::IndexedArchiveReader bad{*engine, key, read_at, &tampered, tampered.size()};
        auto st = bad.open();
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Flipped byte in entry payload fails extract_entry() with Auth.
    {
        auto tampered = buf.data;
        tampered[static_cast<std::size_t>(e.data_offset)] ^= 0x80U;
        fenc::archive::IndexedArchiveReader bad{*engine, key, read_at, &tampered, tampered.size()};
        check(bad.open().has_value());
        VecWriter out{};
        auto st = bad.extract_entry(2U, out);
        check(!st.has_value() && st.error() == fenc::Error::Auth);
    }

    // Corrupted trailer magic fails Format.
    {
        auto tampered = buf.data;
        tampered[tampered.size() - 5U] ^= 0xFFU;
        fenc::archive::IndexedArchiveReader bad{*engine, key, read_at, &tampered, tampered.size()};
        auto st = bad.open();
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }
}

} // namespace

int main() {
    test_path_validation();
    test_round_trip_and_encrypted_compose();
    test_limits_and_malformed();
    test_indexed_archive(fenc::AeadId::XChaCha20Poly1305);
    test_indexed_archive(fenc::AeadId::Aes256Gcm);
    return g_failures == 0 ? 0 : 1;
}
