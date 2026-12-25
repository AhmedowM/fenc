/**
 * @file 06_archive_compress_encrypt.cpp
 * @brief Full pipeline: archive -> zstd compress -> raw-key encrypt -> decrypt -> decompress -> extract.
 */
#include <fenc/archive.hpp>
#include <fenc/backend.hpp>
#include <fenc/compress.hpp>
#include <fenc/fenc.hpp>

#include <array>
#include <iostream>
#include <string_view>
#include <vector>

int main() {
    auto engine = fenc::EngineFactory::make_default();
    if (!engine) {
        return 1;
    }

    // 1. Frame a directory and file using Entry-Stream v1 ("FARC").
    std::vector<std::uint8_t> archive_buf(4096);
    fenc::SpanWriter arc_writer{archive_buf};
    fenc::archive::ArchiveWriter aw{arc_writer};
    constexpr std::string_view file_body =
        "Repetitive config line\nRepetitive config line\nRepetitive config line\n";
    const std::span<const std::uint8_t> body_span{
        reinterpret_cast<const std::uint8_t*>(file_body.data()), file_body.size()};
    fenc::SpanReader body_reader{body_span};
    if (!aw.begin() || !aw.add_directory("configs") ||
        !aw.add_file("configs/app.cfg", body_span.size(), body_reader) || !aw.finish()) {
        std::cerr << "archive creation failed\n";
        return 1;
    }
    archive_buf.resize(arc_writer.bytes_written());

    // 2. Compress with streaming zstd.
    std::vector<std::uint8_t> compressed(4096);
    fenc::SpanReader arc_in{archive_buf};
    fenc::SpanWriter zstd_out{compressed};
    if (const auto st = fenc::compress::compress_stream(arc_in, zstd_out); !st) {
        std::cerr << "compress_stream failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }
    compressed.resize(zstd_out.bytes_written());

    // 3. Encrypt the compressed archive with a 256-bit key.
    auto key = fenc::SecretBuffer::create(fenc::limits::KeyBytes, engine->allocator());
    if (!key || !engine->crypto().random_bytes(key->span())) {
        return 1;
    }
    const auto max_ct = fenc::Engine::max_encrypted_size(
        compressed.size(), fenc::limits::MinChunkSize, fenc::KeyMode::RawKey256);
    if (!max_ct) {
        return 1;
    }
    std::vector<std::uint8_t> cipher(*max_ct);
    fenc::EncryptOptions enc_opts{};
    enc_opts.key_mode = fenc::KeyMode::RawKey256;
    enc_opts.chunk_size = fenc::limits::MinChunkSize;
    enc_opts.secret = key->span();
    fenc::SpanReader zstd_in{compressed};
    fenc::SpanWriter ct_out{cipher};
    if (!engine->encrypt_stream(enc_opts, zstd_in, ct_out)) {
        return 1;
    }
    cipher.resize(ct_out.bytes_written());

    // 4. Reverse: decrypt -> decompress (with hard bomb cap) -> extract entries.
    std::vector<std::uint8_t> dec_compressed(compressed.size() + 64);
    fenc::DecryptOptions dec_opts{};
    dec_opts.key_mode = fenc::KeyMode::RawKey256;
    dec_opts.secret = key->span();
    fenc::SpanReader ct_in{cipher};
    fenc::SpanWriter dec_zstd_out{dec_compressed};
    if (!engine->decrypt_stream(dec_opts, ct_in, dec_zstd_out)) {
        return 1;
    }
    dec_compressed.resize(dec_zstd_out.bytes_written());

    std::vector<std::uint8_t> dec_archive(archive_buf.size() + 64);
    fenc::SpanReader dec_zstd_in{dec_compressed};
    fenc::SpanWriter dec_arc_out{dec_archive};
    if (!fenc::compress::decompress_stream(dec_zstd_in, dec_arc_out, 1024U * 1024U)) {
        return 1;
    }
    dec_archive.resize(dec_arc_out.bytes_written());

    fenc::SpanReader dec_arc_in{dec_archive};
    fenc::archive::ArchiveReader ar{dec_arc_in};
    if (!ar.begin()) {
        return 1;
    }
    std::array<char, 256> path_buf{};
    fenc::archive::EntryMeta meta{};
    int entries = 0;
    while (ar.next_entry(path_buf, meta)) {
        if (meta.kind == fenc::archive::EntryKind::EndOfArchive) {
            break;
        }
        ++entries;
        if (meta.kind == fenc::archive::EntryKind::File) {
            std::vector<std::uint8_t> file_out(static_cast<std::size_t>(meta.size));
            fenc::SpanWriter fw{file_out};
            if (!ar.read_entry_data(fw)) {
                return 1;
            }
        }
    }

    std::cout << "pipeline OK: archive=" << archive_buf.size() << " B -> zstd="
              << compressed.size() << " B -> encrypted=" << cipher.size()
              << " B -> extracted " << entries << " entries\n";
    return 0;
}
