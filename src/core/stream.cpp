#include <fenc/engine.hpp>

#include "codec.hpp"
#include "framing.hpp"
#include "header.hpp"
#include <fenc/secret.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <limits>

namespace fenc {

namespace {

[[nodiscard]] Status derive_or_copy_key(
    CryptoPort& crypto,
    KeyMode key_mode,
    std::span<const std::uint8_t> secret,
    std::span<const std::uint8_t, limits::kSaltBytes> salt,
    const KdfParams& kdf,
    std::uint32_t max_mem_kib,
    std::span<std::uint8_t, limits::kKeyBytes> out_key
) noexcept {
    if (key_mode == KeyMode::RawKey256) {
        if (secret.size() != limits::kKeyBytes) {
            return std::unexpected(Error::Usage);
        }
        std::copy(secret.begin(), secret.end(), out_key.begin());
        return {};
    }
    if (key_mode == KeyMode::Password) {
        if (max_mem_kib > 0U && kdf.mem_kib > max_mem_kib) {
            return std::unexpected(Error::NoMem);
        }
        return crypto.derive_key_argon2id(secret, salt, kdf, max_mem_kib, out_key);
    }
    return std::unexpected(Error::Unsupported);
}

// Acquires two disjoint buffers (plain_buf, cipher_buf) from caller scratch or AllocatorPort.
struct WorkBuffers {
    SecretBuffer owned{};
    std::span<std::uint8_t> plain{};
    std::span<std::uint8_t> cipher{};
};

[[nodiscard]] Result<WorkBuffers> acquire_work_buffers(
    std::uint32_t chunk_size,
    std::span<std::uint8_t> caller_scratch,
    AllocatorPort alloc
) noexcept {
    std::size_t ct_size = 0;
    std::size_t total = 0;
    if (!codec::checked_add(chunk_size, limits::kAeadTagBytes, ct_size) ||
        !codec::checked_add(chunk_size, ct_size, total)) {
        return std::unexpected(Error::Format);
    }

    WorkBuffers bufs{};
    std::span<std::uint8_t> backing{};
    if (caller_scratch.size() >= total) {
        backing = caller_scratch.first(total);
    } else {
        auto allocated = SecretBuffer::create(total, alloc);
        if (!allocated.has_value()) {
            return std::unexpected(allocated.error());
        }
        bufs.owned = std::move(*allocated);
        backing = bufs.owned.span();
    }

    bufs.plain = backing.first(chunk_size);
    bufs.cipher = backing.subspan(chunk_size, ct_size);
    return bufs;
}

} // namespace

Result<HeaderInfo> Engine::inspect_header(Reader& reader) noexcept {
    std::array<std::uint8_t, limits::kMetadataHeaderBytes> meta_buf{};
    if (auto st = codec::read_exact(reader, meta_buf); !st.has_value()) {
        return std::unexpected(st.error());
    }
    auto parsed = decode_metadata_header(meta_buf);
    if (!parsed.has_value()) {
        return std::unexpected(parsed.error());
    }
    return parsed->info;
}

Status Engine::encrypt_stream(
    const EncryptOptions& opts,
    Reader& reader,
    Writer& writer
) const noexcept {
    CryptoPort& crypto = crypto_;
    const AllocatorPort alloc = alloc_;
    HeaderInfo info{};
    info.version = limits::kFormatVersion;
    info.payload_mode = PayloadMode::RawBlob;
    info.key_mode = opts.key_mode;
    info.aead_id = opts.aead_id;
    info.compression_id = opts.compression_id;
    info.signature_id = SignatureId::None;
    info.chunk_size = opts.chunk_size;

    std::array<std::uint8_t, limits::kSaltBytes> salt{};
    if (opts.key_mode == KeyMode::Password) {
        info.kdf = opts.kdf;
        if (auto st = crypto.random_bytes(salt); !st.has_value()) {
            return st;
        }
    } else if (opts.key_mode == KeyMode::RawKey256) {
        info.kdf = KdfParams::none();
    } else {
        return std::unexpected(Error::Unsupported);
    }

    // Build and validate the 64-byte metadata header (AAD part 1).
    std::array<std::uint8_t, limits::kFullHeaderBytes> full_header{};
    const auto header_span = std::span{full_header};
    const auto meta_span = header_span.subspan<0, limits::kMetadataHeaderBytes>();
    const auto stream_hdr_span =
        header_span.subspan<limits::kMetadataHeaderBytes, limits::kStreamHeaderBytes>();

    if (auto st = encode_metadata_header(info, salt, meta_span); !st.has_value()) {
        return st;
    }

    // Derive/copy 256-bit key into wipe-on-drop buffer.
    std::array<std::uint8_t, limits::kKeyBytes> key{};
    struct KeyWiper {
        CryptoPort& c;
        std::span<std::uint8_t> k;
        ~KeyWiper() noexcept { c.secure_zero(k); }
    } key_wiper{crypto, key};

    if (auto st = derive_or_copy_key(
            crypto, opts.key_mode, opts.secret, salt, info.kdf, opts.max_mem_kib, key
        );
        !st.has_value()) {
        return st;
    }

    // Initialize streaming AEAD encryptor (produces 24-byte stream header, AAD part 2).
    auto enc = crypto.create_stream_encryptor(info.aead_id, key, stream_hdr_span, alloc);
    if (!enc.has_value()) {
        return std::unexpected(enc.error());
    }
    auto hasher = crypto.create_blake2b_256(alloc);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }
    auto work = acquire_work_buffers(info.chunk_size, opts.scratch, alloc);
    if (!work.has_value()) {
        return std::unexpected(work.error());
    }

    // Write full 88-byte authenticated header.
    if (auto st = writer.write(full_header); !st.has_value()) {
        return st;
    }

    // Stream plaintext chunks as TAG_MESSAGE records.
    std::uint64_t total_plain = 0;
    for (;;) {
        auto got = codec::read_up_to(reader, work->plain);
        if (!got.has_value()) {
            return std::unexpected(got.error());
        }
        if (*got == 0U) {
            break;
        }
        const auto chunk = work->plain.first(*got);
        if (auto st = (*hasher)->update(chunk); !st.has_value()) {
            return st;
        }
        if (total_plain > std::numeric_limits<std::uint64_t>::max() - *got) {
            return std::unexpected(Error::Format);
        }
        total_plain += *got;

        auto ct_len = (*enc)->push(chunk, full_header, false, work->cipher);
        if (!ct_len.has_value()) {
            return std::unexpected(ct_len.error());
        }
        if (auto st = write_record(writer, work->cipher.first(*ct_len), info.chunk_size);
            !st.has_value()) {
            return st;
        }
    }

    // Encrypt and write the 40-byte integrity trailer as TAG_FINAL.
    StreamTrailer trailer{};
    trailer.total_plaintext_bytes = total_plain;
    if (auto st = (*hasher)->finalize(trailer.digest); !st.has_value()) {
        return st;
    }
    std::array<std::uint8_t, limits::kTrailerBytes> tr_plain{};
    encode_trailer(trailer, tr_plain);

    auto tr_ct_len = (*enc)->push(tr_plain, full_header, true, work->cipher);
    crypto.secure_zero(tr_plain);
    if (!tr_ct_len.has_value()) {
        return std::unexpected(tr_ct_len.error());
    }
    return write_record(writer, work->cipher.first(*tr_ct_len), info.chunk_size);
}

Status Engine::decrypt_stream(
    const DecryptOptions& opts,
    Reader& reader,
    Writer& writer
) const noexcept {
    CryptoPort& crypto = crypto_;
    const AllocatorPort alloc = alloc_;
    std::array<std::uint8_t, limits::kFullHeaderBytes> full_header{};
    if (auto st = codec::read_exact(reader, full_header); !st.has_value()) {
        return st;
    }

    const auto meta_span = std::span<const std::uint8_t, limits::kMetadataHeaderBytes>{
        full_header.data(), limits::kMetadataHeaderBytes};
    const auto stream_hdr_span = std::span<const std::uint8_t, limits::kStreamHeaderBytes>{
        full_header.data() + limits::kMetadataHeaderBytes, limits::kStreamHeaderBytes};

    auto parsed = decode_metadata_header(meta_span);
    if (!parsed.has_value()) {
        return std::unexpected(parsed.error());
    }
    if (parsed->info.key_mode != opts.key_mode) {
        return std::unexpected(Error::Auth);
    }

    // Derive/copy key (strictly enforces max_mem_kib before allocation).
    std::array<std::uint8_t, limits::kKeyBytes> key{};
    struct KeyWiper {
        CryptoPort& c;
        std::span<std::uint8_t> k;
        ~KeyWiper() noexcept { c.secure_zero(k); }
    } key_wiper{crypto, key};

    if (auto st = derive_or_copy_key(
            crypto, parsed->info.key_mode, opts.secret, parsed->salt, parsed->info.kdf,
            opts.max_mem_kib, key
        );
        !st.has_value()) {
        return st;
    }

    auto dec = crypto.create_stream_decryptor(parsed->info.aead_id, key, stream_hdr_span, alloc);
    if (!dec.has_value()) {
        return std::unexpected(dec.error());
    }
    auto hasher = crypto.create_blake2b_256(alloc);
    if (!hasher.has_value()) {
        return std::unexpected(hasher.error());
    }
    auto work = acquire_work_buffers(parsed->info.chunk_size, opts.scratch, alloc);
    if (!work.has_value()) {
        return std::unexpected(work.error());
    }

    std::uint64_t total_plain = 0;
    for (;;) {
        auto ct_len = read_record(reader, work->cipher, parsed->info.chunk_size);
        if (!ct_len.has_value()) {
            return std::unexpected(ct_len.error());
        }

        bool is_final = false;
        auto pt_len = (*dec)->pull(work->cipher.first(*ct_len), full_header, work->plain, is_final);
        if (!pt_len.has_value()) {
            return std::unexpected(pt_len.error());
        }

        const auto plain_slice = work->plain.first(*pt_len);
        if (is_final) {
            // Final record must contain exactly the 40-byte integrity trailer.
            if (*pt_len != limits::kTrailerBytes) {
                return std::unexpected(Error::Format);
            }
            const auto tr_span = std::span<const std::uint8_t, limits::kTrailerBytes>{
                plain_slice.data(), limits::kTrailerBytes};
            const StreamTrailer expected_tr = decode_trailer(tr_span);

            std::array<std::uint8_t, limits::kDigestBytes> actual_digest{};
            if (auto st = (*hasher)->finalize(actual_digest); !st.has_value()) {
                return st;
            }
            if (!crypto.constant_time_equal(actual_digest, expected_tr.digest) ||
                total_plain != expected_tr.total_plaintext_bytes) {
                return std::unexpected(Error::Auth);
            }

            // Reject any trailing garbage after TAG_FINAL.
            std::array<std::uint8_t, 1> extra{};
            auto trailing = reader.read(extra);
            if (!trailing.has_value()) {
                return std::unexpected(trailing.error());
            }
            if (*trailing != 0U) {
                return std::unexpected(Error::Format);
            }
            return {};
        }

        if (auto st = (*hasher)->update(plain_slice); !st.has_value()) {
            return st;
        }
        if (total_plain > std::numeric_limits<std::uint64_t>::max() - *pt_len) {
            return std::unexpected(Error::Format);
        }
        total_plain += *pt_len;

        if (auto st = writer.write(plain_slice); !st.has_value()) {
            return st;
        }
    }
}

Status Engine::verify_stream(
    const DecryptOptions& opts,
    Reader& reader
) const noexcept {
    class NullWriter final : public Writer {
    public:
        Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
    } sink;
    return decrypt_stream(opts, reader, sink);
}

} // namespace fenc
