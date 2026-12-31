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

[[nodiscard]] Status
derive_or_copy_key(CryptoPort& crypto, AllocatorPort alloc, KeyMode key_mode,
                   std::span<const std::uint8_t> secret, std::span<const std::uint8_t> keyfile,
                   std::span<const std::uint8_t, limits::SaltBytes> salt, const KdfParams& kdf,
                   std::uint32_t max_mem_kib,
                   std::span<std::uint8_t, limits::KeyBytes> out_key) noexcept {
    if (key_mode == KeyMode::RawKey256) {
        if (!keyfile.empty()) {
            return std::unexpected(Error::Usage);
        }
        if (secret.size() != limits::KeyBytes) {
            return std::unexpected(Error::Usage);
        }
        std::copy(secret.begin(), secret.end(), out_key.begin());
        return {};
    }
    if (key_mode == KeyMode::Password) {
        if (max_mem_kib > 0U && kdf.mem_kib > max_mem_kib) {
            return std::unexpected(Error::NoMem);
        }
        if (auto st = crypto.derive_key_argon2id(secret, salt, kdf, max_mem_kib, out_key);
            !st.has_value()) {
            return st;
        }
        if (keyfile.empty()) {
            return {};
        }

        // Domain-separated MFA key mixing:
        //   kf_digest = BLAKE2b-256("fenc-keyfile-v1\0" || keyfile)
        //   out_key   = BLAKE2b-256("fenc-mfa-v1\0" || kdf_key || kf_digest)
        constexpr std::array<std::uint8_t, 16> KeyfileDomain = {
            'f', 'e', 'n', 'c', '-', 'k', 'e', 'y', 'f', 'i', 'l', 'e', '-', 'v', '1', '\0'};
        constexpr std::array<std::uint8_t, 12> MfaDomain = {'f', 'e', 'n', 'c', '-', 'm',
                                                            'f', 'a', '-', 'v', '1', '\0'};

        std::array<std::uint8_t, limits::DigestBytes> kf_digest{};
        std::array<std::uint8_t, limits::KeyBytes> kdf_key{};
        std::copy(out_key.begin(), out_key.end(), kdf_key.begin());

        struct ScratchWiper {
            CryptoPort& c;
            std::span<std::uint8_t> a;
            std::span<std::uint8_t> b;
            ScratchWiper(CryptoPort& c_in, std::span<std::uint8_t> a_in,
                         std::span<std::uint8_t> b_in) noexcept
                : c(c_in), a(a_in), b(b_in) {}
            ScratchWiper(const ScratchWiper&) = delete;
            ScratchWiper& operator=(const ScratchWiper&) = delete;
            ScratchWiper(ScratchWiper&&) = delete;
            ScratchWiper& operator=(ScratchWiper&&) = delete;
            ~ScratchWiper() noexcept {
                c.secure_zero(a);
                c.secure_zero(b);
            }
        } wiper{crypto, kf_digest, kdf_key};

        auto kf_hasher = crypto.create_blake2b_256(alloc);
        if (!kf_hasher.has_value()) {
            return std::unexpected(kf_hasher.error());
        }
        if (auto st = (*kf_hasher)->update(KeyfileDomain); !st.has_value()) {
            return st;
        }
        if (auto st = (*kf_hasher)->update(keyfile); !st.has_value()) {
            return st;
        }
        if (auto st = (*kf_hasher)->finalize(kf_digest); !st.has_value()) {
            return st;
        }

        auto mix_hasher = crypto.create_blake2b_256(alloc);
        if (!mix_hasher.has_value()) {
            return std::unexpected(mix_hasher.error());
        }
        if (auto st = (*mix_hasher)->update(MfaDomain); !st.has_value()) {
            return st;
        }
        if (auto st = (*mix_hasher)->update(kdf_key); !st.has_value()) {
            return st;
        }
        if (auto st = (*mix_hasher)->update(kf_digest); !st.has_value()) {
            return st;
        }
        return (*mix_hasher)->finalize(out_key);
    }
    return std::unexpected(Error::Unsupported);
}

// Acquires two disjoint buffers (plain_buf, cipher_buf) from caller scratch or AllocatorPort.
// Always wipes caller-provided scratch on scope exit so plaintext chunks never linger.
struct WorkBuffers {
    SecretBuffer owned;
    CryptoPort* crypto = nullptr;
    std::span<std::uint8_t> scratch_to_wipe;
    std::span<std::uint8_t> plain;
    std::span<std::uint8_t> cipher;

    WorkBuffers() noexcept = default;
    WorkBuffers(const WorkBuffers&) = delete;
    WorkBuffers& operator=(const WorkBuffers&) = delete;
    WorkBuffers(WorkBuffers&& other) noexcept
        : owned(std::move(other.owned)), crypto(std::exchange(other.crypto, nullptr)),
          scratch_to_wipe(std::exchange(other.scratch_to_wipe, std::span<std::uint8_t>{})),
          plain(std::exchange(other.plain, std::span<std::uint8_t>{})),
          cipher(std::exchange(other.cipher, std::span<std::uint8_t>{})) {}
    WorkBuffers& operator=(WorkBuffers&&) = delete;
    ~WorkBuffers() noexcept { wipe_scratch(); }

    void wipe_scratch() noexcept {
        if (crypto != nullptr && !scratch_to_wipe.empty()) {
            crypto->secure_zero(scratch_to_wipe);
            scratch_to_wipe = {};
        }
    }
};

[[nodiscard]] Result<WorkBuffers> acquire_work_buffers(CryptoPort& crypto, std::uint32_t chunk_size,
                                                       std::span<std::uint8_t> caller_scratch,
                                                       AllocatorPort alloc) noexcept {
    std::size_t ct_size = 0;
    std::size_t total = 0;
    if (!codec::checked_add(chunk_size, limits::AeadTagBytes, ct_size) ||
        !codec::checked_add(chunk_size, ct_size, total)) {
        return std::unexpected(Error::Format);
    }

    WorkBuffers bufs{};
    std::span<std::uint8_t> backing{};
    if (caller_scratch.size() >= total) {
        backing = caller_scratch.first(total);
        bufs.crypto = &crypto;
        bufs.scratch_to_wipe = backing;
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
    std::array<std::uint8_t, limits::MetadataHeaderBytes> meta_buf{};
    if (auto st = codec::read_exact(reader, meta_buf); !st.has_value()) {
        return std::unexpected(st.error());
    }
    auto parsed = decode_metadata_header(meta_buf);
    if (!parsed.has_value()) {
        return std::unexpected(parsed.error());
    }
    return parsed->info;
}

Status Engine::encrypt_stream(const EncryptOptions& opts, Reader& reader,
                              Writer& writer) const noexcept {
    CryptoPort& crypto = crypto_;
    const AllocatorPort alloc = alloc_;
    HeaderInfo info{};
    info.version = limits::FormatVersion;
    info.payload_mode = PayloadMode::RawBlob;
    info.key_mode = opts.key_mode;
    info.aead_id = opts.aead_id;
    info.compression_id = opts.compression_id;
    info.signature_id = SignatureId::None;
    info.chunk_size = opts.chunk_size;

    std::array<std::uint8_t, limits::SaltBytes> salt{};
    if (opts.key_mode == KeyMode::Password) {
        info.kdf = opts.kdf;
        if (auto st = crypto.random_bytes(salt); !st.has_value()) {
            return st;
        }
    } else if (opts.key_mode == KeyMode::RawKey256 || opts.key_mode == KeyMode::HybridXWing) {
        info.kdf = KdfParams::none();
    } else {
        return std::unexpected(Error::Unsupported);
    }

    // Build and validate the 64-byte metadata header (AAD part 1).
    std::array<std::uint8_t, limits::FullHeaderBytes> full_header{};
    const auto header_span = std::span{full_header};
    const auto meta_span = header_span.subspan<0, limits::MetadataHeaderBytes>();
    const auto stream_hdr_span =
        header_span.subspan<limits::MetadataHeaderBytes, limits::StreamHeaderBytes>();

    if (auto st = encode_metadata_header(info, salt, meta_span); !st.has_value()) {
        return st;
    }

    // Derive/copy 256-bit key into wipe-on-drop buffer.
    std::array<std::uint8_t, limits::KeyBytes> key{};
    struct EncKeyWiper {
        CryptoPort& c;
        std::span<std::uint8_t> k;
        ~EncKeyWiper() noexcept { c.secure_zero(k); }
    } key_wiper{crypto, key};

    std::array<std::uint8_t, limits::XWingCiphertextBytes> kem_ct{};
    if (opts.key_mode == KeyMode::HybridXWing) {
        if (!opts.keyfile.empty() || opts.secret.size() != limits::XWingPublicKeyBytes) {
            return std::unexpected(Error::Usage);
        }
        const auto pk_span = std::span<const std::uint8_t, limits::XWingPublicKeyBytes>{
            opts.secret.data(), limits::XWingPublicKeyBytes};
        if (auto st = crypto.xwing_enc(kem_ct, key, pk_span); !st.has_value()) {
            return st;
        }
    } else if (auto st = derive_or_copy_key(crypto, alloc, opts.key_mode, opts.secret, opts.keyfile,
                                            salt, info.kdf, opts.max_mem_kib, key);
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
    auto work = acquire_work_buffers(crypto, info.chunk_size, opts.scratch, alloc);
    if (!work.has_value()) {
        return std::unexpected(work.error());
    }

    // Write full 88-byte authenticated header (plus 1120-byte X-Wing ciphertext if HybridXWing).
    if (auto st = writer.write(full_header); !st.has_value()) {
        return st;
    }
    if (opts.key_mode == KeyMode::HybridXWing) {
        if (auto st = writer.write(kem_ct); !st.has_value()) {
            return st;
        }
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
    std::array<std::uint8_t, limits::TrailerBytes> tr_plain{};
    encode_trailer(trailer, tr_plain);

    auto tr_ct_len = (*enc)->push(tr_plain, full_header, true, work->cipher);
    crypto.secure_zero(tr_plain);
    if (!tr_ct_len.has_value()) {
        return std::unexpected(tr_ct_len.error());
    }
    return write_record(writer, work->cipher.first(*tr_ct_len), info.chunk_size);
}

Status Engine::decrypt_stream(const DecryptOptions& opts, Reader& reader,
                              Writer& writer) const noexcept {
    CryptoPort& crypto = crypto_;
    const AllocatorPort alloc = alloc_;
    std::array<std::uint8_t, limits::FullHeaderBytes> full_header{};
    if (auto st = codec::read_exact(reader, full_header); !st.has_value()) {
        return st;
    }

    const auto meta_span = std::span<const std::uint8_t, limits::MetadataHeaderBytes>{
        full_header.data(), limits::MetadataHeaderBytes};
    const auto stream_hdr_span = std::span<const std::uint8_t, limits::StreamHeaderBytes>{
        full_header.data() + limits::MetadataHeaderBytes, limits::StreamHeaderBytes};

    auto parsed = decode_metadata_header(meta_span);
    if (!parsed.has_value()) {
        return std::unexpected(parsed.error());
    }
    if (parsed->info.key_mode != opts.key_mode) {
        return std::unexpected(Error::Auth);
    }

    // Derive/copy key (strictly enforces max_mem_kib before allocation).
    std::array<std::uint8_t, limits::KeyBytes> key{};
    struct DecKeyWiper {
        CryptoPort& c;
        std::span<std::uint8_t> k;
        ~DecKeyWiper() noexcept { c.secure_zero(k); }
    } key_wiper{crypto, key};

    if (parsed->info.key_mode == KeyMode::HybridXWing) {
        if (!opts.keyfile.empty() || opts.secret.size() != limits::XWingSecretKeyBytes) {
            return std::unexpected(Error::Usage);
        }
        std::array<std::uint8_t, limits::XWingCiphertextBytes> kem_ct{};
        if (auto st = codec::read_exact(reader, kem_ct); !st.has_value()) {
            return st;
        }
        const auto sk_span = std::span<const std::uint8_t, limits::XWingSecretKeyBytes>{
            opts.secret.data(), limits::XWingSecretKeyBytes};
        if (auto st = crypto.xwing_dec(key, kem_ct, sk_span); !st.has_value()) {
            return st;
        }
    } else if (auto st = derive_or_copy_key(crypto, alloc, parsed->info.key_mode, opts.secret,
                                            opts.keyfile, parsed->salt, parsed->info.kdf,
                                            opts.max_mem_kib, key);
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
    auto work = acquire_work_buffers(crypto, parsed->info.chunk_size, opts.scratch, alloc);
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
            if (*pt_len != limits::TrailerBytes) {
                return std::unexpected(Error::Format);
            }
            const auto tr_span = std::span<const std::uint8_t, limits::TrailerBytes>{
                plain_slice.data(), limits::TrailerBytes};
            const StreamTrailer expected_tr = decode_trailer(tr_span);

            std::array<std::uint8_t, limits::DigestBytes> actual_digest{};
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

Status Engine::verify_stream(const DecryptOptions& opts, Reader& reader) const noexcept {
    class NullWriter final : public Writer {
      public:
        Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
    } sink;
    return decrypt_stream(opts, reader, sink);
}

} // namespace fenc
