// Golden wire-format regression test locking v1.0.0 binary compatibility across
// all 5 canonical fenc formats: FENC, FSK2 (XChaCha20 + AES-256-GCM), FENV, FARC v2, FSIG.
//
// Usage:
//   test_golden_vectors <vectors_dir>            (default CTest verification mode)
//   test_golden_vectors --generate <vectors_dir> (one-time fixture generation)

#if defined(_MSC_VER) && !defined(_CRT_SECURE_NO_WARNINGS)
#define _CRT_SECURE_NO_WARNINGS
#endif

#include <fenc.hpp>
#include <fenc/backend.hpp>
#ifdef FENC_GOLDEN_HAS_SEEKABLE
#include <fenc/seekable.hpp>
#endif
#ifdef FENC_GOLDEN_HAS_ENVELOPE
#include <fenc/envelope.hpp>
#endif
#ifdef FENC_GOLDEN_HAS_ARCHIVE
#include <fenc/archive.hpp>
#endif
#ifdef FENC_GOLDEN_HAS_OPENSSL
#include <fenc/sign.hpp>
#endif

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::string_view kPlain = "fenc v1.0.0 golden wire-format vector\n";
constexpr std::string_view kEntry1Path = "hello.txt";
constexpr std::string_view kEntry1Body = "golden archive entry 1\n";
constexpr std::string_view kEntry2Path = "nested/data.bin";
constexpr std::string_view kEntry2Body = "golden archive entry 2 payload!";

// Public non-secret test key for golden fixtures: 0x00, 0x01, ..., 0x1F.
constexpr std::array<std::uint8_t, fenc::limits::KeyBytes> make_test_key() noexcept {
    std::array<std::uint8_t, fenc::limits::KeyBytes> k{};
    for (std::size_t i = 0; i < k.size(); ++i) {
        k[i] = static_cast<std::uint8_t>(i);
    }
    return k;
}

class VecWriter final : public fenc::Writer {
  public:
    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        const std::size_t old = buf.size();
        buf.resize(old + src.size());
        if (!src.empty()) {
            std::memcpy(buf.data() + old, src.data(), src.size());
        }
        return {};
    }
    std::vector<std::uint8_t> buf;
};

bool write_file(const std::string& path, std::span<const std::uint8_t> data) {
    std::FILE* f = std::fopen(path.c_str(), "wb");
    if (!f) {
        std::fprintf(stderr, "FAIL: cannot open for write: %s\n", path.c_str());
        return false;
    }
    const bool ok = data.empty() || std::fwrite(data.data(), 1U, data.size(), f) == data.size();
    std::fclose(f);
    return ok;
}

bool read_file(const std::string& path, std::vector<std::uint8_t>& out) {
    std::FILE* f = std::fopen(path.c_str(), "rb");
    if (!f) {
        std::fprintf(stderr, "FAIL: cannot open for read: %s\n", path.c_str());
        return false;
    }
    std::fseek(f, 0, SEEK_END);
    const long sz = std::ftell(f);
    std::fseek(f, 0, SEEK_SET);
    if (sz < 0) {
        std::fclose(f);
        return false;
    }
    out.resize(static_cast<std::size_t>(sz));
    const bool ok = out.empty() || std::fread(out.data(), 1U, out.size(), f) == out.size();
    std::fclose(f);
    return ok;
}

fenc::Status mem_read_at(void* ctx, std::uint64_t offset, std::span<std::uint8_t> dst) noexcept {
    const auto* v = static_cast<const std::vector<std::uint8_t>*>(ctx);
    if (offset > v->size() || dst.size() > v->size() - offset) {
        return std::unexpected(fenc::Error::Io);
    }
    if (!dst.empty()) {
        std::memcpy(dst.data(), v->data() + offset, dst.size());
    }
    return {};
}

int generate_all(const std::string& dir) {
    auto eng = fenc::Engine::make_default();
    if (!eng) {
        std::fprintf(stderr, "FAIL: Engine::make_default\n");
        return 1;
    }
    const auto key = make_test_key();
    const std::span<const std::uint8_t> plain(reinterpret_cast<const std::uint8_t*>(kPlain.data()),
                                              kPlain.size());

    // 1. FENC v1 (XChaCha20-Poly1305, RawKey256)
    {
        fenc::EncryptOptions opts{};
        opts.key_mode = fenc::KeyMode::RawKey256;
        opts.aead_id = fenc::AeadId::XChaCha20Poly1305;
        opts.secret = key;
        auto max_sz =
            fenc::Engine::max_encrypted_size(plain.size(), opts.chunk_size, opts.key_mode);
        if (!max_sz)
            return 1;
        std::vector<std::uint8_t> ct(*max_sz);
        auto n = eng->encrypt_buffer(opts, plain, ct);
        if (!n)
            return 1;
        ct.resize(*n);
        if (!write_file(dir + "/v1_stream_xchacha20.fenc", ct))
            return 1;
    }

#ifdef FENC_GOLDEN_HAS_SEEKABLE
    // 2. FSK2 v1 (XChaCha20-Poly1305)
    {
        auto ct_sz = fenc::seekable::SeekableContainer::encrypted_size(plain.size(),
                                                                       fenc::limits::MinChunkSize);
        if (!ct_sz)
            return 1;
        fenc::seekable::SeekableContainer sc(*eng);
        std::vector<std::uint8_t> ct(*ct_sz);
        auto n = sc.encrypt_buffer(key, fenc::AeadId::XChaCha20Poly1305, fenc::limits::MinChunkSize,
                                   plain, ct);
        if (!n)
            return 1;
        ct.resize(*n);
        if (!write_file(dir + "/v1_seekable_xchacha20.fsk2", ct))
            return 1;
    }
#ifdef FENC_GOLDEN_HAS_OPENSSL
    // 2b. FSK2 v1 (AES-256-GCM — cross-verified by WebCrypto!)
    {
        auto ct_sz = fenc::seekable::SeekableContainer::encrypted_size(plain.size(),
                                                                       fenc::limits::MinChunkSize);
        if (!ct_sz)
            return 1;
        fenc::seekable::SeekableContainer sc(*eng);
        std::vector<std::uint8_t> ct(*ct_sz);
        auto n =
            sc.encrypt_buffer(key, fenc::AeadId::Aes256Gcm, fenc::limits::MinChunkSize, plain, ct);
        if (!n)
            return 1;
        ct.resize(*n);
        if (!write_file(dir + "/v1_seekable_aes256gcm.fsk2", ct))
            return 1;
    }
#endif
#endif

#ifdef FENC_GOLDEN_HAS_ENVELOPE
    // 3. FENV v1 (Multi-recipient X-Wing envelope)
    {
        fenc::envelope::PublicKey pk{};
        fenc::envelope::SecretKey sk{};
        if (!eng->generate_xwing_keypair(pk, sk.span()))
            return 1;
        fenc::envelope::Envelope env(*eng);
        fenc::envelope::EncryptOptions eopts{};
        fenc::SpanReader sr(plain);
        VecWriter vw;
        std::array<fenc::envelope::PublicKey, 1> recips{pk};
        if (!env.encrypt(eopts, recips, sr, vw))
            return 1;
        if (!write_file(dir + "/v1_envelope_xwing.fenv", vw.buf))
            return 1;
        if (!write_file(dir + "/v1_xwing_recipient.sk", sk.span()))
            return 1;
    }
#endif

#ifdef FENC_GOLDEN_HAS_ARCHIVE
    // 4. FARC v2 (Indexed per-entry encrypted archive)
    {
        VecWriter vw;
        fenc::archive::IndexedArchiveWriter aw(*eng, key, fenc::AeadId::XChaCha20Poly1305, vw);
        if (!aw.begin())
            return 1;
        const std::span<const std::uint8_t> e1(
            reinterpret_cast<const std::uint8_t*>(kEntry1Body.data()), kEntry1Body.size());
        const std::span<const std::uint8_t> e2(
            reinterpret_cast<const std::uint8_t*>(kEntry2Body.data()), kEntry2Body.size());
        fenc::SpanReader r1(e1);
        fenc::SpanReader r2(e2);
        if (!aw.add_directory("nested", 0755U))
            return 1;
        if (!aw.add_file(kEntry1Path, e1.size(), r1, 0644U))
            return 1;
        if (!aw.add_file(kEntry2Path, e2.size(), r2, 0600U))
            return 1;
        if (!aw.finish())
            return 1;
        if (!write_file(dir + "/v1_archive_v2.farc", vw.buf))
            return 1;
    }
#endif

#ifdef FENC_GOLDEN_HAS_OPENSSL
    // 5. FSIG v1 (Detached ML-DSA-65 post-quantum signature)
    {
        fenc::sign::Signer signer(fenc::SignatureId::MlDsa65, *eng);
        std::vector<std::uint8_t> pk(fenc::sign::public_key_bytes(fenc::SignatureId::MlDsa65));
        std::vector<std::uint8_t> sk(fenc::sign::secret_key_bytes(fenc::SignatureId::MlDsa65));
        if (!signer.generate_keypair(pk, sk))
            return 1;
        fenc::SpanReader sr(plain);
        VecWriter vw;
        if (!signer.sign(sk, sr, vw))
            return 1;
        if (!write_file(dir + "/v1_mldsa65.fsig", vw.buf))
            return 1;
        if (!write_file(dir + "/v1_mldsa65.pk", pk))
            return 1;
    }
#endif

    std::printf("Generated v1.0.0 golden fixtures in %s\n", dir.c_str());
    return 0;
}

int verify_all(const std::string& dir) {
    auto eng = fenc::Engine::make_default();
    if (!eng) {
        std::fprintf(stderr, "FAIL: Engine::make_default\n");
        return 1;
    }
    const auto key = make_test_key();
    const std::span<const std::uint8_t> expected_plain(
        reinterpret_cast<const std::uint8_t*>(kPlain.data()), kPlain.size());

    // 1. Verify FENC v1 stream fixture + tamper rejection
    {
        std::vector<std::uint8_t> ct;
        if (!read_file(dir + "/v1_stream_xchacha20.fenc", ct))
            return 1;
        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::RawKey256;
        dopts.secret = key;
        std::vector<std::uint8_t> pt(ct.size());
        auto n = eng->decrypt_buffer(dopts, ct, pt);
        if (!n || *n != expected_plain.size() ||
            std::memcmp(pt.data(), expected_plain.data(), expected_plain.size()) != 0) {
            std::fprintf(stderr, "FAIL: v1_stream_xchacha20.fenc decrypt mismatch\n");
            return 1;
        }
        ct.back() ^= 0x01U;
        if (eng->decrypt_buffer(dopts, ct, pt)) {
            std::fprintf(stderr, "FAIL: tampered v1_stream_xchacha20.fenc accepted\n");
            return 1;
        }
    }

#ifdef FENC_GOLDEN_HAS_SEEKABLE
    // 2. Verify FSK2 v1 (XChaCha20-Poly1305) + O(1) chunk 0 + tamper rejection
    {
        std::vector<std::uint8_t> ct;
        if (!read_file(dir + "/v1_seekable_xchacha20.fsk2", ct))
            return 1;
        fenc::seekable::SeekableContainer sc(*eng);
        std::vector<std::uint8_t> pt(expected_plain.size());
        auto n = sc.decrypt_buffer(key, ct, pt);
        if (!n || *n != expected_plain.size() ||
            std::memcmp(pt.data(), expected_plain.data(), expected_plain.size()) != 0) {
            std::fprintf(stderr, "FAIL: v1_seekable_xchacha20.fsk2 decrypt mismatch\n");
            return 1;
        }
        std::vector<std::uint8_t> c0(expected_plain.size());
        auto cn = sc.decrypt_chunk(key, ct, 0U, c0);
        if (!cn || *cn != expected_plain.size() ||
            std::memcmp(c0.data(), expected_plain.data(), expected_plain.size()) != 0) {
            std::fprintf(stderr, "FAIL: v1_seekable_xchacha20.fsk2 chunk 0 mismatch\n");
            return 1;
        }
        ct.back() ^= 0x01U;
        if (sc.decrypt_buffer(key, ct, pt)) {
            std::fprintf(stderr, "FAIL: tampered v1_seekable_xchacha20.fsk2 accepted\n");
            return 1;
        }
    }
#ifdef FENC_GOLDEN_HAS_OPENSSL
    // 2b. Verify FSK2 v1 (AES-256-GCM)
    {
        std::vector<std::uint8_t> ct;
        if (!read_file(dir + "/v1_seekable_aes256gcm.fsk2", ct))
            return 1;
        fenc::seekable::SeekableContainer sc(*eng);
        std::vector<std::uint8_t> pt(expected_plain.size());
        auto n = sc.decrypt_buffer(key, ct, pt);
        if (!n || *n != expected_plain.size() ||
            std::memcmp(pt.data(), expected_plain.data(), expected_plain.size()) != 0) {
            std::fprintf(stderr, "FAIL: v1_seekable_aes256gcm.fsk2 decrypt mismatch\n");
            return 1;
        }
    }
#endif
#endif

#ifdef FENC_GOLDEN_HAS_ENVELOPE
    // 3. Verify FENV v1 (Multi-recipient X-Wing envelope)
    {
        std::vector<std::uint8_t> ct;
        std::vector<std::uint8_t> sk_bytes;
        if (!read_file(dir + "/v1_envelope_xwing.fenv", ct) ||
            !read_file(dir + "/v1_xwing_recipient.sk", sk_bytes) ||
            sk_bytes.size() != fenc::limits::XWingSecretKeyBytes) {
            return 1;
        }
        fenc::envelope::SecretKey sk{};
        std::memcpy(sk.span().data(), sk_bytes.data(), sk_bytes.size());
        fenc::envelope::Envelope env(*eng);
        fenc::envelope::DecryptOptions dopts{};
        fenc::SpanReader sr(ct);
        VecWriter vw;
        if (!env.decrypt(dopts, sk, sr, vw) || vw.buf.size() != expected_plain.size() ||
            std::memcmp(vw.buf.data(), expected_plain.data(), expected_plain.size()) != 0) {
            std::fprintf(stderr, "FAIL: v1_envelope_xwing.fenv decrypt mismatch\n");
            return 1;
        }
    }
#endif

#ifdef FENC_GOLDEN_HAS_ARCHIVE
    // 4. Verify FARC v2 (Indexed archive: list + O(1) extract both entries)
    {
        std::vector<std::uint8_t> arc;
        if (!read_file(dir + "/v1_archive_v2.farc", arc))
            return 1;
        fenc::archive::IndexedArchiveReader ar(*eng, key, &mem_read_at, &arc, arc.size());
        if (!ar.open() || ar.entry_count() != 3U) {
            std::fprintf(stderr, "FAIL: v1_archive_v2.farc open/count\n");
            return 1;
        }
        std::array<char, 256> path_buf{};
        fenc::archive::IndexedEntry e1{};
        if (!ar.get_entry(1U, path_buf, e1) || e1.path != kEntry1Path) {
            std::fprintf(stderr, "FAIL: v1_archive_v2.farc entry 1 meta\n");
            return 1;
        }
        VecWriter vw1;
        if (!ar.extract_entry(1U, vw1) || vw1.buf.size() != kEntry1Body.size() ||
            std::memcmp(vw1.buf.data(), kEntry1Body.data(), kEntry1Body.size()) != 0) {
            std::fprintf(stderr, "FAIL: v1_archive_v2.farc entry 1 body\n");
            return 1;
        }
        fenc::archive::IndexedEntry e2{};
        if (!ar.get_entry(2U, path_buf, e2) || e2.path != kEntry2Path) {
            std::fprintf(stderr, "FAIL: v1_archive_v2.farc entry 2 meta\n");
            return 1;
        }
        VecWriter vw2;
        if (!ar.extract_entry(2U, vw2) || vw2.buf.size() != kEntry2Body.size() ||
            std::memcmp(vw2.buf.data(), kEntry2Body.data(), kEntry2Body.size()) != 0) {
            std::fprintf(stderr, "FAIL: v1_archive_v2.farc entry 2 body\n");
            return 1;
        }
    }
#endif

#ifdef FENC_GOLDEN_HAS_OPENSSL
    // 5. Verify FSIG v1 (Detached ML-DSA-65 signature + tamper rejection)
    {
        std::vector<std::uint8_t> sig;
        std::vector<std::uint8_t> pk;
        if (!read_file(dir + "/v1_mldsa65.fsig", sig) || !read_file(dir + "/v1_mldsa65.pk", pk)) {
            return 1;
        }
        fenc::sign::Signer signer(fenc::SignatureId::MlDsa65, *eng);
        fenc::SpanReader dr(expected_plain);
        fenc::SpanReader sr(sig);
        if (!signer.verify(pk, dr, sr)) {
            std::fprintf(stderr, "FAIL: v1_mldsa65.fsig verify failed\n");
            return 1;
        }
        sig.back() ^= 0x01U;
        fenc::SpanReader dr2(expected_plain);
        fenc::SpanReader sr2(sig);
        if (signer.verify(pk, dr2, sr2)) {
            std::fprintf(stderr, "FAIL: tampered v1_mldsa65.fsig accepted\n");
            return 1;
        }
    }
#endif

    std::printf("test_golden_vectors: OK\n");
    return 0;
}

} // namespace

int main(int argc, char** argv) {
    if (argc == 3 && std::string_view(argv[1]) == "--generate") {
        return generate_all(argv[2]);
    }
    if (argc == 2) {
        return verify_all(argv[1]);
    }
    std::fprintf(stderr, "Usage: %s [--generate] <vectors_dir>\n", argv[0]);
    return 2;
}
