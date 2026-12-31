// Downstream consumer smoke test compiled directly against the amalgamated
// `fenc.hpp` + `fenc.cpp` (both lite zero-dependency mode and full mode with
// libsodium, OpenSSL 3.5+, zstd, C11 ABI, archive, envelope, seekable, ecc, async).
#include "fenc.hpp"

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <span>
#include <vector>

namespace {

int fail(const char* msg) {
    std::fprintf(stderr, "FAIL: %s\n", msg);
    return 1;
}

} // namespace

int main() {
    // 1. Core / Lite checks (always active, zero external dependencies)
    const std::array<std::uint8_t, 5> sample{'h', 'e', 'l', 'l', 'o'};
    std::array<char, 32> b64{};
    auto enc_b64 = fenc::armor::encode_base64(sample, b64);
    if (!enc_b64)
        return fail("armor::encode_base64");
    std::array<std::uint8_t, 16> raw_out{};
    auto dec_b64 = fenc::armor::decode_base64(std::string_view(b64.data(), *enc_b64), raw_out);
    if (!dec_b64 || *dec_b64 != sample.size() ||
        std::memcmp(raw_out.data(), sample.data(), sample.size()) != 0) {
        return fail("armor::decode_base64 round-trip");
    }

#ifdef FENC_BUILD_ECC
    {
        std::array<std::uint8_t, 4 * 64> data{};
        for (std::size_t i = 0; i < data.size(); ++i) {
            data[i] = static_cast<std::uint8_t>(i * 7U + 3U);
        }
        std::array<std::uint8_t, 2 * 64> parity{};
        fenc::AllocatorPort alloc{
            [](void*, std::size_t n) noexcept -> void* { return std::malloc(n); },
            [](void*, void* p, std::size_t) noexcept { std::free(p); },
            nullptr,
        };
        fenc::ecc::ReedSolomon rs(4U, 2U, alloc);
        auto st = rs.encode(64U, data, parity);
        if (!st)
            return fail("ReedSolomon::encode");
    }
#endif

#ifdef FENC_WITH_SODIUM
    {
        auto eng = fenc::Engine::make_default();
        if (!eng)
            return fail("Engine::make_default");

        std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
        for (std::size_t i = 0; i < key.size(); ++i)
            key[i] = static_cast<std::uint8_t>(i + 1U);

        const std::array<std::uint8_t, 27> plain = {'a', 'm', 'a', 'l', 'g', 'a', 'm', 'a', 't',
                                                    'i', 'o', 'n', ' ', 'd', 'o', 'w', 'n', 's',
                                                    't', 'r', 'e', 'a', 'm', ' ', 'o', 'k', '!'};

        // Stream FENC encrypt/decrypt round-trip
        fenc::EncryptOptions eopts{};
        eopts.key_mode = fenc::KeyMode::RawKey256;
        eopts.aead_id = fenc::AeadId::XChaCha20Poly1305;
        eopts.secret = key;

        auto max_ct =
            fenc::Engine::max_encrypted_size(plain.size(), eopts.chunk_size, eopts.key_mode);
        if (!max_ct)
            return fail("Engine::max_encrypted_size");
        std::vector<std::uint8_t> ct(*max_ct);
        auto ct_len = eng->encrypt_buffer(eopts, plain, ct);
        if (!ct_len)
            return fail("Engine::encrypt_buffer");
        ct.resize(*ct_len);

        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::RawKey256;
        dopts.secret = key;
        std::vector<std::uint8_t> pt(ct.size());
        auto pt_len = eng->decrypt_buffer(dopts, ct, pt);
        if (!pt_len || *pt_len != plain.size() ||
            std::memcmp(pt.data(), plain.data(), plain.size()) != 0) {
            return fail("Engine::decrypt_buffer round-trip");
        }

        // Post-quantum X-Wing keypair + encrypt/decrypt
        std::array<std::uint8_t, fenc::limits::XWingPublicKeyBytes> xpk{};
        std::array<std::uint8_t, fenc::limits::XWingSecretKeyBytes> xsk{};
        if (!eng->generate_xwing_keypair(xpk, xsk))
            return fail("generate_xwing_keypair");

        fenc::EncryptOptions xopts{};
        xopts.key_mode = fenc::KeyMode::HybridXWing;
        xopts.secret = xpk;
        auto xmax =
            fenc::Engine::max_encrypted_size(plain.size(), xopts.chunk_size, xopts.key_mode);
        if (!xmax)
            return fail("xwing max_encrypted_size");
        std::vector<std::uint8_t> xct(*xmax);
        auto xct_len = eng->encrypt_buffer(xopts, plain, xct);
        if (!xct_len)
            return fail("xwing encrypt_buffer");
        xct.resize(*xct_len);

        fenc::DecryptOptions xdopts{};
        xdopts.key_mode = fenc::KeyMode::HybridXWing;
        xdopts.secret = xsk;
        std::vector<std::uint8_t> xpt(xct.size());
        auto xpt_len = eng->decrypt_buffer(xdopts, xct, xpt);
        if (!xpt_len || *xpt_len != plain.size() ||
            std::memcmp(xpt.data(), plain.data(), plain.size()) != 0) {
            return fail("xwing decrypt_buffer round-trip");
        }

#ifdef FENC_BUILD_SEEKABLE
        {
            auto sk_ct_size = fenc::seekable::SeekableContainer::encrypted_size(
                plain.size(), fenc::limits::MinChunkSize);
            if (!sk_ct_size)
                return fail("seekable encrypted_size");
            fenc::seekable::SeekableContainer sc(*eng);
            std::vector<std::uint8_t> sk_ct(*sk_ct_size);
            auto written = sc.encrypt_buffer(key, fenc::AeadId::XChaCha20Poly1305,
                                             fenc::limits::MinChunkSize, plain, sk_ct);
            if (!written)
                return fail("seekable encrypt_buffer");
            std::vector<std::uint8_t> sk_pt(plain.size());
            auto dec_len = sc.decrypt_buffer(
                key, std::span<const std::uint8_t>(sk_ct.data(), *written), sk_pt);
            if (!dec_len || *dec_len != plain.size() ||
                std::memcmp(sk_pt.data(), plain.data(), plain.size()) != 0) {
                return fail("seekable decrypt_buffer round-trip");
            }
        }
#endif

#ifdef FENC_BUILD_C_API
        {
            fenc_ctx* ctx = nullptr;
            if (fenc_ctx_create(nullptr, &ctx) != FENC_OK || !ctx) {
                return fail("fenc_ctx_create");
            }
            fenc_encrypt_opts copts{};
            copts.key_mode = FENC_KEY_RAW_256;
            copts.aead_id = FENC_AEAD_XCHACHA20_POLY1305;
            copts.secret = key.data();
            copts.secret_len = key.size();
            const std::size_t cap =
                fenc_encrypt_max_size_for_mode(plain.size(), 0U, FENC_KEY_RAW_256);
            std::vector<std::uint8_t> cct(cap);
            std::size_t cwritten = 0U;
            if (fenc_encrypt_buffer(ctx, &copts, plain.data(), plain.size(), cct.data(), cct.size(),
                                    &cwritten) != FENC_OK) {
                fenc_ctx_destroy(ctx);
                return fail("fenc_encrypt_buffer");
            }
            fenc_decrypt_opts cdopts{};
            cdopts.key_mode = FENC_KEY_RAW_256;
            cdopts.secret = key.data();
            cdopts.secret_len = key.size();
            std::vector<std::uint8_t> cpt(cwritten);
            std::size_t cpt_len = 0U;
            if (fenc_decrypt_buffer(ctx, &cdopts, cct.data(), cwritten, cpt.data(), cpt.size(),
                                    &cpt_len) != FENC_OK ||
                cpt_len != plain.size() ||
                std::memcmp(cpt.data(), plain.data(), plain.size()) != 0) {
                fenc_ctx_destroy(ctx);
                return fail("fenc_decrypt_buffer round-trip");
            }
            fenc_ctx_destroy(ctx);
        }
#endif

#ifdef FENC_WITH_OPENSSL
        {
            fenc::sign::Signer signer(fenc::SignatureId::MlDsa65, *eng);
            std::vector<std::uint8_t> pk(fenc::sign::public_key_bytes(fenc::SignatureId::MlDsa65));
            std::vector<std::uint8_t> sk(fenc::sign::secret_key_bytes(fenc::SignatureId::MlDsa65));
            if (!signer.generate_keypair(pk, sk))
                return fail("ML-DSA-65 generate_keypair");
            std::vector<std::uint8_t> sig(
                fenc::sign::detached_sig_bytes(fenc::SignatureId::MlDsa65));
            fenc::SpanReader data_r(plain);
            fenc::SpanWriter sig_w(sig);
            if (!signer.sign(sk, data_r, sig_w))
                return fail("ML-DSA-65 sign");
            fenc::SpanReader data_r2(plain);
            fenc::SpanReader sig_r(
                std::span<const std::uint8_t>(sig.data(), sig_w.bytes_written()));
            if (!signer.verify(pk, data_r2, sig_r))
                return fail("ML-DSA-65 verify");
        }
#endif

#ifdef FENC_WITH_ZSTD
        {
            std::vector<std::uint8_t> zbuf(256);
            fenc::SpanReader sr(plain);
            fenc::SpanWriter sw(zbuf);
            if (!fenc::compress::compress_stream(sr, sw))
                return fail("zstd compress_stream");
            std::vector<std::uint8_t> zout(256);
            fenc::SpanReader dsr(std::span<const std::uint8_t>(zbuf.data(), sw.bytes_written()));
            fenc::SpanWriter dsw(zout);
            if (!fenc::compress::decompress_stream(dsr, dsw) ||
                dsw.bytes_written() != plain.size() ||
                std::memcmp(zout.data(), plain.data(), plain.size()) != 0) {
                return fail("zstd decompress_stream round-trip");
            }
        }
#endif

#ifdef FENC_BUILD_ASYNC
        {
            fenc::async::ThreadPoolExecutor pool;
            if (!pool.start(2U))
                return fail("ThreadPoolExecutor::start");
            pool.shutdown();
        }
#endif
    }
#endif

    std::printf("amalgamation downstream test: OK\n");
    return 0;
}
