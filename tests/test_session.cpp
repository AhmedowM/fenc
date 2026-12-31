#include <fenc.hpp>
#include <fenc/backend.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_session failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

// Drive EncryptSession with arbitrarily tiny input/output step sizes (including 1-byte drip-feed).
fenc::Result<std::vector<std::uint8_t>> run_encrypt_session(const fenc::Engine& engine,
                                                            const fenc::EncryptOptions& opts,
                                                            std::span<const std::uint8_t> plain,
                                                            std::size_t in_step,
                                                            std::size_t out_step) noexcept {
    auto sess = fenc::EncryptSession::create(engine, opts);
    if (!sess.has_value()) {
        return std::unexpected(sess.error());
    }
    std::vector<std::uint8_t> out{};
    std::vector<std::uint8_t> tmp(out_step);

    std::size_t in_off = 0U;
    while (in_off < plain.size()) {
        const std::size_t take = std::min(in_step, plain.size() - in_off);
        auto p = sess->update(plain.subspan(in_off, take), tmp);
        if (!p.has_value()) {
            return std::unexpected(p.error());
        }
        in_off += p->consumed;
        out.insert(out.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(p->produced));
        while (p->needs_more_output) {
            p = sess->update({}, tmp);
            if (!p.has_value()) {
                return std::unexpected(p.error());
            }
            out.insert(out.end(), tmp.begin(),
                       tmp.begin() + static_cast<std::ptrdiff_t>(p->produced));
        }
    }

    for (;;) {
        auto p = sess->finish(tmp);
        if (!p.has_value()) {
            return std::unexpected(p.error());
        }
        out.insert(out.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(p->produced));
        if (p->done) {
            break;
        }
    }
    check(sess->is_done());
    return out;
}

fenc::Result<std::vector<std::uint8_t>>
run_decrypt_session(const fenc::Engine& engine, const fenc::DecryptOptions& opts,
                    std::span<const std::uint8_t> cipher, std::size_t in_step, std::size_t out_step,
                    fenc::HeaderInfo* out_hdr = nullptr) noexcept {
    auto sess = fenc::DecryptSession::create(engine, opts);
    if (!sess.has_value()) {
        return std::unexpected(sess.error());
    }
    std::vector<std::uint8_t> out{};
    std::vector<std::uint8_t> tmp(out_step);

    std::size_t in_off = 0U;
    while (in_off < cipher.size()) {
        const std::size_t take = std::min(in_step, cipher.size() - in_off);
        auto p = sess->update(cipher.subspan(in_off, take), tmp);
        if (!p.has_value()) {
            return std::unexpected(p.error());
        }
        in_off += p->consumed;
        out.insert(out.end(), tmp.begin(), tmp.begin() + static_cast<std::ptrdiff_t>(p->produced));
        while (p->needs_more_output) {
            p = sess->update({}, tmp);
            if (!p.has_value()) {
                return std::unexpected(p.error());
            }
            out.insert(out.end(), tmp.begin(),
                       tmp.begin() + static_cast<std::ptrdiff_t>(p->produced));
        }
    }

    if (out_hdr != nullptr) {
        auto hi = sess->header_info();
        check(hi.has_value());
        if (hi.has_value()) {
            *out_hdr = *hi;
        }
    }
    if (auto st = sess->finish(); !st.has_value()) {
        return std::unexpected(st.error());
    }
    check(sess->is_done());
    return out;
}

void test_drip_feed_and_engine_interop(const fenc::Engine& engine) noexcept {
    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    check(engine.crypto().random_bytes(key).has_value());

    // Empty, tiny (1-byte drip-feed), exact chunk, multi-chunk across both ciphers.
    struct Case {
        std::size_t len;
        std::size_t in_step;
        std::size_t out_step;
    };
    const std::array<Case, 4> cases = {{
        {0U, 1U, 1U},
        {317U, 1U, 1U},
        {Chunk, 777U, 513U},
        {Chunk * 2U + 1234U, 4093U, 1999U},
    }};

    for (const auto aead : {fenc::AeadId::XChaCha20Poly1305, fenc::AeadId::Aes256Gcm}) {
        for (const auto& c : cases) {
            std::vector<std::uint8_t> plain(c.len);
            for (std::size_t i = 0U; i < c.len; ++i) {
                plain[i] = static_cast<std::uint8_t>((i * 89U + 13U) & 0xFFU);
            }

            fenc::EncryptOptions eo{};
            eo.key_mode = fenc::KeyMode::RawKey256;
            eo.aead_id = aead;
            eo.chunk_size = Chunk;
            eo.secret = key;

            auto ct = run_encrypt_session(engine, eo, plain, c.in_step, c.out_step);
            if (!ct.has_value()) {
                check(aead == fenc::AeadId::Aes256Gcm && ct.error() == fenc::Error::Unsupported);
                break;
            }

            // 1. DecryptSession round-trip with tiny steps.
            fenc::DecryptOptions dopts{};
            dopts.key_mode = fenc::KeyMode::RawKey256;
            dopts.secret = key;
            fenc::HeaderInfo hdr{};
            auto pt = run_decrypt_session(engine, dopts, *ct, c.in_step, c.out_step, &hdr);
            check(pt.has_value() && *pt == plain);
            check(hdr.aead_id == aead && hdr.chunk_size == Chunk);

            // 2. Cross-interop: Engine::decrypt_buffer must accept EncryptSession output.
            std::vector<std::uint8_t> eng_pt(c.len);
            auto eng_len = engine.decrypt_buffer(dopts, *ct, eng_pt);
            check(eng_len.has_value() && *eng_len == c.len && eng_pt == plain);

            // 3. Cross-interop: DecryptSession must accept Engine::encrypt_buffer output.
            auto max_sz = fenc::Engine::max_encrypted_size(c.len, Chunk);
            check(max_sz.has_value());
            std::vector<std::uint8_t> eng_ct(*max_sz);
            auto eng_ct_len = engine.encrypt_buffer(eo, plain, eng_ct);
            check(eng_ct_len.has_value());
            auto pt2 = run_decrypt_session(
                engine, dopts, std::span<const std::uint8_t>{eng_ct.data(), *eng_ct_len}, c.in_step,
                c.out_step);
            check(pt2.has_value() && *pt2 == plain);
        }
    }
}

void test_password_mfa_and_xwing_and_errors(const fenc::Engine& engine) noexcept {
    // 1. Password + MFA keyfile mode (and max_mem_kib rejection).
    {
        const std::array<std::uint8_t, 8> pw = {'s', 'e', 's', 's', '-', 'p', 'w', '!'};
        const std::array<std::uint8_t, 6> kf = {'k', 'f', '-', 'm', 'f', 'a'};
        const std::vector<std::uint8_t> plain = {'h', 'e', 'l', 'l', 'o', ' ',
                                                 'a', 's', 'y', 'n', 'c'};

        fenc::EncryptOptions eo{};
        eo.key_mode = fenc::KeyMode::Password;
        eo.chunk_size = fenc::limits::MinChunkSize;
        eo.kdf = {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 1U};
        eo.secret = pw;
        eo.keyfile = kf;

        auto ct = run_encrypt_session(engine, eo, plain, 5U, 11U);
        check(ct.has_value());

        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::Password;
        dopts.max_mem_kib = fenc::limits::MinKdfMemKiB;
        dopts.secret = pw;
        dopts.keyfile = kf;
        auto pt = run_decrypt_session(engine, dopts, *ct, 7U, 3U);
        check(pt.has_value() && *pt == plain);

        // Tighter max_mem_kib rejected with Error::NoMem before KDF allocation.
        dopts.max_mem_kib = fenc::limits::MinKdfMemKiB / 2U;
        auto cap = run_decrypt_session(engine, dopts, *ct, 32U, 32U);
        check(!cap.has_value() && cap.error() == fenc::Error::NoMem);
    }

    // 2. Hybrid PQ X-Wing mode (1120-byte KEM ciphertext streamed through DecryptSession).
    {
        std::array<std::uint8_t, fenc::limits::XWingPublicKeyBytes> pk{};
        fenc::SecretArray<fenc::limits::XWingSecretKeyBytes> sk{};
        check(engine.generate_xwing_keypair(pk, sk.span()).has_value());

        const std::vector<std::uint8_t> plain(1024U, 0x42U);
        fenc::EncryptOptions eo{};
        eo.key_mode = fenc::KeyMode::HybridXWing;
        eo.chunk_size = fenc::limits::MinChunkSize;
        eo.secret = pk;

        auto ct = run_encrypt_session(engine, eo, plain, 137U, 97U);
        check(ct.has_value());

        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::HybridXWing;
        dopts.secret = sk.span();
        auto pt = run_decrypt_session(engine, dopts, *ct, 53U, 41U);
        check(pt.has_value() && *pt == plain);

        // Trailing garbage after TAG_FINAL rejected with Error::Format.
        auto trailing = *ct;
        trailing.push_back(0x00U);
        auto tr_res = run_decrypt_session(engine, dopts, trailing, 64U, 64U);
        check(!tr_res.has_value() && tr_res.error() == fenc::Error::Format);

        // Truncated stream rejected at finish() with Error::Format.
        auto trunc = std::span<const std::uint8_t>{ct->data(), ct->size() - 5U};
        auto trunc_res = run_decrypt_session(engine, dopts, trunc, 64U, 64U);
        check(!trunc_res.has_value() && trunc_res.error() == fenc::Error::Format);

        // Bit flip rejected with Error::Auth.
        auto bad = *ct;
        bad.back() ^= 0x01U;
        auto bad_res = run_decrypt_session(engine, dopts, bad, 64U, 64U);
        check(!bad_res.has_value() && bad_res.error() == fenc::Error::Auth);
    }
}

} // namespace

int main() {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    if (!engine.has_value()) {
        return 1;
    }
    test_drip_feed_and_engine_interop(*engine);
    test_password_mfa_and_xwing_and_errors(*engine);
    return g_failures == 0 ? 0 : 1;
}
