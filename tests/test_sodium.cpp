#include <fenc.hpp>
#include <fenc/backend.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_sodium failure at line %d\n", line);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__)

// BLAKE2b-256 empty input known-answer vector (RFC 7693).
void test_blake2b_empty_kat() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());
    const auto alloc = fenc::Allocator::system();

    auto hasher = (*crypto)->create_blake2b_256(alloc);
    check(hasher.has_value());

    std::array<std::uint8_t, fenc::limits::DigestBytes> digest{};
    check((*hasher)->finalize(digest).has_value());

    constexpr std::array<std::uint8_t, 32> Expected = {
        0x0E, 0x57, 0x51, 0xC0, 0x26, 0xE5, 0x43, 0xB2, 0xE8, 0xAB, 0x2E,
        0xB0, 0x60, 0x99, 0xDA, 0xA1, 0xD1, 0xE5, 0xDF, 0x47, 0x77, 0x8F,
        0x77, 0x87, 0xFA, 0xAB, 0x45, 0xCD, 0xF1, 0x2F, 0xE3, 0xA8,
    };
    check(digest == Expected);
}

void test_real_password_round_trip() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());

    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    const std::array<std::uint8_t, 12> pw = {'c', 'o', 'r', 'r', 'e', 'c',
                                             't', '-', 'h', 'o', 'r', 's'};
    const std::array<std::size_t, 3> sizes = {0U, 42U, Chunk + 77U};

    for (const auto sz : sizes) {
        std::vector<std::uint8_t> plain(sz);
        for (std::size_t i = 0; i < sz; ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 13U + 7U) & 0xFFU);
        }

        auto max_ct = fenc::Engine::max_encrypted_size(sz, Chunk);
        check(max_ct.has_value());
        std::vector<std::uint8_t> cipher(*max_ct);

        fenc::EncryptOptions eopts{};
        eopts.key_mode = fenc::KeyMode::Password;
        eopts.chunk_size = Chunk;
        eopts.kdf = {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 1U};
        eopts.secret = pw;

        auto written = engine->encrypt_buffer(eopts, plain, cipher);
        check(written.has_value());
        check(*written == *max_ct);

        std::vector<std::uint8_t> out(sz);
        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::Password;
        dopts.max_mem_kib = fenc::limits::MinKdfMemKiB;
        dopts.secret = pw;

        auto pt_len = engine->decrypt_buffer(
            dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
        check(pt_len.has_value());
        check(*pt_len == sz);
        check(out == plain);

        // Wrong password must fail authentication.
        const std::array<std::uint8_t, 12> bad_pw = {'w', 'r', 'o', 'n', 'g', '-',
                                                     'p', 'a', 's', 's', 'w', 'd'};
        dopts.secret = bad_pw;
        auto bad = engine->decrypt_buffer(
            dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
        check(!bad.has_value() && bad.error() == fenc::Error::Auth);

        // Bit-flip in authenticated metadata header (salt byte 30) must fail Auth.
        dopts.secret = pw;
        auto tampered = cipher;
        check(tampered.size() > 30U);
        if (tampered.size() > 30U) {
            tampered[30] ^= 0x01U;
        }
        auto bad_hdr = engine->decrypt_buffer(
            dopts, std::span<const std::uint8_t>{tampered.data(), *written}, out);
        check(!bad_hdr.has_value() && bad_hdr.error() == fenc::Error::Auth);
    }
}

void test_real_raw_key_round_trip() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());

    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    check((*crypto)->random_bytes(key).has_value());

    const std::array<std::uint8_t, 19> plain = {'f', 'e', 'n', 'c', '-', 'p', 'q', '-', 'r', 'e',
                                                'a', 'd', 'y', '-', 'v', '0', '.', '1', '!'};
    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize);
    check(max_ct.has_value());
    std::vector<std::uint8_t> cipher(*max_ct);

    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = fenc::limits::MinChunkSize;
    eopts.secret = key;

    auto written = engine->encrypt_buffer(eopts, plain, cipher);
    check(written.has_value());

    std::array<std::uint8_t, 19> out{};
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;

    auto pt_len =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(pt_len.has_value());
    check(*pt_len == plain.size());
    check(out == plain);
}

void test_password_keyfile_mfa() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());

    const std::array<std::uint8_t, 12> pw = {'m', 'f', 'a', '-', 'p', 'a',
                                             's', 's', 'w', 'o', 'r', 'd'};
    const std::array<std::uint8_t, 10> kf = {0xDE, 0xAD, 0xBE, 0xEF, 0x01,
                                             0x23, 0x45, 0x67, 0x89, 0xAB};
    const std::array<std::uint8_t, 10> wrong_kf = {0xDE, 0xAD, 0xBE, 0xEF, 0x01,
                                                   0x23, 0x45, 0x67, 0x89, 0xAC};
    const std::array<std::uint8_t, 13> plain = {'m', 'f', 'a', '-', 'p', 'r', 'o',
                                                't', 'e', 'c', 't', 'e', 'd'};

    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize);
    check(max_ct.has_value());
    std::vector<std::uint8_t> cipher(*max_ct);

    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::Password;
    eopts.chunk_size = fenc::limits::MinChunkSize;
    eopts.kdf = {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 1U};
    eopts.secret = pw;
    eopts.keyfile = kf;

    auto written = engine->encrypt_buffer(eopts, plain, cipher);
    check(written.has_value());

    std::array<std::uint8_t, 13> out{};
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::Password;
    dopts.max_mem_kib = fenc::limits::MinKdfMemKiB;
    dopts.secret = pw;
    dopts.keyfile = kf;
    auto ok =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(ok.has_value() && *ok == plain.size() && out == plain);

    // Password alone must fail Auth.
    dopts.keyfile = {};
    auto no_kf =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(!no_kf.has_value() && no_kf.error() == fenc::Error::Auth);

    // Wrong keyfile must fail Auth.
    dopts.keyfile = wrong_kf;
    auto bad_kf =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(!bad_kf.has_value() && bad_kf.error() == fenc::Error::Auth);
}

void test_xwing_round_trip() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());

    std::array<std::uint8_t, fenc::limits::XWingPublicKeyBytes> pk{};
    std::array<std::uint8_t, fenc::limits::XWingSecretKeyBytes> sk{};
    std::array<std::uint8_t, fenc::limits::XWingPublicKeyBytes> pk2{};
    std::array<std::uint8_t, fenc::limits::XWingSecretKeyBytes> sk2{};
    check(engine->generate_xwing_keypair(pk, sk).has_value());
    check(engine->generate_xwing_keypair(pk2, sk2).has_value());

    const std::array<std::uint8_t, 24> plain = {'p', 'q', '-', 'x', 'w', 'i', 'n', 'g',
                                                '-', 'h', 'y', 'b', 'r', 'i', 'd', '-',
                                                'e', 'n', 'v', 'e', 'l', 'o', 'p', 'e'};

    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize,
                                                   fenc::KeyMode::HybridXWing);
    check(max_ct.has_value());
    std::vector<std::uint8_t> cipher(*max_ct);

    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::HybridXWing;
    eopts.chunk_size = fenc::limits::MinChunkSize;
    eopts.secret = pk;

    auto written = engine->encrypt_buffer(eopts, plain, cipher);
    check(written.has_value() && *written == *max_ct);

    // Inspect header reports HybridXWing.
    fenc::SpanReader hr{std::span<const std::uint8_t>{cipher.data(), *written}};
    auto info = fenc::Engine::inspect_header(hr);
    check(info.has_value() && info->key_mode == fenc::KeyMode::HybridXWing);

    // Decrypt succeeds with matching secret key.
    std::array<std::uint8_t, 24> out{};
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::HybridXWing;
    dopts.secret = sk;
    auto pt_len =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(pt_len.has_value() && *pt_len == plain.size() && out == plain);

    // Wrong secret key must fail Auth.
    dopts.secret = sk2;
    auto wrong_sk =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(!wrong_sk.has_value() && wrong_sk.error() == fenc::Error::Auth);

    // Tampered X-Wing KEM ciphertext byte must fail Auth.
    dopts.secret = sk;
    auto tampered = cipher;
    if (tampered.size() > fenc::limits::FullHeaderBytes + 10U) {
        tampered[fenc::limits::FullHeaderBytes + 10U] ^= 0x01U;
    }
    auto bad_kem = engine->decrypt_buffer(
        dopts, std::span<const std::uint8_t>{tampered.data(), *written}, out);
    check(!bad_kem.has_value() && bad_kem.error() == fenc::Error::Auth);
}

void test_scratch_buffer_boundaries() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());

    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    constexpr std::size_t ExactScratch = 2U * Chunk + fenc::limits::AeadTagBytes;
    const std::array<std::uint8_t, fenc::limits::KeyBytes> key = {7, 6, 5, 4, 3, 2, 1};
    const std::array<std::uint8_t, 32> plain = {1, 2, 3, 4, 5, 6, 7, 8};

    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), Chunk);
    check(max_ct.has_value());
    std::vector<std::uint8_t> cipher(*max_ct);
    std::vector<std::uint8_t> scratch(ExactScratch);

    // 1 byte too small scratch transparently falls back to AllocatorPort and succeeds.
    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = Chunk;
    eopts.secret = key;
    eopts.scratch = std::span<std::uint8_t>{scratch.data(), ExactScratch - 1U};
    auto fallback_enc = engine->encrypt_buffer(eopts, plain, cipher);
    check(fallback_enc.has_value() && *fallback_enc == *max_ct);

    // Exact scratch succeeds on encrypt.
    eopts.scratch = scratch;
    auto written = engine->encrypt_buffer(eopts, plain, cipher);
    check(written.has_value() && *written == *max_ct);

    std::array<std::uint8_t, 32> out{};
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;

    // 1 byte too small scratch transparently falls back to AllocatorPort and succeeds.
    dopts.scratch = std::span<std::uint8_t>{scratch.data(), ExactScratch - 1U};
    auto d_fallback =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(d_fallback.has_value() && *d_fallback == plain.size() && out == plain);

    // Exact scratch succeeds on decrypt.
    dopts.scratch = scratch;
    auto d_ok =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(d_ok.has_value() && *d_ok == plain.size() && out == plain);
    // Caller-provided scratch must be wiped on return.
    bool scratch_wiped = true;
    for (const auto b : scratch) {
        if (b != 0U) {
            scratch_wiped = false;
            break;
        }
    }
    check(scratch_wiped);

    // Multi-chunk decrypt_buffer failure on trailing byte must wipe out_plain.
    std::vector<std::uint8_t> big_plain(Chunk + 64U, 0xABU);
    auto big_max = fenc::Engine::max_encrypted_size(big_plain.size(), Chunk);
    check(big_max.has_value());
    std::vector<std::uint8_t> big_ct(*big_max);
    eopts.scratch = {};
    auto big_len = engine->encrypt_buffer(eopts, big_plain, big_ct);
    check(big_len.has_value());
    big_ct.resize(*big_len);
    big_ct.push_back(0xEEU); // trailing byte triggers Format error after chunk 0 was written
    std::vector<std::uint8_t> big_out(big_plain.size(), 0x55U);
    dopts.scratch = {};
    auto bad_dec = engine->decrypt_buffer(dopts, big_ct, big_out);
    check(!bad_dec.has_value() && bad_dec.error() == fenc::Error::Format);
    bool out_wiped = true;
    for (const auto b : big_out) {
        if (b != 0U) {
            out_wiped = false;
            break;
        }
    }
    check(out_wiped);
}

void test_stream_final_latch_and_alignment() noexcept {
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());
    const auto alloc = fenc::Allocator::system();

    // Verify over-aligned BLAKE2b state allocation succeeds cleanly across repeated allocs.
    for (int i = 0; i < 16; ++i) {
        auto hasher = (*crypto)->create_blake2b_256(alloc);
        check(hasher.has_value());
        std::array<std::uint8_t, fenc::limits::DigestBytes> d{};
        check((*hasher)->finalize(d).has_value());
    }

    // Verify StreamEncryptor rejects pushing records after is_final = true.
    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    std::array<std::uint8_t, fenc::limits::StreamHeaderBytes> shdr{};
    auto enc =
        (*crypto)->create_stream_encryptor(fenc::AeadId::XChaCha20Poly1305, key, shdr, alloc);
    check(enc.has_value());
    std::array<std::uint8_t, 64> ct{};
    const std::array<std::uint8_t, 4> pt = {1, 2, 3, 4};
    auto first = (*enc)->push(pt, {}, true, ct);
    check(first.has_value());
    auto second = (*enc)->push(pt, {}, false, ct);
    check(!second.has_value() && second.error() == fenc::Error::Usage);

    // Verify StreamDecryptor rejects pulling records after TAG_FINAL.
    auto dec =
        (*crypto)->create_stream_decryptor(fenc::AeadId::XChaCha20Poly1305, key, shdr, alloc);
    check(dec.has_value());
    std::array<std::uint8_t, 16> out{};
    bool is_final = false;
    auto p1 = (*dec)->pull(std::span<const std::uint8_t>{ct.data(), *first}, {}, out, is_final);
    check(p1.has_value() && is_final && *p1 == pt.size());
    auto p2 = (*dec)->pull(std::span<const std::uint8_t>{ct.data(), *first}, {}, out, is_final);
    check(!p2.has_value() && p2.error() == fenc::Error::Format);
}

} // namespace

int main() {
    test_blake2b_empty_kat();
    test_real_password_round_trip();
    test_password_keyfile_mfa();
    test_real_raw_key_round_trip();
    test_xwing_round_trip();
    test_scratch_buffer_boundaries();
    test_stream_final_latch_and_alignment();
    return g_failures == 0 ? 0 : 1;
}
