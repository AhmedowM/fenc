#include "openssl_backend.hpp"
#include <fenc.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_openssl_backend failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

void* std_alloc(void* /*ctx*/, std::size_t size) noexcept {
    return std::malloc(size);
}

void std_free(void* /*ctx*/, void* ptr, std::size_t /*size*/) noexcept {
    std::free(ptr);
}

void test_blake2b_empty_kat() noexcept {
    auto crypto = fenc::OpenSslBackend::get();
    check(crypto.has_value());
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};

    auto hasher = (*crypto)->create_blake2b_256(alloc);
    check(hasher.has_value());
    if (!hasher.has_value()) {
        return;
    }
    std::array<std::uint8_t, fenc::limits::DigestBytes> digest{};
    check((*hasher)->finalize(digest).has_value());

    constexpr std::array<std::uint8_t, 32> Expected = {
        0x0E, 0x57, 0x51, 0xC0, 0x26, 0xE5, 0x43, 0xB2, 0xE8, 0xAB, 0x2E,
        0xB0, 0x60, 0x99, 0xDA, 0xA1, 0xD1, 0xE5, 0xDF, 0x47, 0x77, 0x8F,
        0x77, 0x87, 0xFA, 0xAB, 0x45, 0xCD, 0xF1, 0x2F, 0xE3, 0xA8,
    };
    check(digest == Expected);
}

void test_aes256gcm_round_trip() noexcept {
    auto crypto = fenc::OpenSslBackend::get();
    check(crypto.has_value());
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};
    const fenc::Engine engine{**crypto, alloc};

    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    check((*crypto)->random_bytes(key).has_value());

    for (const std::size_t sz : {std::size_t{0}, std::size_t{42}, std::size_t{Chunk + 77U}}) {
        std::vector<std::uint8_t> plain(sz);
        for (std::size_t i = 0; i < sz; ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 19U + 5U) & 0xFFU);
        }
        auto max_ct = fenc::Engine::max_encrypted_size(sz, Chunk);
        check(max_ct.has_value());
        std::vector<std::uint8_t> ct(*max_ct);

        fenc::EncryptOptions eo{};
        eo.key_mode = fenc::KeyMode::RawKey256;
        eo.aead_id = fenc::AeadId::Aes256Gcm;
        eo.chunk_size = Chunk;
        eo.secret = key;

        auto written = engine.encrypt_buffer(eo, plain, ct);
        check(written.has_value() && *written == *max_ct);

        std::vector<std::uint8_t> pt(sz);
        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::RawKey256;
        dopts.secret = key;
        auto pt_len =
            engine.decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *written}, pt);
        check(pt_len.has_value() && *pt_len == sz && pt == plain);

        // Tampered byte must fail Auth.
        auto bad = ct;
        if (!bad.empty()) {
            bad.back() ^= 0x01U;
        }
        auto bad_st =
            engine.decrypt_buffer(dopts, std::span<const std::uint8_t>{bad.data(), *written}, pt);
        check(!bad_st.has_value() && bad_st.error() == fenc::Error::Auth);
    }
}

void test_argon2id_and_cap() noexcept {
    auto crypto = fenc::OpenSslBackend::get();
    check(crypto.has_value());
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};
    const fenc::Engine engine{**crypto, alloc};

    const std::array<std::uint8_t, 8> pw = {'o', 's', 's', 'l', '-', 'p', 'w', '!'};
    const std::vector<std::uint8_t> plain = {'h', 'e', 'l', 'l', 'o'};
    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize);
    check(max_ct.has_value());
    std::vector<std::uint8_t> ct(*max_ct);

    fenc::EncryptOptions eo{};
    eo.key_mode = fenc::KeyMode::Password;
    eo.aead_id = fenc::AeadId::Aes256Gcm;
    eo.chunk_size = fenc::limits::MinChunkSize;
    eo.kdf = {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 1U};
    eo.secret = pw;
    auto written = engine.encrypt_buffer(eo, plain, ct);
    check(written.has_value());

    std::vector<std::uint8_t> pt(plain.size());
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::Password;
    dopts.max_mem_kib = fenc::limits::MinKdfMemKiB;
    dopts.secret = pw;
    auto ok = engine.decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *written}, pt);
    check(ok.has_value() && pt == plain);

    // Tighter max_mem_kib must fail NoMem BEFORE allocation.
    dopts.max_mem_kib = fenc::limits::MinKdfMemKiB / 2U;
    auto cap = engine.decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *written}, pt);
    check(!cap.has_value() && cap.error() == fenc::Error::NoMem);

    // Multi-lane Argon2id (p=2, p=4) must produce deterministic, lane-dependent keys
    // and round-trip cleanly via OpenSslBackend.
    std::array<std::uint8_t, fenc::limits::SaltBytes> salt{};
    salt.fill(0x3CU);
    std::array<std::uint8_t, fenc::limits::KeyBytes> k_p1{};
    std::array<std::uint8_t, fenc::limits::KeyBytes> k_p2_a{};
    std::array<std::uint8_t, fenc::limits::KeyBytes> k_p2_b{};
    std::array<std::uint8_t, fenc::limits::KeyBytes> k_p4{};
    check((*crypto)
              ->derive_key_argon2id(
                  pw, salt,
                  {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 1U}, 0U,
                  k_p1)
              .has_value());
    check((*crypto)
              ->derive_key_argon2id(
                  pw, salt,
                  {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 2U}, 0U,
                  k_p2_a)
              .has_value());
    check((*crypto)
              ->derive_key_argon2id(
                  pw, salt,
                  {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 2U}, 0U,
                  k_p2_b)
              .has_value());
    check((*crypto)
              ->derive_key_argon2id(
                  pw, salt,
                  {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 4U}, 0U,
                  k_p4)
              .has_value());
    check(k_p2_a == k_p2_b);
    check(k_p1 != k_p2_a);
    check(k_p2_a != k_p4);
}

#if defined(FENC_TEST_HAS_DEFAULT_BACKEND)
void test_default_engine_routes_aes256gcm() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    if (!engine.has_value()) {
        return;
    }

    // Multi-lane Argon2id (p=4) routed through default Engine -> OpenSSL 3.5.
    {
        const std::array<std::uint8_t, 6> pw = {'m', 'l', 'a', 'n', 'e', '4'};
        const std::array<std::uint8_t, 6> plain = {'a', 'r', 'g', 'o', 'n', '2'};
        auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize);
        check(max_ct.has_value());
        std::vector<std::uint8_t> ct(*max_ct);
        std::vector<std::uint8_t> pt(plain.size());

        fenc::EncryptOptions eo{};
        eo.key_mode = fenc::KeyMode::Password;
        eo.aead_id = fenc::AeadId::XChaCha20Poly1305;
        eo.chunk_size = fenc::limits::MinChunkSize;
        eo.kdf = {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 4U};
        eo.secret = pw;
        auto written = engine->encrypt_buffer(eo, plain, ct);
        check(written.has_value() && *written == *max_ct);

        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::Password;
        dopts.max_mem_kib = fenc::limits::MinKdfMemKiB;
        dopts.secret = pw;
        auto pt_len =
            engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *written}, pt);
        check(pt_len.has_value() && *pt_len == plain.size() &&
              std::equal(plain.begin(), plain.end(), pt.begin()));
    }

    // Default engine supports both XChaCha20-Poly1305 and AES-256-GCM transparently,
    // while retaining X-Wing keypair generation on the same Engine instance.
    std::array<std::uint8_t, fenc::limits::XWingPublicKeyBytes> pk{};
    fenc::SecretArray<fenc::limits::XWingSecretKeyBytes> sk{};
    check(engine->generate_xwing_keypair(pk, sk.span()).has_value());

    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    check(engine->crypto().random_bytes(key).has_value());
    const std::array<std::uint8_t, 5> plain = {'r', 'o', 'u', 't', 'e'};
    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize);
    check(max_ct.has_value());
    std::vector<std::uint8_t> ct(*max_ct);
    std::vector<std::uint8_t> pt(plain.size());

    for (const auto aead : {fenc::AeadId::XChaCha20Poly1305, fenc::AeadId::Aes256Gcm}) {
        fenc::EncryptOptions eo{};
        eo.key_mode = fenc::KeyMode::RawKey256;
        eo.aead_id = aead;
        eo.chunk_size = fenc::limits::MinChunkSize;
        eo.secret = key;
        auto written = engine->encrypt_buffer(eo, plain, ct);
        check(written.has_value() && *written == *max_ct);

        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::RawKey256;
        dopts.secret = key;
        auto pt_len =
            engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *written}, pt);
        check(pt_len.has_value() && *pt_len == plain.size() &&
              std::equal(plain.begin(), plain.end(), pt.begin()));
    }
}
#endif

} // namespace

int main() {
    test_blake2b_empty_kat();
    test_aes256gcm_round_trip();
    test_argon2id_and_cap();
#if defined(FENC_TEST_HAS_DEFAULT_BACKEND)
    test_default_engine_routes_aes256gcm();
#endif
    return g_failures == 0 ? 0 : 1;
}
