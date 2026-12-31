#include <fenc.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <new>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_stream failure at line %d\n", line);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__)

void* std_alloc(void* ctx, std::size_t size) noexcept {
    if (ctx != nullptr) {
        ++(*static_cast<std::size_t*>(ctx));
    }
    return std::malloc(size);
}

void std_free(void* ctx, void* ptr, std::size_t) noexcept {
    if (ctx != nullptr) {
        auto* count = static_cast<std::size_t*>(ctx);
        if (*count > 0U) {
            --(*count);
        }
    }
    std::free(ptr);
}

// Deterministic toy CryptoPort ONLY for testing the pure core state machine.
// Real cryptography lives in src/crypto_sodium/.
class FakeHash final : public fenc::HashState {
  public:
    std::uint64_t state_ = 0x9E3779B97F4A7C15ULL;

    fenc::Status update(std::span<const std::uint8_t> data) noexcept override {
        for (const auto b : data) {
            state_ = (state_ ^ b) * 0xBF58476D1CE4E5B9ULL;
        }
        return {};
    }

    fenc::Status
    finalize(std::span<std::uint8_t, fenc::limits::DigestBytes> out_digest) noexcept override {
        std::uint64_t s = state_;
        for (std::size_t i = 0; i < out_digest.size(); ++i) {
            s = (s ^ (s >> 30U)) * 0x94D049BB133111EBULL;
            out_digest[i] = static_cast<std::uint8_t>(s & 0xFFU);
        }
        return {};
    }
};

static std::uint8_t tag_byte(std::span<const std::uint8_t> key, std::span<const std::uint8_t> aad,
                             std::span<const std::uint8_t> ct, std::uint64_t counter,
                             bool is_final) noexcept {
    std::uint64_t h = counter ^ (is_final ? 0xFFULL : 0x01ULL);
    for (const auto b : key) {
        h = (h * 131U) ^ b;
    }
    for (const auto b : aad) {
        h = (h * 131U) ^ b;
    }
    for (const auto b : ct) {
        h = (h * 131U) ^ b;
    }
    return static_cast<std::uint8_t>(h & 0xFFU);
}

class FakeEncryptor final : public fenc::StreamEncryptor {
  public:
    std::array<std::uint8_t, fenc::limits::KeyBytes> key_{};
    std::uint64_t counter_ = 0;

    explicit FakeEncryptor(std::span<const std::uint8_t, fenc::limits::KeyBytes> k) noexcept {
        std::copy(k.begin(), k.end(), key_.begin());
    }

    fenc::Result<std::size_t> push(std::span<const std::uint8_t> plaintext,
                                   std::span<const std::uint8_t> aad, bool is_final,
                                   std::span<std::uint8_t> out_ciphertext) noexcept override {
        const std::size_t ct_len = plaintext.size() + fenc::limits::AeadTagBytes;
        if (out_ciphertext.size() < ct_len) {
            return std::unexpected(fenc::Error::NoMem);
        }
        for (std::size_t i = 0; i < plaintext.size(); ++i) {
            out_ciphertext[i] = static_cast<std::uint8_t>(
                plaintext[i] ^ key_[i % key_.size()] ^ static_cast<std::uint8_t>(counter_ & 0xFFU));
        }
        const std::uint8_t tb =
            tag_byte(key_, aad, out_ciphertext.first(plaintext.size()), counter_, is_final);
        for (std::size_t i = 0; i < fenc::limits::AeadTagBytes - 1U; ++i) {
            out_ciphertext[plaintext.size() + i] = static_cast<std::uint8_t>(tb ^ i);
        }
        out_ciphertext[ct_len - 1U] = is_final ? 1U : 0U;
        ++counter_;
        return ct_len;
    }
};

class FakeDecryptor final : public fenc::StreamDecryptor {
  public:
    std::array<std::uint8_t, fenc::limits::KeyBytes> key_{};
    std::uint64_t counter_ = 0;

    explicit FakeDecryptor(std::span<const std::uint8_t, fenc::limits::KeyBytes> k) noexcept {
        std::copy(k.begin(), k.end(), key_.begin());
    }

    fenc::Result<std::size_t> pull(std::span<const std::uint8_t> ciphertext,
                                   std::span<const std::uint8_t> aad,
                                   std::span<std::uint8_t> out_plaintext,
                                   bool& out_is_final) noexcept override {
        if (ciphertext.size() < fenc::limits::AeadTagBytes) {
            return std::unexpected(fenc::Error::Auth);
        }
        const std::size_t pt_len = ciphertext.size() - fenc::limits::AeadTagBytes;
        if (out_plaintext.size() < pt_len) {
            return std::unexpected(fenc::Error::NoMem);
        }
        const bool is_final = ciphertext[ciphertext.size() - 1U] == 1U;
        const std::uint8_t tb = tag_byte(key_, aad, ciphertext.first(pt_len), counter_, is_final);
        for (std::size_t i = 0; i < fenc::limits::AeadTagBytes - 1U; ++i) {
            if (ciphertext[pt_len + i] != static_cast<std::uint8_t>(tb ^ i)) {
                return std::unexpected(fenc::Error::Auth);
            }
        }
        for (std::size_t i = 0; i < pt_len; ++i) {
            out_plaintext[i] =
                static_cast<std::uint8_t>(ciphertext[i] ^ key_[i % key_.size()] ^
                                          static_cast<std::uint8_t>(counter_ & 0xFFU));
        }
        out_is_final = is_final;
        ++counter_;
        return pt_len;
    }
};

class FakeCrypto final : public fenc::CryptoPort {
  public:
    void secure_zero(std::span<std::uint8_t> buf) noexcept override {
        fenc::detail::fallback_secure_zero(buf);
    }

    fenc::Status random_bytes(std::span<std::uint8_t> out) noexcept override {
        for (std::size_t i = 0; i < out.size(); ++i) {
            out[i] = static_cast<std::uint8_t>(0x42U + i);
        }
        return {};
    }

    fenc::Status derive_key_argon2id(std::span<const std::uint8_t> password,
                                     std::span<const std::uint8_t> salt,
                                     const fenc::KdfParams& params, std::uint32_t max_mem_kib,
                                     std::span<std::uint8_t> out_key) noexcept override {
        if (max_mem_kib > 0U && params.mem_kib > max_mem_kib) {
            return std::unexpected(fenc::Error::NoMem);
        }
        std::fill(out_key.begin(), out_key.end(), std::uint8_t{0});
        for (std::size_t i = 0; i < password.size(); ++i) {
            out_key[i % out_key.size()] ^= password[i];
        }
        for (std::size_t i = 0; i < salt.size(); ++i) {
            out_key[i % out_key.size()] ^= salt[i];
        }
        return {};
    }

    bool constant_time_equal(std::span<const std::uint8_t> a,
                             std::span<const std::uint8_t> b) noexcept override {
        if (a.size() != b.size()) {
            return false;
        }
        std::uint8_t diff = 0;
        for (std::size_t i = 0; i < a.size(); ++i) {
            diff |= static_cast<std::uint8_t>(a[i] ^ b[i]);
        }
        return diff == 0U;
    }

    template <typename T> static void destroy_obj(void* ctx, auto* obj) noexcept {
        auto* alloc = static_cast<fenc::AllocatorPort*>(ctx);
        auto* typed = static_cast<T*>(obj);
        typed->~T();
        alloc->free(alloc->ctx, typed, sizeof(T));
    }

    fenc::AllocatorPort alloc_ref_{&std_alloc, &std_free, nullptr};

    fenc::Result<fenc::OwnedHandle<fenc::HashState>>
    create_blake2b_256(fenc::AllocatorPort alloc) noexcept override {
        void* mem = alloc.alloc(alloc.ctx, sizeof(FakeHash));
        if (!mem) {
            return std::unexpected(fenc::Error::NoMem);
        }
        alloc_ref_ = alloc;
        auto* obj = new (mem) FakeHash();
        return fenc::OwnedHandle<fenc::HashState>(obj, &destroy_obj<FakeHash>, &alloc_ref_);
    }

    fenc::Result<fenc::OwnedHandle<fenc::StreamEncryptor>>
    create_stream_encryptor(fenc::AeadId aead,
                            std::span<const std::uint8_t, fenc::limits::KeyBytes> key,
                            std::span<std::uint8_t, fenc::limits::StreamHeaderBytes> out_hdr,
                            fenc::AllocatorPort alloc) noexcept override {
        if (aead != fenc::AeadId::XChaCha20Poly1305) {
            return std::unexpected(fenc::Error::Unsupported);
        }
        out_hdr.back() = 0x99U;
        void* mem = alloc.alloc(alloc.ctx, sizeof(FakeEncryptor));
        if (!mem) {
            return std::unexpected(fenc::Error::NoMem);
        }
        alloc_ref_ = alloc;
        auto* obj = new (mem) FakeEncryptor(key);
        return fenc::OwnedHandle<fenc::StreamEncryptor>(obj, &destroy_obj<FakeEncryptor>,
                                                        &alloc_ref_);
    }

    fenc::Result<fenc::OwnedHandle<fenc::StreamDecryptor>>
    create_stream_decryptor(fenc::AeadId aead,
                            std::span<const std::uint8_t, fenc::limits::KeyBytes> key,
                            std::span<const std::uint8_t, fenc::limits::StreamHeaderBytes>,
                            fenc::AllocatorPort alloc) noexcept override {
        if (aead != fenc::AeadId::XChaCha20Poly1305) {
            return std::unexpected(fenc::Error::Unsupported);
        }
        void* mem = alloc.alloc(alloc.ctx, sizeof(FakeDecryptor));
        if (!mem) {
            return std::unexpected(fenc::Error::NoMem);
        }
        alloc_ref_ = alloc;
        auto* obj = new (mem) FakeDecryptor(key);
        return fenc::OwnedHandle<fenc::StreamDecryptor>(obj, &destroy_obj<FakeDecryptor>,
                                                        &alloc_ref_);
    }
};

void test_round_trips_and_failures() noexcept {
    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    std::size_t live = 0;
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, &live};
    FakeCrypto crypto;

    const std::array<std::uint8_t, 8> pw = {'s', 'e', 'c', 'r', 'e', 't', '!', '1'};
    const std::array<std::size_t, 4> sizes = {0U, 1U, Chunk, Chunk + 123U};

    for (const auto sz : sizes) {
        std::vector<std::uint8_t> plain(sz);
        for (std::size_t i = 0; i < sz; ++i) {
            plain[i] = static_cast<std::uint8_t>((i * 31U) & 0xFFU);
        }

        auto max_ct = fenc::Engine::max_encrypted_size(sz, Chunk);
        check(max_ct.has_value());
        std::vector<std::uint8_t> cipher(*max_ct);

        const fenc::Engine engine{crypto, alloc};
        fenc::EncryptOptions eopts{};
        eopts.key_mode = fenc::KeyMode::Password;
        eopts.chunk_size = Chunk;
        eopts.kdf = {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 1U};
        eopts.secret = pw;

        auto written = engine.encrypt_buffer(eopts, plain, cipher);
        check(written.has_value());
        check(*written == *max_ct);
        check(live == 0U);

        // inspect_header matches without needing secret.
        fenc::SpanReader inspect_r{std::span<const std::uint8_t>{cipher.data(), *written}};
        auto hdr = fenc::Engine::inspect_header(inspect_r);
        check(hdr.has_value());
        check(hdr->chunk_size == Chunk);
        check(hdr->key_mode == fenc::KeyMode::Password);

        // Valid decrypt.
        std::vector<std::uint8_t> out(sz);
        fenc::DecryptOptions dopts{};
        dopts.key_mode = fenc::KeyMode::Password;
        dopts.max_mem_kib = fenc::limits::MinKdfMemKiB;
        dopts.secret = pw;

        auto pt_len = engine.decrypt_buffer(
            dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
        check(pt_len.has_value());
        check(*pt_len == sz);
        check(out == plain);
        check(live == 0U);

        // Wrong password rejected.
        const std::array<std::uint8_t, 8> bad_pw = {'w', 'r', 'o', 'n', 'g', '!', '!', '!'};
        dopts.secret = bad_pw;
        auto wrong = engine.decrypt_buffer(
            dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
        check(!wrong.has_value() && wrong.error() == fenc::Error::Auth);
        check(live == 0U);

        // max_mem_kib budget cap enforced before KDF.
        dopts.secret = pw;
        dopts.max_mem_kib = fenc::limits::MinKdfMemKiB - 1U;
        auto capped = engine.decrypt_buffer(
            dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
        check(!capped.has_value() && capped.error() == fenc::Error::NoMem);
        dopts.max_mem_kib = fenc::limits::MinKdfMemKiB;

        // Tamper in stream header (AAD byte 70) rejected.
        auto tampered = cipher;
        check(tampered.size() > 70U);
        if (tampered.size() > 70U) {
            tampered[70] ^= 0x01U;
        }
        auto bad_aad = engine.decrypt_buffer(
            dopts, std::span<const std::uint8_t>{tampered.data(), *written}, out);
        check(!bad_aad.has_value() && bad_aad.error() == fenc::Error::Auth);

        // Trailing garbage byte rejected.
        auto trailing = cipher;
        trailing.resize(*written + 1U, 0x00U);
        auto bad_tail = engine.decrypt_buffer(dopts, trailing, out);
        check(!bad_tail.has_value() && bad_tail.error() == fenc::Error::Format);

        // Truncated ciphertext rejected.
        auto bad_trunc = engine.decrypt_buffer(
            dopts, std::span<const std::uint8_t>{cipher.data(), *written - 1U}, out);
        check(!bad_trunc.has_value());
    }
}

void test_raw_key_with_caller_scratch() noexcept {
    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    std::size_t live = 0;
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, &live};
    FakeCrypto crypto;
    const fenc::Engine engine{crypto, alloc};

    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    key.fill(0x2AU);
    const std::array<std::uint8_t, 5> plain = {'h', 'e', 'l', 'l', 'o'};
    std::vector<std::uint8_t> scratch((2U * Chunk) + fenc::limits::AeadTagBytes);

    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), Chunk);
    check(max_ct.has_value());
    std::vector<std::uint8_t> cipher(*max_ct);

    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = Chunk;
    eopts.secret = key;
    eopts.scratch = scratch;

    auto written = engine.encrypt_buffer(eopts, plain, cipher);
    check(written.has_value());
    check(live == 0U);

    std::array<std::uint8_t, 5> out{};
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;
    dopts.scratch = scratch;

    auto pt_len =
        engine.decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *written}, out);
    check(pt_len.has_value());
    check(*pt_len == plain.size());
    check(out == plain);
    check(live == 0U);
}

void test_engine_facade() noexcept {
    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    std::size_t live = 0;
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, &live};
    FakeCrypto crypto;
    const fenc::Engine engine{crypto, alloc};

    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    key.fill(0x5AU);
    const std::array<std::uint8_t, 6> plain = {'e', 'n', 'g', 'i', 'n', 'e'};
    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), Chunk);
    check(max_ct.has_value());
    std::vector<std::uint8_t> cipher(*max_ct);

    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = Chunk;
    eopts.secret = key;

    auto ct_len = engine.encrypt_buffer(eopts, plain, cipher);
    check(ct_len.has_value());

    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;

    fenc::SpanReader vr{std::span<const std::uint8_t>{cipher.data(), *ct_len}};
    check(engine.verify_stream(dopts, vr).has_value());

    std::array<std::uint8_t, 6> out{};
    auto pt_len =
        engine.decrypt_buffer(dopts, std::span<const std::uint8_t>{cipher.data(), *ct_len}, out);
    check(pt_len.has_value() && *pt_len == plain.size() && out == plain);
    check(live == 0U);
}

} // namespace

int main() {
    test_round_trips_and_failures();
    test_raw_key_with_caller_scratch();
    test_engine_facade();
    return g_failures == 0 ? 0 : 1;
}
