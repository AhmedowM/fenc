#include <fenc/backend.hpp>
#include <fenc/fenc.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <span>
#include <vector>

namespace {

int g_failures = 0;

void check(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "FAIL: %s\n", msg);
        ++g_failures;
    }
}

std::span<const std::uint8_t> as_bytes(const char* s) {
    return {reinterpret_cast<const std::uint8_t*>(s), std::strlen(s)};
}

void test_kdf(const fenc::Engine& engine) {
    const std::array<std::uint8_t, 32> ikm = {
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
        0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28,
        0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38,
    };

    std::array<std::uint8_t, 32> send_k{};
    std::array<std::uint8_t, 32> send_k2{};
    std::array<std::uint8_t, 32> recv_k{};
    std::array<std::uint8_t, 32> id1_k{};

    check(fenc::kdf::derive_subkey(engine, ikm, as_bytes("chat-send"), 0U, send_k).has_value(),
          "derive_subkey chat-send 0");
    check(fenc::kdf::derive_subkey(engine, ikm, as_bytes("chat-send"), 0U, send_k2).has_value(),
          "derive_subkey deterministic repeat");
    check(send_k == send_k2, "derive_subkey must be deterministic");

    check(fenc::kdf::derive_subkey(engine, ikm, as_bytes("chat-recv"), 0U, recv_k).has_value(),
          "derive_subkey chat-recv 0");
    check(send_k != recv_k, "distinct contexts must produce distinct subkeys");

    check(fenc::kdf::derive_subkey(engine, ikm, as_bytes("chat-send"), 1U, id1_k).has_value(),
          "derive_subkey chat-send 1");
    check(send_k != id1_k, "distinct ids must produce distinct subkeys");

    // Empty IKM rejected
    check(!fenc::kdf::derive_subkey(engine, {}, as_bytes("ctx"), 0U, send_k).has_value(),
          "empty IKM rejected");

    // Context length-prefix injectivity: ("a", id=0) vs ("ab", id=0)
    std::array<std::uint8_t, 32> k_a{};
    std::array<std::uint8_t, 32> k_ab{};
    check(fenc::kdf::derive_subkey(engine, ikm, as_bytes("a"), 0U, k_a).has_value(), "ctx a");
    check(fenc::kdf::derive_subkey(engine, ikm, as_bytes("ab"), 0U, k_ab).has_value(), "ctx ab");
    check(k_a != k_ab, "prefix contexts must differ");

    // Long key (> 128B BLAKE2b block size)
    std::vector<std::uint8_t> long_ikm(200U, 0x5AU);
    std::array<std::uint8_t, 32> k_long{};
    check(fenc::kdf::derive_subkey(engine, long_ikm, as_bytes("long"), 42U, k_long).has_value(),
          "derive_subkey with >128B IKM");

    // Expand multi-block + exact cap + over-cap
    std::vector<std::uint8_t> okm(100U, 0U);
    std::vector<std::uint8_t> okm2(100U, 0U);
    check(fenc::kdf::expand(engine, send_k, as_bytes("expand-info"), okm).has_value(),
          "kdf::expand 100 bytes");
    check(fenc::kdf::expand(engine, send_k, as_bytes("expand-info"), okm2).has_value(),
          "kdf::expand deterministic");
    check(okm == okm2, "kdf::expand outputs match");

    std::vector<std::uint8_t> okm_other(100U, 0U);
    check(fenc::kdf::expand(engine, send_k, as_bytes("other-info"), okm_other).has_value(),
          "kdf::expand different info");
    check(okm != okm_other, "kdf::expand differs on info");

    std::vector<std::uint8_t> too_big(fenc::kdf::MaxExpandBytes + 1U, 0U);
    auto over = fenc::kdf::expand(engine, send_k, as_bytes("cap"), too_big);
    check(!over.has_value() && over.error() == fenc::Error::Usage,
          "kdf::expand rejects > MaxExpandBytes");
    check(!fenc::kdf::expand(engine, {}, as_bytes("cap"), okm).has_value(),
          "kdf::expand rejects empty PRK");
}

void test_packet_aead(const fenc::Engine& engine, fenc::AeadId aead, const char* name) {
    const std::size_t nlen = fenc::packet::nonce_bytes(aead);
    check(nlen == 24U || nlen == 12U, "valid packet nonce size");

    std::array<std::uint8_t, 32> key{};
    std::vector<std::uint8_t> nonce(nlen, 0U);
    check(engine.crypto().random_bytes(key).has_value(), "random key");
    check(engine.crypto().random_bytes(nonce).has_value(), "random nonce");

    const auto aad = as_bytes("p2p-room-42|msg-7");
    const auto pt = as_bytes("hello post-quantum world");

    std::vector<std::uint8_t> ct(pt.size() + fenc::packet::tag_bytes(), 0U);
    auto sealed = fenc::packet::seal(engine, aead, key, nonce, aad, pt, ct);
    if (!sealed.has_value() && sealed.error() == fenc::Error::Unsupported) {
        return; // AES-256-GCM disabled in builds without OpenSSL
    }
    check(sealed.has_value(), name);
    check(*sealed == pt.size() + fenc::packet::tag_bytes(), "exact 16B packet overhead");

    std::vector<std::uint8_t> out_pt(pt.size(), 0U);
    auto opened = fenc::packet::open(engine, aead, key, nonce, aad, ct, out_pt);
    check(opened.has_value() && *opened == pt.size(), "packet open succeeds");
    check(std::memcmp(out_pt.data(), pt.data(), pt.size()) == 0, "packet plaintext round-trip");

    // Empty plaintext round-trip
    std::vector<std::uint8_t> empty_ct(fenc::packet::tag_bytes(), 0U);
    auto empty_seal = fenc::packet::seal(engine, aead, key, nonce, aad, {}, empty_ct);
    check(empty_seal.has_value() && *empty_seal == fenc::packet::tag_bytes(), "empty seal");
    auto empty_open = fenc::packet::open(engine, aead, key, nonce, aad, empty_ct, {});
    check(empty_open.has_value() && *empty_open == 0U, "empty open");

    // Tamper ciphertext byte
    auto bad_ct = ct;
    bad_ct[0] ^= 0x01U;
    std::vector<std::uint8_t> wiped_pt(pt.size(), 0xAAU);
    auto t1 = fenc::packet::open(engine, aead, key, nonce, aad, bad_ct, wiped_pt);
    check(!t1.has_value() && t1.error() == fenc::Error::Auth, "tampered ct rejected");
    bool all_zero = true;
    for (std::uint8_t b : wiped_pt) {
        if (b != 0U) {
            all_zero = false;
        }
    }
    check(all_zero, "output wiped on auth failure");

    // Tamper AAD
    const auto bad_aad = as_bytes("p2p-room-42|msg-8");
    auto t2 = fenc::packet::open(engine, aead, key, nonce, bad_aad, ct, out_pt);
    check(!t2.has_value() && t2.error() == fenc::Error::Auth, "wrong AAD rejected");

    // Tamper nonce
    auto bad_nonce = nonce;
    bad_nonce[nlen - 1U] ^= 0x80U;
    auto t3 = fenc::packet::open(engine, aead, key, bad_nonce, aad, ct, out_pt);
    check(!t3.has_value() && t3.error() == fenc::Error::Auth, "wrong nonce rejected");

    // Truncated ciphertext (< tag)
    auto t4 = fenc::packet::open(engine, aead, key, nonce, aad,
                                 std::span<const std::uint8_t>{ct}.subspan(0U, 15U), out_pt);
    check(!t4.has_value() && t4.error() == fenc::Error::Auth, "short ciphertext rejected");

    // Wrong nonce length
    auto t5 = fenc::packet::seal(engine, aead, key,
                                 std::span<const std::uint8_t>{nonce}.subspan(0U, nlen - 1U),
                                 aad, pt, ct);
    check(!t5.has_value() && t5.error() == fenc::Error::Usage, "wrong nonce len rejected");
}

void test_ratchet(const fenc::Engine& engine) {
    std::array<std::uint8_t, 32> seed{};
    check(engine.crypto().random_bytes(seed).has_value(), "ratchet seed");

    fenc::ratchet::SymmetricRatchet uninit;
    check(!uninit.is_initialized(), "default ratchet is uninitialized");
    check(!uninit.next_message_key(engine).has_value(), "uninitialized ratchet rejects step");

    auto alice = fenc::ratchet::SymmetricRatchet::init(seed);
    auto bob = fenc::ratchet::SymmetricRatchet::init(seed);
    check(alice.is_initialized() && alice.step() == 0U, "alice init step 0");

    auto a0 = alice.next_message_key(engine);
    auto a1 = alice.next_message_key(engine);
    auto a2 = alice.next_message_key(engine);
    check(a0.has_value() && a1.has_value() && a2.has_value(), "alice steps 0..2");
    check(alice.step() == 3U, "alice step counter incremented");
    check(*a0 != *a1 && *a1 != *a2 && *a0 != *a2, "ratchet emits distinct keys");

    auto b0 = bob.next_message_key(engine);
    auto b1 = bob.next_message_key(engine);
    auto b2 = bob.next_message_key(engine);
    check(b0.has_value() && b1.has_value() && b2.has_value(), "bob steps 0..2");
    check(*a0 == *b0 && *a1 == *b1 && *a2 == *b2, "synchronized ratchets match");

    // Move wipes source
    auto moved = std::move(alice);
    check(!alice.is_initialized() && alice.step() == 0U, "moved-from ratchet reset");
    check(moved.is_initialized() && moved.step() == 3U, "moved-to ratchet preserves step");

    // Reset clears state
    moved.reset();
    check(!moved.is_initialized() && moved.step() == 0U, "reset clears ratchet");
    check(!moved.next_message_key(engine).has_value(), "reset ratchet rejects step");

    // End-to-end X-Wing + KDF + Ratchet + Packet demo check
    std::array<std::uint8_t, fenc::limits::XWingPublicKeyBytes> pk{};
    std::array<std::uint8_t, fenc::limits::XWingSecretKeyBytes> sk{};
    std::array<std::uint8_t, fenc::limits::XWingCiphertextBytes> kem_ct{};
    fenc::SecretArray<32> ss_a;
    fenc::SecretArray<32> ss_b;
    check(engine.generate_xwing_keypair(pk, sk).has_value(), "xwing keypair");
    check(engine.crypto().xwing_enc(kem_ct, ss_a.span(), pk).has_value(), "xwing enc");
    check(engine.crypto().xwing_dec(ss_b.span(), kem_ct, sk).has_value(), "xwing dec");
    check(ss_a == ss_b, "xwing shared secrets equal");

    fenc::SecretArray<32> chain_a;
    fenc::SecretArray<32> chain_b;
    check(fenc::kdf::derive_subkey(engine, ss_a.span(), as_bytes("chat-chain"), 0U, chain_a.span())
              .has_value(),
          "derive chain_a");
    check(fenc::kdf::derive_subkey(engine, ss_b.span(), as_bytes("chat-chain"), 0U, chain_b.span())
              .has_value(),
          "derive chain_b");
    auto send_r = fenc::ratchet::SymmetricRatchet::init(chain_a.span());
    auto recv_r = fenc::ratchet::SymmetricRatchet::init(chain_b.span());
    auto mk_send = send_r.next_message_key(engine);
    auto mk_recv = recv_r.next_message_key(engine);
    check(mk_send.has_value() && mk_recv.has_value(), "e2e ratchet keys");

    std::array<std::uint8_t, fenc::limits::XChaCha20NonceBytes> nonce{};
    check(engine.crypto().random_bytes(nonce).has_value(), "e2e nonce");
    const auto msg = as_bytes("secret P2P message");
    std::vector<std::uint8_t> wire(msg.size() + fenc::packet::tag_bytes(), 0U);
    auto wlen = fenc::packet::seal(engine, fenc::AeadId::XChaCha20Poly1305, mk_send->span(),
                                   nonce, as_bytes("seq=0"), msg, wire);
    check(wlen.has_value(), "e2e seal");
    std::vector<std::uint8_t> dec(msg.size(), 0U);
    auto rlen = fenc::packet::open(engine, fenc::AeadId::XChaCha20Poly1305, mk_recv->span(),
                                   nonce, as_bytes("seq=0"), wire, dec);
    check(rlen.has_value() && *rlen == msg.size() &&
              std::memcmp(dec.data(), msg.data(), msg.size()) == 0,
          "e2e open round-trip");
}

} // namespace

int main() {
    auto engine = fenc::Engine::make_default();
    if (!engine.has_value()) {
        std::fprintf(stderr, "FAIL: Engine::make_default failed\n");
        return 1;
    }

    test_kdf(*engine);
    test_packet_aead(*engine, fenc::AeadId::XChaCha20Poly1305, "packet XChaCha20-Poly1305");
    test_packet_aead(*engine, fenc::AeadId::Aes256Gcm, "packet AES-256-GCM");
    test_ratchet(*engine);

    if (g_failures > 0) {
        std::fprintf(stderr, "test_messaging: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("test_messaging: OK\n");
    return 0;
}
