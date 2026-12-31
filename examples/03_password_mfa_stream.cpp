/**
 * @file 03_password_mfa_stream.cpp
 * @brief Streaming Argon2id password + keyfile MFA with explicit memory-cap enforcement.
 */
#include <fenc.hpp>
#include <fenc/backend.hpp>

#include <iostream>
#include <string_view>
#include <vector>

int main() {
    auto engine = fenc::Engine::make_default();
    if (!engine) {
        return 1;
    }

    // Store passphrases and keyfile material in SecretBuffer (never std::string).
    constexpr std::string_view demo_pw = "correct horse battery staple";
    auto password = fenc::SecretBuffer::create(demo_pw.size(), engine->allocator());
    auto keyfile = fenc::SecretBuffer::create(64, engine->allocator());
    if (!password || !keyfile) {
        return 1;
    }
    for (std::size_t i = 0; i < demo_pw.size(); ++i) {
        password->span()[i] = static_cast<std::uint8_t>(demo_pw[i]);
    }
    if (!engine->crypto().random_bytes(keyfile->span())) {
        return 1;
    }

    constexpr std::string_view payload = "Password + keyfile MFA streaming payload";
    const std::span<const std::uint8_t> plain{reinterpret_cast<const std::uint8_t*>(payload.data()),
                                              payload.size()};

    // Use minimum KDF cost here solely to keep the example fast; use defaults in production.
    fenc::EncryptOptions enc_opts{};
    enc_opts.key_mode = fenc::KeyMode::Password;
    enc_opts.chunk_size = fenc::limits::MinChunkSize;
    enc_opts.kdf = {.mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1, .parallelism = 1};
    enc_opts.max_mem_kib = fenc::limits::MinKdfMemKiB;
    enc_opts.secret = password->span();
    enc_opts.keyfile = keyfile->span();

    const auto max_ct =
        fenc::Engine::max_encrypted_size(plain.size(), enc_opts.chunk_size, enc_opts.key_mode);
    if (!max_ct) {
        return 1;
    }
    std::vector<std::uint8_t> cipher(*max_ct);
    fenc::SpanReader pt_reader{plain};
    fenc::SpanWriter ct_writer{cipher};
    if (const auto st = engine->encrypt_stream(enc_opts, pt_reader, ct_writer); !st) {
        std::cerr << "encrypt_stream failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }
    cipher.resize(ct_writer.bytes_written());

    // 1. Verify stream integrity end-to-end without emitting plaintext.
    fenc::DecryptOptions dec_opts{};
    dec_opts.key_mode = fenc::KeyMode::Password;
    dec_opts.max_mem_kib = fenc::limits::MinKdfMemKiB;
    dec_opts.secret = password->span();
    dec_opts.keyfile = keyfile->span();

    fenc::SpanReader verify_reader{cipher};
    if (const auto st = engine->verify_stream(dec_opts, verify_reader); !st) {
        std::cerr << "verify_stream failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    // 2. Enforcing a tighter max_mem_kib must fail BEFORE allocation.
    auto tight_opts = dec_opts;
    tight_opts.max_mem_kib = fenc::limits::MinKdfMemKiB / 2U;
    fenc::SpanReader tight_reader{cipher};
    const auto tight_st = engine->verify_stream(tight_opts, tight_reader);
    if (tight_st || tight_st.error() != fenc::Error::NoMem) {
        std::cerr << "expected Error::NoMem on tight max_mem_kib\n";
        return 1;
    }

    // 3. Omitting the keyfile must fail authentication.
    auto no_kf_opts = dec_opts;
    no_kf_opts.keyfile = {};
    fenc::SpanReader no_kf_reader{cipher};
    if (engine->verify_stream(no_kf_opts, no_kf_reader).has_value()) {
        std::cerr << "expected auth failure when keyfile is omitted\n";
        return 1;
    }

    std::cout << "MFA stream verified; tight cap and missing keyfile both rejected\n";
    return 0;
}
