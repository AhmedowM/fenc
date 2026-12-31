/**
 * @file 02_buffer_encrypt.cpp
 * @brief In-memory AEAD encryption, header inspection, and tamper detection.
 */
#include <fenc.hpp>
#include <fenc/backend.hpp>

#include <iostream>
#include <string_view>
#include <vector>

int main() {
    auto engine = fenc::Engine::make_default();
    if (!engine) {
        std::cerr << "Engine::make_default failed: " << fenc::error_message(engine.error()) << '\n';
        return 1;
    }

    auto key = fenc::SecretBuffer::create(fenc::limits::KeyBytes, engine->allocator());
    if (!key) {
        std::cerr << "key allocation failed\n";
        return 1;
    }
    if (const auto st = engine->crypto().random_bytes(key->span()); !st) {
        std::cerr << "random_bytes failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    constexpr std::string_view message = "Hello from fenc C++23 buffer API!";
    const std::span<const std::uint8_t> plain{reinterpret_cast<const std::uint8_t*>(message.data()),
                                              message.size()};

    const auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), fenc::limits::MinChunkSize,
                                                         fenc::KeyMode::RawKey256);
    if (!max_ct) {
        return 1;
    }
    std::vector<std::uint8_t> cipher(*max_ct);

    fenc::EncryptOptions enc_opts{};
    enc_opts.key_mode = fenc::KeyMode::RawKey256;
    enc_opts.chunk_size = fenc::limits::MinChunkSize;
    enc_opts.secret = key->span();

    const auto ct_len = engine->encrypt_buffer(enc_opts, plain, cipher);
    if (!ct_len) {
        std::cerr << "encrypt_buffer failed: " << fenc::error_message(ct_len.error()) << '\n';
        return 1;
    }
    cipher.resize(*ct_len);

    // Inspect public metadata header without needing any secret.
    fenc::SpanReader hdr_reader{cipher};
    const auto header = fenc::Engine::inspect_header(hdr_reader);
    if (!header) {
        std::cerr << "inspect_header failed: " << fenc::error_message(header.error()) << '\n';
        return 1;
    }
    std::cout << "encrypted " << plain.size() << " B -> " << cipher.size() << " B (format v"
              << static_cast<int>(header->version) << ", chunk=" << header->chunk_size << " B)\n";

    // Decrypt back into plaintext.
    std::vector<std::uint8_t> recovered(plain.size());
    fenc::DecryptOptions dec_opts{};
    dec_opts.key_mode = fenc::KeyMode::RawKey256;
    dec_opts.secret = key->span();

    const auto pt_len = engine->decrypt_buffer(dec_opts, cipher, recovered);
    if (!pt_len || *pt_len != plain.size()) {
        std::cerr << "decrypt_buffer failed\n";
        return 1;
    }
    const std::string_view out_view{reinterpret_cast<const char*>(recovered.data()), *pt_len};
    if (out_view != message) {
        std::cerr << "plaintext mismatch\n";
        return 1;
    }

    // Flipping a single bit in ciphertext must fail authentication.
    cipher.back() ^= 0x01U;
    if (engine->decrypt_buffer(dec_opts, cipher, recovered).has_value()) {
        std::cerr << "tampered ciphertext unexpectedly decrypted\n";
        return 1;
    }
    std::cout << "round-trip verified and single-bit tamper rejected\n";
    return 0;
}
