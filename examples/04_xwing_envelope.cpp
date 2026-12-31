/**
 * @file 04_xwing_envelope.cpp
 * @brief Hybrid post-quantum X-Wing (X25519 + ML-KEM-768) multi-recipient envelope example.
 */
#include <fenc.hpp>
#include <fenc/backend.hpp>
#include <fenc/envelope.hpp>

#include <array>
#include <iostream>
#include <string_view>
#include <vector>

int main() {
    auto engine = fenc::Engine::make_default();
    if (!engine) {
        return 1;
    }

    // Generate keypairs for Alice, Bob, and an unauthorized Eve.
    fenc::envelope::PublicKey alice_pk{};
    fenc::envelope::SecretKey alice_sk{};
    fenc::envelope::PublicKey bob_pk{};
    fenc::envelope::SecretKey bob_sk{};
    fenc::envelope::PublicKey eve_pk{};
    fenc::envelope::SecretKey eve_sk{};
    if (!engine->generate_xwing_keypair(alice_pk, alice_sk) ||
        !engine->generate_xwing_keypair(bob_pk, bob_sk) ||
        !engine->generate_xwing_keypair(eve_pk, eve_sk)) {
        std::cerr << "X-Wing keygen failed\n";
        return 1;
    }

    const std::array<fenc::envelope::PublicKey, 2> recipients = {alice_pk, bob_pk};
    constexpr std::string_view message = "Shared secret for Alice and Bob (PQ hybrid X-Wing)";
    const std::span<const std::uint8_t> plain{reinterpret_cast<const std::uint8_t*>(message.data()),
                                              message.size()};

    // Encrypt once for both recipients.
    const fenc::envelope::Envelope envelope{*engine};
    std::vector<std::uint8_t> envelope_buf(4096);
    fenc::SpanReader pt_reader{plain};
    fenc::SpanWriter env_writer{envelope_buf};
    fenc::envelope::EncryptOptions enc_opts{};
    enc_opts.chunk_size = fenc::limits::MinChunkSize;
    if (const auto st = envelope.encrypt(enc_opts, recipients, pt_reader, env_writer); !st) {
        std::cerr << "envelope.encrypt failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }
    envelope_buf.resize(env_writer.bytes_written());

    // Bob can decrypt his copy.
    std::vector<std::uint8_t> bob_out(plain.size());
    fenc::SpanReader bob_in{envelope_buf};
    fenc::SpanWriter bob_writer{bob_out};
    if (const auto st = envelope.decrypt({}, bob_sk, bob_in, bob_writer); !st) {
        std::cerr << "Bob failed to decrypt: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    // Eve must be rejected with Error::Auth.
    std::vector<std::uint8_t> eve_out(plain.size());
    fenc::SpanReader eve_in{envelope_buf};
    fenc::SpanWriter eve_writer{eve_out};
    const auto eve_st = envelope.decrypt({}, eve_sk, eve_in, eve_writer);
    if (eve_st || eve_st.error() != fenc::Error::Auth) {
        std::cerr << "expected Error::Auth for Eve\n";
        return 1;
    }

    // SecretArray<N> automatically wipes itself on scope exit.
    std::cout << "X-Wing 2-recipient envelope (" << envelope_buf.size()
              << " B): Bob decrypted, Eve rejected\n";
    return 0;
}
