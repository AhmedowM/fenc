/**
 * @file 05_mldsa65_sign.cpp
 * @brief Post-quantum FIPS 204 ML-DSA-65 detached and embedded ("FSIG") signatures.
 */
#include <fenc.hpp>
#include <fenc/backend.hpp>
#include <fenc/sign.hpp>

#include <array>
#include <iostream>
#include <string_view>
#include <vector>

int main() {
    auto engine = fenc::Engine::make_default({.backend = fenc::BackendKind::Default});
    if (!engine) {
        return 1;
    }

    constexpr auto alg = fenc::SignatureId::MlDsa65;
    const fenc::sign::Signer signer{alg, *engine};
    fenc::sign::MlDsa65PublicKey pk{};
    fenc::sign::MlDsa65SecretKey sk{}; // Automatically wiped on scope exit.
    if (const auto st = signer.generate_keypair(pk, sk); !st) {
        std::cerr << "generate_keypair failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    constexpr std::string_view payload = "Authentic release artifact signed with ML-DSA-65";
    const std::span<const std::uint8_t> data{reinterpret_cast<const std::uint8_t*>(payload.data()),
                                             payload.size()};

    // 1. Detached .sig file signing & verification.
    std::array<std::uint8_t, fenc::sign::MlDsa65DetachedSigBytes> sig{};
    fenc::SpanReader data_reader{data};
    fenc::SpanWriter sig_writer{sig};
    if (const auto st = signer.sign(sk, data_reader, sig_writer); !st) {
        std::cerr << "sign failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    fenc::SpanReader verify_data{data};
    fenc::SpanReader verify_sig{sig};
    if (const auto st = signer.verify(pk, verify_data, verify_sig); !st) {
        std::cerr << "verify failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    // 2. Single-file embedded signed container ("FSIG" v1, mode=1) with pinned algorithm.
    std::vector<std::uint8_t> signed_container(fenc::sign::EmbeddedHeaderBytes + data.size() +
                                               fenc::sign::signature_bytes(alg));
    fenc::SpanReader wrap_in{data};
    fenc::SpanWriter wrap_out{signed_container};
    if (const auto st = signer.wrap(sk, data.size(), wrap_in, wrap_out); !st) {
        std::cerr << "wrap failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }
    signed_container.resize(wrap_out.bytes_written());

    std::vector<std::uint8_t> unwrapped(data.size());
    fenc::SpanReader unwrap_in{signed_container};
    fenc::SpanWriter unwrap_out{unwrapped};
    if (const auto st = signer.unwrap(pk, unwrap_in, unwrap_out); !st) {
        std::cerr << "unwrap failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    std::cout << "ML-DSA-65 detached (" << sig_writer.bytes_written() << " B) and embedded ("
              << signed_container.size() << " B) signatures verified\n";
    return 0;
}
