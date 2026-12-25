/**
 * @file 05_mldsa65_sign.cpp
 * @brief Post-quantum FIPS 204 ML-DSA-65 detached and embedded ("FSGE") signatures.
 */
#include <fenc/backend.hpp>
#include <fenc/fenc.hpp>
#include <fenc/sign.hpp>

#include <array>
#include <iostream>
#include <string_view>
#include <vector>

int main() {
    auto engine = fenc::EngineFactory::make_default({.backend = fenc::BackendKind::Sodium});
    if (!engine) {
        return 1;
    }

    constexpr auto alg = fenc::SignatureId::MlDsa65;
    fenc::sign::MlDsa65PublicKey pk{};
    fenc::sign::MlDsa65SecretKey sk{}; // Automatically wiped on scope exit.
    if (const auto st = fenc::sign::generate_keypair(alg, pk, sk); !st) {
        std::cerr << "generate_keypair failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    constexpr std::string_view payload = "Authentic release artifact signed with ML-DSA-65";
    const std::span<const std::uint8_t> data{
        reinterpret_cast<const std::uint8_t*>(payload.data()), payload.size()};

    // 1. Detached .sig file signing & verification.
    std::array<std::uint8_t, fenc::sign::MlDsa65DetachedSigBytes> sig{};
    fenc::SpanReader data_reader{data};
    fenc::SpanWriter sig_writer{sig};
    if (const auto st =
            fenc::sign::sign_stream(alg, engine->crypto(), engine->allocator(), sk, data_reader,
                                    sig_writer);
        !st) {
        std::cerr << "sign_stream failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    fenc::SpanReader verify_data{data};
    fenc::SpanReader verify_sig{sig};
    if (const auto st = fenc::sign::verify_stream(
            alg, engine->crypto(), engine->allocator(), pk, verify_data, verify_sig);
        !st) {
        std::cerr << "verify_stream failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    // 2. Single-file embedded signed container ("FSGE" v1) with pinned algorithm.
    std::vector<std::uint8_t> signed_container(
        fenc::sign::EmbeddedHeaderBytes + data.size() + fenc::sign::signature_bytes(alg));
    fenc::SpanReader wrap_in{data};
    fenc::SpanWriter wrap_out{signed_container};
    if (const auto st = fenc::sign::wrap_signed_stream(
            alg, engine->crypto(), engine->allocator(), sk, data.size(), wrap_in, wrap_out);
        !st) {
        std::cerr << "wrap_signed_stream failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }
    signed_container.resize(wrap_out.bytes_written());

    std::vector<std::uint8_t> unwrapped(data.size());
    fenc::SpanReader unwrap_in{signed_container};
    fenc::SpanWriter unwrap_out{unwrapped};
    if (const auto st = fenc::sign::verify_and_unwrap_signed_stream(
            alg, engine->crypto(), engine->allocator(), pk, unwrap_in, unwrap_out);
        !st) {
        std::cerr << "verify_and_unwrap_signed_stream failed: " << fenc::error_message(st.error())
                  << '\n';
        return 1;
    }

    std::cout << "ML-DSA-65 detached (" << sig_writer.bytes_written() << " B) and embedded ("
              << signed_container.size() << " B) signatures verified\n";
    return 0;
}
