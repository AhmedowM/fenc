/**
 * @file 01_core_basics.cpp
 * @brief Minimal fenc::core example — zero OS, filesystem, or crypto backend dependencies.
 *
 * Works even with a `lite` installation containing only `fenc::core`.
 */
#include <fenc.hpp>

#include <array>
#include <cstdlib>
#include <iostream>
#include <string_view>

namespace {

void* std_alloc(void* /*ctx*/, std::size_t size) noexcept {
    return std::malloc(size);
}

void std_free(void* /*ctx*/, void* ptr, std::size_t /*size*/) noexcept {
    std::free(ptr);
}

} // namespace

int main() {
    std::cout << "fenc version: " << fenc::version::String << " (commit: " << fenc::version::Commit
              << ")\n";

    // 1. Compute exact upper-bound ciphertext sizes for both Password and X-Wing modes.
    constexpr std::size_t plain_len = 4096;
    const auto pw_max = fenc::Engine::max_encrypted_size(plain_len, fenc::limits::DefaultChunkSize,
                                                         fenc::KeyMode::Password);
    const auto xw_max = fenc::Engine::max_encrypted_size(plain_len, fenc::limits::DefaultChunkSize,
                                                         fenc::KeyMode::HybridXWing);
    if (!pw_max || !xw_max) {
        std::cerr << "max_encrypted_size failed\n";
        return 1;
    }
    std::cout << "max encrypted size for " << plain_len << " B: password=" << *pw_max
              << " B, xwing=" << *xw_max << " B\n";

    // 2. Allocate an RAII secret buffer via a caller-supplied AllocatorPort.
    //    Its contents are securely wiped automatically when it leaves scope.
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};
    auto secret = fenc::SecretBuffer::create(fenc::limits::KeyBytes, alloc);
    if (!secret) {
        std::cerr << "SecretBuffer::create failed: " << fenc::error_message(secret.error()) << '\n';
        return 1;
    }
    secret->span()[0] = 0xAB;

    // 3. Round-trip bytes through SpanReader / SpanWriter.
    constexpr std::string_view msg = "pure core stream framing";
    const std::span<const std::uint8_t> src{reinterpret_cast<const std::uint8_t*>(msg.data()),
                                            msg.size()};
    std::array<std::uint8_t, 64> dst{};
    fenc::SpanReader reader{src};
    fenc::SpanWriter writer{dst};
    std::array<std::uint8_t, 8> chunk{};
    while (true) {
        const auto n = reader.read(chunk);
        if (!n) {
            std::cerr << "read failed: " << fenc::error_message(n.error()) << '\n';
            return 1;
        }
        if (*n == 0) {
            break;
        }
        if (const auto st = writer.write(std::span<const std::uint8_t>{chunk.data(), *n}); !st) {
            std::cerr << "write failed: " << fenc::error_message(st.error()) << '\n';
            return 1;
        }
    }
    std::cout << "copied " << writer.bytes_written() << " bytes via SpanReader/SpanWriter\n";

    // 4. Inspecting an invalid container header fails cleanly without throwing.
    const std::array<std::uint8_t, 16> bogus{};
    fenc::SpanReader bad_reader{bogus};
    const auto info = fenc::Engine::inspect_header(bad_reader);
    if (info) {
        std::cerr << "expected bogus header to fail\n";
        return 1;
    }
    std::cout << "bogus header rejected as expected: " << fenc::error_message(info.error()) << '\n';
    return 0;
}
