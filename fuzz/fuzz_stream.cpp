#include "fuzz_crypto.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }

    fenc::SpanReader inspect_r{std::span<const std::uint8_t>{data, size}};
    (void)fenc::Engine::inspect_header(inspect_r);

    fenc_fuzz::FuzzCrypto crypto;
    const fenc::AllocatorPort alloc = fenc_fuzz::allocator();
    const fenc::Engine engine{crypto, alloc};
    const std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    fenc::DecryptOptions opts{};
    opts.key_mode = fenc::KeyMode::RawKey256;
    opts.max_mem_kib = fenc::limits::MinKdfMemKiB;
    opts.secret = key;

    fenc::SpanReader stream_r{std::span<const std::uint8_t>{data, size}};
    (void)engine.verify_stream(opts, stream_r);
    return 0;
}
