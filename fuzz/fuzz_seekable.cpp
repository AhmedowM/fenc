#include "fuzz_crypto.hpp"

#include <fenc/seekable.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }
    const std::span<const std::uint8_t> ct{data, size};
    auto info = fenc::seekable::SeekableContainer::inspect_header(ct);
    if (!info.has_value()) {
        return 0;
    }
    if (info->total_plaintext_bytes > 65536U) {
        return 0;
    }

    fenc_fuzz::FuzzCrypto crypto;
    const fenc::AllocatorPort alloc = fenc_fuzz::allocator();
    const fenc::Engine engine{crypto, alloc};
    const fenc::seekable::SeekableContainer sc{engine};
    const std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    std::vector<std::uint8_t> out(static_cast<std::size_t>(info->total_plaintext_bytes));
    (void)sc.decrypt_chunk(key, ct, 0U, out);
    (void)sc.decrypt_buffer(key, ct, out, 1U);
    return 0;
}
