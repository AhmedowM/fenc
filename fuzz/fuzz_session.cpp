#include "fuzz_crypto.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }

    fenc_fuzz::FuzzCrypto crypto;
    const fenc::AllocatorPort alloc = fenc_fuzz::allocator();
    const fenc::Engine engine{crypto, alloc};
    const std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    fenc::DecryptOptions opts{};
    opts.key_mode = fenc::KeyMode::RawKey256;
    opts.max_mem_kib = fenc::limits::MinKdfMemKiB;
    opts.secret = key;

    // Fuzz sans-I/O DecryptSession with variable push/pull slice sizes.
    auto ds = fenc::DecryptSession::create(engine, opts);
    if (!ds.has_value()) {
        return 0;
    }
    std::array<std::uint8_t, 64> out{};
    const std::size_t step = (size > 0U) ? (static_cast<std::size_t>(data[0] & 0x0FU) + 1U) : 1U;
    std::size_t off = 0U;
    std::size_t guard = 0U;
    while (off < size && guard++ < 4096U) {
        const std::size_t n = std::min(step, size - off);
        auto prog = ds->update(std::span<const std::uint8_t>{data + off, n}, out);
        if (!prog.has_value()) {
            return 0;
        }
        if (prog->consumed == 0U && prog->produced == 0U && !prog->needs_more_output) {
            break;
        }
        off += prog->consumed;
        if (prog->done) {
            break;
        }
    }
    (void)ds->finish();
    return 0;
}
