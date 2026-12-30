#include "fuzz_crypto.hpp"

#include <fenc/envelope.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace {

class NullWriter final : public fenc::Writer {
  public:
    fenc::Status write(std::span<const std::uint8_t>) noexcept override { return {}; }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }
    fenc_fuzz::FuzzCrypto crypto;
    const fenc::AllocatorPort alloc = fenc_fuzz::allocator();
    const fenc::Engine engine{crypto, alloc};
    const fenc::envelope::Envelope env{engine};
    const fenc::envelope::SecretKey sk{};
    fenc::SpanReader r{std::span<const std::uint8_t>{data, size}};
    NullWriter w{};
    (void)env.decrypt({}, sk, r, w);
    return 0;
}
