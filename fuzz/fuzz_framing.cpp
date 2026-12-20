#include <fenc/buffer.hpp>
#include <fenc/limits.hpp>

#include "framing.hpp"

#include <cstddef>
#include <cstdint>
#include <span>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }
    fenc::SpanReader reader{std::span<const std::uint8_t>{data, size}};
    std::vector<std::uint8_t> scratch(fenc::limits::kMinChunkSize + fenc::limits::kAeadTagBytes);
    (void)fenc::read_record(reader, scratch, fenc::limits::kMinChunkSize);

    if (size >= fenc::limits::kTrailerBytes) {
        const std::span<const std::uint8_t, fenc::limits::kTrailerBytes> tr_span{
            data, fenc::limits::kTrailerBytes};
        const auto tr = fenc::decode_trailer(tr_span);
        std::uint8_t out[fenc::limits::kTrailerBytes]{};
        fenc::encode_trailer(tr, out);
    }
    return 0;
}
