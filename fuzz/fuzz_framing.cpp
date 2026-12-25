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
    std::vector<std::uint8_t> scratch(fenc::limits::MinChunkSize + fenc::limits::AeadTagBytes);
    (void)fenc::read_record(reader, scratch, fenc::limits::MinChunkSize);

    if (size >= fenc::limits::TrailerBytes) {
        const std::span<const std::uint8_t, fenc::limits::TrailerBytes> tr_span{
            data, fenc::limits::TrailerBytes};
        const auto tr = fenc::decode_trailer(tr_span);
        std::uint8_t out[fenc::limits::TrailerBytes]{};
        fenc::encode_trailer(tr, out);
    }
    return 0;
}
