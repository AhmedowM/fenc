#include <fenc/limits.hpp>

#include "header.hpp"

#include <cstddef>
#include <cstdint>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr || size < fenc::limits::kMetadataHeaderBytes) {
        return 0;
    }
    const std::span<const std::uint8_t, fenc::limits::kMetadataHeaderBytes> hdr{
        data, fenc::limits::kMetadataHeaderBytes};
    auto parsed = fenc::decode_metadata_header(hdr);
    if (parsed.has_value()) {
        std::uint8_t reencoded[fenc::limits::kMetadataHeaderBytes]{};
        (void)fenc::encode_metadata_header(parsed->info, parsed->salt, reencoded);
    }
    return 0;
}
