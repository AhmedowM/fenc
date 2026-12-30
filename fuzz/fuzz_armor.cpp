#include <fenc/armor.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    if (data == nullptr) {
        return 0;
    }
    const std::string_view sv{reinterpret_cast<const char*>(data), size};
    std::array<std::uint8_t, 512> decoded{};
    (void)fenc::armor::decode_base64(sv, decoded);
    (void)fenc::armor::decode_armor("FENC DATA", sv, decoded);

    // Also fuzz round-trip encoding on bounded slice.
    const std::size_t raw_len = size > 192U ? 192U : size;
    std::array<char, 512> b64{};
    auto enc = fenc::armor::encode_base64(std::span<const std::uint8_t>{data, raw_len}, b64);
    if (enc.has_value()) {
        std::array<std::uint8_t, 256> rt{};
        (void)fenc::armor::decode_base64(std::string_view{b64.data(), *enc}, rt);
    }
    return 0;
}
