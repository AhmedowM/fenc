#include <cstddef>
#include <cstdint>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size);

// Portable smoke-test driver used when FENC_USE_LIBFUZZER=OFF (e.g. MSVC/MinGW/CTest).
int main() {
    static constexpr std::uint8_t kEmpty[] = {0};
    LLVMFuzzerTestOneInput(kEmpty, 0U);

    std::uint8_t pattern[256]{};
    for (std::size_t i = 0; i < sizeof(pattern); ++i) {
        pattern[i] = static_cast<std::uint8_t>(i);
    }
    LLVMFuzzerTestOneInput(pattern, sizeof(pattern));

    // Mutated FENC magic prefix.
    pattern[0] = 'F';
    pattern[1] = 'E';
    pattern[2] = 'N';
    pattern[3] = 'C';
    pattern[4] = 1U;
    LLVMFuzzerTestOneInput(pattern, 64U);
    LLVMFuzzerTestOneInput(pattern, 88U);
    LLVMFuzzerTestOneInput(pattern, sizeof(pattern));

    // All-zero and all-0xFF inputs.
    std::uint8_t zeros[128]{};
    LLVMFuzzerTestOneInput(zeros, sizeof(zeros));
    std::uint8_t ones[128]{};
    for (auto& b : ones) {
        b = 0xFFU;
    }
    LLVMFuzzerTestOneInput(ones, sizeof(ones));
    return 0;
}
