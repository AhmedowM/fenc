/**
 * @file 08_ecc_erasure.cpp
 * @brief Pure C++23 GF(2^8) Cauchy Reed-Solomon erasure coding example (fenc::ecc).
 */
#include <fenc/ecc.hpp>
#include <fenc/fenc.hpp>

#include <algorithm>
#include <array>
#include <cstdlib>
#include <iostream>
#include <vector>

namespace {

void* std_alloc(void* /*ctx*/, std::size_t size) noexcept {
    return std::malloc(size);
}

void std_free(void* /*ctx*/, void* ptr, std::size_t /*size*/) noexcept {
    std::free(ptr);
}

} // namespace

int main() {
    constexpr std::size_t data_shards = 4;
    constexpr std::size_t parity_shards = 2;
    constexpr std::size_t total_shards = data_shards + parity_shards;
    constexpr std::size_t shard_size = 512;

    std::vector<std::uint8_t> shards(total_shards * shard_size);
    for (std::size_t i = 0; i < data_shards * shard_size; ++i) {
        shards[i] = static_cast<std::uint8_t>((i * 37U + 13U) & 0xFFU);
    }

    const std::span<const std::uint8_t> data_in{shards.data(), data_shards * shard_size};
    std::span<std::uint8_t> parity_out{shards.data() + data_shards * shard_size,
                                       parity_shards * shard_size};
    if (const auto st = fenc::ecc::encode_shards(data_shards, parity_shards, shard_size,
                                                 data_in, parity_out);
        !st) {
        std::cerr << "encode_shards failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }

    const auto original = shards;

    // Simulate losing shards 0 and 2 (maximum recoverable = parity_shards).
    std::fill_n(shards.begin() + 0 * shard_size, shard_size, std::uint8_t{0});
    std::fill_n(shards.begin() + 2 * shard_size, shard_size, std::uint8_t{0});
    const std::array<bool, total_shards> present = {false, true, false, true, true, true};

    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};
    if (const auto st = fenc::ecc::reconstruct_shards(data_shards, parity_shards, shard_size,
                                                      shards, present, alloc);
        !st) {
        std::cerr << "reconstruct_shards failed: " << fenc::error_message(st.error()) << '\n';
        return 1;
    }
    if (shards != original) {
        std::cerr << "reconstructed shards do not match original\n";
        return 1;
    }

    std::cout << "Reed-Solomon (4+2) recovered 2 erased shards of " << shard_size << " B each\n";
    return 0;
}
