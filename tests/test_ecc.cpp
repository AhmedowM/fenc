#include <fenc/ecc.hpp>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_ecc failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

void* std_alloc(void* /*ctx*/, std::size_t size) noexcept {
    return std::malloc(size);
}

void std_free(void* /*ctx*/, void* ptr, std::size_t /*size*/) noexcept {
    std::free(ptr);
}

void test_rs_round_trip_and_erasures() noexcept {
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};
    constexpr std::size_t K = 4U;
    constexpr std::size_t M = 2U;
    constexpr std::size_t Total = K + M;
    constexpr std::size_t ShardSize = 257U;

    std::vector<std::uint8_t> original(Total * ShardSize);
    for (std::size_t i = 0; i < K * ShardSize; ++i) {
        original[i] = static_cast<std::uint8_t>((i * 73U + 29U) & 0xFFU);
    }

    const std::span<const std::uint8_t> data_in{original.data(), K * ShardSize};
    std::span<std::uint8_t> parity_out{original.data() + K * ShardSize, M * ShardSize};
    check(fenc::ecc::encode_shards(K, M, ShardSize, data_in, parity_out).has_value());

    // 1. Erase 2 data shards (maximum recoverable).
    {
        auto shards = original;
        std::array<bool, Total> present = {false, true, false, true, true, true};
        std::fill_n(shards.begin() + 0 * ShardSize, ShardSize, std::uint8_t{0});
        std::fill_n(shards.begin() + 2 * ShardSize, ShardSize, std::uint8_t{0});
        check(fenc::ecc::reconstruct_shards(K, M, ShardSize, shards, present, alloc).has_value());
        check(shards == original);
    }

    // 2. Erase 1 data shard + 1 parity shard.
    {
        auto shards = original;
        std::array<bool, Total> present = {true, false, true, true, true, false};
        std::fill_n(shards.begin() + 1 * ShardSize, ShardSize, std::uint8_t{0});
        std::fill_n(shards.begin() + 5 * ShardSize, ShardSize, std::uint8_t{0});
        check(fenc::ecc::reconstruct_shards(K, M, ShardSize, shards, present, alloc).has_value());
        check(shards == original);
    }

    // 3. Erase 3 shards (> M) must fail with Error::Format.
    {
        auto shards = original;
        std::array<bool, Total> present = {false, false, false, true, true, true};
        auto st = fenc::ecc::reconstruct_shards(K, M, ShardSize, shards, present, alloc);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // 4. Invalid dimensions rejected with Error::Usage.
    {
        std::vector<std::uint8_t> small(16U);
        auto st = fenc::ecc::encode_shards(0U, 1U, 16U, small, small);
        check(!st.has_value() && st.error() == fenc::Error::Usage);
    }
}

} // namespace

int main() {
    test_rs_round_trip_and_erasures();
    return g_failures == 0 ? 0 : 1;
}
