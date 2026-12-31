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

    const fenc::ecc::ReedSolomon rs{K, M, alloc};
    const std::span<const std::uint8_t> data_in{original.data(), K * ShardSize};
    std::span<std::uint8_t> parity_out{original.data() + K * ShardSize, M * ShardSize};
    check(rs.encode(ShardSize, data_in, parity_out).has_value());

    // 1. Erase 2 data shards (maximum recoverable).
    {
        auto shards = original;
        std::array<bool, Total> present = {false, true, false, true, true, true};
        std::fill_n(shards.begin() + 0 * ShardSize, ShardSize, std::uint8_t{0});
        std::fill_n(shards.begin() + 2 * ShardSize, ShardSize, std::uint8_t{0});
        check(rs.reconstruct(ShardSize, shards, present).has_value());
        check(shards == original);
    }

    // 2. Erase 1 data shard + 1 parity shard.
    {
        auto shards = original;
        std::array<bool, Total> present = {true, false, true, true, true, false};
        std::fill_n(shards.begin() + 1 * ShardSize, ShardSize, std::uint8_t{0});
        std::fill_n(shards.begin() + 5 * ShardSize, ShardSize, std::uint8_t{0});
        check(rs.reconstruct(ShardSize, shards, present).has_value());
        check(shards == original);
    }

    // 3. Erase 3 shards (> M) must fail with Error::Format.
    {
        auto shards = original;
        std::array<bool, Total> present = {false, false, false, true, true, true};
        auto st = rs.reconstruct(ShardSize, shards, present);
        check(!st.has_value() && st.error() == fenc::Error::Format);
    }

    // 4. Invalid dimensions rejected with Error::Usage.
    {
        const fenc::ecc::ReedSolomon bad_rs{0U, 1U, alloc};
        std::vector<std::uint8_t> small(16U);
        auto st = bad_rs.encode(16U, small, small);
        check(!st.has_value() && st.error() == fenc::Error::Usage);
    }
}

// Independent GF(2^8) reference (poly 0x11D) to cross-check SIMD kernels across
// all boundary lengths, unaligned offsets, and high-cardinality shard counts.
std::uint8_t ref_gf_mul(std::uint8_t a, std::uint8_t b) noexcept {
    std::uint8_t p = 0U;
    for (int i = 0; i < 8; ++i) {
        if ((b & 1U) != 0U) {
            p ^= a;
        }
        const bool hi = (a & 0x80U) != 0U;
        a = static_cast<std::uint8_t>(a << 1U);
        if (hi) {
            a ^= 0x1DU;
        }
        b = static_cast<std::uint8_t>(b >> 1U);
    }
    return p;
}

std::uint8_t ref_gf_inv(std::uint8_t a) noexcept {
    if (a == 0U) {
        return 0U;
    }
    // a^254 in GF(2^8)
    std::uint8_t r = 1U;
    std::uint8_t base = a;
    int exp = 254;
    while (exp > 0) {
        if ((exp & 1) != 0) {
            r = ref_gf_mul(r, base);
        }
        base = ref_gf_mul(base, base);
        exp >>= 1;
    }
    return r;
}

void test_simd_boundary_lengths_and_reference() noexcept {
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};
    constexpr std::size_t K = 10U;
    constexpr std::size_t M = 4U;
    constexpr std::size_t Total = K + M;
    const fenc::ecc::ReedSolomon rs{K, M, alloc};

    // Exercises scalar (<16), SSSE3/NEON (16..31), AVX2 (32..63), unrolled AVX2 (64+),
    // plus unaligned tail bytes and all 256 byte values.
    const std::array<std::size_t, 12> sizes = {1U,  7U,  15U, 16U, 17U, 31U,
                                               32U, 33U, 63U, 64U, 65U, 4097U};
    for (const std::size_t sz : sizes) {
        // Add +1 leading padding byte so spans start at unaligned addresses.
        std::vector<std::uint8_t> backing(Total * sz + 1U, 0xAAU);
        auto shards = std::span<std::uint8_t>{backing.data() + 1U, Total * sz};
        for (std::size_t i = 0U; i < K * sz; ++i) {
            shards[i] = static_cast<std::uint8_t>((i * 197U + 31U) & 0xFFU);
        }
        auto data_in = shards.first(K * sz);
        auto parity_out = shards.subspan(K * sz, M * sz);
        check(rs.encode(sz, data_in, parity_out).has_value());

        // Cross-check parity byte-for-byte against independent scalar GF(2^8) reference.
        std::vector<std::uint8_t> ref_parity(M * sz, 0U);
        for (std::size_t p = 0U; p < M; ++p) {
            for (std::size_t d = 0U; d < K; ++d) {
                const std::uint8_t coeff = ref_gf_inv(static_cast<std::uint8_t>((K + p) ^ d));
                for (std::size_t i = 0U; i < sz; ++i) {
                    ref_parity[p * sz + i] ^= ref_gf_mul(coeff, data_in[d * sz + i]);
                }
            }
        }
        check(std::equal(ref_parity.begin(), ref_parity.end(), parity_out.begin()));

        // Erase 4 shards (3 data + 1 parity) and reconstruct in-place.
        std::vector<std::uint8_t> expected(shards.begin(), shards.end());
        std::array<bool, Total> present{};
        present.fill(true);
        for (const std::size_t drop :
             {std::size_t{0}, std::size_t{3}, std::size_t{9}, std::size_t{12}}) {
            present[drop] = false;
            std::fill_n(shards.begin() + static_cast<std::ptrdiff_t>(drop * sz), sz,
                        std::uint8_t{0xFFU});
        }
        check(rs.reconstruct(sz, shards, present).has_value());
        check(std::equal(expected.begin(), expected.end(), shards.begin()));
        check(backing[0] == 0xAAU); // no underflow write
    }
}

void test_executor_port_parallel_stripes() noexcept {
    const fenc::AllocatorPort alloc{&std_alloc, &std_free, nullptr};
    std::size_t dispatch_calls = 0U;
    std::size_t total_tasks = 0U;

    struct CountingExec {
        std::size_t* calls;
        std::size_t* tasks;
    } exec_ctx{&dispatch_calls, &total_tasks};

    const fenc::ExecutorPort exec{
        .parallel_for =
            [](void* raw, std::size_t count,
               void (*task)(void* task_ctx, std::size_t index) noexcept, void* task_ctx) noexcept {
                auto* c = static_cast<CountingExec*>(raw);
                ++(*c->calls);
                *c->tasks += count;
                // Run in reverse order to prove stripes are strictly independent.
                for (std::size_t i = count; i > 0U; --i) {
                    task(task_ctx, i - 1U);
                }
            },
        .ctx = &exec_ctx,
    };

    constexpr std::size_t K = 4U;
    constexpr std::size_t M = 2U;
    constexpr std::size_t ShardSize = 150000U; // 3 x 64 KiB stripes
    const fenc::ecc::ReedSolomon rs_seq{K, M, alloc};
    const fenc::ecc::ReedSolomon rs_par{K, M, alloc, exec};

    std::vector<std::uint8_t> shards_seq((K + M) * ShardSize);
    for (std::size_t i = 0U; i < K * ShardSize; ++i) {
        shards_seq[i] = static_cast<std::uint8_t>((i * 53U + 11U) & 0xFFU);
    }
    auto shards_par = shards_seq;

    check(rs_seq
              .encode(ShardSize, std::span<const std::uint8_t>{shards_seq.data(), K * ShardSize},
                      std::span<std::uint8_t>{shards_seq.data() + K * ShardSize, M * ShardSize})
              .has_value());
    check(rs_par
              .encode(ShardSize, std::span<const std::uint8_t>{shards_par.data(), K * ShardSize},
                      std::span<std::uint8_t>{shards_par.data() + K * ShardSize, M * ShardSize})
              .has_value());
    check(shards_par == shards_seq);
    check(dispatch_calls == 1U && total_tasks == 3U);

    // Erase 1 data + 1 parity shard and reconstruct via ExecutorPort.
    std::array<bool, K + M> present = {true, false, true, true, false, true};
    std::fill_n(shards_par.begin() + static_cast<std::ptrdiff_t>(1U * ShardSize), ShardSize,
                std::uint8_t{0});
    std::fill_n(shards_par.begin() + static_cast<std::ptrdiff_t>(4U * ShardSize), ShardSize,
                std::uint8_t{0});
    check(rs_par.reconstruct(ShardSize, shards_par, present).has_value());
    check(shards_par == shards_seq);
    check(dispatch_calls == 3U && total_tasks == 9U);
}

} // namespace

int main() {
    test_rs_round_trip_and_erasures();
    test_simd_boundary_lengths_and_reference();
    test_executor_port_parallel_stripes();
    return g_failures == 0 ? 0 : 1;
}
