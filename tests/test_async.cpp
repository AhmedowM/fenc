#include <fenc.hpp>
#include <fenc/async.hpp>
#include <fenc/backend.hpp>

#if defined(FENC_TEST_ASYNC_HAS_SEEKABLE)
#include <fenc/seekable.hpp>
#endif
#if defined(FENC_TEST_ASYNC_HAS_ECC)
#include <fenc/ecc.hpp>
#endif
#if defined(FENC_TEST_ASYNC_HAS_ENVELOPE)
#include <fenc/envelope.hpp>
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_async failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

void test_pool_and_nested_parallel_for() noexcept {
    fenc::async::ThreadPoolExecutor pool{};
    check(pool.start(4U).has_value());
    check(pool.worker_count() == 4U);
    // Double start rejected.
    check(!pool.start(2U).has_value());

    // Outer parallel_for launching inner parallel_for must NEVER deadlock.
    constexpr std::size_t Outer = 16U;
    constexpr std::size_t Inner = 32U;
    std::atomic<std::size_t> total{0U};

    struct OuterCtx {
        fenc::async::ThreadPoolExecutor* pool;
        std::atomic<std::size_t>* total;
    } octx{&pool, &total};

    pool.parallel_for(
        Outer,
        [](void* raw, std::size_t) noexcept {
            auto* c = static_cast<OuterCtx*>(raw);
            c->pool->parallel_for(
                Inner,
                [](void* iraw, std::size_t) noexcept {
                    static_cast<std::atomic<std::size_t>*>(iraw)->fetch_add(
                        1U, std::memory_order_relaxed);
                },
                c->total);
        },
        &octx);

    check(total.load() == Outer * Inner);
    pool.shutdown();
    check(pool.worker_count() == 0U);
}

void test_async_offload_and_callbacks(const fenc::Engine& engine) noexcept {
    fenc::async::ThreadPoolExecutor pool{};
    check(pool.start(4U).has_value());

    // 1. Offload Argon2id KDF with completion callback.
    std::array<std::uint8_t, 8> pw = {'a', 's', 'y', 'n', 'c', '-', 'p', 'w'};
    std::array<std::uint8_t, fenc::limits::SaltBytes> salt{};
    salt.fill(0x2AU);
    std::array<std::uint8_t, fenc::limits::KeyBytes> key_async{};
    std::array<std::uint8_t, fenc::limits::KeyBytes> key_sync{};
    const fenc::KdfParams kdf{
        .mem_kib = fenc::limits::MinKdfMemKiB, .iterations = 1U, .parallelism = 1U};

    std::atomic<int> cb_called{0};
    auto h_kdf = fenc::async::derive_key_argon2id_async(
        pool, engine, pw, salt, kdf, fenc::limits::MinKdfMemKiB, key_async,
        [](void* raw, fenc::Status st) noexcept {
            if (st.has_value()) {
                static_cast<std::atomic<int>*>(raw)->fetch_add(1, std::memory_order_release);
            }
        },
        &cb_called);
    check(h_kdf.has_value() && static_cast<bool>(*h_kdf));
    check(engine.crypto()
              .derive_key_argon2id(pw, salt, kdf, fenc::limits::MinKdfMemKiB, key_sync)
              .has_value());
    check(h_kdf->wait().has_value());
    check(h_kdf->is_ready());
    check(key_async == key_sync);

    // 2. Offload encrypt_buffer_async & decrypt_buffer_async.
    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    std::vector<std::uint8_t> plain(Chunk + 555U);
    for (std::size_t i = 0U; i < plain.size(); ++i) {
        plain[i] = static_cast<std::uint8_t>((i * 47U + 9U) & 0xFFU);
    }
    auto max_ct = fenc::Engine::max_encrypted_size(plain.size(), Chunk);
    check(max_ct.has_value());
    std::vector<std::uint8_t> ct(*max_ct);
    std::size_t ct_len = 0U;

    fenc::EncryptOptions eo{};
    eo.key_mode = fenc::KeyMode::RawKey256;
    eo.chunk_size = Chunk;
    eo.secret = key_async;

    auto h_enc = fenc::async::encrypt_buffer_async(pool, engine, eo, plain, ct, &ct_len);
    check(h_enc.has_value());
    check(h_enc->wait().has_value() && ct_len == *max_ct);

    std::vector<std::uint8_t> pt(plain.size());
    std::size_t pt_len = 0U;
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key_async;

    auto h_dec = fenc::async::decrypt_buffer_async(
        pool, engine, dopts, std::span<const std::uint8_t>{ct.data(), ct_len}, pt, &pt_len);
    check(h_dec.has_value());
    check(h_dec->wait().has_value() && pt_len == plain.size() && pt == plain);

    // 3. Dropping an unwaited AsyncHandle safely releases control block when pool drains.
    std::atomic<int> detached_done{0};
    {
        auto h_det = fenc::async::submit_async(
            pool, engine.allocator(),
            [](void* raw) noexcept -> fenc::Status {
                static_cast<std::atomic<int>*>(raw)->fetch_add(1, std::memory_order_release);
                return {};
            },
            &detached_done);
        check(h_det.has_value());
    }
    pool.shutdown();
    check(cb_called.load(std::memory_order_acquire) == 1);
    check(detached_done.load(std::memory_order_acquire) == 1);
}

void test_pool_port_with_facades(const fenc::Engine& engine) noexcept {
    fenc::async::ThreadPoolExecutor pool{};
    check(pool.start(4U).has_value());
    const fenc::ExecutorPort exec = pool.port();

#if defined(FENC_TEST_ASYNC_HAS_SEEKABLE)
    {
        constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
        std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
        check(engine.crypto().random_bytes(key).has_value());
        std::vector<std::uint8_t> plain(Chunk * 4U + 123U, 0x77U);
        auto ct_sz = fenc::seekable::SeekableContainer::encrypted_size(plain.size(), Chunk);
        check(ct_sz.has_value());
        std::vector<std::uint8_t> ct(*ct_sz);
        std::vector<std::uint8_t> pt(plain.size());

        const fenc::seekable::SeekableContainer sc{engine, exec};
        auto el = sc.encrypt_buffer(key, fenc::AeadId::XChaCha20Poly1305, Chunk, plain, ct, 0U);
        check(el.has_value() && *el == *ct_sz);
        auto dl = sc.decrypt_buffer(key, ct, pt, 0U);
        check(dl.has_value() && *dl == plain.size() && pt == plain);
    }
#endif

#if defined(FENC_TEST_ASYNC_HAS_ECC)
    {
        constexpr std::size_t K = 4U;
        constexpr std::size_t M = 2U;
        constexpr std::size_t ShardSize = 200000U;
        const fenc::ecc::ReedSolomon rs{K, M, engine.allocator(), exec};
        std::vector<std::uint8_t> shards((K + M) * ShardSize);
        for (std::size_t i = 0U; i < K * ShardSize; ++i) {
            shards[i] = static_cast<std::uint8_t>((i * 61U + 5U) & 0xFFU);
        }
        check(rs.encode(ShardSize, std::span<const std::uint8_t>{shards.data(), K * ShardSize},
                        std::span<std::uint8_t>{shards.data() + K * ShardSize, M * ShardSize})
                  .has_value());
        const auto expected = shards;
        std::array<bool, K + M> present = {false, true, false, true, true, true};
        std::fill_n(shards.begin(), ShardSize, std::uint8_t{0});
        std::fill_n(shards.begin() + static_cast<std::ptrdiff_t>(2U * ShardSize), ShardSize,
                    std::uint8_t{0});
        check(rs.reconstruct(ShardSize, shards, present).has_value());
        check(shards == expected);
    }
#endif

#if defined(FENC_TEST_ASYNC_HAS_ENVELOPE)
    {
        std::array<fenc::envelope::PublicKey, 8> pks{};
        std::array<fenc::envelope::SecretKey, 8> sks{};
        for (std::size_t i = 0U; i < pks.size(); ++i) {
            check(engine.generate_xwing_keypair(pks[i], sks[i].span()).has_value());
        }
        const std::vector<std::uint8_t> msg = {'p', 'o', 'o', 'l', '-', 'e', 'n', 'v'};
        class MemR final : public fenc::Reader {
          public:
            explicit MemR(std::span<const std::uint8_t> s) noexcept : s_(s) {}
            fenc::Result<std::size_t> read(std::span<std::uint8_t> d) noexcept override {
                const std::size_t n = std::min(d.size(), s_.size() - p_);
                std::copy_n(s_.begin() + static_cast<std::ptrdiff_t>(p_), n, d.begin());
                p_ += n;
                return n;
            }

          private:
            std::span<const std::uint8_t> s_;
            std::size_t p_ = 0U;
        };
        class MemW final : public fenc::Writer {
          public:
            std::vector<std::uint8_t> buf{};
            fenc::Status write(std::span<const std::uint8_t> s) noexcept override {
                buf.insert(buf.end(), s.begin(), s.end());
                return {};
            }
        };

        const fenc::envelope::Envelope env{engine};
        fenc::envelope::EncryptOptions eo{};
        eo.chunk_size = fenc::limits::MinChunkSize;
        eo.executor = exec;
        MemR r_in{msg};
        MemW w_env{};
        check(env.encrypt(eo, pks, r_in, w_env).has_value());

        for (std::size_t i : {std::size_t{0}, std::size_t{7}}) {
            MemR r_dec{w_env.buf};
            MemW w_dec{};
            check(env.decrypt({}, sks[i], r_dec, w_dec).has_value());
            check(w_dec.buf == msg);
        }
    }
#endif
}

} // namespace

int main() {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());
    if (!engine.has_value()) {
        return 1;
    }
    test_pool_and_nested_parallel_for();
    test_async_offload_and_callbacks(*engine);
    test_pool_port_with_facades(*engine);
    return g_failures == 0 ? 0 : 1;
}
