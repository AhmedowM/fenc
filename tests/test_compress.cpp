#include <fenc.hpp>
#include <fenc/backend.hpp>
#include <fenc/compress.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line, const char* expr) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_compress failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__, #cond)

class VecWriter final : public fenc::Writer {
  public:
    std::vector<std::uint8_t> data{};
    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        data.insert(data.end(), src.begin(), src.end());
        return {};
    }
};

class VecReader final : public fenc::Reader {
  public:
    explicit VecReader(std::span<const std::uint8_t> src) noexcept : data_(src) {}
    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        const std::size_t rem = data_.size() - pos_;
        const std::size_t n = rem < dst.size() ? rem : dst.size();
        for (std::size_t i = 0; i < n; ++i) {
            dst[i] = data_[pos_ + i];
        }
        pos_ += n;
        return n;
    }

  private:
    std::span<const std::uint8_t> data_;
    std::size_t pos_ = 0U;
};

void test_compress_round_trip_and_caps() noexcept {
    // Highly compressible 100 KiB payload.
    std::vector<std::uint8_t> plain(100000U, static_cast<std::uint8_t>('A'));
    VecReader r_in{plain};
    VecWriter compressed{};
    check(fenc::compress::compress_stream(r_in, compressed).has_value());
    check(compressed.data.size() < plain.size() / 10U);

    // Valid decompress.
    VecReader r_c{compressed.data};
    VecWriter out{};
    check(fenc::compress::decompress_stream(r_c, out).has_value());
    check(out.data == plain);

    // Decompression bomb cap rejects with Error::NoMem.
    VecReader r_bomb{compressed.data};
    VecWriter bomb_out{};
    auto bomb_st = fenc::compress::decompress_stream(r_bomb, bomb_out, 1024U);
    check(!bomb_st.has_value() && bomb_st.error() == fenc::Error::NoMem);

    // Empty input round-trip.
    VecReader r_empty{std::span<const std::uint8_t>{}};
    VecWriter c_empty{};
    check(fenc::compress::compress_stream(r_empty, c_empty).has_value());
    VecReader r_ce{c_empty.data};
    VecWriter out_empty{};
    check(fenc::compress::decompress_stream(r_ce, out_empty).has_value());
    check(out_empty.data.empty());

    // Corrupted frame fails Format.
    std::vector<std::uint8_t> garbage = {0xDE, 0xAD, 0xBE, 0xEF, 0x01};
    VecReader r_bad{garbage};
    VecWriter out_bad{};
    auto bad_st = fenc::compress::decompress_stream(r_bad, out_bad);
    check(!bad_st.has_value() && bad_st.error() == fenc::Error::Format);

    // Exact max_decompressed_bytes boundary succeeds; cap - 1 rejects with Error::NoMem.
    {
        VecReader r_eq{compressed.data};
        VecWriter eq_out{};
        check(fenc::compress::decompress_stream(r_eq, eq_out, plain.size()).has_value());
        check(eq_out.data == plain);

        VecReader r_m1{compressed.data};
        VecWriter m1_out{};
        auto m1_st = fenc::compress::decompress_stream(r_m1, m1_out, plain.size() - 1U);
        check(!m1_st.has_value() && m1_st.error() == fenc::Error::NoMem);
    }

    // Incompressible pseudo-random payload round-trip.
    {
        std::vector<std::uint8_t> rand_data(50000U);
        std::uint32_t state = 0x12345678U;
        for (auto& b : rand_data) {
            state ^= state << 13U;
            state ^= state >> 17U;
            state ^= state << 5U;
            b = static_cast<std::uint8_t>(state & 0xFFU);
        }
        VecReader r_rand{rand_data};
        VecWriter c_rand{};
        check(fenc::compress::compress_stream(r_rand, c_rand).has_value());
        VecReader r_crand{c_rand.data};
        VecWriter out_rand{};
        check(fenc::compress::decompress_stream(r_crand, out_rand, rand_data.size()).has_value());
        check(out_rand.data == rand_data);
    }

    // Multi-worker zstd compression (graceful fallback if single-threaded libzstd).
    {
        VecReader r_mt{plain};
        VecWriter c_mt{};
        check(fenc::compress::compress_stream(r_mt, c_mt, fenc::compress::DefaultLevel, 2)
                  .has_value());
        VecReader r_cmt{c_mt.data};
        VecWriter out_mt{};
        check(fenc::compress::decompress_stream(r_cmt, out_mt).has_value());
        check(out_mt.data == plain);

        // Negative worker count rejected with Error::Usage.
        VecReader r_neg{plain};
        VecWriter c_neg{};
        auto neg_st =
            fenc::compress::compress_stream(r_neg, c_neg, fenc::compress::DefaultLevel, -1);
        check(!neg_st.has_value() && neg_st.error() == fenc::Error::Usage);
    }

    // Truncated zstd frame fails Format.
    {
        auto trunc = compressed.data;
        if (trunc.size() > 2U) {
            trunc.resize(trunc.size() / 2U);
        }
        VecReader r_tr{trunc};
        VecWriter out_tr{};
        auto tr_st = fenc::compress::decompress_stream(r_tr, out_tr);
        check(!tr_st.has_value() && tr_st.error() == fenc::Error::Format);
    }
}

void test_compress_then_encrypt_pipeline() noexcept {
    auto engine = fenc::Engine::make_default();
    check(engine.has_value());

    std::vector<std::uint8_t> plain(40000U, static_cast<std::uint8_t>('Z'));
    VecReader r_in{plain};
    VecWriter compressed{};
    check(fenc::compress::compress_stream(r_in, compressed).has_value());

    const std::array<std::uint8_t, fenc::limits::KeyBytes> key = {9, 8, 7, 6};
    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = fenc::limits::MinChunkSize;
    eopts.secret = key;

    auto max_ct = fenc::Engine::max_encrypted_size(compressed.data.size(), eopts.chunk_size);
    check(max_ct.has_value());
    std::vector<std::uint8_t> ct(*max_ct);
    auto ct_len = engine->encrypt_buffer(eopts, compressed.data, ct);
    check(ct_len.has_value());

    std::vector<std::uint8_t> pt(compressed.data.size());
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;
    auto pt_len =
        engine->decrypt_buffer(dopts, std::span<const std::uint8_t>{ct.data(), *ct_len}, pt);
    check(pt_len.has_value());

    VecReader r_dec{std::span<const std::uint8_t>{pt.data(), *pt_len}};
    VecWriter restored{};
    check(fenc::compress::decompress_stream(r_dec, restored).has_value());
    check(restored.data == plain);
}

} // namespace

int main() {
    test_compress_round_trip_and_caps();
    test_compress_then_encrypt_pipeline();
    return g_failures == 0 ? 0 : 1;
}
