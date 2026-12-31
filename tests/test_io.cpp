#include <fenc.hpp>
#include <fenc/backend.hpp>
#include <fenc/io.hpp>

#include <array>
#include <cstdint>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_io failure at line %d\n", line);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__)

void write_bytes(const std::filesystem::path& p, const std::vector<std::uint8_t>& data) {
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char*>(data.data()),
              static_cast<std::streamsize>(data.size()));
}

std::vector<std::uint8_t> read_bytes(const std::filesystem::path& p) {
    std::ifstream in(p, std::ios::binary);
    return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
}

} // namespace

int main() {
    auto crypto = fenc::Backend::get_default();
    check(crypto.has_value());
    const auto alloc = fenc::Allocator::system();

    std::error_code ec;
    const auto dir = std::filesystem::temp_directory_path(ec) / "fenc_test_io";
    std::filesystem::remove_all(dir, ec);
    std::filesystem::create_directories(dir, ec);
    check(!ec);

    const auto plain_path = dir / "plain.bin";
    const auto enc_path = dir / "plain.bin.fenc";
    const auto dec_path = dir / "restored.bin";
    const auto bad_dec_path = dir / "bad_restored.bin";

    std::vector<std::uint8_t> payload(fenc::limits::MinChunkSize + 321U);
    for (std::size_t i = 0; i < payload.size(); ++i) {
        payload[i] = static_cast<std::uint8_t>((i * 29U + 3U) & 0xFFU);
    }
    write_bytes(plain_path, payload);

    std::array<std::uint8_t, fenc::limits::KeyBytes> key{};
    check((*crypto)->random_bytes(key).has_value());

    fenc::EncryptOptions eopts{};
    eopts.key_mode = fenc::KeyMode::RawKey256;
    eopts.chunk_size = fenc::limits::MinChunkSize;
    eopts.secret = key;

    const fenc::Engine engine{**crypto, alloc};
    const fenc::io::FileEngine files{engine};

    // 1. Encrypt round-trip succeeds.
    check(files.encrypt(eopts, plain_path.string(), enc_path.string()).has_value());
    check(std::filesystem::exists(enc_path, ec));

    // 2. No-overwrite: encrypting onto an existing destination fails with Error::Exists.
    auto overwrite = files.encrypt(eopts, plain_path.string(), enc_path.string());
    check(!overwrite.has_value() && overwrite.error() == fenc::Error::Exists);

    // 3. Header-only inspection works without secret.
    auto info = fenc::io::FileEngine::inspect(enc_path.string());
    check(info.has_value());
    check(info->key_mode == fenc::KeyMode::RawKey256);
    check(info->chunk_size == fenc::limits::MinChunkSize);

    // 4. Decrypt round-trip matches byte-for-byte.
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;
    check(files.decrypt(dopts, enc_path.string(), dec_path.string()).has_value());
    check(read_bytes(dec_path) == payload);

    // 5. Wrong key leaves NO partial destination file.
    auto wrong_key = key;
    wrong_key[0] ^= 0xFFU;
    dopts.secret = wrong_key;
    auto bad = files.decrypt(dopts, enc_path.string(), bad_dec_path.string());
    check(!bad.has_value() && bad.error() == fenc::Error::Auth);
    check(!std::filesystem::exists(bad_dec_path, ec));

    // 6. Missing source file fails with Error::Io.
    auto missing = fenc::io::FileEngine::inspect((dir / "nope.fenc").string());
    check(!missing.has_value() && missing.error() == fenc::Error::Io);

    // 7. Empty (0-byte) file round-trip.
    const auto empty_plain = dir / "empty.bin";
    const auto empty_enc = dir / "empty.bin.fenc";
    const auto empty_dec = dir / "empty_restored.bin";
    write_bytes(empty_plain, {});
    eopts.secret = key;
    dopts.secret = key;
    check(files.encrypt(eopts, empty_plain.string(), empty_enc.string()).has_value());
    check(files.decrypt(dopts, empty_enc.string(), empty_dec.string()).has_value());
    check(read_bytes(empty_dec).empty());

    // 8. Multi-chunk (>2 * MinChunkSize) file round-trip.
    const auto big_plain = dir / "big.bin";
    const auto big_enc = dir / "big.bin.fenc";
    const auto big_dec = dir / "big_restored.bin";
    std::vector<std::uint8_t> big_payload(fenc::limits::MinChunkSize * 2U + 777U);
    for (std::size_t i = 0; i < big_payload.size(); ++i) {
        big_payload[i] = static_cast<std::uint8_t>((i * 131U + 17U) & 0xFFU);
    }
    write_bytes(big_plain, big_payload);
    check(files.encrypt(eopts, big_plain.string(), big_enc.string()).has_value());
    check(files.decrypt(dopts, big_enc.string(), big_dec.string()).has_value());
    check(read_bytes(big_dec) == big_payload);

    // 9. FileEngine::transform and FileEngine::with_reader atomic helpers.
    const auto xf_out = dir / "xf_copy.bin";
    const auto xf_fail = dir / "xf_fail.bin";
    auto copy_fn = [](void*, fenc::Reader& r, fenc::Writer& w) noexcept -> fenc::Status {
        std::array<std::uint8_t, 128> buf{};
        for (;;) {
            auto n = r.read(buf);
            if (!n.has_value()) {
                return std::unexpected(n.error());
            }
            if (*n == 0U) {
                break;
            }
            if (auto st = w.write({buf.data(), *n}); !st.has_value()) {
                return st;
            }
        }
        return {};
    };
    check(files.transform(plain_path.string(), xf_out.string(), copy_fn, nullptr).has_value());
    check(read_bytes(xf_out) == payload);

    // Failed transform must abort temp file and leave no destination file.
    auto fail_fn = [](void*, fenc::Reader&, fenc::Writer& w) noexcept -> fenc::Status {
        const std::uint8_t b = 0x42U;
        (void)w.write({&b, 1U});
        return std::unexpected(fenc::Error::Auth);
    };
    auto xferr = files.transform(plain_path.string(), xf_fail.string(), fail_fn, nullptr);
    check(!xferr.has_value() && xferr.error() == fenc::Error::Auth);
    check(!std::filesystem::exists(xf_fail, ec));

    // with_reader counts total bytes.
    std::size_t counted = 0U;
    auto count_fn = [](void* ctx, fenc::Reader& r) noexcept -> fenc::Status {
        auto* total = static_cast<std::size_t*>(ctx);
        std::array<std::uint8_t, 128> buf{};
        for (;;) {
            auto n = r.read(buf);
            if (!n.has_value()) {
                return std::unexpected(n.error());
            }
            if (*n == 0U) {
                break;
            }
            *total += *n;
        }
        return {};
    };
    check(fenc::io::FileEngine::with_reader(plain_path.string(), count_fn, &counted).has_value());
    check(counted == payload.size());

    // 10. Pipelined double-buffered FileEngine encrypt_pipelined / decrypt_pipelined.
    const auto pipe_enc = dir / "big.pipe.fenc";
    const auto pipe_dec = dir / "big.pipe.dec";
    const auto pipe_cross = dir / "big.pipe.cross.dec";
    check(files.encrypt_pipelined(eopts, big_plain.string(), pipe_enc.string()).has_value());
    check(files.decrypt_pipelined(dopts, pipe_enc.string(), pipe_dec.string()).has_value());
    check(read_bytes(pipe_dec) == big_payload);
    // Cross-interop: standard FileEngine::decrypt must accept encrypt_pipelined output.
    check(files.decrypt(dopts, pipe_enc.string(), pipe_cross.string()).has_value());
    check(read_bytes(pipe_cross) == big_payload);
    // No-replace guarantee preserved on pipelined methods.
    auto pipe_exists = files.encrypt_pipelined(eopts, big_plain.string(), pipe_enc.string());
    check(!pipe_exists.has_value() && pipe_exists.error() == fenc::Error::Exists);
    // Tampered pipelined decrypt rejects Auth and leaves no destination file.
    const auto pipe_bad = dir / "big.pipe.bad.fenc";
    const auto pipe_bad_dec = dir / "big.pipe.bad.dec";
    auto bad_bytes = read_bytes(pipe_enc);
    bad_bytes.back() ^= 0xFFU;
    write_bytes(pipe_bad, bad_bytes);
    auto pipe_auth = files.decrypt_pipelined(dopts, pipe_bad.string(), pipe_bad_dec.string());
    check(!pipe_auth.has_value() && pipe_auth.error() == fenc::Error::Auth);
    check(!std::filesystem::exists(pipe_bad_dec, ec));

    std::filesystem::remove_all(dir, ec);
    return g_failures == 0 ? 0 : 1;
}
