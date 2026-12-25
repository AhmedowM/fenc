#include <fenc/backend.hpp>
#include <fenc/fenc.hpp>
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
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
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

    // 1. Encrypt round-trip succeeds.
    check(fenc::io::encrypt_file(**crypto, alloc, eopts, plain_path.string(), enc_path.string()).has_value());
    check(std::filesystem::exists(enc_path, ec));

    // 2. No-overwrite: encrypting onto an existing destination fails with Error::Exists.
    auto overwrite = fenc::io::encrypt_file(**crypto, alloc, eopts, plain_path.string(), enc_path.string());
    check(!overwrite.has_value() && overwrite.error() == fenc::Error::Exists);

    // 3. Header-only inspection works without secret.
    auto info = fenc::io::inspect_file(enc_path.string());
    check(info.has_value());
    check(info->key_mode == fenc::KeyMode::RawKey256);
    check(info->chunk_size == fenc::limits::MinChunkSize);

    // 4. Decrypt round-trip matches byte-for-byte.
    fenc::DecryptOptions dopts{};
    dopts.key_mode = fenc::KeyMode::RawKey256;
    dopts.secret = key;
    check(fenc::io::decrypt_file(**crypto, alloc, dopts, enc_path.string(), dec_path.string()).has_value());
    check(read_bytes(dec_path) == payload);

    // 5. Wrong key leaves NO partial destination file.
    auto wrong_key = key;
    wrong_key[0] ^= 0xFFU;
    dopts.secret = wrong_key;
    auto bad = fenc::io::decrypt_file(**crypto, alloc, dopts, enc_path.string(), bad_dec_path.string());
    check(!bad.has_value() && bad.error() == fenc::Error::Auth);
    check(!std::filesystem::exists(bad_dec_path, ec));

    // 6. Missing source file fails with Error::Io.
    auto missing = fenc::io::inspect_file((dir / "nope.fenc").string());
    check(!missing.has_value() && missing.error() == fenc::Error::Io);

    // 7. Empty (0-byte) file round-trip.
    const auto empty_plain = dir / "empty.bin";
    const auto empty_enc = dir / "empty.bin.fenc";
    const auto empty_dec = dir / "empty_restored.bin";
    write_bytes(empty_plain, {});
    eopts.secret = key;
    dopts.secret = key;
    check(fenc::io::encrypt_file(**crypto, alloc, eopts, empty_plain.string(), empty_enc.string())
              .has_value());
    check(fenc::io::decrypt_file(**crypto, alloc, dopts, empty_enc.string(), empty_dec.string())
              .has_value());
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
    check(fenc::io::encrypt_file(**crypto, alloc, eopts, big_plain.string(), big_enc.string())
              .has_value());
    check(fenc::io::decrypt_file(**crypto, alloc, dopts, big_enc.string(), big_dec.string())
              .has_value());
    check(read_bytes(big_dec) == big_payload);

    std::filesystem::remove_all(dir, ec);
    return g_failures == 0 ? 0 : 1;
}
