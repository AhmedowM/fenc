#include <fenc/fenc.hpp>

#include "codec.hpp"
#include "framing.hpp"
#include "header.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <vector>

#include <cstdio>

namespace {

int g_failures = 0;

void check_impl(bool cond, int line) noexcept {
    if (!cond) {
        std::fprintf(stderr, "test_codec failure at line %d\n", line);
        ++g_failures;
    }
}

#define check(cond) check_impl((cond), __LINE__)

class VecWriter final : public fenc::Writer {
public:
    std::vector<std::uint8_t> data;

    fenc::Status write(std::span<const std::uint8_t> src) noexcept override {
        data.insert(data.end(), src.begin(), src.end());
        return {};
    }
};

class VecReader final : public fenc::Reader {
public:
    std::vector<std::uint8_t> data;
    std::size_t pos = 0;
    std::size_t max_step = 0; // 0 => unlimited

    fenc::Result<std::size_t> read(std::span<std::uint8_t> dst) noexcept override {
        const std::size_t remaining = data.size() - pos;
        if (remaining == 0U) {
            return std::size_t{0};
        }
        std::size_t n = std::min(remaining, dst.size());
        if (max_step > 0U) {
            n = std::min(n, max_step);
        }
        std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(pos), n, dst.begin());
        pos += n;
        return n;
    }
};

void test_endian_codecs() noexcept {
    std::array<std::uint8_t, 2> b16{};
    fenc::codec::write_u16_le(b16, 0xBEEFU);
    check(b16[0] == 0xEFU && b16[1] == 0xBEU);
    check(fenc::codec::read_u16_le(b16) == 0xBEEFU);

    std::array<std::uint8_t, 4> b32{};
    fenc::codec::write_u32_le(b32, 0x12345678U);
    check(b32[0] == 0x78U && b32[1] == 0x56U && b32[2] == 0x34U && b32[3] == 0x12U);
    check(fenc::codec::read_u32_le(b32) == 0x12345678U);

    std::array<std::uint8_t, 8> b64{};
    fenc::codec::write_u64_le(b64, 0x0123456789ABCDEFULL);
    check(b64[0] == 0xEFU && b64[7] == 0x01U);
    check(fenc::codec::read_u64_le(b64) == 0x0123456789ABCDEFULL);

    std::size_t out = 0;
    check(fenc::codec::checked_add(10U, 20U, out) && out == 30U);
    check(!fenc::codec::checked_add(std::numeric_limits<std::size_t>::max(), 1U, out));
}

void test_header_round_trip() noexcept {
    // Password mode
    fenc::HeaderInfo info{};
    std::array<std::uint8_t, fenc::limits::SaltBytes> salt{};
    for (std::size_t i = 0; i < salt.size(); ++i) {
        salt[i] = static_cast<std::uint8_t>(0xA0U + i);
    }

    std::array<std::uint8_t, fenc::limits::MetadataHeaderBytes> raw{};
    check(fenc::encode_metadata_header(info, salt, raw).has_value());

    auto decoded = fenc::decode_metadata_header(raw);
    check(decoded.has_value());
    check(decoded->info == info);
    check(decoded->salt == salt);

    // Raw key mode
    fenc::HeaderInfo raw_info{};
    raw_info.key_mode = fenc::KeyMode::RawKey256;
    raw_info.kdf = fenc::KdfParams::none();
    const std::array<std::uint8_t, fenc::limits::SaltBytes> zero_salt{};
    check(fenc::encode_metadata_header(raw_info, zero_salt, raw).has_value());

    auto raw_decoded = fenc::decode_metadata_header(raw);
    check(raw_decoded.has_value());
    check(raw_decoded->info == raw_info);
    check(raw_decoded->salt == zero_salt);
}

void test_header_rejections_and_bit_flips() noexcept {
    fenc::HeaderInfo info{};
    std::array<std::uint8_t, fenc::limits::SaltBytes> salt{};
    salt.fill(0x55U);

    std::array<std::uint8_t, fenc::limits::MetadataHeaderBytes> raw{};
    check(fenc::encode_metadata_header(info, salt, raw).has_value());

    // Flip every single one of the 512 bits in the 64-byte header and verify no UB / crash
    // and strict rejection of structural fields (magic, version, modes, flags, reserved).
    for (std::size_t byte_idx = 0; byte_idx < raw.size(); ++byte_idx) {
        for (std::size_t bit = 0; bit < 8U; ++bit) {
            auto flipped = raw;
            flipped[byte_idx] ^= static_cast<std::uint8_t>(1U << bit);
            auto res = fenc::decode_metadata_header(flipped);

            const bool allowed_compression_flip = (byte_idx == 8U && bit == 0U);
            const bool structural_field =
                ((byte_idx < 12U) || (byte_idx >= 44U)) && !allowed_compression_flip;
            if (structural_field) {
                check(!res.has_value());
            } else if (allowed_compression_flip) {
                check(res.has_value() && res->info.compression_id == fenc::CompressionId::Zstd);
            } else if (byte_idx >= 28U && byte_idx < 44U) {
                // Salt bytes are arbitrary in Password mode (authenticated as AAD).
                check(res.has_value());
            }
        }
    }

    // RawKey256 rejects non-zero salt and non-zero KDF params.
    fenc::HeaderInfo bad_raw{};
    bad_raw.key_mode = fenc::KeyMode::RawKey256;
    bad_raw.kdf = fenc::KdfParams::none();
    check(!fenc::encode_metadata_header(bad_raw, salt, raw).has_value());

    bad_raw.kdf.mem_kib = fenc::limits::MinKdfMemKiB;
    const std::array<std::uint8_t, fenc::limits::SaltBytes> zero_salt{};
    check(!fenc::encode_metadata_header(bad_raw, zero_salt, raw).has_value());

    // Chunk size out of bounds rejected.
    fenc::HeaderInfo bad_chunk{};
    bad_chunk.chunk_size = fenc::limits::MinChunkSize - 1U;
    check(!fenc::encode_metadata_header(bad_chunk, salt, raw).has_value());
    bad_chunk.chunk_size = fenc::limits::MaxChunkSize + 1U;
    check(!fenc::encode_metadata_header(bad_chunk, salt, raw).has_value());

    // Excessive KDF iterations / parallelism rejected before KDF execution.
    fenc::HeaderInfo bad_kdf{};
    bad_kdf.kdf.iterations = fenc::limits::MaxKdfIterations + 1U;
    check(!fenc::encode_metadata_header(bad_kdf, salt, raw).has_value());
    bad_kdf.kdf.iterations = fenc::limits::DefaultKdfIterations;
    bad_kdf.kdf.parallelism = fenc::limits::MaxKdfParallelism + 1U;
    check(!fenc::encode_metadata_header(bad_kdf, salt, raw).has_value());
}

void test_framing_and_trailer() noexcept {
    constexpr std::uint32_t Chunk = fenc::limits::MinChunkSize;
    std::vector<std::uint8_t> payload(64U, 0x7EU);

    VecWriter writer;
    check(fenc::write_record(writer, payload, Chunk).has_value());
    check(writer.data.size() == 4U + payload.size());

    // Read back with fragmented 1-byte reads to exercise partial read loop.
    VecReader reader;
    reader.data = writer.data;
    reader.max_step = 1U;
    std::vector<std::uint8_t> out(Chunk + fenc::limits::AeadTagBytes);
    auto got = fenc::read_record(reader, out, Chunk);
    check(got.has_value());
    check(*got == payload.size());
    check(std::equal(payload.begin(), payload.end(), out.begin()));

    // Truncated record rejected.
    VecReader truncated;
    truncated.data.assign(writer.data.begin(), writer.data.end() - 1);
    check(!fenc::read_record(truncated, out, Chunk).has_value());

    // Oversized length rejected before reading payload.
    VecReader oversized;
    oversized.data.resize(4U);
    fenc::codec::write_u32_le(std::span<std::uint8_t, 4>{oversized.data.data(), 4},
                              Chunk + fenc::limits::AeadTagBytes + 1U);
    auto ov = fenc::read_record(oversized, out, Chunk);
    check(!ov.has_value() && ov.error() == fenc::Error::Format);

    // Trailer round-trip.
    fenc::StreamTrailer tr{};
    tr.digest.fill(0x3CU);
    tr.total_plaintext_bytes = 0x0102030405060708ULL;
    std::array<std::uint8_t, fenc::limits::TrailerBytes> tr_buf{};
    fenc::encode_trailer(tr, tr_buf);
    const auto tr_out = fenc::decode_trailer(tr_buf);
    check(tr_out.digest == tr.digest);
    check(tr_out.total_plaintext_bytes == tr.total_plaintext_bytes);
}

} // namespace

int main() {
    test_endian_codecs();
    test_header_round_trip();
    test_header_rejections_and_bit_flips();
    test_framing_and_trailer();
    return g_failures == 0 ? 0 : 1;
}
