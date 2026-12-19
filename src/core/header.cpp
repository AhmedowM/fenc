#include <fenc/header.hpp>

#include <fenc/codec.hpp>

#include <algorithm>
#include <cstddef>

namespace fenc {

namespace {

inline constexpr std::size_t kOffMagic = 0;
inline constexpr std::size_t kOffVersion = 4;
inline constexpr std::size_t kOffPayloadMode = 5;
inline constexpr std::size_t kOffKeyMode = 6;
inline constexpr std::size_t kOffAeadId = 7;
inline constexpr std::size_t kOffCompressionId = 8;
inline constexpr std::size_t kOffSignatureId = 9;
inline constexpr std::size_t kOffFlags = 10;
inline constexpr std::size_t kOffChunkSize = 12;
inline constexpr std::size_t kOffKdfMemKiB = 16;
inline constexpr std::size_t kOffKdfIterations = 20;
inline constexpr std::size_t kOffKdfParallelism = 24;
inline constexpr std::size_t kOffSalt = 28;
inline constexpr std::size_t kOffReserved = 44;
inline constexpr std::size_t kReservedBytes = 20;

[[nodiscard]] bool all_zero(std::span<const std::uint8_t> bytes) noexcept {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0U; });
}

} // namespace

Status validate_header(const HeaderInfo& info,
                       std::span<const std::uint8_t, limits::kSaltBytes> salt) noexcept {
    if (info.version != limits::kFormatVersion) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.payload_mode != PayloadMode::RawBlob) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.aead_id != AeadId::XChaCha20Poly1305) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.compression_id != CompressionId::None) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.signature_id != SignatureId::None) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.chunk_size < limits::kMinChunkSize || info.chunk_size > limits::kMaxChunkSize) {
        return std::unexpected(Error::Format);
    }

    switch (info.key_mode) {
    case KeyMode::Password:
        if (info.kdf.mem_kib < limits::kMinKdfMemKiB || info.kdf.iterations == 0U ||
            info.kdf.parallelism == 0U) {
            return std::unexpected(Error::Format);
        }
        return {};
    case KeyMode::RawKey256:
        if (info.kdf.mem_kib != 0U || info.kdf.iterations != 0U || info.kdf.parallelism != 0U) {
            return std::unexpected(Error::Format);
        }
        if (!all_zero(salt)) {
            return std::unexpected(Error::Format);
        }
        return {};
    }
    return std::unexpected(Error::Unsupported);
}

Status encode_metadata_header(
    const HeaderInfo& info,
    std::span<const std::uint8_t, limits::kSaltBytes> salt,
    std::span<std::uint8_t, limits::kMetadataHeaderBytes> out
) noexcept {
    if (auto valid = validate_header(info, salt); !valid.has_value()) {
        return valid;
    }

    std::fill(out.begin(), out.end(), std::uint8_t{0});
    std::copy(limits::kMagic.begin(), limits::kMagic.end(), out.begin() + kOffMagic);
    out[kOffVersion] = info.version;
    out[kOffPayloadMode] = static_cast<std::uint8_t>(info.payload_mode);
    out[kOffKeyMode] = static_cast<std::uint8_t>(info.key_mode);
    out[kOffAeadId] = static_cast<std::uint8_t>(info.aead_id);
    out[kOffCompressionId] = static_cast<std::uint8_t>(info.compression_id);
    out[kOffSignatureId] = static_cast<std::uint8_t>(info.signature_id);
    codec::write_u16_le(out.subspan<kOffFlags, 2>(), 0U);
    codec::write_u32_le(out.subspan<kOffChunkSize, 4>(), info.chunk_size);
    codec::write_u32_le(out.subspan<kOffKdfMemKiB, 4>(), info.kdf.mem_kib);
    codec::write_u32_le(out.subspan<kOffKdfIterations, 4>(), info.kdf.iterations);
    codec::write_u32_le(out.subspan<kOffKdfParallelism, 4>(), info.kdf.parallelism);
    std::copy(salt.begin(), salt.end(), out.begin() + kOffSalt);
    return {};
}

Result<ParsedHeader> decode_metadata_header(
    std::span<const std::uint8_t, limits::kMetadataHeaderBytes> in
) noexcept {
    if (!std::equal(limits::kMagic.begin(), limits::kMagic.end(), in.begin() + kOffMagic)) {
        return std::unexpected(Error::Format);
    }

    const std::uint8_t version = in[kOffVersion];
    if (version != limits::kFormatVersion) {
        return std::unexpected(Error::Unsupported);
    }

    const std::uint16_t flags = codec::read_u16_le(in.subspan<kOffFlags, 2>());
    if (flags != 0U) {
        return std::unexpected(Error::Format);
    }

    if (!all_zero(in.subspan<kOffReserved, kReservedBytes>())) {
        return std::unexpected(Error::Format);
    }

    ParsedHeader parsed{};
    parsed.info.version = version;
    parsed.info.payload_mode = static_cast<PayloadMode>(in[kOffPayloadMode]);
    parsed.info.key_mode = static_cast<KeyMode>(in[kOffKeyMode]);
    parsed.info.aead_id = static_cast<AeadId>(in[kOffAeadId]);
    parsed.info.compression_id = static_cast<CompressionId>(in[kOffCompressionId]);
    parsed.info.signature_id = static_cast<SignatureId>(in[kOffSignatureId]);
    parsed.info.chunk_size = codec::read_u32_le(in.subspan<kOffChunkSize, 4>());
    parsed.info.kdf.mem_kib = codec::read_u32_le(in.subspan<kOffKdfMemKiB, 4>());
    parsed.info.kdf.iterations = codec::read_u32_le(in.subspan<kOffKdfIterations, 4>());
    parsed.info.kdf.parallelism = codec::read_u32_le(in.subspan<kOffKdfParallelism, 4>());
    std::copy_n(in.begin() + kOffSalt, limits::kSaltBytes, parsed.salt.begin());

    if (auto valid = validate_header(parsed.info, parsed.salt); !valid.has_value()) {
        return std::unexpected(valid.error());
    }
    return parsed;
}

} // namespace fenc
