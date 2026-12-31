#include "header.hpp"

#include "codec.hpp"

#include <algorithm>
#include <cstddef>

namespace fenc {

namespace {

inline constexpr std::size_t OffMagic = 0;
inline constexpr std::size_t OffVersion = 4;
inline constexpr std::size_t OffPayloadMode = 5;
inline constexpr std::size_t OffKeyMode = 6;
inline constexpr std::size_t OffAeadId = 7;
inline constexpr std::size_t OffCompressionId = 8;
inline constexpr std::size_t OffSignatureId = 9;
inline constexpr std::size_t OffFlags = 10;
inline constexpr std::size_t OffChunkSize = 12;
inline constexpr std::size_t OffKdfMemKiB = 16;
inline constexpr std::size_t OffKdfIterations = 20;
inline constexpr std::size_t OffKdfParallelism = 24;
inline constexpr std::size_t OffSalt = 28;
inline constexpr std::size_t OffReserved = 44;
inline constexpr std::size_t ReservedBytes = 20;

[[nodiscard]] bool all_zero(std::span<const std::uint8_t> bytes) noexcept {
    return std::all_of(bytes.begin(), bytes.end(), [](std::uint8_t b) { return b == 0U; });
}

} // namespace

Status validate_header(const HeaderInfo& info,
                       std::span<const std::uint8_t, limits::SaltBytes> salt) noexcept {
    if (info.version != limits::FormatVersion) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.payload_mode != PayloadMode::RawBlob) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.aead_id != AeadId::XChaCha20Poly1305 && info.aead_id != AeadId::Aes256Gcm) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.compression_id != CompressionId::None && info.compression_id != CompressionId::Zstd) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.signature_id != SignatureId::None) {
        return std::unexpected(Error::Unsupported);
    }
    if (info.chunk_size < limits::MinChunkSize || info.chunk_size > limits::MaxChunkSize) {
        return std::unexpected(Error::Format);
    }

    switch (info.key_mode) {
    case KeyMode::Password: {
        // Reject absurdly large headers early (prevents pre-auth memory/CPU DoS).
        if (info.kdf.mem_kib < limits::MinKdfMemKiB || info.kdf.mem_kib > limits::MaxKdfMemKiB ||
            info.kdf.iterations == 0U || info.kdf.iterations > limits::MaxKdfIterations ||
            info.kdf.parallelism == 0U || info.kdf.parallelism > limits::MaxKdfParallelism) {
            return std::unexpected(Error::Format);
        }
        return {};
    }
    case KeyMode::RawKey256:
    case KeyMode::HybridXWing:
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

Status encode_metadata_header(const HeaderInfo& info,
                              std::span<const std::uint8_t, limits::SaltBytes> salt,
                              std::span<std::uint8_t, limits::MetadataHeaderBytes> out) noexcept {
    if (auto valid = validate_header(info, salt); !valid.has_value()) {
        return valid;
    }

    std::fill(out.begin(), out.end(), std::uint8_t{0});
    std::copy(limits::Magic.begin(), limits::Magic.end(), out.begin() + OffMagic);
    out[OffVersion] = info.version;
    out[OffPayloadMode] = static_cast<std::uint8_t>(info.payload_mode);
    out[OffKeyMode] = static_cast<std::uint8_t>(info.key_mode);
    out[OffAeadId] = static_cast<std::uint8_t>(info.aead_id);
    out[OffCompressionId] = static_cast<std::uint8_t>(info.compression_id);
    out[OffSignatureId] = static_cast<std::uint8_t>(info.signature_id);
    codec::write_u16_le(out.subspan<OffFlags, 2>(), 0U);
    codec::write_u32_le(out.subspan<OffChunkSize, 4>(), info.chunk_size);
    codec::write_u32_le(out.subspan<OffKdfMemKiB, 4>(), info.kdf.mem_kib);
    codec::write_u32_le(out.subspan<OffKdfIterations, 4>(), info.kdf.iterations);
    codec::write_u32_le(out.subspan<OffKdfParallelism, 4>(), info.kdf.parallelism);
    std::copy(salt.begin(), salt.end(), out.begin() + OffSalt);
    return {};
}

Result<ParsedHeader>
decode_metadata_header(std::span<const std::uint8_t, limits::MetadataHeaderBytes> in) noexcept {
    if (!std::equal(limits::Magic.begin(), limits::Magic.end(), in.begin() + OffMagic)) {
        return std::unexpected(Error::Format);
    }

    const std::uint8_t version = in[OffVersion];
    if (version != limits::FormatVersion) {
        return std::unexpected(Error::Unsupported);
    }

    const std::uint16_t flags = codec::read_u16_le(in.subspan<OffFlags, 2>());
    if (flags != 0U) {
        return std::unexpected(Error::Format);
    }

    if (!all_zero(in.subspan<OffReserved, ReservedBytes>())) {
        return std::unexpected(Error::Format);
    }

    ParsedHeader parsed{};
    parsed.info.version = version;
    parsed.info.payload_mode = static_cast<PayloadMode>(in[OffPayloadMode]);
    parsed.info.key_mode = static_cast<KeyMode>(in[OffKeyMode]);
    parsed.info.aead_id = static_cast<AeadId>(in[OffAeadId]);
    parsed.info.compression_id = static_cast<CompressionId>(in[OffCompressionId]);
    parsed.info.signature_id = static_cast<SignatureId>(in[OffSignatureId]);
    parsed.info.chunk_size = codec::read_u32_le(in.subspan<OffChunkSize, 4>());
    parsed.info.kdf.mem_kib = codec::read_u32_le(in.subspan<OffKdfMemKiB, 4>());
    parsed.info.kdf.iterations = codec::read_u32_le(in.subspan<OffKdfIterations, 4>());
    parsed.info.kdf.parallelism = codec::read_u32_le(in.subspan<OffKdfParallelism, 4>());
    std::copy_n(in.begin() + OffSalt, limits::SaltBytes, parsed.salt.begin());

    if (auto valid = validate_header(parsed.info, parsed.salt); !valid.has_value()) {
        return std::unexpected(valid.error());
    }
    return parsed;
}

} // namespace fenc
