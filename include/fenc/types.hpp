#ifndef FENC_TYPES_HPP
#define FENC_TYPES_HPP

#include <fenc/limits.hpp>

#include <cstdint>

namespace fenc {

enum class PayloadMode : std::uint8_t {
    RawBlob = 1,
    // EntryStream = 2, // Reserved for v2 directory archiving layer
};

enum class KeyMode : std::uint8_t {
    Password = 1,
    RawKey256 = 2,
    // HybridXWing = 3, // Reserved for v2 X25519 + ML-KEM-768
};

enum class AeadId : std::uint8_t {
    XChaCha20Poly1305 = 1,
    // Aes256Gcm = 2, // Reserved for optional hardware-accel backend
};

enum class CompressionId : std::uint8_t {
    None = 0,
    // Zstd = 1, // Reserved for optional external compression layer
};

enum class SignatureId : std::uint8_t {
    None = 0,
    // MlDsa65 = 1, // Reserved for v2 FIPS 204 signatures
};

struct KdfParams {
    std::uint32_t mem_kib = limits::kDefaultKdfMemKiB;
    std::uint32_t iterations = limits::kDefaultKdfIterations;
    std::uint32_t parallelism = limits::kDefaultKdfParallelism;

    [[nodiscard]] static constexpr KdfParams defaults() noexcept { return {}; }
    [[nodiscard]] static constexpr KdfParams none() noexcept {
        return {.mem_kib = 0U, .iterations = 0U, .parallelism = 0U};
    }

    [[nodiscard]] constexpr bool is_zero() const noexcept {
        return mem_kib == 0U && iterations == 0U && parallelism == 0U;
    }

    constexpr bool operator==(const KdfParams&) const noexcept = default;
};

struct HeaderInfo {
    std::uint8_t version = limits::kFormatVersion;
    PayloadMode payload_mode = PayloadMode::RawBlob;
    KeyMode key_mode = KeyMode::Password;
    AeadId aead_id = AeadId::XChaCha20Poly1305;
    CompressionId compression_id = CompressionId::None;
    SignatureId signature_id = SignatureId::None;
    std::uint32_t chunk_size = limits::kDefaultChunkSize;
    KdfParams kdf{};

    constexpr bool operator==(const HeaderInfo&) const noexcept = default;
};

} // namespace fenc

#endif // FENC_TYPES_HPP
