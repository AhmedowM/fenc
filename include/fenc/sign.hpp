/**
 * @file sign.hpp
 * @brief Optional post-quantum signature facade (`fenc::sign`).
 *
 * Supports FIPS 204 `ML-DSA-{44,65,87}` and FIPS 205 `SLH-DSA-SHA2-{128f,128s}` behind
 * @ref fenc::sign::Signer, pinning @ref fenc::SignatureId once at construction.
 * Strictly outside `fenc_core`.
 */
#ifndef FENC_SIGN_HPP
#define FENC_SIGN_HPP

#include <fenc/engine.hpp>
#include <fenc/error.hpp>
#include <fenc/ports.hpp>
#include <fenc/secret.hpp>
#include <fenc/types.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::sign {

/** @brief Fixed magic bytes identifying a detached `ML-DSA-65` signature file (`"FSIG"`). */
inline constexpr std::array<std::uint8_t, 4> Magic = {0x46, 0x53, 0x49, 0x47};

/** @brief Fixed magic bytes identifying a detached `SLH-DSA-SHA2-128f` signature file (`"FSLH"`). */
inline constexpr std::array<std::uint8_t, 4> SlhDsaMagic = {0x46, 0x53, 0x4C, 0x48};

/** @brief Fixed magic bytes identifying a detached `SLH-DSA-SHA2-128s` signature file (`"FSLS"`). */
inline constexpr std::array<std::uint8_t, 4> SlhDsa128sMagic = {0x46, 0x53, 0x4C, 0x53};

/** @brief Fixed magic bytes identifying a detached `ML-DSA-44` signature file (`"FM44"`). */
inline constexpr std::array<std::uint8_t, 4> MlDsa44Magic = {0x46, 0x4D, 0x34, 0x34};

/** @brief Fixed magic bytes identifying a detached `ML-DSA-87` signature file (`"FM87"`). */
inline constexpr std::array<std::uint8_t, 4> MlDsa87Magic = {0x46, 0x4D, 0x38, 0x37};

/** @brief Fixed magic bytes identifying a single-file signed container (`"FSGE"`). */
inline constexpr std::array<std::uint8_t, 4> EmbeddedMagic = {0x46, 0x53, 0x47, 0x45};

/** @brief Signature wire-format version. */
inline constexpr std::uint8_t FormatVersion = 1U;

/** @brief Single-file signed container header length (`Magic(4)+Ver(1)+SigId(1)+Len(8)`). */
inline constexpr std::size_t EmbeddedHeaderBytes = 14U;

/** @brief FIPS 204 `ML-DSA-65` byte lengths. */
inline constexpr std::size_t MlDsa65PublicKeyBytes = 1952U;
inline constexpr std::size_t MlDsa65SecretKeyBytes = 4032U;
inline constexpr std::size_t MlDsa65SignatureBytes = 3309U;
inline constexpr std::size_t MlDsa65DetachedSigBytes = 5U + MlDsa65SignatureBytes;

/** @brief FIPS 205 `SLH-DSA-SHA2-128f` byte lengths. */
inline constexpr std::size_t SlhDsa128fPublicKeyBytes = 32U;
inline constexpr std::size_t SlhDsa128fSecretKeyBytes = 64U;
inline constexpr std::size_t SlhDsa128fSignatureBytes = 17088U;
inline constexpr std::size_t SlhDsa128fDetachedSigBytes = 5U + SlhDsa128fSignatureBytes;

/** @brief FIPS 204 `ML-DSA-44` byte lengths. */
inline constexpr std::size_t MlDsa44PublicKeyBytes = 1312U;
inline constexpr std::size_t MlDsa44SecretKeyBytes = 2560U;
inline constexpr std::size_t MlDsa44SignatureBytes = 2420U;
inline constexpr std::size_t MlDsa44DetachedSigBytes = 5U + MlDsa44SignatureBytes;

/** @brief FIPS 204 `ML-DSA-87` byte lengths. */
inline constexpr std::size_t MlDsa87PublicKeyBytes = 2592U;
inline constexpr std::size_t MlDsa87SecretKeyBytes = 4896U;
inline constexpr std::size_t MlDsa87SignatureBytes = 4627U;
inline constexpr std::size_t MlDsa87DetachedSigBytes = 5U + MlDsa87SignatureBytes;

/** @brief FIPS 205 `SLH-DSA-SHA2-128s` byte lengths. */
inline constexpr std::size_t SlhDsa128sPublicKeyBytes = 32U;
inline constexpr std::size_t SlhDsa128sSecretKeyBytes = 64U;
inline constexpr std::size_t SlhDsa128sSignatureBytes = 7856U;
inline constexpr std::size_t SlhDsa128sDetachedSigBytes = 5U + SlhDsa128sSignatureBytes;

/** @brief `ML-DSA-65` public key and RAII auto-wiping secret key. */
using MlDsa65PublicKey = std::array<std::uint8_t, MlDsa65PublicKeyBytes>;
using MlDsa65SecretKey = SecretArray<MlDsa65SecretKeyBytes>;

/** @brief `SLH-DSA-SHA2-128f` public key and RAII auto-wiping secret key. */
using SlhDsa128fPublicKey = std::array<std::uint8_t, SlhDsa128fPublicKeyBytes>;
using SlhDsa128fSecretKey = SecretArray<SlhDsa128fSecretKeyBytes>;

/** @brief Returns the public key byte length for @p alg, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t public_key_bytes(SignatureId alg) noexcept {
    switch (alg) {
    case SignatureId::MlDsa44:
        return MlDsa44PublicKeyBytes;
    case SignatureId::MlDsa65:
        return MlDsa65PublicKeyBytes;
    case SignatureId::MlDsa87:
        return MlDsa87PublicKeyBytes;
    case SignatureId::SlhDsaSha2_128f:
        return SlhDsa128fPublicKeyBytes;
    case SignatureId::SlhDsaSha2_128s:
        return SlhDsa128sPublicKeyBytes;
    default:
        return 0U;
    }
}

/** @brief Returns the secret key byte length for @p alg, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t secret_key_bytes(SignatureId alg) noexcept {
    switch (alg) {
    case SignatureId::MlDsa44:
        return MlDsa44SecretKeyBytes;
    case SignatureId::MlDsa65:
        return MlDsa65SecretKeyBytes;
    case SignatureId::MlDsa87:
        return MlDsa87SecretKeyBytes;
    case SignatureId::SlhDsaSha2_128f:
        return SlhDsa128fSecretKeyBytes;
    case SignatureId::SlhDsaSha2_128s:
        return SlhDsa128sSecretKeyBytes;
    default:
        return 0U;
    }
}

/** @brief Returns the raw signature byte length for @p alg, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t signature_bytes(SignatureId alg) noexcept {
    switch (alg) {
    case SignatureId::MlDsa44:
        return MlDsa44SignatureBytes;
    case SignatureId::MlDsa65:
        return MlDsa65SignatureBytes;
    case SignatureId::MlDsa87:
        return MlDsa87SignatureBytes;
    case SignatureId::SlhDsaSha2_128f:
        return SlhDsa128fSignatureBytes;
    case SignatureId::SlhDsaSha2_128s:
        return SlhDsa128sSignatureBytes;
    default:
        return 0U;
    }
}

/** @brief Returns the detached signature file length for @p alg, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t detached_sig_bytes(SignatureId alg) noexcept {
    const std::size_t s = signature_bytes(alg);
    return s == 0U ? 0U : 5U + s;
}

/**
 * @brief Post-quantum signing/verification facade pinning @ref SignatureId and @ref Engine.
 */
class Signer {
  public:
    /** @brief Constructs a signer pinned to @p alg and referencing @p engine. */
    Signer(SignatureId alg, const Engine& engine) noexcept : alg_(alg), engine_(engine) {}

    /** @brief Generates a fresh post-quantum signing keypair for the pinned algorithm. */
    [[nodiscard]] Status generate_keypair(std::span<std::uint8_t> out_pk,
                                          std::span<std::uint8_t> out_sk) const noexcept;

    /** @brief Signs all bytes from @p reader and emits a detached signature file. */
    [[nodiscard]] Status sign(std::span<const std::uint8_t> sk, Reader& reader,
                              Writer& sig_writer) const noexcept;

    /** @brief Verifies a detached signature stream against @p data_reader. */
    [[nodiscard]] Status verify(std::span<const std::uint8_t> pk, Reader& data_reader,
                                Reader& sig_reader) const noexcept;

    /** @brief Wraps @p payload_len bytes in a single-file signed container (`"FSGE"` v1). */
    [[nodiscard]] Status wrap(std::span<const std::uint8_t> sk, std::uint64_t payload_len,
                              Reader& payload_reader, Writer& out_writer) const noexcept;

    /**
     * @brief Verifies an embedded signed container (`"FSGE"` v1) against the pinned algorithm
     *        and streams the authenticated payload to @p out_writer.
     * @warning Payload bytes are streamed to @p out_writer before the trailing signature is
     *          verified. Callers MUST use a transactional/atomic sink (e.g. temp file + rename)
     *          and discard all emitted bytes if this method returns an error.
     */
    [[nodiscard]] Status unwrap(std::span<const std::uint8_t> pk, Reader& signed_reader,
                                Writer& out_writer) const noexcept;

    /**
     * @brief Verifies an embedded signed container (`"FSGE"` v1) without emitting payload bytes.
     *
     * Use before streaming @ref unwrap on seekable sources so callers never process
     * unauthenticated payload bytes (mitigates streaming-before-verify hazards).
     */
    [[nodiscard]] Status verify_embedded(std::span<const std::uint8_t> pk,
                                         Reader& signed_reader) const noexcept;

  private:
    SignatureId alg_;
    const Engine& engine_;
};

} // namespace fenc::sign

#endif // FENC_SIGN_HPP
