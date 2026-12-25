/**
 * @file sign.hpp
 * @brief Optional post-quantum signature layer (`FENC_WITH_OPENSSL=ON`).
 *
 * Supports FIPS 204 `ML-DSA-65` and FIPS 205 `SLH-DSA-SHA2-128f` behind a single
 * enum-dispatched API using @ref fenc::SignatureId. Backed strictly by native
 * OpenSSL 3.5+ (never `liboqs` or `oqs-provider`). Strictly outside `fenc_core`.
 */
#ifndef FENC_SIGN_HPP
#define FENC_SIGN_HPP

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

/** @brief `ML-DSA-65` public key and RAII auto-wiping secret key. */
using MlDsa65PublicKey = std::array<std::uint8_t, MlDsa65PublicKeyBytes>;
using MlDsa65SecretKey = SecretArray<MlDsa65SecretKeyBytes>;

/** @brief `SLH-DSA-SHA2-128f` public key and RAII auto-wiping secret key. */
using SlhDsa128fPublicKey = std::array<std::uint8_t, SlhDsa128fPublicKeyBytes>;
using SlhDsa128fSecretKey = SecretArray<SlhDsa128fSecretKeyBytes>;

/** @brief Returns the public key byte length for @p alg, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t public_key_bytes(SignatureId alg) noexcept {
    switch (alg) {
    case SignatureId::MlDsa65:
        return MlDsa65PublicKeyBytes;
    case SignatureId::SlhDsaSha2_128f:
        return SlhDsa128fPublicKeyBytes;
    default:
        return 0U;
    }
}

/** @brief Returns the secret key byte length for @p alg, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t secret_key_bytes(SignatureId alg) noexcept {
    switch (alg) {
    case SignatureId::MlDsa65:
        return MlDsa65SecretKeyBytes;
    case SignatureId::SlhDsaSha2_128f:
        return SlhDsa128fSecretKeyBytes;
    default:
        return 0U;
    }
}

/** @brief Returns the raw signature byte length for @p alg, or `0` if unsupported. */
[[nodiscard]] constexpr std::size_t signature_bytes(SignatureId alg) noexcept {
    switch (alg) {
    case SignatureId::MlDsa65:
        return MlDsa65SignatureBytes;
    case SignatureId::SlhDsaSha2_128f:
        return SlhDsa128fSignatureBytes;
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
 * @brief Generates a fresh post-quantum signing keypair for @p alg using native OpenSSL 3.5+.
 */
[[nodiscard]] Status generate_keypair(SignatureId alg, std::span<std::uint8_t> out_pk,
                                      std::span<std::uint8_t> out_sk) noexcept;

/**
 * @brief Signs all bytes from @p reader using @p alg and emits a detached signature file.
 */
[[nodiscard]] Status sign_stream(
    SignatureId alg,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::span<const std::uint8_t> sk,
    Reader& reader,
    Writer& sig_writer
) noexcept;

/**
 * @brief Verifies a detached signature stream for @p alg against @p data_reader.
 * @return Empty @ref Status if valid, @ref Error::Auth on signature/key mismatch,
 *         or @ref Error::Format / @ref Error::Unsupported on malformed input.
 */
[[nodiscard]] Status verify_stream(
    SignatureId alg,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::span<const std::uint8_t> pk,
    Reader& data_reader,
    Reader& sig_reader
) noexcept;

/**
 * @brief Wraps @p payload_len bytes in a single-file signed container (`"FSGE"` v1) using @p alg.
 */
[[nodiscard]] Status wrap_signed_stream(
    SignatureId alg,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::span<const std::uint8_t> sk,
    std::uint64_t payload_len,
    Reader& payload_reader,
    Writer& out_writer
) noexcept;

/**
 * @brief Verifies an embedded signed container (`"FSGE"` v1) against pinned @p expected_alg
 *        and streams the authenticated payload to @p out_writer.
 * @warning Callers consuming sensitive output should verify into a staging buffer/temp file
 *          and discard it if this function returns @ref Error::Auth.
 */
[[nodiscard]] Status verify_and_unwrap_signed_stream(
    SignatureId expected_alg,
    CryptoPort& crypto,
    AllocatorPort alloc,
    std::span<const std::uint8_t> pk,
    Reader& signed_reader,
    Writer& out_writer
) noexcept;

} // namespace fenc::sign

#endif // FENC_SIGN_HPP
