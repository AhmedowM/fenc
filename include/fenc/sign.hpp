/**
 * @file sign.hpp
 * @brief Optional post-quantum `ML-DSA-65` (FIPS 204) detached signature layer (`FENC_WITH_OPENSSL=ON`).
 *
 * Backed strictly by native OpenSSL 3.5+ (never `liboqs` or `oqs-provider`).
 * Strictly outside `fenc_core`: signs and verifies arbitrary byte streams (including
 * `.fenc` containers) without modifying the encrypted container format.
 */
#ifndef FENC_SIGN_HPP
#define FENC_SIGN_HPP

#include <fenc/error.hpp>
#include <fenc/ports.hpp>

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc::sign {

/** @brief Fixed magic bytes identifying a detached `ML-DSA-65` signature file (`"FSIG"`). */
inline constexpr std::array<std::uint8_t, 4> Magic = {0x46, 0x53, 0x49, 0x47};

/** @brief Detached signature wire-format version. */
inline constexpr std::uint8_t FormatVersion = 1U;

/** @brief FIPS 204 `ML-DSA-65` public key length in bytes. */
inline constexpr std::size_t MlDsa65PublicKeyBytes = 1952U;

/** @brief FIPS 204 `ML-DSA-65` private key length in bytes. */
inline constexpr std::size_t MlDsa65SecretKeyBytes = 4032U;

/** @brief FIPS 204 `ML-DSA-65` signature length in bytes. */
inline constexpr std::size_t MlDsa65SignatureBytes = 3309U;

/** @brief Total serialized detached signature file length (`Magic(4) + Ver(1) + Sig(3309)`). */
inline constexpr std::size_t DetachedSigBytes = 5U + MlDsa65SignatureBytes;

/** @brief `ML-DSA-65` public key byte array. */
using PublicKey = std::array<std::uint8_t, MlDsa65PublicKeyBytes>;

/** @brief `ML-DSA-65` secret key byte array. */
using SecretKey = std::array<std::uint8_t, MlDsa65SecretKeyBytes>;

/** @brief Serialized detached `.sig` byte array. */
using DetachedSignature = std::array<std::uint8_t, DetachedSigBytes>;

/**
 * @brief Generates a fresh FIPS 204 `ML-DSA-65` signing keypair using native OpenSSL 3.5+.
 */
[[nodiscard]] Status generate_mldsa65_keypair(PublicKey& out_pk, SecretKey& out_sk) noexcept;

/**
 * @brief Signs all bytes from @p reader using `ML-DSA-65` and emits a detached `.sig` file.
 *
 * Internally hashes the stream with `BLAKE2b-256` (domain-separated with `"fenc-mldsa65-v1\0"`)
 * so arbitrarily large files can be signed in constant memory.
 */
[[nodiscard]] Status sign_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SecretKey& sk,
    Reader& reader,
    Writer& sig_writer
) noexcept;

/**
 * @brief Verifies a detached `ML-DSA-65` `.sig` stream against @p data_reader.
 * @return Empty @ref Status if valid, @ref Error::Auth on signature/key mismatch,
 *         or @ref Error::Format / @ref Error::Unsupported on malformed `.sig` input.
 */
[[nodiscard]] Status verify_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const PublicKey& pk,
    Reader& data_reader,
    Reader& sig_reader
) noexcept;

/** @brief Fixed magic bytes identifying a single-file signed container (`"FSGE"`). */
inline constexpr std::array<std::uint8_t, 4> EmbeddedMagic = {0x46, 0x53, 0x47, 0x45};

/** @brief Single-file signed container header length (`Magic(4)+Ver(1)+SigId(1)+Len(8)`). */
inline constexpr std::size_t EmbeddedHeaderBytes = 14U;

/**
 * @brief Wraps @p payload_len bytes (e.g. an encrypted `.fenc` stream) in a single-file
 *        `ML-DSA-65`-signed container (`"FSGE"` v1).
 */
[[nodiscard]] Status wrap_signed_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SecretKey& sk,
    std::uint64_t payload_len,
    Reader& payload_reader,
    Writer& out_writer
) noexcept;

/**
 * @brief Verifies an embedded `ML-DSA-65` signed container (`"FSGE"` v1) and streams
 *        the authenticated payload to @p out_writer.
 * @warning Callers consuming sensitive output should verify into a staging buffer/temp file
 *          and discard it if this function returns @ref Error::Auth.
 */
[[nodiscard]] Status verify_and_unwrap_signed_stream(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const PublicKey& pk,
    Reader& signed_reader,
    Writer& out_writer
) noexcept;

/** @brief Fixed magic bytes identifying a detached `SLH-DSA-SHA2-128f` signature file (`"FSLH"`). */
inline constexpr std::array<std::uint8_t, 4> SlhDsaMagic = {0x46, 0x53, 0x4C, 0x48};

/** @brief FIPS 205 `SLH-DSA-SHA2-128f` public key length in bytes. */
inline constexpr std::size_t SlhDsa128fPublicKeyBytes = 32U;

/** @brief FIPS 205 `SLH-DSA-SHA2-128f` private key length in bytes. */
inline constexpr std::size_t SlhDsa128fSecretKeyBytes = 64U;

/** @brief FIPS 205 `SLH-DSA-SHA2-128f` signature length in bytes. */
inline constexpr std::size_t SlhDsa128fSignatureBytes = 17088U;

/** @brief Total serialized detached `SLH-DSA-SHA2-128f` signature length (`Magic(4)+Ver(1)+Sig`). */
inline constexpr std::size_t SlhDsa128fDetachedSigBytes = 5U + SlhDsa128fSignatureBytes;

/** @brief `SLH-DSA-SHA2-128f` public key byte array. */
using SlhDsaPublicKey = std::array<std::uint8_t, SlhDsa128fPublicKeyBytes>;

/** @brief `SLH-DSA-SHA2-128f` secret key byte array. */
using SlhDsaSecretKey = std::array<std::uint8_t, SlhDsa128fSecretKeyBytes>;

/** @brief Serialized detached `SLH-DSA-SHA2-128f` signature byte array. */
using SlhDsaDetachedSignature = std::array<std::uint8_t, SlhDsa128fDetachedSigBytes>;

/**
 * @brief Generates a fresh FIPS 205 `SLH-DSA-SHA2-128f` stateless hash-based PQ signing keypair
 *        using native OpenSSL 3.5+.
 */
[[nodiscard]] Status generate_slhdsa128f_keypair(SlhDsaPublicKey& out_pk,
                                                 SlhDsaSecretKey& out_sk) noexcept;

/**
 * @brief Signs all bytes from @p reader using `SLH-DSA-SHA2-128f` and emits a detached signature.
 */
[[nodiscard]] Status sign_stream_slhdsa128f(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SlhDsaSecretKey& sk,
    Reader& reader,
    Writer& sig_writer
) noexcept;

/**
 * @brief Verifies a detached `SLH-DSA-SHA2-128f` signature stream against @p data_reader.
 */
[[nodiscard]] Status verify_stream_slhdsa128f(
    CryptoPort& crypto,
    AllocatorPort alloc,
    const SlhDsaPublicKey& pk,
    Reader& data_reader,
    Reader& sig_reader
) noexcept;

} // namespace fenc::sign

#endif // FENC_SIGN_HPP
