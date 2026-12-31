/**
 * @file engine.hpp
 * @brief Primary C++23 streaming and in-memory encryption API (@ref fenc::Engine).
 */
#ifndef FENC_ENGINE_HPP
#define FENC_ENGINE_HPP

#include <fenc/error.hpp>
#include <fenc/limits.hpp>
#include <fenc/ports.hpp>
#include <fenc/types.hpp>

#include <cstddef>
#include <cstdint>
#include <span>

namespace fenc {

struct BackendConfig;

/**
 * @brief Configuration options passed to @ref Engine::encrypt_stream and @ref
 * Engine::encrypt_buffer.
 */
struct EncryptOptions {
    KeyMode key_mode = KeyMode::Password;       ///< Key derivation or supply mode.
    AeadId aead_id = AeadId::XChaCha20Poly1305; ///< Streaming AEAD algorithm identifier.
    CompressionId compression_id =
        CompressionId::None; ///< Authenticated compression tag (performed externally).
    std::uint32_t chunk_size =
        limits::DefaultChunkSize; ///< Plaintext record size in bytes (`[64 KiB .. 8 MiB]`).
    KdfParams kdf{};              ///< Argon2id parameters (ignored in @ref KeyMode::RawKey256).
    std::uint32_t max_mem_kib =
        0U; ///< Optional hard cap on KDF memory in KiB (`0` = no extra cap).
    std::span<const std::uint8_t> secret{}; ///< Verbatim passphrase bytes or 32-byte raw key.
    std::span<const std::uint8_t>
        keyfile{}; ///< Optional keyfile bytes combined with passphrase (Password mode MFA).
    std::span<std::uint8_t>
        scratch{}; ///< Optional caller-owned scratch (`>= 2*chunk_size + AeadTagBytes`).
};

/**
 * @brief Configuration options passed to @ref Engine::decrypt_stream, @ref Engine::decrypt_buffer,
 *        and @ref Engine::verify_stream.
 */
struct DecryptOptions {
    KeyMode key_mode = KeyMode::Password; ///< Expected key mode (must match authenticated header).
    std::uint32_t max_mem_kib = 0U;       ///< Hard KDF allocation cap in KiB (`0` = unlimited).
    std::span<const std::uint8_t> secret{}; ///< Verbatim passphrase bytes or 32-byte raw key.
    std::span<const std::uint8_t>
        keyfile{}; ///< Optional keyfile bytes combined with passphrase (Password mode MFA).
    std::span<std::uint8_t>
        scratch{}; ///< Optional caller-owned scratch (`>= 2*chunk_size + AeadTagBytes`).
};

/**
 * @brief Single public C++23 facade for streaming and in-memory encryption/decryption.
 *
 * Pure core class with zero OS, filesystem, or third-party dependencies. Binds a
 * caller-supplied @ref CryptoPort and @ref AllocatorPort; for the built-in default
 * backend, use @ref Engine::make_default (defined in `<fenc/backend.hpp>`).
 */
class Engine {
  public:
    /**
     * @brief Constructs an engine bound to @p crypto and @p alloc.
     * @param crypto Stateless cryptographic backend (must outlive this engine).
     * @param alloc Allocator callbacks used for internal buffers and handles.
     */
    Engine(CryptoPort& crypto, AllocatorPort alloc) noexcept : crypto_(crypto), alloc_(alloc) {}

    /**
     * @brief Creates an @ref Engine bound to the default backend and system allocator.
     * @note Requires including `<fenc/backend.hpp>` and linking a crypto backend target.
     */
    [[nodiscard]] static Result<Engine> make_default() noexcept;

    /**
     * @brief Creates an @ref Engine bound to @p cfg and the system allocator.
     * @note Requires including `<fenc/backend.hpp>` and linking a crypto backend target.
     */
    [[nodiscard]] static Result<Engine> make_default(const BackendConfig& cfg) noexcept;

    /**
     * @brief Creates an @ref Engine bound to @p cfg and @p alloc.
     * @note Requires including `<fenc/backend.hpp>` and linking a crypto backend target.
     */
    [[nodiscard]] static Result<Engine> make_default(const BackendConfig& cfg,
                                                     AllocatorPort alloc) noexcept;

    /**
     * @brief Computes the exact upper-bound ciphertext size for @p plain_len bytes.
     * @param plain_len Plaintext byte count.
     * @param chunk_size Plaintext record size in bytes (`[MinChunkSize .. MaxChunkSize]`).
     * @param key_mode Key mode (`Password`, `Raw256`, or `HybridXWing`).
     * @return Total ciphertext size including headers, record lengths, AEAD tags, and trailer,
     *         or @ref Error::Format on invalid @p chunk_size or arithmetic overflow.
     */
    [[nodiscard]] static Result<std::size_t>
    max_encrypted_size(std::size_t plain_len, std::uint32_t chunk_size = limits::DefaultChunkSize,
                       KeyMode key_mode = KeyMode::Password) noexcept;

    /**
     * @brief Generates a hybrid post-quantum X-Wing (`X25519 + ML-KEM-768`) recipient keypair.
     */
    [[nodiscard]] Status generate_xwing_keypair(
        std::span<std::uint8_t, limits::XWingPublicKeyBytes> out_pk,
        std::span<std::uint8_t, limits::XWingSecretKeyBytes> out_sk) const noexcept {
        return crypto_.xwing_keypair(out_pk, out_sk);
    }

    /**
     * @brief Reads and validates only the 64-byte metadata header from @p reader.
     *
     * Requires no secret and performs no large memory allocation.
     * @param reader Input stream positioned at byte 0 of a container.
     * @return Decoded @ref HeaderInfo on success, or @ref Error::Format / @ref Error::Unsupported.
     */
    [[nodiscard]] static Result<HeaderInfo> inspect_header(Reader& reader) noexcept;

    /**
     * @brief Encrypts @p reader into @p writer using sequential streaming AEAD.
     *
     * Authenticates the full 88-byte header (`metadata || stream_header`) as AAD on every
     * record and appends a `TAG_FINAL` 40-byte integrity trailer (`BLAKE2b-256 || u64 length`).
     */
    [[nodiscard]] Status encrypt_stream(const EncryptOptions& opts, Reader& reader,
                                        Writer& writer) const noexcept;

    /**
     * @brief Decrypts @p reader into @p writer with strict integrity verification.
     *
     * Enforces `max_mem_kib` before Argon2id allocation, authenticates the full 88-byte
     * header as AAD on every record, verifies `TAG_FINAL` and the BLAKE2b-256 + length
     * trailer, and rejects any trailing bytes after `TAG_FINAL`.
     * @warning Chunk plaintext is emitted to @p writer before `TAG_FINAL` and the trailing
     *          digest are verified. Callers MUST discard output on any error (prefer
     *          @ref fenc::io::FileEngine for automatic atomic temp-then-rename behavior).
     */
    [[nodiscard]] Status decrypt_stream(const DecryptOptions& opts, Reader& reader,
                                        Writer& writer) const noexcept;

    /**
     * @brief Verifies an encrypted stream end-to-end without emitting plaintext.
     */
    [[nodiscard]] Status verify_stream(const DecryptOptions& opts, Reader& reader) const noexcept;

    /**
     * @brief Encrypts an in-memory plaintext span into @p out_cipher.
     * @return Exact number of ciphertext bytes written into @p out_cipher.
     */
    [[nodiscard]] Result<std::size_t>
    encrypt_buffer(const EncryptOptions& opts, std::span<const std::uint8_t> plain,
                   std::span<std::uint8_t> out_cipher) const noexcept;

    /**
     * @brief Decrypts an in-memory ciphertext span into @p out_plain.
     * @return Exact number of plaintext bytes written into @p out_plain.
     */
    [[nodiscard]] Result<std::size_t>
    decrypt_buffer(const DecryptOptions& opts, std::span<const std::uint8_t> cipher,
                   std::span<std::uint8_t> out_plain) const noexcept;

    /** @brief Returns the bound @ref CryptoPort reference. */
    [[nodiscard]] CryptoPort& crypto() const noexcept { return crypto_; }

    /** @brief Returns the bound @ref AllocatorPort callbacks. */
    [[nodiscard]] AllocatorPort allocator() const noexcept { return alloc_; }

  private:
    CryptoPort& crypto_;
    AllocatorPort alloc_;
};

} // namespace fenc

#endif // FENC_ENGINE_HPP
