/**
 * @file fenc.h
 * @brief Secondary pure C11 ABI wrapper over the first-class C++23 `fenc` API.
 *
 * Intended for foreign-language bindings and shared-library distribution
 * (`FENC_BUILD_C_API=ON`, optional `FENC_BUILD_SHARED_C_API=ON`).
 */
#ifndef FENC_H
#define FENC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** @brief Symbol visibility macro for optional shared-library builds. */
#if defined(FENC_SHARED_LIB)
#if defined(_WIN32) || defined(__CYGWIN__)
#if defined(FENC_EXPORTS)
#define FENC_API __declspec(dllexport)
#else
#define FENC_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) || defined(__clang__)
#define FENC_API __attribute__((visibility("default")))
#else
#define FENC_API
#endif
#else
#define FENC_API
#endif

/** @brief Status and error codes returned by all C ABI functions. */
typedef enum fenc_error {
    FENC_OK = 0,        /**< Operation succeeded. */
    FENC_E_USAGE,       /**< Invalid argument, null pointer, or invalid options. */
    FENC_E_AUTH,        /**< Authentication tag, password, key, or trailer failed. */
    FENC_E_FORMAT,      /**< Malformed header, truncated stream, or trailing bytes. */
    FENC_E_IO,          /**< Reader/writer callback returned an I/O error. */
    FENC_E_UNSUPPORTED, /**< Unknown format version, mode, or algorithm ID. */
    FENC_E_NOMEM,       /**< Allocation failed or KDF memory exceeded `max_mem_kib`. */
    FENC_E_EXISTS,      /**< Destination already exists. */
    FENC_E_CANCELLED,   /**< Operation cancelled. */
    FENC_E_INTERNAL     /**< Unexpected internal failure. */
} fenc_error;

/** @brief Returns a static human-readable string describing @p err. Never NULL. */
FENC_API const char* fenc_strerror(fenc_error err);

/** @brief Returns the numeric version (`major*1000000 + minor*1000 + patch`). */
FENC_API uint32_t fenc_version_number(void);

/** @brief Returns the semantic version string (`"X.Y.Z"`). */
FENC_API const char* fenc_version_string(void);

/** @brief Returns the short Git commit hash string (or `"unknown"`). */
FENC_API const char* fenc_version_commit(void);

/** @brief Container payload framing mode. */
typedef enum fenc_payload_mode {
    FENC_PAYLOAD_RAW_BLOB = 1 /**< Unstructured byte stream. */
} fenc_payload_mode;

/** @brief Key derivation or supply mode. */
typedef enum fenc_key_mode {
    FENC_KEY_PASSWORD = 1,    /**< Argon2id-derived key from passphrase bytes. */
    FENC_KEY_RAW_256 = 2,     /**< Caller-supplied 32-byte key. */
    FENC_KEY_HYBRID_XWING = 3 /**< Hybrid post-quantum KEM (`X25519 + ML-KEM-768`). */
} fenc_key_mode;

/** @brief X-Wing (`X25519 + ML-KEM-768`) byte-size constants. */
#define FENC_XWING_PUBLIC_KEY_BYTES 1216U
#define FENC_XWING_SECRET_KEY_BYTES 32U
#define FENC_XWING_CIPHERTEXT_BYTES 1120U

/** @brief Authenticated streaming cipher identifier. */
typedef enum fenc_aead_id {
    FENC_AEAD_XCHACHA20_POLY1305 = 1, /**< `secretstream_xchacha20poly1305`. */
    FENC_AEAD_AES256_GCM = 2          /**< `AES-256-GCM` streaming AEAD. */
} fenc_aead_id;

/** @brief External pre-encryption compression identifier. */
typedef enum fenc_compression_id {
    FENC_COMPRESSION_NONE = 0, /**< No compression applied. */
    FENC_COMPRESSION_ZSTD = 1  /**< Single-pass streaming `zstd` compression. */
} fenc_compression_id;

/** @brief Optional caller-provided allocator callbacks. */
typedef struct fenc_allocator {
    void* (*alloc)(void* ctx, size_t size); /**< Allocates @p size bytes, or NULL on failure. */
    void (*free)(void* ctx, void* ptr,
                 size_t size); /**< Releases @p ptr previously allocated with @p size. */
    void* ctx;                 /**< Opaque context passed to callbacks. */
} fenc_allocator;

/** @brief Pull callback reading up to @p cap bytes into @p buf; sets `*out_read = 0` on EOF. */
typedef fenc_error (*fenc_read_fn)(void* ctx, uint8_t* buf, size_t cap, size_t* out_read);

/** @brief Push callback writing all @p len bytes from @p buf. */
typedef fenc_error (*fenc_write_fn)(void* ctx, const uint8_t* buf, size_t len);

/** @brief Streaming reader handle. */
typedef struct fenc_reader {
    fenc_read_fn read; /**< Read callback (must not be NULL). */
    void* ctx;         /**< Opaque caller context. */
} fenc_reader;

/** @brief Streaming writer handle. */
typedef struct fenc_writer {
    fenc_write_fn write; /**< Write callback (must not be NULL). */
    void* ctx;           /**< Opaque caller context. */
} fenc_writer;

/** @brief Opaque library context created by @ref fenc_ctx_create. */
typedef struct fenc_ctx fenc_ctx;

/** @brief Argon2id key-derivation parameters. */
typedef struct fenc_kdf_params {
    uint32_t mem_kib;     /**< Memory cost in KiB (`0` => default 262144 KiB). */
    uint32_t iterations;  /**< Iteration count (`0` => default 3). */
    uint32_t parallelism; /**< Parallelism (`0` => default 1). */
} fenc_kdf_params;

/** @brief Encryption options for @ref fenc_encrypt_stream and @ref fenc_encrypt_buffer. */
typedef struct fenc_encrypt_opts {
    fenc_key_mode key_mode; /**< Key mode (`FENC_KEY_PASSWORD` or `FENC_KEY_RAW_256`). */
    fenc_aead_id aead_id;   /**< AEAD ID (`0` => `FENC_AEAD_XCHACHA20_POLY1305`). */
    fenc_compression_id compression_id; /**< Compression tag (`0` => `FENC_COMPRESSION_NONE`). */
    uint32_t chunk_size;                /**< Plaintext chunk size (`0` => default 1 MiB). */
    fenc_kdf_params kdf;                /**< Argon2id parameters (Password mode only). */
    uint32_t max_mem_kib;               /**< Optional KDF memory cap in KiB (`0` => unlimited). */
    const uint8_t* secret;              /**< Passphrase bytes or 32-byte raw key. */
    size_t secret_len;                  /**< Length of @ref secret in bytes. */
    const uint8_t* keyfile;             /**< Optional keyfile bytes (Password mode MFA). */
    size_t keyfile_len;                 /**< Length of @ref keyfile in bytes. */
    uint8_t* scratch;                   /**< Optional caller-owned scratch buffer. */
    size_t scratch_len;                 /**< Capacity of @ref scratch in bytes. */
} fenc_encrypt_opts;

/** @brief Decryption options for @ref fenc_decrypt_stream and @ref fenc_decrypt_buffer. */
typedef struct fenc_decrypt_opts {
    fenc_key_mode key_mode; /**< Expected key mode. */
    uint32_t max_mem_kib;   /**< Hard KDF memory cap in KiB (`0` => unlimited). */
    const uint8_t* secret;  /**< Passphrase bytes or 32-byte raw key. */
    size_t secret_len;      /**< Length of @ref secret in bytes. */
    const uint8_t* keyfile; /**< Optional keyfile bytes (Password mode MFA). */
    size_t keyfile_len;     /**< Length of @ref keyfile in bytes. */
    uint8_t* scratch;       /**< Optional caller-owned scratch buffer. */
    size_t scratch_len;     /**< Capacity of @ref scratch in bytes. */
} fenc_decrypt_opts;

/** @brief Decoded public metadata from the 64-byte container header. */
typedef struct fenc_header_info {
    uint8_t version;                    /**< Wire-format version. */
    fenc_payload_mode payload_mode;     /**< Payload framing mode. */
    fenc_key_mode key_mode;             /**< Key mode. */
    fenc_aead_id aead_id;               /**< AEAD identifier. */
    fenc_compression_id compression_id; /**< Compression tag. */
    uint8_t sig_id;                     /**< Signature algorithm identifier. */
    uint32_t chunk_size;                /**< Plaintext chunk size in bytes. */
    fenc_kdf_params kdf;                /**< Argon2id parameters. */
} fenc_header_info;

/**
 * @brief Creates a new opaque `fenc_ctx` (requires a compiled-in cryptographic backend).
 * @param alloc Optional custom allocator (pass NULL for standard allocator).
 * @param[out] out_ctx Receives the allocated context handle on success.
 * @note A `fenc_ctx` may be shared concurrently across threads provided @p alloc is
 *       thread-safe and callers do not share per-call buffers/readers/writers.
 */
FENC_API fenc_error fenc_ctx_create(const fenc_allocator* alloc, fenc_ctx** out_ctx);

/** @brief Destroys a context created by @ref fenc_ctx_create. Safe to call with NULL. */
FENC_API void fenc_ctx_destroy(fenc_ctx* ctx);

/**
 * @brief Returns the human-readable message for the last error recorded on @p ctx.
 * @note Atomic and data-race-free across threads; if multiple threads invoke APIs on the
 *       same `fenc_ctx` simultaneously, check the direct `fenc_error` return value for
 *       per-call status or use one `fenc_ctx` per thread.
 */
FENC_API const char* fenc_ctx_last_error(const fenc_ctx* ctx);

/** @brief Reads and validates only the 64-byte metadata header from @p reader. */
FENC_API fenc_error fenc_inspect_header(fenc_ctx* ctx, fenc_reader reader,
                                        fenc_header_info* out_info);

/** @brief Encrypts @p reader into @p writer using sequential streaming AEAD. */
FENC_API fenc_error fenc_encrypt_stream(fenc_ctx* ctx, const fenc_encrypt_opts* opts,
                                        fenc_reader reader, fenc_writer writer);

/** @brief Decrypts @p reader into @p writer with strict header, tag, and trailer checks. */
FENC_API fenc_error fenc_decrypt_stream(fenc_ctx* ctx, const fenc_decrypt_opts* opts,
                                        fenc_reader reader, fenc_writer writer);

/** @brief Verifies an encrypted stream end-to-end without emitting plaintext. */
FENC_API fenc_error fenc_verify_stream(fenc_ctx* ctx, const fenc_decrypt_opts* opts,
                                       fenc_reader reader);

/**
 * @brief Returns the exact upper-bound ciphertext size for @p plain_len bytes (Password /
 * RawKey256).
 * @return Upper-bound byte count, or `0` on invalid @p chunk_size or overflow.
 */
FENC_API size_t fenc_encrypt_max_size(size_t plain_len, uint32_t chunk_size);

/**
 * @brief Returns the exact upper-bound ciphertext size for @p plain_len bytes and @p key_mode.
 *
 * Unlike @ref fenc_encrypt_max_size, accounts for the `1120`-byte X-Wing KEM ciphertext
 * prefix when @p key_mode is `FENC_KEY_HYBRID_XWING`.
 * @return Upper-bound byte count, or `0` on invalid @p chunk_size or overflow.
 */
FENC_API size_t fenc_encrypt_max_size_for_mode(size_t plain_len, uint32_t chunk_size,
                                               fenc_key_mode key_mode);

/** @brief Encrypts an in-memory buffer into @p out_buf; stores bytes written in `*out_written`. */
FENC_API fenc_error fenc_encrypt_buffer(fenc_ctx* ctx, const fenc_encrypt_opts* opts,
                                        const uint8_t* plain, size_t plain_len, uint8_t* out_buf,
                                        size_t out_cap, size_t* out_written);

/** @brief Decrypts an in-memory buffer into @p out_buf; stores bytes written in `*out_written`. */
FENC_API fenc_error fenc_decrypt_buffer(fenc_ctx* ctx, const fenc_decrypt_opts* opts,
                                        const uint8_t* cipher, size_t cipher_len, uint8_t* out_buf,
                                        size_t out_cap, size_t* out_written);

/** @brief Securely zeroes @p len bytes at @p ptr in a way the compiler cannot optimize away. */
FENC_API void fenc_memzero(void* ptr, size_t len);

/**
 * @brief Generates a hybrid post-quantum X-Wing (`X25519 + ML-KEM-768`) keypair.
 * @param ctx Context created by @ref fenc_ctx_create.
 * @param[out] out_pk Buffer receiving `FENC_XWING_PUBLIC_KEY_BYTES` (1216 bytes).
 * @param[out] out_sk Buffer receiving `FENC_XWING_SECRET_KEY_BYTES` (32 bytes).
 */
FENC_API fenc_error fenc_xwing_keypair(fenc_ctx* ctx, uint8_t* out_pk, uint8_t* out_sk);

/** @brief Post-quantum digital signature algorithm identifier. */
typedef enum fenc_sig_id {
    FENC_SIG_NONE = 0,              /**< Unsigned container. */
    FENC_SIG_ML_DSA_65 = 1,         /**< FIPS 204 `ML-DSA-65`. */
    FENC_SIG_SLH_DSA_SHA2_128F = 2, /**< FIPS 205 `SLH-DSA-SHA2-128f`. */
    FENC_SIG_ML_DSA_44 = 3,         /**< FIPS 204 `ML-DSA-44`. */
    FENC_SIG_ML_DSA_87 = 4,         /**< FIPS 204 `ML-DSA-87`. */
    FENC_SIG_SLH_DSA_SHA2_128S = 5  /**< FIPS 205 `SLH-DSA-SHA2-128s`. */
} fenc_sig_id;

/** @brief Returns the public key byte length for @p alg, or `0` if unsupported. */
FENC_API size_t fenc_sig_public_key_bytes(fenc_sig_id alg);

/** @brief Returns the secret key byte length for @p alg, or `0` if unsupported. */
FENC_API size_t fenc_sig_secret_key_bytes(fenc_sig_id alg);

/** @brief Returns the raw signature byte length for @p alg, or `0` if unsupported. */
FENC_API size_t fenc_sig_bytes(fenc_sig_id alg);

/** @brief Generates a post-quantum signing keypair (returns `FENC_E_UNSUPPORTED` if disabled). */
FENC_API fenc_error fenc_sig_keypair(fenc_ctx* ctx, fenc_sig_id alg, uint8_t* out_pk, size_t pk_len,
                                     uint8_t* out_sk, size_t sk_len);

/** @brief Emits a detached post-quantum signature for @p data into @p sig_out. */
FENC_API fenc_error fenc_sign_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* sk,
                                     size_t sk_len, fenc_reader data, fenc_writer sig_out);

/** @brief Verifies a detached post-quantum signature stream @p sig against @p data. */
FENC_API fenc_error fenc_verify_sig_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* pk,
                                           size_t pk_len, fenc_reader data, fenc_reader sig);

/** @brief Wraps @p payload_len bytes in an embedded signed container (`"FSIG"` v1 mode=1). */
FENC_API fenc_error fenc_sign_embedded_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* sk,
                                              size_t sk_len, uint64_t payload_len, fenc_reader data,
                                              fenc_writer signed_out);

/**
 * @brief Verifies an embedded signed container (`"FSIG"` v1 mode=1) and streams payload bytes to
 *        @p payload_out.
 * @warning Payload bytes are streamed before the trailing signature is verified; callers MUST
 *          discard emitted bytes if this function returns an error.
 */
FENC_API fenc_error fenc_unwrap_embedded_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* pk,
                                                size_t pk_len, fenc_reader signed_stream,
                                                fenc_writer payload_out);

/** @brief Verifies an embedded signed container (`"FSIG"` v1 mode=1) without emitting payload
 * bytes. */
FENC_API fenc_error fenc_verify_embedded_stream(fenc_ctx* ctx, fenc_sig_id alg, const uint8_t* pk,
                                                size_t pk_len, fenc_reader signed_stream);

/** @brief FIPS 203 `ML-KEM` parameter set identifier. */
typedef enum fenc_kem_id {
    FENC_KEM_ML_KEM_512 = 1, /**< NIST Level 1. */
    FENC_KEM_ML_KEM_768 = 2, /**< NIST Level 3. */
    FENC_KEM_ML_KEM_1024 = 3 /**< NIST Level 5. */
} fenc_kem_id;

/** @brief Returns the public key byte length for @p id, or `0` if unsupported. */
FENC_API size_t fenc_kem_public_key_bytes(fenc_kem_id id);

/** @brief Returns the secret key byte length for @p id, or `0` if unsupported. */
FENC_API size_t fenc_kem_secret_key_bytes(fenc_kem_id id);

/** @brief Returns the ciphertext byte length for @p id, or `0` if unsupported. */
FENC_API size_t fenc_kem_ciphertext_bytes(fenc_kem_id id);

/** @brief Generates a FIPS 203 `ML-KEM` keypair (returns `FENC_E_UNSUPPORTED` if disabled). */
FENC_API fenc_error fenc_kem_keypair(fenc_ctx* ctx, fenc_kem_id id, uint8_t* out_pk, size_t pk_len,
                                     uint8_t* out_sk, size_t sk_len);

/** @brief Encapsulates a 32-byte shared secret to @p pk using @p id. */
FENC_API fenc_error fenc_kem_encapsulate(fenc_ctx* ctx, fenc_kem_id id, const uint8_t* pk,
                                         size_t pk_len, uint8_t* out_ct, size_t ct_len,
                                         uint8_t* out_ss, size_t ss_len);

/** @brief Decapsulates @p ct using @p sk via @p id (implicit rejection per FIPS 203). */
FENC_API fenc_error fenc_kem_decapsulate(fenc_ctx* ctx, fenc_kem_id id, const uint8_t* sk,
                                         size_t sk_len, const uint8_t* ct, size_t ct_len,
                                         uint8_t* out_ss, size_t ss_len);

/**
 * @brief Encrypts @p reader into a multi-recipient `X-Wing` envelope (`"FENV"` v1).
 * @param ctx Active library context.
 * @param chunk_size Plaintext chunk size in bytes (`0` => default).
 * @param aead_id Bulk payload streaming AEAD cipher (`0` => `FENC_AEAD_XCHACHA20_POLY1305`).
 * @param compression_id Optional streaming compression algorithm (`0` => none).
 * @param recipient_pks Contiguous buffer of `recipient_count * FENC_XWING_PUBLIC_KEY_BYTES` bytes.
 * @param recipient_count Number of recipients (`[1 .. 64]`).
 * @param reader Plaintext input stream callback.
 * @param writer Ciphertext output stream callback.
 */
FENC_API fenc_error fenc_envelope_encrypt(fenc_ctx* ctx, uint32_t chunk_size, fenc_aead_id aead_id,
                                          fenc_compression_id compression_id,
                                          const uint8_t* recipient_pks, size_t recipient_count,
                                          fenc_reader reader, fenc_writer writer);

/** @brief Decrypts a multi-recipient `X-Wing` envelope using a 32-byte recipient secret key. */
FENC_API fenc_error fenc_envelope_decrypt(fenc_ctx* ctx, const uint8_t* recipient_sk,
                                          fenc_reader reader, fenc_writer writer);

/** @brief Compresses @p reader into @p writer in a single pass (`level <= 0` uses default). */
FENC_API fenc_error fenc_compress_stream(fenc_ctx* ctx, fenc_reader reader, fenc_writer writer,
                                         int level);

/**
 * @brief Compresses @p reader into @p writer with optional libzstd worker threads.
 * @param ctx Active library context.
 * @param reader Plaintext input stream callback.
 * @param writer Compressed output stream callback.
 * @param level Compression level (`<= 0` uses default level 3).
 * @param workers Background worker threads (`0` = single-threaded, clamped to `[0 .. 64]`).
 */
FENC_API fenc_error fenc_compress_stream_mt(fenc_ctx* ctx, fenc_reader reader, fenc_writer writer,
                                            int level, int workers);

/** @brief Decompresses @p reader into @p writer enforcing @p max_decompressed_bytes (`0` =>
 * default). */
FENC_API fenc_error fenc_decompress_stream(fenc_ctx* ctx, fenc_reader reader, fenc_writer writer,
                                           uint64_t max_decompressed_bytes);

/** @brief Computes `parity_shards` Cauchy Reed-Solomon parity shards over `GF(2^8)`. */
FENC_API fenc_error fenc_ecc_encode(fenc_ctx* ctx, size_t data_shards, size_t parity_shards,
                                    size_t shard_size, const uint8_t* data, uint8_t* out_parity);

/** @brief Reconstructs erased shards in-place using `present` flags (`0` missing, non-zero intact).
 */
FENC_API fenc_error fenc_ecc_reconstruct(fenc_ctx* ctx, size_t data_shards, size_t parity_shards,
                                         size_t shard_size, uint8_t* shards,
                                         const uint8_t* present);

/** @brief Detached one-shot AEAD tag length in bytes (`16`). */
#define FENC_PACKET_TAG_BYTES 16U

/** @brief Maximum output length allowed by @ref fenc_kdf_expand (`8160`). */
#define FENC_KDF_MAX_EXPAND_BYTES 8160U

/** @brief Derives a domain-separated 32-byte subkey using HMAC-BLAKE2b-256. */
FENC_API fenc_error fenc_kdf_derive_subkey(fenc_ctx* ctx, const uint8_t* ikm, size_t ikm_len,
                                           const uint8_t* context, size_t context_len, uint64_t id,
                                           uint8_t* out_key32);

/** @brief Expands a pseudorandom key into `out_len` bytes (`<= FENC_KDF_MAX_EXPAND_BYTES`). */
FENC_API fenc_error fenc_kdf_expand(fenc_ctx* ctx, const uint8_t* prk, size_t prk_len,
                                    const uint8_t* info, size_t info_len, uint8_t* out_bytes,
                                    size_t out_len);

/** @brief Returns the required nonce length in bytes for @p aead, or `0` if unsupported. */
FENC_API size_t fenc_aead_nonce_bytes(fenc_aead_id aead);

/** @brief Seals a single message with explicit @p nonce and @p aad (`16`-byte tag overhead). */
FENC_API fenc_error fenc_aead_seal(fenc_ctx* ctx, fenc_aead_id aead, const uint8_t* key32,
                                   const uint8_t* nonce, size_t nonce_len, const uint8_t* aad,
                                   size_t aad_len, const uint8_t* plaintext, size_t plaintext_len,
                                   uint8_t* out_ciphertext, size_t out_cap, size_t* out_written);

/** @brief Opens a single message sealed by @ref fenc_aead_seal. */
FENC_API fenc_error fenc_aead_open(fenc_ctx* ctx, fenc_aead_id aead, const uint8_t* key32,
                                   const uint8_t* nonce, size_t nonce_len, const uint8_t* aad,
                                   size_t aad_len, const uint8_t* ciphertext, size_t ciphertext_len,
                                   uint8_t* out_plaintext, size_t out_cap, size_t* out_written);

/** @brief Opaque forward-secret symmetric hash ratchet handle. */
typedef struct fenc_ratchet fenc_ratchet;

/** @brief Allocates and initializes a symmetric hash ratchet from a 32-byte chain key. */
FENC_API fenc_error fenc_ratchet_create(fenc_ctx* ctx, const uint8_t* initial_chain_key32,
                                        fenc_ratchet** out_ratchet);

/** @brief Advances @p ratchet and writes the next 32-byte message key into @p out_key32. */
FENC_API fenc_error fenc_ratchet_next_message_key(fenc_ctx* ctx, fenc_ratchet* ratchet,
                                                  uint8_t* out_key32);

/** @brief Returns the number of message keys already emitted by @p ratchet. */
FENC_API uint64_t fenc_ratchet_step(const fenc_ratchet* ratchet);

/** @brief Wipes and frees a ratchet created by @ref fenc_ratchet_create. Safe with NULL. */
FENC_API void fenc_ratchet_destroy(fenc_ratchet* ratchet);

/** @brief Progress counts and state flags returned by sans-I/O streaming sessions. */
typedef struct fenc_session_progress {
    size_t consumed;       /**< Input bytes consumed from caller's buffer. */
    size_t produced;       /**< Output bytes written into caller's buffer. */
    int needs_more_output; /**< Non-zero if internal output bytes still need to be drained. */
    int done;              /**< Non-zero once `TAG_FINAL` has been emitted or verified. */
} fenc_session_progress;

/** @brief Opaque sans-I/O incremental encryption session handle. */
typedef struct fenc_encrypt_session fenc_encrypt_session;

/** @brief Opaque sans-I/O incremental decryption session handle. */
typedef struct fenc_decrypt_session fenc_decrypt_session;

/** @brief Allocates and initializes a sans-I/O incremental encryption session. */
FENC_API fenc_error fenc_encrypt_session_create(fenc_ctx* ctx, const fenc_encrypt_opts* opts,
                                                fenc_encrypt_session** out_session);

/** @brief Feeds plaintext bytes and drains ciphertext into @p out_cipher. */
FENC_API fenc_error fenc_encrypt_session_update(fenc_ctx* ctx, fenc_encrypt_session* session,
                                                const uint8_t* in_plain, size_t in_len,
                                                uint8_t* out_cipher, size_t out_cap,
                                                fenc_session_progress* out_progress);

/** @brief Flushes buffered plaintext and emits `TAG_FINAL` into @p out_cipher. */
FENC_API fenc_error fenc_encrypt_session_finish(fenc_ctx* ctx, fenc_encrypt_session* session,
                                                uint8_t* out_cipher, size_t out_cap,
                                                fenc_session_progress* out_progress);

/** @brief Wipes and frees an encryption session. Safe to call with NULL. */
FENC_API void fenc_encrypt_session_destroy(fenc_encrypt_session* session);

/** @brief Allocates and initializes a sans-I/O incremental decryption session. */
FENC_API fenc_error fenc_decrypt_session_create(fenc_ctx* ctx, const fenc_decrypt_opts* opts,
                                                fenc_decrypt_session** out_session);

/** @brief Feeds ciphertext bytes and drains verified per-record plaintext into @p out_plain. */
FENC_API fenc_error fenc_decrypt_session_update(fenc_ctx* ctx, fenc_decrypt_session* session,
                                                const uint8_t* in_cipher, size_t in_len,
                                                uint8_t* out_plain, size_t out_cap,
                                                fenc_session_progress* out_progress);

/** @brief Asserts that `TAG_FINAL` and the BLAKE2b-256 trailer were verified. */
FENC_API fenc_error fenc_decrypt_session_finish(fenc_ctx* ctx, fenc_decrypt_session* session);

/** @brief Retrieves the parsed 64-byte header metadata once the first 88 bytes are consumed. */
FENC_API fenc_error fenc_decrypt_session_header_info(fenc_ctx* ctx,
                                                     const fenc_decrypt_session* session,
                                                     fenc_header_info* out_info);

/** @brief Wipes and frees a decryption session. Safe to call with NULL. */
FENC_API void fenc_decrypt_session_destroy(fenc_decrypt_session* session);

/** @brief Returns the exact RFC 4648 Base64 encoded length for @p raw_len bytes (`0` on overflow).
 */
FENC_API size_t fenc_base64_encoded_size(size_t raw_len);

/** @brief Returns the upper-bound decoded byte length for a @p b64_len-char Base64 string. */
FENC_API size_t fenc_base64_max_decoded_size(size_t b64_len);

/** @brief Encodes @p raw as canonical RFC 4648 Base64 (constant-time SIMD accelerated). */
FENC_API fenc_error fenc_base64_encode(fenc_ctx* ctx, const uint8_t* raw, size_t raw_len,
                                       char* out_b64, size_t out_cap, size_t* out_written);

/** @brief Strictly decodes canonical RFC 4648 Base64 (wipes @p out_raw on error). */
FENC_API fenc_error fenc_base64_decode(fenc_ctx* ctx, const char* b64, size_t b64_len,
                                       uint8_t* out_raw, size_t out_cap, size_t* out_written);

/** @brief Computes exact byte length for @ref fenc_armor_encode (`0` on invalid label/overflow). */
FENC_API size_t fenc_armor_encoded_size(const char* label, size_t raw_len);

/** @brief Wraps @p raw in PEM-style 64-column ASCII armor with @p label. */
FENC_API fenc_error fenc_armor_encode(fenc_ctx* ctx, const char* label, const uint8_t* raw,
                                      size_t raw_len, char* out_armor, size_t out_cap,
                                      size_t* out_written);

/** @brief Strictly parses and decodes a PEM-style ASCII armor block with expected @p label. */
FENC_API fenc_error fenc_armor_decode(fenc_ctx* ctx, const char* expected_label, const char* armor,
                                      size_t armor_len, uint8_t* out_raw, size_t out_cap,
                                      size_t* out_written);

/**
 * @brief Returns exact ciphertext size for a seekable `"FSK2"` v1 container, or `0` on error.
 * @note Returns `0` if seekable support (`FENC_BUILD_SEEKABLE`) was not compiled in.
 */
FENC_API size_t fenc_seekable_encrypted_size(size_t plain_len, uint32_t chunk_size);

/** @brief Encrypts @p plain into a seekable `"FSK2"` v1 container using @p threads workers. */
FENC_API fenc_error fenc_seekable_encrypt_buffer(fenc_ctx* ctx, const uint8_t* key32,
                                                 fenc_aead_id aead_id, uint32_t chunk_size,
                                                 const uint8_t* plain, size_t plain_len,
                                                 uint8_t* out_cipher, size_t out_cap,
                                                 size_t threads, size_t* out_written);

/** @brief Decrypts a full `"FSK2"` v1 container into @p out_plain using @p threads workers. */
FENC_API fenc_error fenc_seekable_decrypt_buffer(fenc_ctx* ctx, const uint8_t* key32,
                                                 const uint8_t* cipher, size_t cipher_len,
                                                 uint8_t* out_plain, size_t out_cap, size_t threads,
                                                 size_t* out_written);

/** @brief Decrypts a single chunk @p chunk_index of an `"FSK2"` v1 container in O(1). */
FENC_API fenc_error fenc_seekable_decrypt_chunk(fenc_ctx* ctx, const uint8_t* key32,
                                                const uint8_t* cipher, size_t cipher_len,
                                                uint64_t chunk_index, uint8_t* out_plain,
                                                size_t out_cap, size_t* out_written);

#ifdef __cplusplus
}
#endif

#endif /* FENC_H */
