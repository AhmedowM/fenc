#ifndef FENC_H
#define FENC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Symbol visibility for optional shared library builds (FENC_BUILD_SHARED_C_API). */
#if defined(FENC_SHARED_LIB)
#  if defined(_WIN32) || defined(__CYGWIN__)
#    if defined(FENC_EXPORTS)
#      define FENC_API __declspec(dllexport)
#    else
#      define FENC_API __declspec(dllimport)
#    endif
#  elif defined(__GNUC__) || defined(__clang__)
#    define FENC_API __attribute__((visibility("default")))
#  else
#    define FENC_API
#  endif
#else
#  define FENC_API
#endif

/* Secondary C ABI wrapper over the first-class C++23 fenc API. */

typedef enum fenc_error {
    FENC_OK = 0,
    FENC_E_USAGE,
    FENC_E_AUTH,
    FENC_E_FORMAT,
    FENC_E_IO,
    FENC_E_UNSUPPORTED,
    FENC_E_NOMEM,
    FENC_E_EXISTS,
    FENC_E_CANCELLED,
    FENC_E_INTERNAL
} fenc_error;

FENC_API const char* fenc_strerror(fenc_error err);

FENC_API uint32_t    fenc_version_number(void);
FENC_API const char* fenc_version_string(void);

typedef enum fenc_payload_mode {
    FENC_PAYLOAD_RAW_BLOB = 1
} fenc_payload_mode;

typedef enum fenc_key_mode {
    FENC_KEY_PASSWORD = 1,
    FENC_KEY_RAW_256  = 2
} fenc_key_mode;

typedef enum fenc_aead_id {
    FENC_AEAD_XCHACHA20_POLY1305 = 1
} fenc_aead_id;

typedef enum fenc_compression_id {
    FENC_COMPRESSION_NONE = 0
} fenc_compression_id;

typedef struct fenc_allocator {
    void* (*alloc)(void* ctx, size_t size);
    void  (*free)(void* ctx, void* ptr, size_t size);
    void* ctx;
} fenc_allocator;

typedef fenc_error (*fenc_read_fn)(void* ctx, uint8_t* buf, size_t cap, size_t* out_read);
typedef fenc_error (*fenc_write_fn)(void* ctx, const uint8_t* buf, size_t len);

typedef struct fenc_reader {
    fenc_read_fn read;
    void* ctx;
} fenc_reader;

typedef struct fenc_writer {
    fenc_write_fn write;
    void* ctx;
} fenc_writer;

typedef struct fenc_ctx fenc_ctx;

typedef struct fenc_kdf_params {
    uint32_t mem_kib;     /* 0 => library default (262144 KiB = 256 MiB) */
    uint32_t iterations;  /* 0 => library default (3) */
    uint32_t parallelism; /* 0 => library default (1) */
} fenc_kdf_params;

typedef struct fenc_encrypt_opts {
    fenc_key_mode       key_mode;
    fenc_aead_id        aead_id;        /* 0 => default XChaCha20-Poly1305 */
    fenc_compression_id compression_id; /* 0 => NONE */
    uint32_t            chunk_size;     /* 0 => default 1 MiB */
    fenc_kdf_params     kdf;
    uint32_t            max_mem_kib;    /* 0 => unlimited */
    const uint8_t*      secret;
    size_t              secret_len;
    uint8_t*            scratch;
    size_t              scratch_len;
} fenc_encrypt_opts;

typedef struct fenc_decrypt_opts {
    fenc_key_mode  key_mode;
    uint32_t       max_mem_kib; /* 0 => unlimited */
    const uint8_t* secret;
    size_t         secret_len;
    uint8_t*       scratch;
    size_t         scratch_len;
} fenc_decrypt_opts;

typedef struct fenc_header_info {
    uint8_t             version;
    fenc_payload_mode   payload_mode;
    fenc_key_mode       key_mode;
    fenc_aead_id        aead_id;
    fenc_compression_id compression_id;
    uint8_t             sig_id;
    uint32_t            chunk_size;
    fenc_kdf_params     kdf;
} fenc_header_info;

/* Lifecycle (requires FENC_WITH_SODIUM backend). */
FENC_API fenc_error  fenc_ctx_create(const fenc_allocator* alloc, fenc_ctx** out_ctx);
FENC_API void        fenc_ctx_destroy(fenc_ctx* ctx);
FENC_API const char* fenc_ctx_last_error(const fenc_ctx* ctx);

/* Streaming API */
FENC_API fenc_error fenc_inspect_header(
    fenc_ctx* ctx,
    fenc_reader reader,
    fenc_header_info* out_info
);

FENC_API fenc_error fenc_encrypt_stream(
    fenc_ctx* ctx,
    const fenc_encrypt_opts* opts,
    fenc_reader reader,
    fenc_writer writer
);

FENC_API fenc_error fenc_decrypt_stream(
    fenc_ctx* ctx,
    const fenc_decrypt_opts* opts,
    fenc_reader reader,
    fenc_writer writer
);

/* In-memory convenience helpers */
FENC_API size_t fenc_encrypt_max_size(size_t plain_len, uint32_t chunk_size);

FENC_API fenc_error fenc_encrypt_buffer(
    fenc_ctx* ctx,
    const fenc_encrypt_opts* opts,
    const uint8_t* plain,
    size_t plain_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_written
);

FENC_API fenc_error fenc_decrypt_buffer(
    fenc_ctx* ctx,
    const fenc_decrypt_opts* opts,
    const uint8_t* cipher,
    size_t cipher_len,
    uint8_t* out_buf,
    size_t out_cap,
    size_t* out_written
);

FENC_API void fenc_memzero(void* ptr, size_t len);

#ifdef __cplusplus
}
#endif

#endif /* FENC_H */
