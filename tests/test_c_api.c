#include <fenc.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif !defined(__EMSCRIPTEN__)
#include <pthread.h>
#endif

static int g_failures = 0;

static void check_impl(int cond, int line, const char* expr) {
    if (!cond) {
        fprintf(stderr, "test_c_api failure at line %d: %s\n", line, expr);
        ++g_failures;
    }
}

#define CHECK(cond) check_impl((cond), __LINE__, #cond)

/* ---------- Custom allocator tracking ---------- */
typedef struct test_alloc_state {
    size_t alloc_calls;
    size_t free_calls;
    size_t bytes_live;
    int fail_next;
} test_alloc_state;

static void* tracked_alloc(void* ctx, size_t size) {
    test_alloc_state* st = (test_alloc_state*)ctx;
    if (st->fail_next) {
        st->fail_next = 0;
        return NULL;
    }
    void* p = malloc(size == 0U ? 1U : size);
    if (p != NULL) {
        st->alloc_calls += 1U;
        st->bytes_live += size;
    }
    return p;
}

static void tracked_free(void* ctx, void* ptr, size_t size) {
    test_alloc_state* st = (test_alloc_state*)ctx;
    if (ptr != NULL) {
        st->free_calls += 1U;
        st->bytes_live -= size;
        free(ptr);
    }
}

/* ---------- In-memory stream callbacks ---------- */
typedef struct mem_reader_state {
    const uint8_t* data;
    size_t len;
    size_t pos;
    size_t max_step;
    fenc_error inject_err;
} mem_reader_state;

static fenc_error mem_read(void* ctx, uint8_t* buf, size_t cap, size_t* out_read) {
    mem_reader_state* st = (mem_reader_state*)ctx;
    if (st->inject_err != FENC_OK) {
        *out_read = 0U;
        return st->inject_err;
    }
    size_t rem = st->len - st->pos;
    size_t n = rem < cap ? rem : cap;
    if (st->max_step > 0U && n > st->max_step) {
        n = st->max_step;
    }
    if (n > 0U) {
        memcpy(buf, st->data + st->pos, n);
        st->pos += n;
    }
    *out_read = n;
    return FENC_OK;
}

typedef struct mem_writer_state {
    uint8_t* buf;
    size_t cap;
    size_t len;
    fenc_error inject_err;
} mem_writer_state;

static fenc_error mem_write(void* ctx, const uint8_t* buf, size_t len) {
    mem_writer_state* st = (mem_writer_state*)ctx;
    if (st->inject_err != FENC_OK) {
        return st->inject_err;
    }
    if (st->len + len > st->cap) {
        return FENC_E_IO;
    }
    if (len > 0U) {
        memcpy(st->buf + st->len, buf, len);
        st->len += len;
    }
    return FENC_OK;
}

static void test_metadata_and_null_guards(void) {
    CHECK(fenc_version_number() > 0U);
    CHECK(fenc_version_string() != NULL);
    CHECK(strlen(fenc_version_string()) > 0U);
    CHECK(fenc_version_commit() != NULL);
    CHECK(strlen(fenc_version_commit()) > 0U);
    CHECK(strcmp(fenc_strerror(FENC_OK), "ok") == 0);
    CHECK(fenc_strerror(FENC_E_USAGE) != NULL);
    CHECK(fenc_strerror(FENC_E_AUTH) != NULL);
    CHECK(fenc_strerror(FENC_E_FORMAT) != NULL);
    CHECK(fenc_strerror(FENC_E_IO) != NULL);
    CHECK(fenc_strerror(FENC_E_UNSUPPORTED) != NULL);
    CHECK(fenc_strerror(FENC_E_NOMEM) != NULL);
    CHECK(fenc_strerror(FENC_E_EXISTS) != NULL);
    CHECK(fenc_strerror(FENC_E_CANCELLED) != NULL);
    CHECK(fenc_strerror(FENC_E_INTERNAL) != NULL);

    /* Null guards */
    CHECK(fenc_ctx_create(NULL, NULL) == FENC_E_USAGE);
    fenc_ctx_destroy(NULL);
    CHECK(fenc_ctx_last_error(NULL) != NULL);
    fenc_memzero(NULL, 16U);

    fenc_allocator bad_alloc;
    memset(&bad_alloc, 0, sizeof(bad_alloc));
    fenc_ctx* ctx = NULL;
    CHECK(fenc_ctx_create(&bad_alloc, &ctx) == FENC_E_USAGE);
    CHECK(ctx == NULL);

    /* Invalid chunk size => 0 */
    CHECK(fenc_encrypt_max_size(100U, 1U) == 0U);
}

static void test_buffer_raw_key_and_errors(fenc_ctx* ctx) {
    const uint8_t key[32] = {1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                             17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
    const uint8_t wrong_key[32] = {99, 2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15, 16,
                                   17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32};
    const uint8_t plain[] = "hello from pure C11 caller!";
    const size_t plain_len = sizeof(plain) - 1U;

    const size_t max_ct = fenc_encrypt_max_size(plain_len, 65536U);
    CHECK(max_ct > plain_len);

    uint8_t cipher[512];
    CHECK(max_ct <= sizeof(cipher));
    size_t ct_written = 0;

    fenc_encrypt_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.key_mode = FENC_KEY_RAW_256;
    eopts.chunk_size = 65536U;
    eopts.secret = key;
    eopts.secret_len = sizeof(key);

    /* Null argument guards */
    CHECK(fenc_encrypt_buffer(NULL, &eopts, plain, plain_len, cipher, max_ct, &ct_written) ==
          FENC_E_USAGE);
    CHECK(fenc_encrypt_buffer(ctx, NULL, plain, plain_len, cipher, max_ct, &ct_written) ==
          FENC_E_USAGE);
    CHECK(fenc_encrypt_buffer(ctx, &eopts, NULL, 1U, cipher, max_ct, &ct_written) == FENC_E_USAGE);
    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, max_ct, NULL) == FENC_E_USAGE);

    /* Round-trip */
    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, max_ct, &ct_written) ==
          FENC_OK);
    CHECK(ct_written == max_ct);

    uint8_t out[128];
    size_t pt_written = 0;

    fenc_decrypt_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.key_mode = FENC_KEY_RAW_256;
    dopts.secret = key;
    dopts.secret_len = sizeof(key);

    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_OK);
    CHECK(pt_written == plain_len);
    CHECK(memcmp(out, plain, plain_len) == 0);

    /* Wrong key */
    fenc_decrypt_opts bad_opts = dopts;
    bad_opts.secret = wrong_key;
    CHECK(fenc_decrypt_buffer(ctx, &bad_opts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_E_AUTH);
    CHECK(strcmp(fenc_ctx_last_error(ctx), fenc_strerror(FENC_E_AUTH)) == 0);

    /* Empty plaintext round-trip */
    size_t empty_ct_len = 0;
    size_t empty_pt_len = 99;
    const size_t empty_max = fenc_encrypt_max_size(0U, 65536U);
    CHECK(fenc_encrypt_buffer(ctx, &eopts, NULL, 0U, cipher, empty_max, &empty_ct_len) == FENC_OK);
    CHECK(empty_ct_len == empty_max);
    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, empty_ct_len, NULL, 0U, &empty_pt_len) ==
          FENC_OK);
    CHECK(empty_pt_len == 0U);

    /* Tamper check */
    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, max_ct, &ct_written) ==
          FENC_OK);
    cipher[ct_written - 1U] ^= 0x01U;
    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_E_AUTH);

    /* Safe wipe check */
    fenc_memzero(out, plain_len);
    for (size_t i = 0; i < plain_len; ++i) {
        CHECK(out[i] == 0U);
    }
}

static void test_stream_inspect_and_io_errors(fenc_ctx* ctx) {
    const uint8_t key[32] = {42, 1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
                             16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31};

    /* Multi-chunk payload (> 2 chunks of 64 KiB) */
    const size_t plain_len = 65536U * 2U + 1234U;
    uint8_t* plain = (uint8_t*)malloc(plain_len);
    const size_t ct_cap = fenc_encrypt_max_size(plain_len, 65536U);
    uint8_t* cipher = (uint8_t*)malloc(ct_cap);
    uint8_t* out = (uint8_t*)malloc(plain_len);
    CHECK(plain != NULL && cipher != NULL && out != NULL);

    for (size_t i = 0; i < plain_len; ++i) {
        plain[i] = (uint8_t)((i * 131U + 17U) & 0xFFU);
    }

    fenc_encrypt_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.key_mode = FENC_KEY_RAW_256;
    eopts.chunk_size = 65536U;
    eopts.secret = key;
    eopts.secret_len = sizeof(key);

    /* Read in small 5000-byte steps to exercise partial-read buffering */
    mem_reader_state r_in = {plain, plain_len, 0U, 5000U, FENC_OK};
    mem_writer_state w_ct = {cipher, ct_cap, 0U, FENC_OK};
    fenc_reader reader = {mem_read, &r_in};
    fenc_writer writer = {mem_write, &w_ct};

    CHECK(fenc_encrypt_stream(ctx, &eopts, reader, writer) == FENC_OK);
    CHECK(w_ct.len == ct_cap);

    /* Inspect header */
    mem_reader_state r_hdr = {cipher, w_ct.len, 0U, 13U, FENC_OK};
    fenc_reader hdr_reader = {mem_read, &r_hdr};
    fenc_header_info info;
    memset(&info, 0, sizeof(info));
    CHECK(fenc_inspect_header(ctx, hdr_reader, &info) == FENC_OK);
    CHECK(info.version == 1U);
    CHECK(info.payload_mode == FENC_PAYLOAD_RAW_BLOB);
    CHECK(info.key_mode == FENC_KEY_RAW_256);
    CHECK(info.aead_id == FENC_AEAD_XCHACHA20_POLY1305);
    CHECK(info.compression_id == FENC_COMPRESSION_NONE);
    CHECK(info.chunk_size == 65536U);

    /* Decrypt stream with small reads */
    fenc_decrypt_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.key_mode = FENC_KEY_RAW_256;
    dopts.secret = key;
    dopts.secret_len = sizeof(key);

    mem_reader_state r_ct = {cipher, w_ct.len, 0U, 7777U, FENC_OK};
    mem_writer_state w_out = {out, plain_len, 0U, FENC_OK};
    fenc_reader ct_reader = {mem_read, &r_ct};
    fenc_writer out_writer = {mem_write, &w_out};

    CHECK(fenc_decrypt_stream(ctx, &dopts, ct_reader, out_writer) == FENC_OK);
    CHECK(w_out.len == plain_len);
    CHECK(memcmp(out, plain, plain_len) == 0);

    /* Verify stream (valid, wrong key, tampered) */
    mem_reader_state r_ver = {cipher, w_ct.len, 0U, 4096U, FENC_OK};
    fenc_reader ver_reader = {mem_read, &r_ver};
    CHECK(fenc_verify_stream(NULL, &dopts, ver_reader) == FENC_E_USAGE);
    CHECK(fenc_verify_stream(ctx, NULL, ver_reader) == FENC_E_USAGE);
    CHECK(fenc_verify_stream(ctx, &dopts, ver_reader) == FENC_OK);

    const uint8_t bad_key[32] = {0};
    fenc_decrypt_opts bad_ver_opts = dopts;
    bad_ver_opts.secret = bad_key;
    mem_reader_state r_ver_bad = {cipher, w_ct.len, 0U, 0U, FENC_OK};
    fenc_reader ver_bad_reader = {mem_read, &r_ver_bad};
    CHECK(fenc_verify_stream(ctx, &bad_ver_opts, ver_bad_reader) == FENC_E_AUTH);

    cipher[w_ct.len - 1U] ^= 0xFFU;
    mem_reader_state r_ver_tamper = {cipher, w_ct.len, 0U, 0U, FENC_OK};
    fenc_reader ver_tamper_reader = {mem_read, &r_ver_tamper};
    CHECK(fenc_verify_stream(ctx, &dopts, ver_tamper_reader) == FENC_E_AUTH);
    cipher[w_ct.len - 1U] ^= 0xFFU;

    /* Inject reader error -> must propagate FENC_E_IO */
    mem_reader_state r_err = {plain, plain_len, 0U, 0U, FENC_E_IO};
    mem_writer_state w_dummy = {cipher, ct_cap, 0U, FENC_OK};
    fenc_reader err_reader = {mem_read, &r_err};
    fenc_writer dummy_writer = {mem_write, &w_dummy};
    CHECK(fenc_encrypt_stream(ctx, &eopts, err_reader, dummy_writer) == FENC_E_IO);

    /* Inject writer error -> must propagate FENC_E_CANCELLED */
    mem_reader_state r_ok = {plain, 32U, 0U, 0U, FENC_OK};
    mem_writer_state w_err = {cipher, ct_cap, 0U, FENC_E_CANCELLED};
    fenc_reader ok_reader = {mem_read, &r_ok};
    fenc_writer err_writer = {mem_write, &w_err};
    CHECK(fenc_encrypt_stream(ctx, &eopts, ok_reader, err_writer) == FENC_E_CANCELLED);

    /* Truncated stream => error */
    mem_reader_state r_trunc = {cipher, 10U, 0U, 0U, FENC_OK};
    fenc_reader trunc_reader = {mem_read, &r_trunc};
    CHECK(fenc_inspect_header(ctx, trunc_reader, &info) == FENC_E_FORMAT);

    free(plain);
    free(cipher);
    free(out);
}

static void test_password_mode_and_mem_cap(fenc_ctx* ctx) {
    const uint8_t pw[] = "correct-horse-battery-staple";
    const size_t pw_len = sizeof(pw) - 1U;
    const uint8_t plain[] = "argon2id c-api test";
    const size_t plain_len = sizeof(plain) - 1U;

    const size_t ct_cap = fenc_encrypt_max_size(plain_len, 65536U);
    uint8_t cipher[512];
    size_t ct_written = 0;

    fenc_encrypt_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.key_mode = FENC_KEY_PASSWORD;
    eopts.chunk_size = 65536U;
    /* Fast valid Argon2id parameters for unit testing */
    eopts.kdf.mem_kib = 8192U;
    eopts.kdf.iterations = 1U;
    eopts.kdf.parallelism = 1U;
    eopts.secret = pw;
    eopts.secret_len = pw_len;

    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, ct_cap, &ct_written) ==
          FENC_OK);

    /* Header reflects KDF params */
    mem_reader_state r_hdr = {cipher, ct_written, 0U, 0U, FENC_OK};
    fenc_reader hdr_reader = {mem_read, &r_hdr};
    fenc_header_info info;
    CHECK(fenc_inspect_header(ctx, hdr_reader, &info) == FENC_OK);
    CHECK(info.key_mode == FENC_KEY_PASSWORD);
    CHECK(info.kdf.mem_kib == 8192U);
    CHECK(info.kdf.iterations == 1U);
    CHECK(info.kdf.parallelism == 1U);

    /* Hard max_mem_kib cap must reject before allocation */
    uint8_t out[64];
    size_t pt_written = 0;
    fenc_decrypt_opts capped;
    memset(&capped, 0, sizeof(capped));
    capped.key_mode = FENC_KEY_PASSWORD;
    capped.max_mem_kib = 4096U;
    capped.secret = pw;
    capped.secret_len = pw_len;
    CHECK(fenc_decrypt_buffer(ctx, &capped, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_E_NOMEM);

    /* Decrypt with sufficient cap succeeds */
    capped.max_mem_kib = 8192U;
    CHECK(fenc_decrypt_buffer(ctx, &capped, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_OK);
    CHECK(pt_written == plain_len);
    CHECK(memcmp(out, plain, plain_len) == 0);

    /* Wrong password fails */
    const uint8_t bad_pw[] = "wrong-passphrase";
    capped.secret = bad_pw;
    capped.secret_len = sizeof(bad_pw) - 1U;
    CHECK(fenc_decrypt_buffer(ctx, &capped, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_E_AUTH);

    /* Password + keyfile MFA round-trip */
    const uint8_t kf[] = "arbitrary-mfa-keyfile-bytes";
    const uint8_t bad_kf[] = "different-mfa-keyfile-bytes";
    eopts.keyfile = kf;
    eopts.keyfile_len = sizeof(kf) - 1U;
    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, ct_cap, &ct_written) ==
          FENC_OK);

    fenc_decrypt_opts mfa_dopts;
    memset(&mfa_dopts, 0, sizeof(mfa_dopts));
    mfa_dopts.key_mode = FENC_KEY_PASSWORD;
    mfa_dopts.max_mem_kib = 8192U;
    mfa_dopts.secret = pw;
    mfa_dopts.secret_len = pw_len;
    mfa_dopts.keyfile = kf;
    mfa_dopts.keyfile_len = sizeof(kf) - 1U;
    CHECK(fenc_decrypt_buffer(ctx, &mfa_dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_OK);
    CHECK(pt_written == plain_len && memcmp(out, plain, plain_len) == 0);

    mfa_dopts.keyfile = NULL;
    mfa_dopts.keyfile_len = 0U;
    CHECK(fenc_decrypt_buffer(ctx, &mfa_dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_E_AUTH);

    mfa_dopts.keyfile = bad_kf;
    mfa_dopts.keyfile_len = sizeof(bad_kf) - 1U;
    CHECK(fenc_decrypt_buffer(ctx, &mfa_dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_E_AUTH);
}

static void test_custom_allocator(void) {
    test_alloc_state st;
    memset(&st, 0, sizeof(st));
    fenc_allocator alloc = {tracked_alloc, tracked_free, &st};

    fenc_ctx* ctx = NULL;
    CHECK(fenc_ctx_create(&alloc, &ctx) == FENC_OK);
    CHECK(ctx != NULL);
    CHECK(st.alloc_calls > 0U);

    const uint8_t key[32] = {7};
    const uint8_t plain[] = "custom alloc";
    const size_t plain_len = sizeof(plain) - 1U;
    uint8_t cipher[512];
    uint8_t out[64];
    size_t ct_written = 0;
    size_t pt_written = 0;

    fenc_encrypt_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.key_mode = FENC_KEY_RAW_256;
    eopts.chunk_size = 65536U;
    eopts.secret = key;
    eopts.secret_len = sizeof(key);

    fenc_decrypt_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.key_mode = FENC_KEY_RAW_256;
    dopts.secret = key;
    dopts.secret_len = sizeof(key);

    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, sizeof(cipher), &ct_written) ==
          FENC_OK);
    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_OK);
    CHECK(pt_written == plain_len);
    CHECK(memcmp(out, plain, plain_len) == 0);

    fenc_ctx_destroy(ctx);
    CHECK(st.alloc_calls == st.free_calls);
    CHECK(st.bytes_live == 0U);

    /* OOM on ctx creation */
    st.fail_next = 1;
    fenc_ctx* oom_ctx = NULL;
    CHECK(fenc_ctx_create(&alloc, &oom_ctx) == FENC_E_NOMEM);
    CHECK(oom_ctx == NULL);
}

static void test_xwing_hybrid_pq(fenc_ctx* ctx) {
    uint8_t pk[FENC_XWING_PUBLIC_KEY_BYTES];
    uint8_t sk[FENC_XWING_SECRET_KEY_BYTES];
    uint8_t sk_wrong[FENC_XWING_SECRET_KEY_BYTES];
    uint8_t pk_wrong[FENC_XWING_PUBLIC_KEY_BYTES];

    CHECK(fenc_xwing_keypair(NULL, pk, sk) == FENC_E_USAGE);
    CHECK(fenc_xwing_keypair(ctx, NULL, sk) == FENC_E_USAGE);
    CHECK(fenc_xwing_keypair(ctx, pk, NULL) == FENC_E_USAGE);
    CHECK(fenc_xwing_keypair(ctx, pk, sk) == FENC_OK);
    CHECK(fenc_xwing_keypair(ctx, pk_wrong, sk_wrong) == FENC_OK);

    const uint8_t plain[] = "hybrid-pq-xwing-c-api";
    const size_t plain_len = sizeof(plain) - 1U;
    const size_t ct_cap = fenc_encrypt_max_size(plain_len, 65536U) + FENC_XWING_CIPHERTEXT_BYTES;
    uint8_t* cipher = (uint8_t*)malloc(ct_cap);
    uint8_t out[64];
    CHECK(cipher != NULL);

    fenc_encrypt_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.key_mode = FENC_KEY_HYBRID_XWING;
    eopts.chunk_size = 65536U;
    eopts.secret = pk;
    eopts.secret_len = sizeof(pk);

    size_t ct_written = 0;
    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, ct_cap, &ct_written) ==
          FENC_OK);
    CHECK(ct_written == ct_cap);

    fenc_decrypt_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.key_mode = FENC_KEY_HYBRID_XWING;
    dopts.secret = sk;
    dopts.secret_len = sizeof(sk);

    size_t pt_written = 0;
    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_OK);
    CHECK(pt_written == plain_len && memcmp(out, plain, plain_len) == 0);

    dopts.secret = sk_wrong;
    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, ct_written, out, sizeof(out), &pt_written) ==
          FENC_E_AUTH);

    free(cipher);
}

static void test_c_api_parity(fenc_ctx* ctx) {
    /* 1. AES-256-GCM routing via C ABI (succeeds when OpenSSL is built, else UNSUPPORTED) */
    const uint8_t key[32] = {7};
    const uint8_t msg[8] = {'c', '-', 'a', 'e', 's', '2', '5', '6'};
    const size_t ct_cap = fenc_encrypt_max_size(sizeof(msg), 65536U);
    uint8_t* ct = (uint8_t*)malloc(ct_cap);
    uint8_t pt[8] = {0};
    CHECK(ct != NULL);
    if (ct != NULL) {
        fenc_encrypt_opts eo;
        memset(&eo, 0, sizeof(eo));
        eo.key_mode = FENC_KEY_RAW_256;
        eo.aead_id = FENC_AEAD_AES256_GCM;
        eo.compression_id = FENC_COMPRESSION_ZSTD;
        eo.chunk_size = 65536U;
        eo.secret = key;
        eo.secret_len = sizeof(key);
        size_t written = 0;
        const fenc_error rc = fenc_encrypt_buffer(ctx, &eo, msg, sizeof(msg), ct, ct_cap, &written);
        if (rc == FENC_OK) {
            fenc_decrypt_opts dopts;
            memset(&dopts, 0, sizeof(dopts));
            dopts.key_mode = FENC_KEY_RAW_256;
            dopts.secret = key;
            dopts.secret_len = sizeof(key);
            size_t pt_len = 0;
            CHECK(fenc_decrypt_buffer(ctx, &dopts, ct, written, pt, sizeof(pt), &pt_len) ==
                  FENC_OK);
            CHECK(pt_len == sizeof(msg) && memcmp(pt, msg, sizeof(msg)) == 0);
        } else {
            CHECK(rc == FENC_E_UNSUPPORTED);
        }
        free(ct);
    }

    /* 2. PQ signatures (ML-DSA-44) */
    const size_t sig_pk_len = fenc_sig_public_key_bytes(FENC_SIG_ML_DSA_44);
    const size_t sig_sk_len = fenc_sig_secret_key_bytes(FENC_SIG_ML_DSA_44);
#if defined(FENC_TEST_EXPECT_SIGN)
    CHECK(sig_pk_len > 0U && sig_sk_len > 0U);
#endif
    if (sig_pk_len > 0U && sig_sk_len > 0U) {
        uint8_t* pk = (uint8_t*)malloc(sig_pk_len);
        uint8_t* sk = (uint8_t*)malloc(sig_sk_len);
        uint8_t sig_buf[4096];
        CHECK(pk != NULL && sk != NULL);
        if (pk != NULL && sk != NULL) {
            CHECK(fenc_sig_keypair(ctx, FENC_SIG_ML_DSA_44, pk, sig_pk_len, sk, sig_sk_len) ==
                  FENC_OK);
            mem_reader_state r_data = {msg, sizeof(msg), 0U, 0U, FENC_OK};
            mem_writer_state w_sig = {sig_buf, sizeof(sig_buf), 0U, FENC_OK};
            fenc_reader data_r = {mem_read, &r_data};
            fenc_writer sig_w = {mem_write, &w_sig};
            CHECK(fenc_sign_stream(ctx, FENC_SIG_ML_DSA_44, sk, sig_sk_len, data_r, sig_w) ==
                  FENC_OK);
            mem_reader_state r_data2 = {msg, sizeof(msg), 0U, 0U, FENC_OK};
            mem_reader_state r_sig = {sig_buf, w_sig.len, 0U, 0U, FENC_OK};
            fenc_reader data_r2 = {mem_read, &r_data2};
            fenc_reader sig_r = {mem_read, &r_sig};
            CHECK(fenc_verify_sig_stream(ctx, FENC_SIG_ML_DSA_44, pk, sig_pk_len, data_r2, sig_r) ==
                  FENC_OK);
            free(pk);
            free(sk);
        }
    }

    /* 3. PQ KEM (ML-KEM-768) */
    const size_t kem_pk_len = fenc_kem_public_key_bytes(FENC_KEM_ML_KEM_768);
    const size_t kem_sk_len = fenc_kem_secret_key_bytes(FENC_KEM_ML_KEM_768);
    const size_t kem_ct_len = fenc_kem_ciphertext_bytes(FENC_KEM_ML_KEM_768);
#if defined(FENC_TEST_EXPECT_MLKEM)
    CHECK(kem_pk_len > 0U && kem_sk_len > 0U && kem_ct_len > 0U);
#endif
    if (kem_pk_len > 0U && kem_sk_len > 0U && kem_ct_len > 0U) {
        uint8_t* pk = (uint8_t*)malloc(kem_pk_len);
        uint8_t* sk = (uint8_t*)malloc(kem_sk_len);
        uint8_t* kct = (uint8_t*)malloc(kem_ct_len);
        uint8_t ss1[32] = {0};
        uint8_t ss2[32] = {0};
        CHECK(pk != NULL && sk != NULL && kct != NULL);
        if (pk != NULL && sk != NULL && kct != NULL) {
            CHECK(fenc_kem_keypair(ctx, FENC_KEM_ML_KEM_768, pk, kem_pk_len, sk, kem_sk_len) ==
                  FENC_OK);
            CHECK(fenc_kem_encapsulate(ctx, FENC_KEM_ML_KEM_768, pk, kem_pk_len, kct, kem_ct_len,
                                       ss1, sizeof(ss1)) == FENC_OK);
            CHECK(fenc_kem_decapsulate(ctx, FENC_KEM_ML_KEM_768, sk, kem_sk_len, kct, kem_ct_len,
                                       ss2, sizeof(ss2)) == FENC_OK);
            CHECK(memcmp(ss1, ss2, sizeof(ss1)) == 0);
            free(pk);
            free(sk);
            free(kct);
        }
    }

    /* 4. Streaming compression */
    {
        uint8_t src[64];
        memset(src, 'A', sizeof(src));
        uint8_t zbuf[128];
        uint8_t out[64];
        mem_reader_state rs = {src, sizeof(src), 0U, 0U, FENC_OK};
        mem_writer_state wz = {zbuf, sizeof(zbuf), 0U, FENC_OK};
        fenc_reader r = {mem_read, &rs};
        fenc_writer w = {mem_write, &wz};
        const fenc_error zrc = fenc_compress_stream(ctx, r, w, 0);
#if defined(FENC_TEST_EXPECT_COMPRESS)
        CHECK(zrc == FENC_OK);
#endif
        if (zrc == FENC_OK) {
            mem_reader_state rz = {zbuf, wz.len, 0U, 0U, FENC_OK};
            mem_writer_state wo = {out, sizeof(out), 0U, FENC_OK};
            fenc_reader r2 = {mem_read, &rz};
            fenc_writer w2 = {mem_write, &wo};
            CHECK(fenc_decompress_stream(ctx, r2, w2, sizeof(out)) == FENC_OK);
            CHECK(wo.len == sizeof(src) && memcmp(out, src, sizeof(src)) == 0);
        } else {
            CHECK(zrc == FENC_E_UNSUPPORTED);
        }
    }

    /* 5. Reed-Solomon ECC (2 data + 1 parity) */
    {
        uint8_t shards[3 * 8];
        memset(shards, 0, sizeof(shards));
        for (size_t i = 0; i < 16; ++i) {
            shards[i] = (uint8_t)(i + 1U);
        }
        const fenc_error erc = fenc_ecc_encode(ctx, 2, 1, 8, shards, shards + 16);
#if defined(FENC_TEST_EXPECT_ECC)
        CHECK(erc == FENC_OK);
#endif
        if (erc == FENC_OK) {
            uint8_t saved[8];
            memcpy(saved, shards, 8);
            memset(shards, 0, 8);
            const uint8_t present[3] = {0, 1, 1};
            CHECK(fenc_ecc_reconstruct(ctx, 2, 1, 8, shards, present) == FENC_OK);
            CHECK(memcmp(shards, saved, 8) == 0);
            /* Overflowing shard_size must be rejected before span construction (FIND-003). */
            const uint8_t dummy_p[3] = {1, 1, 1};
            CHECK(fenc_ecc_encode(ctx, 2, 1, (size_t)-1, shards, shards + 16) == FENC_E_USAGE);
            CHECK(fenc_ecc_reconstruct(ctx, 2, 1, (size_t)-1, shards, dummy_p) == FENC_E_USAGE);
        } else {
            CHECK(erc == FENC_E_UNSUPPORTED);
        }
    }

    /* 6. Multi-recipient X-Wing envelope */
    {
        uint8_t pk[FENC_XWING_PUBLIC_KEY_BYTES];
        uint8_t sk[FENC_XWING_SECRET_KEY_BYTES];
        CHECK(fenc_xwing_keypair(ctx, pk, sk) == FENC_OK);
        uint8_t env_buf[131072];
        uint8_t pt_buf[16];
        mem_reader_state ri = {msg, sizeof(msg), 0U, 0U, FENC_OK};
        mem_writer_state we = {env_buf, sizeof(env_buf), 0U, FENC_OK};
        fenc_reader r = {mem_read, &ri};
        fenc_writer w = {mem_write, &we};
        const fenc_error evrc = fenc_envelope_encrypt(ctx, 65536U, FENC_AEAD_XCHACHA20_POLY1305,
                                                      FENC_COMPRESSION_NONE, pk, 1, r, w);
#if defined(FENC_TEST_EXPECT_ENVELOPE)
        CHECK(evrc == FENC_OK);
#endif
        if (evrc == FENC_OK) {
            mem_reader_state re = {env_buf, we.len, 0U, 0U, FENC_OK};
            mem_writer_state wp = {pt_buf, sizeof(pt_buf), 0U, FENC_OK};
            fenc_reader r2 = {mem_read, &re};
            fenc_writer w2 = {mem_write, &wp};
            CHECK(fenc_envelope_decrypt(ctx, sk, r2, w2) == FENC_OK);
            CHECK(wp.len == sizeof(msg) && memcmp(pt_buf, msg, sizeof(msg)) == 0);
        } else {
            CHECK(evrc == FENC_E_UNSUPPORTED);
        }
    }
}

static void test_messaging_c_api(fenc_ctx* ctx) {
    const uint8_t ikm[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    const uint8_t ctx_label[] = "c-api-chain";
    uint8_t chain_key[32];
    CHECK(fenc_kdf_derive_subkey(ctx, ikm, sizeof(ikm), ctx_label, sizeof(ctx_label) - 1U, 0U,
                                 chain_key) == FENC_OK);
    CHECK(fenc_kdf_derive_subkey(ctx, NULL, 0U, ctx_label, sizeof(ctx_label) - 1U, 0U, chain_key) ==
          FENC_E_USAGE);

    uint8_t okm[64];
    const uint8_t info[] = "expand";
    CHECK(fenc_kdf_expand(ctx, chain_key, sizeof(chain_key), info, sizeof(info) - 1U, okm,
                          sizeof(okm)) == FENC_OK);
    CHECK(fenc_kdf_expand(ctx, chain_key, sizeof(chain_key), info, sizeof(info) - 1U, okm,
                          FENC_KDF_MAX_EXPAND_BYTES + 1U) == FENC_E_USAGE);

    fenc_ratchet* r1 = NULL;
    fenc_ratchet* r2 = NULL;
    CHECK(fenc_ratchet_create(ctx, chain_key, &r1) == FENC_OK && r1 != NULL);
    CHECK(fenc_ratchet_create(ctx, chain_key, &r2) == FENC_OK && r2 != NULL);
    CHECK(fenc_ratchet_step(r1) == 0U);

    uint8_t mk1[32];
    uint8_t mk2[32];
    CHECK(fenc_ratchet_next_message_key(ctx, r1, mk1) == FENC_OK);
    CHECK(fenc_ratchet_next_message_key(ctx, r2, mk2) == FENC_OK);
    CHECK(fenc_ratchet_step(r1) == 1U);
    CHECK(memcmp(mk1, mk2, sizeof(mk1)) == 0);

    CHECK(fenc_aead_nonce_bytes(FENC_AEAD_XCHACHA20_POLY1305) == 24U);
    CHECK(fenc_aead_nonce_bytes(FENC_AEAD_AES256_GCM) == 12U);

    const uint8_t nonce[24] = {9};
    const uint8_t aad[] = "header";
    const uint8_t pt[] = "packet payload";
    uint8_t ct[sizeof(pt) + FENC_PACKET_TAG_BYTES];
    uint8_t out[sizeof(pt)];
    size_t ct_len = 0U;
    size_t pt_len = 0U;

    CHECK(fenc_aead_seal(ctx, FENC_AEAD_XCHACHA20_POLY1305, mk1, nonce, sizeof(nonce), aad,
                         sizeof(aad) - 1U, pt, sizeof(pt) - 1U, ct, sizeof(ct),
                         &ct_len) == FENC_OK);
    CHECK(ct_len == (sizeof(pt) - 1U) + FENC_PACKET_TAG_BYTES);

    CHECK(fenc_aead_open(ctx, FENC_AEAD_XCHACHA20_POLY1305, mk2, nonce, sizeof(nonce), aad,
                         sizeof(aad) - 1U, ct, ct_len, out, sizeof(out), &pt_len) == FENC_OK);
    CHECK(pt_len == sizeof(pt) - 1U && memcmp(out, pt, pt_len) == 0);

    ct[0] ^= 0x01U;
    CHECK(fenc_aead_open(ctx, FENC_AEAD_XCHACHA20_POLY1305, mk2, nonce, sizeof(nonce), aad,
                         sizeof(aad) - 1U, ct, ct_len, out, sizeof(out), &pt_len) == FENC_E_AUTH);

    fenc_ratchet_destroy(r1);
    fenc_ratchet_destroy(r2);
    fenc_ratchet_destroy(NULL);
}

#if defined(_WIN32) || !defined(__EMSCRIPTEN__)
typedef struct concurrent_worker_arg {
    fenc_ctx* ctx;
    uint8_t thread_id;
    int failures;
} concurrent_worker_arg;

static void run_concurrent_worker(concurrent_worker_arg* arg) {
    uint8_t key[32];
    uint8_t bad_key[32];
    uint8_t plain[128];
    uint8_t cipher[512];
    uint8_t out[128];

    memset(key, (int)(0x30U + arg->thread_id), sizeof(key));
    memset(bad_key, (int)(0xA0U + arg->thread_id), sizeof(bad_key));
    for (size_t i = 0; i < sizeof(plain); ++i) {
        plain[i] = (uint8_t)((i * 7U + arg->thread_id) & 0xFFU);
    }

    fenc_encrypt_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.key_mode = FENC_KEY_RAW_256;
    eopts.chunk_size = 65536U;
    eopts.secret = key;
    eopts.secret_len = sizeof(key);

    fenc_decrypt_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.key_mode = FENC_KEY_RAW_256;
    dopts.secret = key;
    dopts.secret_len = sizeof(key);

    fenc_decrypt_opts bad_dopts = dopts;
    bad_dopts.secret = bad_key;

    for (int iter = 0; iter < 32; ++iter) {
        size_t ct_len = 0U;
        size_t pt_len = 0U;
        if (fenc_encrypt_buffer(arg->ctx, &eopts, plain, sizeof(plain), cipher, sizeof(cipher),
                                &ct_len) != FENC_OK) {
            ++arg->failures;
        }
        if (fenc_decrypt_buffer(arg->ctx, &dopts, cipher, ct_len, out, sizeof(out), &pt_len) !=
                FENC_OK ||
            pt_len != sizeof(plain) || memcmp(out, plain, sizeof(plain)) != 0) {
            ++arg->failures;
        }
        if (fenc_decrypt_buffer(arg->ctx, &bad_dopts, cipher, ct_len, out, sizeof(out), &pt_len) !=
            FENC_E_AUTH) {
            ++arg->failures;
        }
        const char* msg = fenc_ctx_last_error(arg->ctx);
        if (msg == NULL || msg[0] == '\0') {
            ++arg->failures;
        }
    }
}

#if defined(_WIN32)
static DWORD WINAPI concurrent_worker_entry(LPVOID raw) {
    run_concurrent_worker((concurrent_worker_arg*)raw);
    return 0U;
}
#else
static void* concurrent_worker_entry(void* raw) {
    run_concurrent_worker((concurrent_worker_arg*)raw);
    return NULL;
}
#endif

static void test_concurrent_shared_ctx(fenc_ctx* ctx) {
    enum { N_THREADS = 4 };
    concurrent_worker_arg args[N_THREADS];
    for (int i = 0; i < N_THREADS; ++i) {
        args[i].ctx = ctx;
        args[i].thread_id = (uint8_t)i;
        args[i].failures = 0;
    }

#if defined(_WIN32)
    HANDLE threads[N_THREADS];
    for (int i = 0; i < N_THREADS; ++i) {
        threads[i] = CreateThread(NULL, 0, concurrent_worker_entry, &args[i], 0, NULL);
        CHECK(threads[i] != NULL);
    }
    for (int i = 0; i < N_THREADS; ++i) {
        if (threads[i] != NULL) {
            (void)WaitForSingleObject(threads[i], INFINITE);
            CloseHandle(threads[i]);
        }
    }
#else
    pthread_t threads[N_THREADS];
    int created[N_THREADS];
    for (int i = 0; i < N_THREADS; ++i) {
        created[i] = (pthread_create(&threads[i], NULL, concurrent_worker_entry, &args[i]) == 0);
        CHECK(created[i]);
    }
    for (int i = 0; i < N_THREADS; ++i) {
        if (created[i]) {
            (void)pthread_join(threads[i], NULL);
        }
    }
#endif

    for (int i = 0; i < N_THREADS; ++i) {
        CHECK(args[i].failures == 0);
    }
}
#endif

static void test_sans_io_sessions_c_api(fenc_ctx* ctx) {
    const uint8_t key[32] = {11, 22, 33, 44, 55, 66, 77, 88};
    uint8_t plain[4096];
    for (size_t i = 0; i < sizeof(plain); ++i) {
        plain[i] = (uint8_t)((i * 29U + 3U) & 0xFFU);
    }

    fenc_encrypt_opts eopts;
    memset(&eopts, 0, sizeof(eopts));
    eopts.key_mode = FENC_KEY_RAW_256;
    eopts.chunk_size = 65536U;
    eopts.secret = key;
    eopts.secret_len = sizeof(key);

    fenc_encrypt_session* es = NULL;
    CHECK(fenc_encrypt_session_create(NULL, &eopts, &es) == FENC_E_USAGE);
    CHECK(fenc_encrypt_session_create(ctx, &eopts, &es) == FENC_OK && es != NULL);

    uint8_t cipher[8192];
    size_t ct_len = 0U;
    size_t in_off = 0U;
    while (in_off < sizeof(plain)) {
        const size_t step = (sizeof(plain) - in_off) < 37U ? (sizeof(plain) - in_off) : 37U;
        uint8_t chunk[29];
        fenc_session_progress prog;
        memset(&prog, 0, sizeof(prog));
        CHECK(fenc_encrypt_session_update(ctx, es, plain + in_off, step, chunk, sizeof(chunk),
                                          &prog) == FENC_OK);
        in_off += prog.consumed;
        memcpy(cipher + ct_len, chunk, prog.produced);
        ct_len += prog.produced;
        while (prog.needs_more_output) {
            CHECK(fenc_encrypt_session_update(ctx, es, NULL, 0U, chunk, sizeof(chunk), &prog) ==
                  FENC_OK);
            memcpy(cipher + ct_len, chunk, prog.produced);
            ct_len += prog.produced;
        }
    }
    for (;;) {
        uint8_t chunk[29];
        fenc_session_progress prog;
        memset(&prog, 0, sizeof(prog));
        CHECK(fenc_encrypt_session_finish(ctx, es, chunk, sizeof(chunk), &prog) == FENC_OK);
        memcpy(cipher + ct_len, chunk, prog.produced);
        ct_len += prog.produced;
        if (prog.done) {
            break;
        }
    }
    fenc_encrypt_session_destroy(es);
    fenc_encrypt_session_destroy(NULL);

    fenc_decrypt_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.key_mode = FENC_KEY_RAW_256;
    dopts.secret = key;
    dopts.secret_len = sizeof(key);

    fenc_decrypt_session* ds = NULL;
    CHECK(fenc_decrypt_session_create(ctx, &dopts, &ds) == FENC_OK && ds != NULL);
    uint8_t out[4096];
    size_t pt_len = 0U;
    size_t ct_off = 0U;
    while (ct_off < ct_len) {
        const size_t step = (ct_len - ct_off) < 41U ? (ct_len - ct_off) : 41U;
        uint8_t chunk[23];
        fenc_session_progress prog;
        memset(&prog, 0, sizeof(prog));
        CHECK(fenc_decrypt_session_update(ctx, ds, cipher + ct_off, step, chunk, sizeof(chunk),
                                          &prog) == FENC_OK);
        ct_off += prog.consumed;
        memcpy(out + pt_len, chunk, prog.produced);
        pt_len += prog.produced;
        while (prog.needs_more_output) {
            CHECK(fenc_decrypt_session_update(ctx, ds, NULL, 0U, chunk, sizeof(chunk), &prog) ==
                  FENC_OK);
            memcpy(out + pt_len, chunk, prog.produced);
            pt_len += prog.produced;
        }
    }
    CHECK(fenc_decrypt_session_finish(ctx, ds) == FENC_OK);
    fenc_header_info sinfo;
    memset(&sinfo, 0, sizeof(sinfo));
    CHECK(fenc_decrypt_session_header_info(ctx, ds, &sinfo) == FENC_OK);
    CHECK(sinfo.key_mode == FENC_KEY_RAW_256 && sinfo.chunk_size == 65536U);
    CHECK(pt_len == sizeof(plain) && memcmp(out, plain, sizeof(plain)) == 0);
    fenc_decrypt_session_destroy(ds);
    fenc_decrypt_session_destroy(NULL);
}

static void test_v025_c_api_parity(fenc_ctx* ctx) {
    /* 1. X-Wing max encrypted size helper */
    const size_t base_max = fenc_encrypt_max_size(128U, 65536U);
    const size_t xw_max = fenc_encrypt_max_size_for_mode(128U, 65536U, FENC_KEY_HYBRID_XWING);
    CHECK(xw_max == base_max + FENC_XWING_CIPHERTEXT_BYTES);

    /* 2. Base64 & PEM-style ASCII armor (always available in fenc_core) */
    {
        const uint8_t raw[] = "fenc-c11-ct-simd-base64-armor-parity!";
        const size_t b64_sz = fenc_base64_encoded_size(sizeof(raw));
        char b64[128];
        uint8_t dec[64];
        size_t w1 = 0U, w2 = 0U;
        CHECK(b64_sz > 0U && b64_sz < sizeof(b64));
        CHECK(fenc_base64_encode(ctx, raw, sizeof(raw), b64, sizeof(b64), &w1) == FENC_OK);
        CHECK(w1 == b64_sz);
        CHECK(fenc_base64_max_decoded_size(w1) >= sizeof(raw));
        CHECK(fenc_base64_decode(ctx, b64, w1, dec, sizeof(dec), &w2) == FENC_OK);
        CHECK(w2 == sizeof(raw) && memcmp(dec, raw, sizeof(raw)) == 0);

        const size_t arm_sz = fenc_armor_encoded_size("FENC TEST", sizeof(raw));
        char arm[256];
        size_t aw1 = 0U, aw2 = 0U;
        CHECK(arm_sz > 0U && arm_sz < sizeof(arm));
        CHECK(fenc_armor_encode(ctx, "FENC TEST", raw, sizeof(raw), arm, sizeof(arm), &aw1) ==
              FENC_OK);
        CHECK(aw1 == arm_sz);
        CHECK(fenc_armor_decode(ctx, "FENC TEST", arm, aw1, dec, sizeof(dec), &aw2) == FENC_OK);
        CHECK(aw2 == sizeof(raw) && memcmp(dec, raw, sizeof(raw)) == 0);
        CHECK(fenc_armor_decode(ctx, "WRONG LABEL", arm, aw1, dec, sizeof(dec), &aw2) ==
              FENC_E_FORMAT);
    }

    /* 3. Embedded sign + verify + unwrap stream (when OpenSSL is enabled) */
#if defined(FENC_TEST_EXPECT_SIGN)
    {
        const uint8_t msg[] = "embedded-c11";
        const size_t pk_len = fenc_sig_public_key_bytes(FENC_SIG_ML_DSA_44);
        const size_t sk_len = fenc_sig_secret_key_bytes(FENC_SIG_ML_DSA_44);
        uint8_t* pk = (uint8_t*)malloc(pk_len);
        uint8_t* sk = (uint8_t*)malloc(sk_len);
        uint8_t wrapped[4096];
        uint8_t unwrapped[64];
        CHECK(pk != NULL && sk != NULL);
        if (pk != NULL && sk != NULL) {
            CHECK(fenc_sig_keypair(ctx, FENC_SIG_ML_DSA_44, pk, pk_len, sk, sk_len) == FENC_OK);
            mem_reader_state r_in = {msg, sizeof(msg), 0U, 0U, FENC_OK};
            mem_writer_state w_emb = {wrapped, sizeof(wrapped), 0U, FENC_OK};
            fenc_reader in_r = {mem_read, &r_in};
            fenc_writer emb_w = {mem_write, &w_emb};
            CHECK(fenc_sign_embedded_stream(ctx, FENC_SIG_ML_DSA_44, sk, sk_len, sizeof(msg), in_r,
                                            emb_w) == FENC_OK);
            mem_reader_state r_ver = {wrapped, w_emb.len, 0U, 0U, FENC_OK};
            fenc_reader ver_r = {mem_read, &r_ver};
            CHECK(fenc_verify_embedded_stream(ctx, FENC_SIG_ML_DSA_44, pk, pk_len, ver_r) ==
                  FENC_OK);
            mem_reader_state r_unw = {wrapped, w_emb.len, 0U, 0U, FENC_OK};
            mem_writer_state w_out = {unwrapped, sizeof(unwrapped), 0U, FENC_OK};
            fenc_reader unw_r = {mem_read, &r_unw};
            fenc_writer out_w = {mem_write, &w_out};
            CHECK(fenc_unwrap_embedded_stream(ctx, FENC_SIG_ML_DSA_44, pk, pk_len, unw_r, out_w) ==
                  FENC_OK);
            CHECK(w_out.len == sizeof(msg) && memcmp(unwrapped, msg, sizeof(msg)) == 0);
            free(pk);
            free(sk);
        }
    }
#endif

    /* 4. Multi-worker compression */
#if defined(FENC_TEST_EXPECT_COMPRESS)
    {
        uint8_t src[512];
        uint8_t cmp[1024];
        uint8_t out[512];
        memset(src, 'Z', sizeof(src));
        mem_reader_state rs = {src, sizeof(src), 0U, 0U, FENC_OK};
        mem_writer_state wc = {cmp, sizeof(cmp), 0U, FENC_OK};
        fenc_reader r1 = {mem_read, &rs};
        fenc_writer w1 = {mem_write, &wc};
        CHECK(fenc_compress_stream_mt(ctx, r1, w1, 3, 2) == FENC_OK);
        mem_reader_state rc = {cmp, wc.len, 0U, 0U, FENC_OK};
        mem_writer_state wo = {out, sizeof(out), 0U, FENC_OK};
        fenc_reader r2 = {mem_read, &rc};
        fenc_writer w2 = {mem_write, &wo};
        CHECK(fenc_decompress_stream(ctx, r2, w2, sizeof(out)) == FENC_OK);
        CHECK(wo.len == sizeof(src) && memcmp(out, src, sizeof(src)) == 0);
    }
#endif

    /* 5. Seekable FSK2 container */
    {
        const uint8_t key[32] = {9};
        const size_t plain_len = 131072U + 17U;
        const size_t ct_cap = fenc_seekable_encrypted_size(plain_len, 65536U);
#if defined(FENC_TEST_EXPECT_SEEKABLE)
        CHECK(ct_cap > plain_len);
        uint8_t* plain = (uint8_t*)malloc(plain_len);
        uint8_t* ct = (uint8_t*)malloc(ct_cap);
        uint8_t* dec = (uint8_t*)malloc(plain_len);
        uint8_t* chunk1 = (uint8_t*)malloc(65536U);
        CHECK(plain != NULL && ct != NULL && dec != NULL && chunk1 != NULL);
        if (plain != NULL && ct != NULL && dec != NULL && chunk1 != NULL) {
            for (size_t i = 0U; i < plain_len; ++i) {
                plain[i] = (uint8_t)((i * 31U + 7U) & 0xFFU);
            }
            size_t ct_len = 0U, dec_len = 0U, c1_len = 0U;
            CHECK(fenc_seekable_encrypt_buffer(ctx, key, FENC_AEAD_XCHACHA20_POLY1305, 65536U,
                                               plain, plain_len, ct, ct_cap, 2U,
                                               &ct_len) == FENC_OK);
            CHECK(ct_len == ct_cap);
            CHECK(fenc_seekable_decrypt_buffer(ctx, key, ct, ct_len, dec, plain_len, 2U,
                                               &dec_len) == FENC_OK);
            CHECK(dec_len == plain_len && memcmp(dec, plain, plain_len) == 0);
            CHECK(fenc_seekable_decrypt_chunk(ctx, key, ct, ct_len, 1U, chunk1, 65536U, &c1_len) ==
                  FENC_OK);
            CHECK(c1_len == 65536U && memcmp(chunk1, plain + 65536U, 65536U) == 0);
        }
        free(plain);
        free(ct);
        free(dec);
        free(chunk1);
#else
        CHECK(ct_cap == 0U);
#endif
    }
}

int main(void) {
    test_metadata_and_null_guards();

    fenc_ctx* ctx = NULL;
    CHECK(fenc_ctx_create(NULL, &ctx) == FENC_OK);
    CHECK(ctx != NULL);

    if (ctx != NULL) {
        test_buffer_raw_key_and_errors(ctx);
        test_stream_inspect_and_io_errors(ctx);
        test_password_mode_and_mem_cap(ctx);
        test_xwing_hybrid_pq(ctx);
        test_c_api_parity(ctx);
        test_messaging_c_api(ctx);
        test_sans_io_sessions_c_api(ctx);
        test_v025_c_api_parity(ctx);
#if defined(_WIN32) || !defined(__EMSCRIPTEN__)
        test_concurrent_shared_ctx(ctx);
#endif
        fenc_ctx_destroy(ctx);
    }

    test_custom_allocator();
    return g_failures == 0 ? 0 : 1;
}
