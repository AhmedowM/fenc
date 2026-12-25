#include <fenc/fenc.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    const uint8_t key[32] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
    };
    const uint8_t wrong_key[32] = {
        99, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
        17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
    };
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
    const uint8_t key[32] = {
        42, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
        16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31
    };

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
    const size_t ct_cap =
        fenc_encrypt_max_size(plain_len, 65536U) + FENC_XWING_CIPHERTEXT_BYTES;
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
        fenc_ctx_destroy(ctx);
    }

    test_custom_allocator();
    return g_failures == 0 ? 0 : 1;
}
