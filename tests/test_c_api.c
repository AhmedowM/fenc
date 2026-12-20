#include <fenc/fenc.h>

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

static void check_impl(int cond, int line) {
    if (!cond) {
        fprintf(stderr, "test_c_api failure at line %d\n", line);
        ++g_failures;
    }
}

#define CHECK(cond) check_impl((cond), __LINE__)

int main(void) {
    CHECK(fenc_version_number() > 0U);
    CHECK(fenc_version_string() != NULL);
    CHECK(strcmp(fenc_strerror(FENC_OK), "ok") == 0);

    fenc_ctx* ctx = NULL;
    CHECK(fenc_ctx_create(NULL, &ctx) == FENC_OK);
    CHECK(ctx != NULL);

    const uint8_t key[32] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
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

    CHECK(fenc_encrypt_buffer(ctx, &eopts, plain, plain_len, cipher, max_ct, &ct_written) == FENC_OK);
    CHECK(ct_written == max_ct);

    uint8_t out[128];
    size_t pt_written = 0;

    fenc_decrypt_opts dopts;
    memset(&dopts, 0, sizeof(dopts));
    dopts.key_mode = FENC_KEY_RAW_256;
    dopts.secret = key;
    dopts.secret_len = sizeof(key);

    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, ct_written, out, sizeof(out), &pt_written) == FENC_OK);
    CHECK(pt_written == plain_len);
    CHECK(memcmp(out, plain, plain_len) == 0);

    /* Tamper check */
    cipher[ct_written - 1U] ^= 0x01U;
    CHECK(fenc_decrypt_buffer(ctx, &dopts, cipher, ct_written, out, sizeof(out), &pt_written) == FENC_E_AUTH);

    /* Safe wipe check */
    fenc_memzero(out, plain_len);
    for (size_t i = 0; i < plain_len; ++i) {
        CHECK(out[i] == 0U);
    }

    fenc_ctx_destroy(ctx);
    return g_failures == 0 ? 0 : 1;
}
