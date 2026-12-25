/**
 * @file 07_c_api_consumer.c
 * @brief Minimal C11 consumer demonstrating the secondary fenc C ABI (fenc.h).
 */
#include <fenc/fenc.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct mem_reader_ctx {
    const uint8_t* data;
    size_t len;
    size_t pos;
} mem_reader_ctx;

static fenc_error mem_read(void* ctx, uint8_t* buf, size_t cap, size_t* out_read) {
    mem_reader_ctx* r = (mem_reader_ctx*)ctx;
    size_t avail = r->len - r->pos;
    size_t take = avail < cap ? avail : cap;
    if (take > 0) {
        memcpy(buf, r->data + r->pos, take);
        r->pos += take;
    }
    *out_read = take;
    return FENC_OK;
}

int main(void) {
    printf("fenc C ABI version: %s (%s)\n", fenc_version_string(), fenc_version_commit());

    fenc_ctx* ctx = NULL;
    fenc_error err = fenc_ctx_create(NULL, &ctx);
    if (err != FENC_OK) {
        fprintf(stderr, "fenc_ctx_create failed: %s\n", fenc_strerror(err));
        return 1;
    }

    uint8_t key[32];
    memset(key, 0x42, sizeof(key));

    const uint8_t plain[] = "Hello from C11 ABI!";
    const size_t plain_len = sizeof(plain) - 1;
    size_t max_ct = fenc_encrypt_max_size(plain_len, 65536U);
    uint8_t* cipher = (uint8_t*)malloc(max_ct);
    uint8_t* recovered = (uint8_t*)malloc(plain_len);
    if (!cipher || !recovered) {
        free(cipher);
        free(recovered);
        fenc_ctx_destroy(ctx);
        return 1;
    }

    fenc_encrypt_opts enc_opts;
    memset(&enc_opts, 0, sizeof(enc_opts));
    enc_opts.key_mode = FENC_KEY_RAW_256;
    enc_opts.chunk_size = 65536U;
    enc_opts.secret = key;
    enc_opts.secret_len = sizeof(key);

    size_t ct_len = 0;
    err = fenc_encrypt_buffer(ctx, &enc_opts, plain, plain_len, cipher, max_ct, &ct_len);
    if (err != FENC_OK) {
        fprintf(stderr, "fenc_encrypt_buffer failed: %s\n", fenc_ctx_last_error(ctx));
        free(cipher);
        free(recovered);
        fenc_ctx_destroy(ctx);
        return 1;
    }

    fenc_decrypt_opts dec_opts;
    memset(&dec_opts, 0, sizeof(dec_opts));
    dec_opts.key_mode = FENC_KEY_RAW_256;
    dec_opts.secret = key;
    dec_opts.secret_len = sizeof(key);

    mem_reader_ctx mr = {cipher, ct_len, 0};
    fenc_reader reader = {mem_read, &mr};
    err = fenc_verify_stream(ctx, &dec_opts, reader);
    if (err != FENC_OK) {
        fprintf(stderr, "fenc_verify_stream failed: %s\n", fenc_strerror(err));
        free(cipher);
        free(recovered);
        fenc_ctx_destroy(ctx);
        return 1;
    }

    size_t pt_len = 0;
    err = fenc_decrypt_buffer(ctx, &dec_opts, cipher, ct_len, recovered, plain_len, &pt_len);
    if (err != FENC_OK || pt_len != plain_len || memcmp(plain, recovered, plain_len) != 0) {
        fprintf(stderr, "fenc_decrypt_buffer mismatch\n");
        free(cipher);
        free(recovered);
        fenc_ctx_destroy(ctx);
        return 1;
    }

    uint8_t pk[FENC_XWING_PUBLIC_KEY_BYTES];
    uint8_t sk[FENC_XWING_SECRET_KEY_BYTES];
    err = fenc_xwing_keypair(ctx, pk, sk);
    if (err != FENC_OK) {
        fprintf(stderr, "fenc_xwing_keypair failed: %s\n", fenc_strerror(err));
        free(cipher);
        free(recovered);
        fenc_ctx_destroy(ctx);
        return 1;
    }

    fenc_memzero(sk, sizeof(sk));
    fenc_memzero(key, sizeof(key));
    free(cipher);
    free(recovered);
    fenc_ctx_destroy(ctx);
    printf("C11 ABI round-trip, verify_stream, and X-Wing keygen OK\n");
    return 0;
}
