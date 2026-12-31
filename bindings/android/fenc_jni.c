#include <fenc.h>

#include <jni.h>
#include <stdint.h>
#include <stdlib.h>

JNIEXPORT jlong JNICALL Java_dev_fenc_Fenc_nativeCreate(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    fenc_ctx* ctx = NULL;
    if (fenc_ctx_create(NULL, &ctx) != FENC_OK) {
        return 0;
    }
    return (jlong)(uintptr_t)ctx;
}

JNIEXPORT void JNICALL Java_dev_fenc_Fenc_nativeDestroy(JNIEnv* env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
    if (handle != 0) {
        fenc_ctx_destroy((fenc_ctx*)(uintptr_t)handle);
    }
}

JNIEXPORT jstring JNICALL Java_dev_fenc_Fenc_nativeVersionString(JNIEnv* env, jclass clazz) {
    (void)clazz;
    return (*env)->NewStringUTF(env, fenc_version_string());
}

JNIEXPORT jstring JNICALL Java_dev_fenc_Fenc_nativeVersionCommit(JNIEnv* env, jclass clazz) {
    (void)clazz;
    return (*env)->NewStringUTF(env, fenc_version_commit());
}

JNIEXPORT jlong JNICALL Java_dev_fenc_Fenc_nativeEncryptMaxSize(JNIEnv* env, jclass clazz,
                                                                jlong plain_len, jint chunk_size,
                                                                jint key_mode) {
    (void)env;
    (void)clazz;
    if (plain_len < 0 || chunk_size < 0 || key_mode < 0 ||
        (uint64_t)plain_len > (uint64_t)SIZE_MAX) {
        return 0;
    }
    return (jlong)fenc_encrypt_max_size_for_mode((size_t)plain_len, (uint32_t)chunk_size,
                                                 (fenc_key_mode)key_mode);
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeEncryptBuffer(JNIEnv* env, jclass clazz,
                                                                    jlong handle,
                                                                    jbyteArray plain_arr,
                                                                    jbyteArray key_arr,
                                                                    jint aead_id, jint chunk_size) {
    (void)clazz;
    if (handle == 0 || plain_arr == NULL || key_arr == NULL || chunk_size < 0) {
        return NULL;
    }
    const jsize plain_len = (*env)->GetArrayLength(env, plain_arr);
    const jsize key_len = (*env)->GetArrayLength(env, key_arr);
    if (plain_len < 0 || key_len != 32) {
        return NULL;
    }
    const size_t max_ct =
        fenc_encrypt_max_size_for_mode((size_t)plain_len, (uint32_t)chunk_size, FENC_KEY_RAW_256);
    if (max_ct == 0U || max_ct > (size_t)INT32_MAX) {
        return NULL;
    }

    jbyte* plain = plain_len > 0 ? (*env)->GetByteArrayElements(env, plain_arr, NULL) : NULL;
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    uint8_t* out = (uint8_t*)malloc(max_ct);
    jbyteArray result = NULL;

    if (key != NULL && out != NULL && (plain_len == 0 || plain != NULL)) {
        fenc_encrypt_opts opts = {0};
        opts.key_mode = FENC_KEY_RAW_256;
        opts.aead_id = (fenc_aead_id)aead_id;
        opts.chunk_size = (uint32_t)chunk_size;
        opts.secret = (const uint8_t*)key;
        opts.secret_len = (size_t)key_len;
        size_t written = 0U;
        if (fenc_encrypt_buffer((fenc_ctx*)(uintptr_t)handle, &opts, (const uint8_t*)plain,
                                (size_t)plain_len, out, max_ct, &written) == FENC_OK &&
            written <= (size_t)INT32_MAX) {
            result = (*env)->NewByteArray(env, (jsize)written);
            if (result != NULL && written > 0U) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
            }
        }
    }

    if (out != NULL) {
        fenc_memzero(out, max_ct);
        free(out);
    }
    if (key != NULL)
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    if (plain != NULL)
        (*env)->ReleaseByteArrayElements(env, plain_arr, plain, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeDecryptBuffer(JNIEnv* env, jclass clazz,
                                                                    jlong handle,
                                                                    jbyteArray cipher_arr,
                                                                    jbyteArray key_arr) {
    (void)clazz;
    if (handle == 0 || cipher_arr == NULL || key_arr == NULL) {
        return NULL;
    }
    const jsize cipher_len = (*env)->GetArrayLength(env, cipher_arr);
    const jsize key_len = (*env)->GetArrayLength(env, key_arr);
    if (cipher_len <= 0 || key_len != 32) {
        return NULL;
    }

    jbyte* cipher = (*env)->GetByteArrayElements(env, cipher_arr, NULL);
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    uint8_t* out = (uint8_t*)malloc((size_t)cipher_len);
    jbyteArray result = NULL;

    if (cipher != NULL && key != NULL && out != NULL) {
        fenc_decrypt_opts opts = {0};
        opts.key_mode = FENC_KEY_RAW_256;
        opts.secret = (const uint8_t*)key;
        opts.secret_len = (size_t)key_len;
        size_t written = 0U;
        if (fenc_decrypt_buffer((fenc_ctx*)(uintptr_t)handle, &opts, (const uint8_t*)cipher,
                                (size_t)cipher_len, out, (size_t)cipher_len, &written) == FENC_OK &&
            written <= (size_t)INT32_MAX) {
            result = (*env)->NewByteArray(env, (jsize)written);
            if (result != NULL && written > 0U) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
            }
        }
    }

    if (out != NULL) {
        fenc_memzero(out, (size_t)cipher_len);
        free(out);
    }
    if (key != NULL)
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    if (cipher != NULL)
        (*env)->ReleaseByteArrayElements(env, cipher_arr, cipher, JNI_ABORT);
    return result;
}

JNIEXPORT jint JNICALL Java_dev_fenc_Fenc_nativeXWingKeypair(JNIEnv* env, jclass clazz,
                                                             jlong handle, jbyteArray out_pk,
                                                             jbyteArray out_sk) {
    (void)clazz;
    if (handle == 0 || out_pk == NULL || out_sk == NULL) {
        return (jint)FENC_E_USAGE;
    }
    if ((*env)->GetArrayLength(env, out_pk) < (jsize)FENC_XWING_PUBLIC_KEY_BYTES ||
        (*env)->GetArrayLength(env, out_sk) < (jsize)FENC_XWING_SECRET_KEY_BYTES) {
        return (jint)FENC_E_USAGE;
    }

    uint8_t pk[FENC_XWING_PUBLIC_KEY_BYTES];
    uint8_t sk[FENC_XWING_SECRET_KEY_BYTES];
    const fenc_error rc = fenc_xwing_keypair((fenc_ctx*)(uintptr_t)handle, pk, sk);
    if (rc == FENC_OK) {
        (*env)->SetByteArrayRegion(env, out_pk, 0, (jsize)FENC_XWING_PUBLIC_KEY_BYTES,
                                   (const jbyte*)pk);
        (*env)->SetByteArrayRegion(env, out_sk, 0, (jsize)FENC_XWING_SECRET_KEY_BYTES,
                                   (const jbyte*)sk);
    }
    fenc_memzero(sk, sizeof(sk));
    return (jint)rc;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeAeadSeal(
    JNIEnv* env, jclass clazz, jlong handle, jint aead_id, jbyteArray key_arr, jbyteArray nonce_arr,
    jbyteArray aad_arr, jbyteArray plain_arr) {
    (void)clazz;
    if (handle == 0 || key_arr == NULL || nonce_arr == NULL || plain_arr == NULL) {
        return NULL;
    }
    const jsize key_len = (*env)->GetArrayLength(env, key_arr);
    const jsize nonce_len = (*env)->GetArrayLength(env, nonce_arr);
    const jsize aad_len = aad_arr != NULL ? (*env)->GetArrayLength(env, aad_arr) : 0;
    const jsize plain_len = (*env)->GetArrayLength(env, plain_arr);
    if (key_len != 32 || nonce_len <= 0 || plain_len < 0 ||
        (size_t)plain_len > (size_t)INT32_MAX - FENC_PACKET_TAG_BYTES) {
        return NULL;
    }
    const size_t cap = (size_t)plain_len + FENC_PACKET_TAG_BYTES;
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    jbyte* nonce = (*env)->GetByteArrayElements(env, nonce_arr, NULL);
    jbyte* aad =
        (aad_arr != NULL && aad_len > 0) ? (*env)->GetByteArrayElements(env, aad_arr, NULL) : NULL;
    jbyte* plain = plain_len > 0 ? (*env)->GetByteArrayElements(env, plain_arr, NULL) : NULL;
    uint8_t* out = (uint8_t*)malloc(cap);
    jbyteArray result = NULL;

    if (key != NULL && nonce != NULL && out != NULL) {
        size_t written = 0U;
        if (fenc_aead_seal((fenc_ctx*)(uintptr_t)handle, (fenc_aead_id)aead_id, (const uint8_t*)key,
                           (const uint8_t*)nonce, (size_t)nonce_len, (const uint8_t*)aad,
                           (size_t)aad_len, (const uint8_t*)plain, (size_t)plain_len, out, cap,
                           &written) == FENC_OK) {
            result = (*env)->NewByteArray(env, (jsize)written);
            if (result != NULL && written > 0U) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
            }
        }
    }

    if (out != NULL) {
        fenc_memzero(out, cap);
        free(out);
    }
    if (plain != NULL)
        (*env)->ReleaseByteArrayElements(env, plain_arr, plain, JNI_ABORT);
    if (aad != NULL)
        (*env)->ReleaseByteArrayElements(env, aad_arr, aad, JNI_ABORT);
    if (nonce != NULL)
        (*env)->ReleaseByteArrayElements(env, nonce_arr, nonce, JNI_ABORT);
    if (key != NULL)
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeAeadOpen(
    JNIEnv* env, jclass clazz, jlong handle, jint aead_id, jbyteArray key_arr, jbyteArray nonce_arr,
    jbyteArray aad_arr, jbyteArray cipher_arr) {
    (void)clazz;
    if (handle == 0 || key_arr == NULL || nonce_arr == NULL || cipher_arr == NULL) {
        return NULL;
    }
    const jsize key_len = (*env)->GetArrayLength(env, key_arr);
    const jsize nonce_len = (*env)->GetArrayLength(env, nonce_arr);
    const jsize aad_len = aad_arr != NULL ? (*env)->GetArrayLength(env, aad_arr) : 0;
    const jsize cipher_len = (*env)->GetArrayLength(env, cipher_arr);
    if (key_len != 32 || nonce_len <= 0 || (size_t)cipher_len < FENC_PACKET_TAG_BYTES) {
        return NULL;
    }
    const size_t cap = (size_t)cipher_len - FENC_PACKET_TAG_BYTES;
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    jbyte* nonce = (*env)->GetByteArrayElements(env, nonce_arr, NULL);
    jbyte* aad =
        (aad_arr != NULL && aad_len > 0) ? (*env)->GetByteArrayElements(env, aad_arr, NULL) : NULL;
    jbyte* cipher = (*env)->GetByteArrayElements(env, cipher_arr, NULL);
    uint8_t* out = cap > 0U ? (uint8_t*)malloc(cap) : NULL;
    jbyteArray result = NULL;

    if (key != NULL && nonce != NULL && cipher != NULL && (cap == 0U || out != NULL)) {
        size_t written = 0U;
        if (fenc_aead_open((fenc_ctx*)(uintptr_t)handle, (fenc_aead_id)aead_id, (const uint8_t*)key,
                           (const uint8_t*)nonce, (size_t)nonce_len, (const uint8_t*)aad,
                           (size_t)aad_len, (const uint8_t*)cipher, (size_t)cipher_len, out, cap,
                           &written) == FENC_OK) {
            result = (*env)->NewByteArray(env, (jsize)written);
            if (result != NULL && written > 0U) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
            }
        }
    }

    if (out != NULL) {
        fenc_memzero(out, cap);
        free(out);
    }
    if (cipher != NULL)
        (*env)->ReleaseByteArrayElements(env, cipher_arr, cipher, JNI_ABORT);
    if (aad != NULL)
        (*env)->ReleaseByteArrayElements(env, aad_arr, aad, JNI_ABORT);
    if (nonce != NULL)
        (*env)->ReleaseByteArrayElements(env, nonce_arr, nonce, JNI_ABORT);
    if (key != NULL)
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeKdfDeriveSubkey(
    JNIEnv* env, jclass clazz, jlong handle, jbyteArray ikm_arr, jbyteArray ctx_arr, jlong id) {
    (void)clazz;
    if (handle == 0 || ikm_arr == NULL) {
        return NULL;
    }
    const jsize ikm_len = (*env)->GetArrayLength(env, ikm_arr);
    const jsize ctx_len = ctx_arr != NULL ? (*env)->GetArrayLength(env, ctx_arr) : 0;
    if (ikm_len <= 0) {
        return NULL;
    }
    jbyte* ikm = (*env)->GetByteArrayElements(env, ikm_arr, NULL);
    jbyte* kctx =
        (ctx_arr != NULL && ctx_len > 0) ? (*env)->GetByteArrayElements(env, ctx_arr, NULL) : NULL;
    uint8_t out[32];
    jbyteArray result = NULL;
    if (ikm != NULL && fenc_kdf_derive_subkey((fenc_ctx*)(uintptr_t)handle, (const uint8_t*)ikm,
                                              (size_t)ikm_len, (const uint8_t*)kctx,
                                              (size_t)ctx_len, (uint64_t)id, out) == FENC_OK) {
        result = (*env)->NewByteArray(env, 32);
        if (result != NULL) {
            (*env)->SetByteArrayRegion(env, result, 0, 32, (const jbyte*)out);
        }
    }
    fenc_memzero(out, sizeof(out));
    if (kctx != NULL)
        (*env)->ReleaseByteArrayElements(env, ctx_arr, kctx, JNI_ABORT);
    if (ikm != NULL)
        (*env)->ReleaseByteArrayElements(env, ikm_arr, ikm, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeBase64Encode(JNIEnv* env, jclass clazz,
                                                                   jlong handle,
                                                                   jbyteArray raw_arr) {
    (void)clazz;
    if (handle == 0 || raw_arr == NULL) {
        return NULL;
    }
    const jsize raw_len = (*env)->GetArrayLength(env, raw_arr);
    if (raw_len < 0)
        return NULL;
    const size_t cap = fenc_base64_encoded_size((size_t)raw_len);
    if (raw_len > 0 && (cap == 0U || cap > (size_t)INT32_MAX))
        return NULL;
    jbyte* raw = raw_len > 0 ? (*env)->GetByteArrayElements(env, raw_arr, NULL) : NULL;
    char* out = cap > 0U ? (char*)malloc(cap) : NULL;
    jbyteArray result = NULL;
    size_t written = 0U;
    if ((raw_len == 0 || raw != NULL) && (cap == 0U || out != NULL) &&
        fenc_base64_encode((fenc_ctx*)(uintptr_t)handle, (const uint8_t*)raw, (size_t)raw_len, out,
                           cap, &written) == FENC_OK) {
        result = (*env)->NewByteArray(env, (jsize)written);
        if (result != NULL && written > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, cap);
        free(out);
    }
    if (raw != NULL)
        (*env)->ReleaseByteArrayElements(env, raw_arr, raw, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeBase64Decode(JNIEnv* env, jclass clazz,
                                                                   jlong handle,
                                                                   jbyteArray b64_arr) {
    (void)clazz;
    if (handle == 0 || b64_arr == NULL) {
        return NULL;
    }
    const jsize b64_len = (*env)->GetArrayLength(env, b64_arr);
    if (b64_len < 0)
        return NULL;
    const size_t cap = fenc_base64_max_decoded_size((size_t)b64_len);
    jbyte* b64 = b64_len > 0 ? (*env)->GetByteArrayElements(env, b64_arr, NULL) : NULL;
    uint8_t* out = cap > 0U ? (uint8_t*)malloc(cap) : NULL;
    jbyteArray result = NULL;
    size_t written = 0U;
    if ((b64_len == 0 || b64 != NULL) && (cap == 0U || out != NULL) &&
        fenc_base64_decode((fenc_ctx*)(uintptr_t)handle, (const char*)b64, (size_t)b64_len, out,
                           cap, &written) == FENC_OK) {
        result = (*env)->NewByteArray(env, (jsize)written);
        if (result != NULL && written > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, cap);
        free(out);
    }
    if (b64 != NULL)
        (*env)->ReleaseByteArrayElements(env, b64_arr, b64, JNI_ABORT);
    return result;
}

JNIEXPORT jlong JNICALL Java_dev_fenc_Fenc_nativeRatchetCreate(JNIEnv* env, jclass clazz,
                                                               jlong handle, jbyteArray key_arr) {
    (void)clazz;
    if (handle == 0 || key_arr == NULL || (*env)->GetArrayLength(env, key_arr) != 32) {
        return 0;
    }
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    fenc_ratchet* r = NULL;
    if (key != NULL) {
        (void)fenc_ratchet_create((fenc_ctx*)(uintptr_t)handle, (const uint8_t*)key, &r);
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    }
    return (jlong)(uintptr_t)r;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeRatchetNextKey(JNIEnv* env, jclass clazz,
                                                                     jlong ctx_h, jlong r_h) {
    (void)clazz;
    if (ctx_h == 0 || r_h == 0)
        return NULL;
    uint8_t out[32];
    jbyteArray result = NULL;
    if (fenc_ratchet_next_message_key((fenc_ctx*)(uintptr_t)ctx_h, (fenc_ratchet*)(uintptr_t)r_h,
                                      out) == FENC_OK) {
        result = (*env)->NewByteArray(env, 32);
        if (result != NULL) {
            (*env)->SetByteArrayRegion(env, result, 0, 32, (const jbyte*)out);
        }
    }
    fenc_memzero(out, sizeof(out));
    return result;
}

JNIEXPORT jlong JNICALL Java_dev_fenc_Fenc_nativeRatchetStep(JNIEnv* env, jclass clazz, jlong r_h) {
    (void)env;
    (void)clazz;
    return r_h == 0 ? 0 : (jlong)fenc_ratchet_step((const fenc_ratchet*)(uintptr_t)r_h);
}

JNIEXPORT void JNICALL Java_dev_fenc_Fenc_nativeRatchetDestroy(JNIEnv* env, jclass clazz,
                                                               jlong r_h) {
    (void)env;
    (void)clazz;
    if (r_h != 0)
        fenc_ratchet_destroy((fenc_ratchet*)(uintptr_t)r_h);
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeEncryptWithPassword(
    JNIEnv* env, jclass clazz, jlong handle, jbyteArray plain_arr, jbyteArray pw_arr,
    jbyteArray mfa_arr, jint aead_id, jint chunk_size, jint mem_kib, jint iterations,
    jint parallelism) {
    (void)clazz;
    if (handle == 0 || plain_arr == NULL || pw_arr == NULL || chunk_size < 0 || mem_kib < 0 ||
        iterations < 0 || parallelism < 0) {
        return NULL;
    }
    const jsize plain_len = (*env)->GetArrayLength(env, plain_arr);
    const jsize pw_len = (*env)->GetArrayLength(env, pw_arr);
    const jsize mfa_len = mfa_arr != NULL ? (*env)->GetArrayLength(env, mfa_arr) : 0;
    if (plain_len < 0 || pw_len <= 0 || mfa_len < 0)
        return NULL;
    const size_t max_ct =
        fenc_encrypt_max_size_for_mode((size_t)plain_len, (uint32_t)chunk_size, FENC_KEY_PASSWORD);
    if (max_ct == 0U || max_ct > (size_t)INT32_MAX)
        return NULL;

    jbyte* plain = plain_len > 0 ? (*env)->GetByteArrayElements(env, plain_arr, NULL) : NULL;
    jbyte* pw = (*env)->GetByteArrayElements(env, pw_arr, NULL);
    jbyte* mfa =
        (mfa_arr != NULL && mfa_len > 0) ? (*env)->GetByteArrayElements(env, mfa_arr, NULL) : NULL;
    uint8_t* out = (uint8_t*)malloc(max_ct);
    jbyteArray result = NULL;

    if (pw != NULL && out != NULL && (plain_len == 0 || plain != NULL)) {
        fenc_encrypt_opts opts = {0};
        opts.key_mode = FENC_KEY_PASSWORD;
        opts.aead_id = (fenc_aead_id)aead_id;
        opts.chunk_size = (uint32_t)chunk_size;
        opts.secret = (const uint8_t*)pw;
        opts.secret_len = (size_t)pw_len;
        opts.keyfile = (const uint8_t*)mfa;
        opts.keyfile_len = (size_t)mfa_len;
        opts.kdf.mem_kib = (uint32_t)mem_kib;
        opts.kdf.iterations = (uint32_t)iterations;
        opts.kdf.parallelism = (uint32_t)parallelism;
        size_t written = 0U;
        if (fenc_encrypt_buffer((fenc_ctx*)(uintptr_t)handle, &opts, (const uint8_t*)plain,
                                (size_t)plain_len, out, max_ct, &written) == FENC_OK &&
            written <= (size_t)INT32_MAX) {
            result = (*env)->NewByteArray(env, (jsize)written);
            if (result != NULL && written > 0U) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
            }
        }
    }

    if (out != NULL) {
        fenc_memzero(out, max_ct);
        free(out);
    }
    if (mfa != NULL)
        (*env)->ReleaseByteArrayElements(env, mfa_arr, mfa, JNI_ABORT);
    if (pw != NULL)
        (*env)->ReleaseByteArrayElements(env, pw_arr, pw, JNI_ABORT);
    if (plain != NULL)
        (*env)->ReleaseByteArrayElements(env, plain_arr, plain, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeDecryptWithPassword(
    JNIEnv* env, jclass clazz, jlong handle, jbyteArray cipher_arr, jbyteArray pw_arr,
    jbyteArray mfa_arr, jint max_mem_kib) {
    (void)clazz;
    if (handle == 0 || cipher_arr == NULL || pw_arr == NULL || max_mem_kib < 0)
        return NULL;
    const jsize cipher_len = (*env)->GetArrayLength(env, cipher_arr);
    const jsize pw_len = (*env)->GetArrayLength(env, pw_arr);
    const jsize mfa_len = mfa_arr != NULL ? (*env)->GetArrayLength(env, mfa_arr) : 0;
    if (cipher_len <= 0 || pw_len <= 0 || mfa_len < 0)
        return NULL;

    jbyte* cipher = (*env)->GetByteArrayElements(env, cipher_arr, NULL);
    jbyte* pw = (*env)->GetByteArrayElements(env, pw_arr, NULL);
    jbyte* mfa =
        (mfa_arr != NULL && mfa_len > 0) ? (*env)->GetByteArrayElements(env, mfa_arr, NULL) : NULL;
    uint8_t* out = (uint8_t*)malloc((size_t)cipher_len);
    jbyteArray result = NULL;

    if (cipher != NULL && pw != NULL && out != NULL) {
        fenc_decrypt_opts opts = {0};
        opts.key_mode = FENC_KEY_PASSWORD;
        opts.secret = (const uint8_t*)pw;
        opts.secret_len = (size_t)pw_len;
        opts.keyfile = (const uint8_t*)mfa;
        opts.keyfile_len = (size_t)mfa_len;
        opts.max_mem_kib = (uint32_t)max_mem_kib;
        size_t written = 0U;
        if (fenc_decrypt_buffer((fenc_ctx*)(uintptr_t)handle, &opts, (const uint8_t*)cipher,
                                (size_t)cipher_len, out, (size_t)cipher_len, &written) == FENC_OK &&
            written <= (size_t)INT32_MAX) {
            result = (*env)->NewByteArray(env, (jsize)written);
            if (result != NULL && written > 0U) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
            }
        }
    }

    if (out != NULL) {
        fenc_memzero(out, (size_t)cipher_len);
        free(out);
    }
    if (mfa != NULL)
        (*env)->ReleaseByteArrayElements(env, mfa_arr, mfa, JNI_ABORT);
    if (pw != NULL)
        (*env)->ReleaseByteArrayElements(env, pw_arr, pw, JNI_ABORT);
    if (cipher != NULL)
        (*env)->ReleaseByteArrayElements(env, cipher_arr, cipher, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeArmorEncode(JNIEnv* env, jclass clazz,
                                                                  jlong handle, jstring label_str,
                                                                  jbyteArray raw_arr) {
    (void)clazz;
    if (handle == 0 || label_str == NULL || raw_arr == NULL)
        return NULL;
    const jsize raw_len = (*env)->GetArrayLength(env, raw_arr);
    if (raw_len < 0)
        return NULL;
    const char* label = (*env)->GetStringUTFChars(env, label_str, NULL);
    if (label == NULL)
        return NULL;
    const size_t cap = fenc_armor_encoded_size(label, (size_t)raw_len);
    jbyteArray result = NULL;
    if (cap > 0U && cap <= (size_t)INT32_MAX) {
        jbyte* raw = raw_len > 0 ? (*env)->GetByteArrayElements(env, raw_arr, NULL) : NULL;
        char* out = (char*)malloc(cap);
        size_t written = 0U;
        if (out != NULL && (raw_len == 0 || raw != NULL) &&
            fenc_armor_encode((fenc_ctx*)(uintptr_t)handle, label, (const uint8_t*)raw,
                              (size_t)raw_len, out, cap, &written) == FENC_OK) {
            result = (*env)->NewByteArray(env, (jsize)written);
            if (result != NULL && written > 0U) {
                (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
            }
        }
        if (out != NULL) {
            fenc_memzero(out, cap);
            free(out);
        }
        if (raw != NULL)
            (*env)->ReleaseByteArrayElements(env, raw_arr, raw, JNI_ABORT);
    }
    (*env)->ReleaseStringUTFChars(env, label_str, label);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeArmorDecode(JNIEnv* env, jclass clazz,
                                                                  jlong handle, jstring label_str,
                                                                  jbyteArray armor_arr) {
    (void)clazz;
    if (handle == 0 || label_str == NULL || armor_arr == NULL)
        return NULL;
    const jsize armor_len = (*env)->GetArrayLength(env, armor_arr);
    if (armor_len < 0)
        return NULL;
    const char* label = (*env)->GetStringUTFChars(env, label_str, NULL);
    if (label == NULL)
        return NULL;
    const size_t cap = (size_t)armor_len;
    jbyte* armor = armor_len > 0 ? (*env)->GetByteArrayElements(env, armor_arr, NULL) : NULL;
    uint8_t* out = cap > 0U ? (uint8_t*)malloc(cap) : NULL;
    jbyteArray result = NULL;
    size_t written = 0U;
    if ((armor_len == 0 || armor != NULL) && (cap == 0U || out != NULL) &&
        fenc_armor_decode((fenc_ctx*)(uintptr_t)handle, label, (const char*)armor,
                          (size_t)armor_len, out, cap, &written) == FENC_OK) {
        result = (*env)->NewByteArray(env, (jsize)written);
        if (result != NULL && written > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, cap);
        free(out);
    }
    if (armor != NULL)
        (*env)->ReleaseByteArrayElements(env, armor_arr, armor, JNI_ABORT);
    (*env)->ReleaseStringUTFChars(env, label_str, label);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeSeekableEncrypt(
    JNIEnv* env, jclass clazz, jlong handle, jbyteArray key_arr, jint aead_id, jint chunk_size,
    jbyteArray plain_arr, jint threads) {
    (void)clazz;
    if (handle == 0 || key_arr == NULL || plain_arr == NULL || chunk_size < 0 || threads < 0) {
        return NULL;
    }
    const jsize key_len = (*env)->GetArrayLength(env, key_arr);
    const jsize plain_len = (*env)->GetArrayLength(env, plain_arr);
    if (key_len != 32 || plain_len < 0)
        return NULL;
    const size_t cap = fenc_seekable_encrypted_size((size_t)plain_len, (uint32_t)chunk_size);
    if (cap == 0U || cap > (size_t)INT32_MAX)
        return NULL;
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    jbyte* plain = plain_len > 0 ? (*env)->GetByteArrayElements(env, plain_arr, NULL) : NULL;
    uint8_t* out = (uint8_t*)malloc(cap);
    jbyteArray result = NULL;
    size_t written = 0U;
    if (key != NULL && out != NULL && (plain_len == 0 || plain != NULL) &&
        fenc_seekable_encrypt_buffer((fenc_ctx*)(uintptr_t)handle, (const uint8_t*)key,
                                     (fenc_aead_id)aead_id, (uint32_t)chunk_size,
                                     (const uint8_t*)plain, (size_t)plain_len, out, cap,
                                     (size_t)threads, &written) == FENC_OK) {
        result = (*env)->NewByteArray(env, (jsize)written);
        if (result != NULL && written > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, cap);
        free(out);
    }
    if (plain != NULL)
        (*env)->ReleaseByteArrayElements(env, plain_arr, plain, JNI_ABORT);
    if (key != NULL)
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeSeekableDecrypt(JNIEnv* env, jclass clazz,
                                                                      jlong handle,
                                                                      jbyteArray key_arr,
                                                                      jbyteArray cipher_arr,
                                                                      jint threads) {
    (void)clazz;
    if (handle == 0 || key_arr == NULL || cipher_arr == NULL || threads < 0)
        return NULL;
    const jsize key_len = (*env)->GetArrayLength(env, key_arr);
    const jsize cipher_len = (*env)->GetArrayLength(env, cipher_arr);
    if (key_len != 32 || cipher_len <= 0)
        return NULL;
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    jbyte* cipher = (*env)->GetByteArrayElements(env, cipher_arr, NULL);
    uint8_t* out = (uint8_t*)malloc((size_t)cipher_len);
    jbyteArray result = NULL;
    size_t written = 0U;
    if (key != NULL && cipher != NULL && out != NULL &&
        fenc_seekable_decrypt_buffer((fenc_ctx*)(uintptr_t)handle, (const uint8_t*)key,
                                     (const uint8_t*)cipher, (size_t)cipher_len, out,
                                     (size_t)cipher_len, (size_t)threads, &written) == FENC_OK) {
        result = (*env)->NewByteArray(env, (jsize)written);
        if (result != NULL && written > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, (size_t)cipher_len);
        free(out);
    }
    if (cipher != NULL)
        (*env)->ReleaseByteArrayElements(env, cipher_arr, cipher, JNI_ABORT);
    if (key != NULL)
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    return result;
}

JNIEXPORT jlong JNICALL Java_dev_fenc_Fenc_nativeEncryptSessionCreate(
    JNIEnv* env, jclass clazz, jlong ctx_h, jbyteArray key_arr, jint aead_id, jint chunk_size) {
    (void)clazz;
    if (ctx_h == 0 || key_arr == NULL || chunk_size < 0 ||
        (*env)->GetArrayLength(env, key_arr) != 32) {
        return 0;
    }
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    fenc_encrypt_session* s = NULL;
    if (key != NULL) {
        fenc_encrypt_opts opts = {0};
        opts.key_mode = FENC_KEY_RAW_256;
        opts.aead_id = (fenc_aead_id)aead_id;
        opts.chunk_size = (uint32_t)chunk_size;
        opts.secret = (const uint8_t*)key;
        opts.secret_len = 32U;
        (void)fenc_encrypt_session_create((fenc_ctx*)(uintptr_t)ctx_h, &opts, &s);
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    }
    return (jlong)(uintptr_t)s;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeEncryptSessionUpdate(
    JNIEnv* env, jclass clazz, jlong ctx_h, jlong sess_h, jbyteArray in_arr, jint out_cap,
    jlongArray out_meta) {
    (void)clazz;
    if (ctx_h == 0 || sess_h == 0 || out_cap < 0 || out_meta == NULL ||
        (*env)->GetArrayLength(env, out_meta) < 4) {
        return NULL;
    }
    const jsize in_len = in_arr != NULL ? (*env)->GetArrayLength(env, in_arr) : 0;
    jbyte* in_ptr =
        (in_arr != NULL && in_len > 0) ? (*env)->GetByteArrayElements(env, in_arr, NULL) : NULL;
    uint8_t* out = out_cap > 0 ? (uint8_t*)malloc((size_t)out_cap) : NULL;
    fenc_session_progress prog = {0};
    jbyteArray result = NULL;
    if ((out_cap == 0 || out != NULL) &&
        fenc_encrypt_session_update(
            (fenc_ctx*)(uintptr_t)ctx_h, (fenc_encrypt_session*)(uintptr_t)sess_h,
            (const uint8_t*)in_ptr, (size_t)in_len, out, (size_t)out_cap, &prog) == FENC_OK) {
        const jlong meta[4] = {(jlong)prog.consumed, (jlong)prog.produced,
                               (jlong)prog.needs_more_output, (jlong)prog.done};
        (*env)->SetLongArrayRegion(env, out_meta, 0, 4, meta);
        result = (*env)->NewByteArray(env, (jsize)prog.produced);
        if (result != NULL && prog.produced > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)prog.produced, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, (size_t)out_cap);
        free(out);
    }
    if (in_ptr != NULL) {
        (*env)->ReleaseByteArrayElements(env, in_arr, in_ptr, JNI_ABORT);
    }
    return result;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeEncryptSessionFinish(
    JNIEnv* env, jclass clazz, jlong ctx_h, jlong sess_h, jint out_cap, jlongArray out_meta) {
    (void)clazz;
    if (ctx_h == 0 || sess_h == 0 || out_cap < 0 || out_meta == NULL ||
        (*env)->GetArrayLength(env, out_meta) < 4) {
        return NULL;
    }
    uint8_t* out = out_cap > 0 ? (uint8_t*)malloc((size_t)out_cap) : NULL;
    fenc_session_progress prog = {0};
    jbyteArray result = NULL;
    if ((out_cap == 0 || out != NULL) &&
        fenc_encrypt_session_finish((fenc_ctx*)(uintptr_t)ctx_h,
                                    (fenc_encrypt_session*)(uintptr_t)sess_h, out, (size_t)out_cap,
                                    &prog) == FENC_OK) {
        const jlong meta[4] = {(jlong)prog.consumed, (jlong)prog.produced,
                               (jlong)prog.needs_more_output, (jlong)prog.done};
        (*env)->SetLongArrayRegion(env, out_meta, 0, 4, meta);
        result = (*env)->NewByteArray(env, (jsize)prog.produced);
        if (result != NULL && prog.produced > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)prog.produced, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, (size_t)out_cap);
        free(out);
    }
    return result;
}

JNIEXPORT void JNICALL Java_dev_fenc_Fenc_nativeEncryptSessionDestroy(JNIEnv* env, jclass clazz,
                                                                      jlong sess_h) {
    (void)env;
    (void)clazz;
    if (sess_h != 0) {
        fenc_encrypt_session_destroy((fenc_encrypt_session*)(uintptr_t)sess_h);
    }
}

JNIEXPORT jlong JNICALL Java_dev_fenc_Fenc_nativeDecryptSessionCreate(JNIEnv* env, jclass clazz,
                                                                      jlong ctx_h,
                                                                      jbyteArray key_arr) {
    (void)clazz;
    if (ctx_h == 0 || key_arr == NULL || (*env)->GetArrayLength(env, key_arr) != 32) {
        return 0;
    }
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    fenc_decrypt_session* s = NULL;
    if (key != NULL) {
        fenc_decrypt_opts opts = {0};
        opts.key_mode = FENC_KEY_RAW_256;
        opts.secret = (const uint8_t*)key;
        opts.secret_len = 32U;
        (void)fenc_decrypt_session_create((fenc_ctx*)(uintptr_t)ctx_h, &opts, &s);
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    }
    return (jlong)(uintptr_t)s;
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeDecryptSessionUpdate(
    JNIEnv* env, jclass clazz, jlong ctx_h, jlong sess_h, jbyteArray in_arr, jint out_cap,
    jlongArray out_meta) {
    (void)clazz;
    if (ctx_h == 0 || sess_h == 0 || out_cap < 0 || out_meta == NULL ||
        (*env)->GetArrayLength(env, out_meta) < 4) {
        return NULL;
    }
    const jsize in_len = in_arr != NULL ? (*env)->GetArrayLength(env, in_arr) : 0;
    jbyte* in_ptr =
        (in_arr != NULL && in_len > 0) ? (*env)->GetByteArrayElements(env, in_arr, NULL) : NULL;
    uint8_t* out = out_cap > 0 ? (uint8_t*)malloc((size_t)out_cap) : NULL;
    fenc_session_progress prog = {0};
    jbyteArray result = NULL;
    if ((out_cap == 0 || out != NULL) &&
        fenc_decrypt_session_update(
            (fenc_ctx*)(uintptr_t)ctx_h, (fenc_decrypt_session*)(uintptr_t)sess_h,
            (const uint8_t*)in_ptr, (size_t)in_len, out, (size_t)out_cap, &prog) == FENC_OK) {
        const jlong meta[4] = {(jlong)prog.consumed, (jlong)prog.produced,
                               (jlong)prog.needs_more_output, (jlong)prog.done};
        (*env)->SetLongArrayRegion(env, out_meta, 0, 4, meta);
        result = (*env)->NewByteArray(env, (jsize)prog.produced);
        if (result != NULL && prog.produced > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)prog.produced, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, (size_t)out_cap);
        free(out);
    }
    if (in_ptr != NULL) {
        (*env)->ReleaseByteArrayElements(env, in_arr, in_ptr, JNI_ABORT);
    }
    return result;
}

JNIEXPORT jint JNICALL Java_dev_fenc_Fenc_nativeDecryptSessionFinish(JNIEnv* env, jclass clazz,
                                                                     jlong ctx_h, jlong sess_h) {
    (void)env;
    (void)clazz;
    if (ctx_h == 0 || sess_h == 0) {
        return (jint)FENC_E_USAGE;
    }
    return (jint)fenc_decrypt_session_finish((fenc_ctx*)(uintptr_t)ctx_h,
                                             (fenc_decrypt_session*)(uintptr_t)sess_h);
}

JNIEXPORT void JNICALL Java_dev_fenc_Fenc_nativeDecryptSessionDestroy(JNIEnv* env, jclass clazz,
                                                                      jlong sess_h) {
    (void)env;
    (void)clazz;
    if (sess_h != 0) {
        fenc_decrypt_session_destroy((fenc_decrypt_session*)(uintptr_t)sess_h);
    }
}

JNIEXPORT jbyteArray JNICALL Java_dev_fenc_Fenc_nativeSeekableDecryptChunk(
    JNIEnv* env, jclass clazz, jlong handle, jbyteArray key_arr, jbyteArray cipher_arr,
    jlong chunk_index) {
    (void)clazz;
    if (handle == 0 || key_arr == NULL || cipher_arr == NULL || chunk_index < 0)
        return NULL;
    const jsize key_len = (*env)->GetArrayLength(env, key_arr);
    const jsize cipher_len = (*env)->GetArrayLength(env, cipher_arr);
    if (key_len != 32 || cipher_len <= 0)
        return NULL;
    jbyte* key = (*env)->GetByteArrayElements(env, key_arr, NULL);
    jbyte* cipher = (*env)->GetByteArrayElements(env, cipher_arr, NULL);
    uint8_t* out = (uint8_t*)malloc((size_t)cipher_len);
    jbyteArray result = NULL;
    size_t written = 0U;
    if (key != NULL && cipher != NULL && out != NULL &&
        fenc_seekable_decrypt_chunk((fenc_ctx*)(uintptr_t)handle, (const uint8_t*)key,
                                    (const uint8_t*)cipher, (size_t)cipher_len,
                                    (uint64_t)chunk_index, out, (size_t)cipher_len,
                                    &written) == FENC_OK) {
        result = (*env)->NewByteArray(env, (jsize)written);
        if (result != NULL && written > 0U) {
            (*env)->SetByteArrayRegion(env, result, 0, (jsize)written, (const jbyte*)out);
        }
    }
    if (out != NULL) {
        fenc_memzero(out, (size_t)cipher_len);
        free(out);
    }
    if (cipher != NULL)
        (*env)->ReleaseByteArrayElements(env, cipher_arr, cipher, JNI_ABORT);
    if (key != NULL)
        (*env)->ReleaseByteArrayElements(env, key_arr, key, JNI_ABORT);
    return result;
}
