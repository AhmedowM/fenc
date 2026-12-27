#include <fenc/fenc.h>

#include <jni.h>
#include <stdint.h>

JNIEXPORT jlong JNICALL
Java_dev_fenc_Fenc_nativeCreate(JNIEnv* env, jclass clazz) {
    (void)env;
    (void)clazz;
    fenc_ctx* ctx = NULL;
    if (fenc_ctx_create(NULL, &ctx) != FENC_OK) {
        return 0;
    }
    return (jlong)(uintptr_t)ctx;
}

JNIEXPORT void JNICALL
Java_dev_fenc_Fenc_nativeDestroy(JNIEnv* env, jclass clazz, jlong handle) {
    (void)env;
    (void)clazz;
    if (handle != 0) {
        fenc_ctx_destroy((fenc_ctx*)(uintptr_t)handle);
    }
}

JNIEXPORT jstring JNICALL
Java_dev_fenc_Fenc_nativeVersionString(JNIEnv* env, jclass clazz) {
    (void)clazz;
    return (*env)->NewStringUTF(env, fenc_version_string());
}

JNIEXPORT jstring JNICALL
Java_dev_fenc_Fenc_nativeVersionCommit(JNIEnv* env, jclass clazz) {
    (void)clazz;
    return (*env)->NewStringUTF(env, fenc_version_commit());
}

JNIEXPORT jlong JNICALL
Java_dev_fenc_Fenc_nativeEncryptMaxSize(JNIEnv* env, jclass clazz, jlong plain_len, jint chunk_size) {
    (void)env;
    (void)clazz;
    if (plain_len < 0 || chunk_size < 0 || (uint64_t)plain_len > (uint64_t)SIZE_MAX) {
        return 0;
    }
    return (jlong)fenc_encrypt_max_size((size_t)plain_len, (uint32_t)chunk_size);
}

JNIEXPORT jint JNICALL
Java_dev_fenc_Fenc_nativeXWingKeypair(
    JNIEnv* env,
    jclass clazz,
    jlong handle,
    jbyteArray out_pk,
    jbyteArray out_sk
) {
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
    fenc_error rc = fenc_xwing_keypair((fenc_ctx*)(uintptr_t)handle, pk, sk);
    if (rc == FENC_OK) {
        (*env)->SetByteArrayRegion(env, out_pk, 0, (jsize)FENC_XWING_PUBLIC_KEY_BYTES, (const jbyte*)pk);
        (*env)->SetByteArrayRegion(env, out_sk, 0, (jsize)FENC_XWING_SECRET_KEY_BYTES, (const jbyte*)sk);
    }
    fenc_memzero(sk, sizeof(sk));
    return (jint)rc;
}
