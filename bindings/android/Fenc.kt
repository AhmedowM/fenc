package dev.fenc

/**
 * Thin Kotlin wrapper over the native `fenc` C11 ABI (`libfenc_jni.so` + `libfenc.so`).
 */
class Fenc : AutoCloseable {
    private var ctxHandle: Long

    init {
        ctxHandle = nativeCreate()
        check(ctxHandle != 0L) { "fenc_ctx_create failed" }
    }

    val version: String
        get() = nativeVersionString()

    val commit: String
        get() = nativeVersionCommit()

    fun maxEncryptedSize(
        plainLen: Long,
        chunkSize: Int = 0,
        keyMode: Int = KEY_RAW_256
    ): Long = nativeEncryptMaxSize(plainLen, chunkSize, keyMode)

    /** Encrypts `plaintext` with a 32-byte raw key. */
    fun encrypt(
        plaintext: ByteArray,
        key32: ByteArray,
        aeadId: Int = AEAD_XCHACHA20_POLY1305,
        chunkSize: Int = 0
    ): ByteArray {
        checkOpen()
        return nativeEncryptBuffer(ctxHandle, plaintext, key32, aeadId, chunkSize)
            ?: error("fenc_encrypt_buffer failed")
    }

    /** Decrypts `ciphertext` with a 32-byte raw key. */
    fun decrypt(ciphertext: ByteArray, key32: ByteArray): ByteArray {
        checkOpen()
        return nativeDecryptBuffer(ctxHandle, ciphertext, key32)
            ?: error("fenc_decrypt_buffer failed")
    }

    /**
     * Generates a hybrid post-quantum X-Wing (`X25519 + ML-KEM-768`) keypair.
     * Returns `(publicKey[1216], secretKey[32])`.
     */
    fun generateXWingKeypair(): Pair<ByteArray, ByteArray> {
        checkOpen()
        val pk = ByteArray(XWING_PUBLIC_KEY_BYTES)
        val sk = ByteArray(XWING_SECRET_KEY_BYTES)
        val rc = nativeXWingKeypair(ctxHandle, pk, sk)
        check(rc == 0) { "fenc_xwing_keypair failed with code $rc" }
        return pk to sk
    }

    /** One-shot packet AEAD seal (16-byte tag overhead). */
    fun aeadSeal(
        aeadId: Int,
        key32: ByteArray,
        nonce: ByteArray,
        aad: ByteArray?,
        plaintext: ByteArray
    ): ByteArray {
        checkOpen()
        return nativeAeadSeal(ctxHandle, aeadId, key32, nonce, aad, plaintext)
            ?: error("fenc_aead_seal failed")
    }

    /** One-shot packet AEAD open. */
    fun aeadOpen(
        aeadId: Int,
        key32: ByteArray,
        nonce: ByteArray,
        aad: ByteArray?,
        ciphertext: ByteArray
    ): ByteArray {
        checkOpen()
        return nativeAeadOpen(ctxHandle, aeadId, key32, nonce, aad, ciphertext)
            ?: error("fenc_aead_open failed")
    }

    /** Domain-separated 32-byte subkey derivation (HMAC-BLAKE2b-256). */
    fun deriveSubkey(ikm: ByteArray, context: ByteArray?, id: Long): ByteArray {
        checkOpen()
        return nativeKdfDeriveSubkey(ctxHandle, ikm, context, id)
            ?: error("fenc_kdf_derive_subkey failed")
    }

    /** Constant-time SIMD RFC 4648 Base64 encode. */
    fun base64Encode(raw: ByteArray): String {
        checkOpen()
        val bytes = nativeBase64Encode(ctxHandle, raw) ?: error("fenc_base64_encode failed")
        return bytes.decodeToString()
    }

    /** Constant-time SIMD RFC 4648 Base64 decode. */
    fun base64Decode(b64: String): ByteArray {
        checkOpen()
        return nativeBase64Decode(ctxHandle, b64.encodeToByteArray())
            ?: error("fenc_base64_decode failed")
    }

    /** Creates a forward-secret symmetric hash ratchet bound to this context. */
    fun createRatchet(initialChainKey32: ByteArray): Ratchet {
        checkOpen()
        val h = nativeRatchetCreate(ctxHandle, initialChainKey32)
        check(h != 0L) { "fenc_ratchet_create failed" }
        return Ratchet(ctxHandle, h)
    }

    class Ratchet internal constructor(
        private val ctxHandle: Long,
        private var handle: Long
    ) : AutoCloseable {
        val step: Long
            get() = if (handle == 0L) 0L else nativeRatchetStep(handle)

        fun nextMessageKey(): ByteArray {
            check(handle != 0L) { "Ratchet has been closed" }
            return nativeRatchetNextKey(ctxHandle, handle)
                ?: error("fenc_ratchet_next_message_key failed")
        }

        override fun close() {
            if (handle != 0L) {
                nativeRatchetDestroy(handle)
                handle = 0L
            }
        }
    }

    private fun checkOpen() {
        check(ctxHandle != 0L) { "Fenc context has been closed" }
    }

    override fun close() {
        if (ctxHandle != 0L) {
            nativeDestroy(ctxHandle)
            ctxHandle = 0L
        }
    }

    companion object {
        const val KEY_PASSWORD = 1
        const val KEY_RAW_256 = 2
        const val KEY_HYBRID_XWING = 3

        const val AEAD_XCHACHA20_POLY1305 = 1
        const val AEAD_AES256_GCM = 2

        const val XWING_PUBLIC_KEY_BYTES = 1216
        const val XWING_SECRET_KEY_BYTES = 32
        const val XWING_CIPHERTEXT_BYTES = 1120

        init {
            System.loadLibrary("fenc_jni")
        }

        @JvmStatic private external fun nativeCreate(): Long
        @JvmStatic private external fun nativeDestroy(ctx: Long)
        @JvmStatic private external fun nativeVersionString(): String
        @JvmStatic private external fun nativeVersionCommit(): String
        @JvmStatic private external fun nativeEncryptMaxSize(plainLen: Long, chunkSize: Int, keyMode: Int): Long
        @JvmStatic private external fun nativeEncryptBuffer(ctx: Long, plain: ByteArray, key: ByteArray, aeadId: Int, chunkSize: Int): ByteArray?
        @JvmStatic private external fun nativeDecryptBuffer(ctx: Long, cipher: ByteArray, key: ByteArray): ByteArray?
        @JvmStatic private external fun nativeXWingKeypair(ctx: Long, outPk: ByteArray, outSk: ByteArray): Int
        @JvmStatic private external fun nativeAeadSeal(ctx: Long, aeadId: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray?, plain: ByteArray): ByteArray?
        @JvmStatic private external fun nativeAeadOpen(ctx: Long, aeadId: Int, key: ByteArray, nonce: ByteArray, aad: ByteArray?, cipher: ByteArray): ByteArray?
        @JvmStatic private external fun nativeKdfDeriveSubkey(ctx: Long, ikm: ByteArray, context: ByteArray?, id: Long): ByteArray?
        @JvmStatic private external fun nativeBase64Encode(ctx: Long, raw: ByteArray): ByteArray?
        @JvmStatic private external fun nativeBase64Decode(ctx: Long, b64: ByteArray): ByteArray?
        @JvmStatic private external fun nativeRatchetCreate(ctx: Long, key: ByteArray): Long
        @JvmStatic private external fun nativeRatchetNextKey(ctx: Long, ratchet: Long): ByteArray?
        @JvmStatic private external fun nativeRatchetStep(ratchet: Long): Long
        @JvmStatic private external fun nativeRatchetDestroy(ratchet: Long)
    }
}
