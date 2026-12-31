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

    /** Encrypts `plaintext` with a password (Argon2id) and optional MFA secret. */
    fun encryptWithPassword(
        plaintext: ByteArray,
        password: ByteArray,
        mfaSecret: ByteArray? = null,
        aeadId: Int = AEAD_XCHACHA20_POLY1305,
        chunkSize: Int = 0,
        memKiB: Int = 0,
        iterations: Int = 0,
        parallelism: Int = 0
    ): ByteArray {
        checkOpen()
        return nativeEncryptWithPassword(
            ctxHandle, plaintext, password, mfaSecret, aeadId, chunkSize,
            memKiB, iterations, parallelism
        ) ?: error("fenc_encrypt_buffer (password) failed")
    }

    /** Decrypts `ciphertext` with a password (Argon2id) and optional MFA secret. */
    fun decryptWithPassword(
        ciphertext: ByteArray,
        password: ByteArray,
        mfaSecret: ByteArray? = null,
        maxMemKiB: Int = 0
    ): ByteArray {
        checkOpen()
        return nativeDecryptWithPassword(ctxHandle, ciphertext, password, mfaSecret, maxMemKiB)
            ?: error("fenc_decrypt_buffer (password) failed")
    }

    /** Wraps `raw` in PEM-style 64-column ASCII armor with `label`. */
    fun armorEncode(label: String, raw: ByteArray): String {
        checkOpen()
        val bytes = nativeArmorEncode(ctxHandle, label, raw) ?: error("fenc_armor_encode failed")
        return bytes.decodeToString()
    }

    /** Strictly parses and decodes a PEM-style ASCII armor block with `expectedLabel`. */
    fun armorDecode(expectedLabel: String, armor: String): ByteArray {
        checkOpen()
        return nativeArmorDecode(ctxHandle, expectedLabel, armor.encodeToByteArray())
            ?: error("fenc_armor_decode failed")
    }

    /** Encrypts `plaintext` into a seekable `"FSK2"` v1 container. */
    fun seekableEncrypt(
        key32: ByteArray,
        plaintext: ByteArray,
        aeadId: Int = AEAD_XCHACHA20_POLY1305,
        chunkSize: Int = 1_048_576,
        threads: Int = 1
    ): ByteArray {
        checkOpen()
        return nativeSeekableEncrypt(ctxHandle, key32, aeadId, chunkSize, plaintext, threads)
            ?: error("fenc_seekable_encrypt_buffer failed")
    }

    /** Decrypts an entire seekable `"FSK2"` v1 container. */
    fun seekableDecrypt(key32: ByteArray, ciphertext: ByteArray, threads: Int = 1): ByteArray {
        checkOpen()
        return nativeSeekableDecrypt(ctxHandle, key32, ciphertext, threads)
            ?: error("fenc_seekable_decrypt_buffer failed")
    }

    /** Decrypts a single chunk `chunkIndex` of a seekable `"FSK2"` v1 container in O(1). */
    fun seekableDecryptChunk(key32: ByteArray, ciphertext: ByteArray, chunkIndex: Long): ByteArray {
        checkOpen()
        return nativeSeekableDecryptChunk(ctxHandle, key32, ciphertext, chunkIndex)
            ?: error("fenc_seekable_decrypt_chunk failed")
    }

    /** Result of a sans-I/O session `update` or `finish` step. */
    data class SessionResult(
        val output: ByteArray,
        val consumed: Long,
        val produced: Long,
        val needsMoreOutput: Boolean,
        val done: Boolean
    )

    /** Creates a sans-I/O incremental encryption session for a 32-byte raw key. */
    fun createEncryptSession(
        key32: ByteArray,
        aeadId: Int = AEAD_XCHACHA20_POLY1305,
        chunkSize: Int = 0
    ): EncryptSession {
        checkOpen()
        val h = nativeEncryptSessionCreate(ctxHandle, key32, aeadId, chunkSize)
        check(h != 0L) { "fenc_encrypt_session_create failed" }
        return EncryptSession(ctxHandle, h)
    }

    /** Creates a sans-I/O incremental decryption session for a 32-byte raw key. */
    fun createDecryptSession(key32: ByteArray): DecryptSession {
        checkOpen()
        val h = nativeDecryptSessionCreate(ctxHandle, key32)
        check(h != 0L) { "fenc_decrypt_session_create failed" }
        return DecryptSession(ctxHandle, h)
    }

    class EncryptSession internal constructor(
        private val ctxHandle: Long,
        private var handle: Long
    ) : AutoCloseable {
        fun update(input: ByteArray, outCap: Int = input.size + 1024): SessionResult {
            check(handle != 0L) { "EncryptSession has been closed" }
            val meta = LongArray(4)
            val out = nativeEncryptSessionUpdate(ctxHandle, handle, input, outCap, meta)
                ?: error("fenc_encrypt_session_update failed")
            return SessionResult(out, meta[0], meta[1], meta[2] != 0L, meta[3] != 0L)
        }

        fun finish(outCap: Int = 1_048_576 + 1024): SessionResult {
            check(handle != 0L) { "EncryptSession has been closed" }
            val meta = LongArray(4)
            val out = nativeEncryptSessionFinish(ctxHandle, handle, outCap, meta)
                ?: error("fenc_encrypt_session_finish failed")
            return SessionResult(out, meta[0], meta[1], meta[2] != 0L, meta[3] != 0L)
        }

        override fun close() {
            if (handle != 0L) {
                nativeEncryptSessionDestroy(handle)
                handle = 0L
            }
        }
    }

    class DecryptSession internal constructor(
        private val ctxHandle: Long,
        private var handle: Long
    ) : AutoCloseable {
        fun update(input: ByteArray, outCap: Int = input.size + 1024): SessionResult {
            check(handle != 0L) { "DecryptSession has been closed" }
            val meta = LongArray(4)
            val out = nativeDecryptSessionUpdate(ctxHandle, handle, input, outCap, meta)
                ?: error("fenc_decrypt_session_update failed")
            return SessionResult(out, meta[0], meta[1], meta[2] != 0L, meta[3] != 0L)
        }

        fun finish() {
            check(handle != 0L) { "DecryptSession has been closed" }
            val rc = nativeDecryptSessionFinish(ctxHandle, handle)
            check(rc == 0) { "fenc_decrypt_session_finish failed with code $rc" }
        }

        override fun close() {
            if (handle != 0L) {
                nativeDecryptSessionDestroy(handle)
                handle = 0L
            }
        }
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
        @JvmStatic private external fun nativeEncryptWithPassword(ctx: Long, plain: ByteArray, pw: ByteArray, mfa: ByteArray?, aeadId: Int, chunkSize: Int, memKiB: Int, iterations: Int, parallelism: Int): ByteArray?
        @JvmStatic private external fun nativeDecryptWithPassword(ctx: Long, cipher: ByteArray, pw: ByteArray, mfa: ByteArray?, maxMemKiB: Int): ByteArray?
        @JvmStatic private external fun nativeArmorEncode(ctx: Long, label: String, raw: ByteArray): ByteArray?
        @JvmStatic private external fun nativeArmorDecode(ctx: Long, label: String, armor: ByteArray): ByteArray?
        @JvmStatic private external fun nativeSeekableEncrypt(ctx: Long, key: ByteArray, aeadId: Int, chunkSize: Int, plain: ByteArray, threads: Int): ByteArray?
        @JvmStatic private external fun nativeSeekableDecrypt(ctx: Long, key: ByteArray, cipher: ByteArray, threads: Int): ByteArray?
        @JvmStatic private external fun nativeSeekableDecryptChunk(ctx: Long, key: ByteArray, cipher: ByteArray, chunkIndex: Long): ByteArray?
        @JvmStatic private external fun nativeEncryptSessionCreate(ctx: Long, key: ByteArray, aeadId: Int, chunkSize: Int): Long
        @JvmStatic private external fun nativeEncryptSessionUpdate(ctx: Long, session: Long, input: ByteArray, outCap: Int, meta: LongArray): ByteArray?
        @JvmStatic private external fun nativeEncryptSessionFinish(ctx: Long, session: Long, outCap: Int, meta: LongArray): ByteArray?
        @JvmStatic private external fun nativeEncryptSessionDestroy(session: Long)
        @JvmStatic private external fun nativeDecryptSessionCreate(ctx: Long, key: ByteArray): Long
        @JvmStatic private external fun nativeDecryptSessionUpdate(ctx: Long, session: Long, input: ByteArray, outCap: Int, meta: LongArray): ByteArray?
        @JvmStatic private external fun nativeDecryptSessionFinish(ctx: Long, session: Long): Int
        @JvmStatic private external fun nativeDecryptSessionDestroy(session: Long)
    }
}
