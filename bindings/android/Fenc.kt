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

    fun maxEncryptedSize(plainLen: Long, chunkSize: Int = 0): Long =
        nativeEncryptMaxSize(plainLen, chunkSize)

    /**
     * Generates a hybrid post-quantum X-Wing (`X25519 + ML-KEM-768`) keypair.
     * Returns `(publicKey[1216], secretKey[32])`.
     */
    fun generateXWingKeypair(): Pair<ByteArray, ByteArray> {
        check(ctxHandle != 0L) { "Fenc context has been closed" }
        val pk = ByteArray(XWING_PUBLIC_KEY_BYTES)
        val sk = ByteArray(XWING_SECRET_KEY_BYTES)
        val rc = nativeXWingKeypair(ctxHandle, pk, sk)
        check(rc == 0) { "fenc_xwing_keypair failed with code $rc" }
        return pk to sk
    }

    override fun close() {
        if (ctxHandle != 0L) {
            nativeDestroy(ctxHandle)
            ctxHandle = 0L
        }
    }

    companion object {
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
        @JvmStatic private external fun nativeEncryptMaxSize(plainLen: Long, chunkSize: Int): Long
        @JvmStatic private external fun nativeXWingKeypair(ctx: Long, outPk: ByteArray, outSk: ByteArray): Int
    }
}
