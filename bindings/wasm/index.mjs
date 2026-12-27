export const FENC_OK = 0;
export const FENC_KEY_PASSWORD = 1;
export const FENC_KEY_RAW_256 = 2;
export const FENC_KEY_HYBRID_XWING = 3;

export const FENC_XWING_PUBLIC_KEY_BYTES = 1216;
export const FENC_XWING_SECRET_KEY_BYTES = 32;
export const FENC_XWING_CIPHERTEXT_BYTES = 1120;

export class FencContext {
  #mod;
  #ctx = 0;

  constructor(module) {
    this.#mod = module;
    const outPtr = module._malloc(4);
    if (!outPtr) {
      throw new Error("fenc_ctx_create failed: out of memory");
    }
    try {
      const rc = module._fenc_ctx_create(0, outPtr);
      if (rc !== FENC_OK) {
        throw new Error(`fenc_ctx_create failed: ${module.UTF8ToString(module._fenc_strerror(rc))}`);
      }
      this.#ctx = module.HEAPU32[outPtr >> 2];
    } finally {
      module._free(outPtr);
    }
  }

  get version() {
    return this.#mod.UTF8ToString(this.#mod._fenc_version_string());
  }

  get commit() {
    return this.#mod.UTF8ToString(this.#mod._fenc_version_commit());
  }

  maxEncryptedSize(plainLen, chunkSize = 0) {
    return this.#mod._fenc_encrypt_max_size(plainLen, chunkSize);
  }

  generateXWingKeypair() {
    if (!this.#ctx) throw new Error("FencContext has been disposed");
    const pkPtr = this.#mod._malloc(FENC_XWING_PUBLIC_KEY_BYTES);
    const skPtr = this.#mod._malloc(FENC_XWING_SECRET_KEY_BYTES);
    if (!pkPtr || !skPtr) {
      if (pkPtr) this.#mod._free(pkPtr);
      if (skPtr) this.#mod._free(skPtr);
      throw new Error("fenc_xwing_keypair failed: out of memory");
    }
    try {
      const rc = this.#mod._fenc_xwing_keypair(this.#ctx, pkPtr, skPtr);
      if (rc !== FENC_OK) {
        throw new Error(`fenc_xwing_keypair failed: ${this.#mod.UTF8ToString(this.#mod._fenc_strerror(rc))}`);
      }
      const publicKey = this.#mod.HEAPU8.slice(pkPtr, pkPtr + FENC_XWING_PUBLIC_KEY_BYTES);
      const secretKey = this.#mod.HEAPU8.slice(skPtr, skPtr + FENC_XWING_SECRET_KEY_BYTES);
      return { publicKey, secretKey };
    } finally {
      this.#mod._fenc_memzero(skPtr, FENC_XWING_SECRET_KEY_BYTES);
      this.#mod._free(pkPtr);
      this.#mod._free(skPtr);
    }
  }

  dispose() {
    if (this.#ctx) {
      this.#mod._fenc_ctx_destroy(this.#ctx);
      this.#ctx = 0;
    }
  }
}
