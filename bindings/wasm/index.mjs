export const FENC_OK = 0;
export const FENC_KEY_PASSWORD = 1;
export const FENC_KEY_RAW_256 = 2;
export const FENC_KEY_HYBRID_XWING = 3;

export const FENC_AEAD_XCHACHA20_POLY1305 = 1;
export const FENC_AEAD_AES256_GCM = 2;

export const FENC_XWING_PUBLIC_KEY_BYTES = 1216;
export const FENC_XWING_SECRET_KEY_BYTES = 32;
export const FENC_XWING_CIPHERTEXT_BYTES = 1120;
export const FENC_PACKET_TAG_BYTES = 16;

// 32-bit wasm32 struct layouts matching include/fenc.h:
// fenc_encrypt_opts: 14 x 4-byte fields = 56 bytes
//   0: key_mode, 4: aead_id, 8: compression_id, 12: chunk_size,
//   16: kdf.mem_kib, 20: kdf.iterations, 24: kdf.parallelism,
//   28: max_mem_kib, 32: secret, 36: secret_len,
//   40: keyfile, 44: keyfile_len, 48: scratch, 52: scratch_len
// fenc_decrypt_opts: 8 x 4-byte fields = 32 bytes
//   0: key_mode, 4: max_mem_kib, 8: secret, 12: secret_len,
//   16: keyfile, 20: keyfile_len, 24: scratch, 28: scratch_len
const ENCRYPT_OPTS_BYTES = 56;
const DECRYPT_OPTS_BYTES = 32;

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

  #assertOpen() {
    if (!this.#ctx) throw new Error("FencContext has been disposed");
  }

  #err(name, rc) {
    return new Error(`${name} failed: ${this.#mod.UTF8ToString(this.#mod._fenc_strerror(rc))}`);
  }

  get version() {
    return this.#mod.UTF8ToString(this.#mod._fenc_version_string());
  }

  get commit() {
    return this.#mod.UTF8ToString(this.#mod._fenc_version_commit());
  }

  maxEncryptedSize(plainLen, chunkSize = 0, keyMode = FENC_KEY_RAW_256) {
    if (typeof this.#mod._fenc_encrypt_max_size_for_mode === "function") {
      return this.#mod._fenc_encrypt_max_size_for_mode(plainLen, chunkSize, keyMode);
    }
    return this.#mod._fenc_encrypt_max_size(plainLen, chunkSize);
  }

  encrypt(plaintext, key32, aeadId = FENC_AEAD_XCHACHA20_POLY1305, chunkSize = 0) {
    if (!(key32 instanceof Uint8Array) || key32.length !== 32) {
      throw new Error("encrypt: key32 must be a 32-byte Uint8Array");
    }
    return this.encryptWithMode(plaintext, FENC_KEY_RAW_256, key32, { aeadId, chunkSize });
  }

  encryptWithMode(plaintext, keyMode, secret, options = {}) {
    this.#assertOpen();
    if (!(secret instanceof Uint8Array) || secret.length === 0) {
      throw new Error("encryptWithMode: secret must be a non-empty Uint8Array");
    }
    const aeadId = options.aeadId ?? FENC_AEAD_XCHACHA20_POLY1305;
    const chunkSize = options.chunkSize ?? 0;
    const memKib = options.memKib ?? 0;
    const iterations = options.iterations ?? 0;
    const parallelism = options.parallelism ?? 0;
    const maxMemKib = options.maxMemKib ?? 0;

    const maxCap = this.maxEncryptedSize(plaintext.length, chunkSize, keyMode);
    if (!maxCap) throw new Error("encryptWithMode: invalid chunkSize or size overflow");

    const optsPtr = this.#mod._malloc(ENCRYPT_OPTS_BYTES);
    const secretPtr = this.#mod._malloc(secret.length);
    const inPtr = plaintext.length > 0 ? this.#mod._malloc(plaintext.length) : 0;
    const outPtr = this.#mod._malloc(maxCap);
    const writtenPtr = this.#mod._malloc(4);
    if (!optsPtr || !secretPtr || (plaintext.length > 0 && !inPtr) || !outPtr || !writtenPtr) {
      for (const p of [optsPtr, secretPtr, inPtr, outPtr, writtenPtr]) if (p) this.#mod._free(p);
      throw new Error("encryptWithMode: out of memory");
    }
    try {
      this.#mod.HEAPU8.fill(0, optsPtr, optsPtr + ENCRYPT_OPTS_BYTES);
      this.#mod.HEAPU8.set(secret, secretPtr);
      if (plaintext.length > 0) this.#mod.HEAPU8.set(plaintext, inPtr);
      const u32 = this.#mod.HEAPU32;
      const base = optsPtr >> 2;
      u32[base + 0] = keyMode;
      u32[base + 1] = aeadId;
      u32[base + 3] = chunkSize;
      u32[base + 4] = memKib;
      u32[base + 5] = iterations;
      u32[base + 6] = parallelism;
      u32[base + 7] = maxMemKib;
      u32[base + 8] = secretPtr;
      u32[base + 9] = secret.length;
      u32[writtenPtr >> 2] = 0;

      const rc = this.#mod._fenc_encrypt_buffer(
        this.#ctx, optsPtr, inPtr, plaintext.length, outPtr, maxCap, writtenPtr
      );
      if (rc !== FENC_OK) throw this.#err("fenc_encrypt_buffer", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      return this.#mod.HEAPU8.slice(outPtr, outPtr + written);
    } finally {
      this.#mod._fenc_memzero(secretPtr, secret.length);
      if (inPtr) this.#mod._fenc_memzero(inPtr, plaintext.length);
      this.#mod._free(optsPtr);
      this.#mod._free(secretPtr);
      if (inPtr) this.#mod._free(inPtr);
      this.#mod._free(outPtr);
      this.#mod._free(writtenPtr);
    }
  }

  decrypt(ciphertext, key32) {
    if (!(key32 instanceof Uint8Array) || key32.length !== 32) {
      throw new Error("decrypt: key32 must be a 32-byte Uint8Array");
    }
    return this.decryptWithMode(ciphertext, FENC_KEY_RAW_256, key32);
  }

  decryptWithMode(ciphertext, keyMode, secret, options = {}) {
    this.#assertOpen();
    if (!(secret instanceof Uint8Array) || secret.length === 0) {
      throw new Error("decryptWithMode: secret must be a non-empty Uint8Array");
    }
    const maxMemKib = options.maxMemKib ?? 0;
    const optsPtr = this.#mod._malloc(DECRYPT_OPTS_BYTES);
    const secretPtr = this.#mod._malloc(secret.length);
    const inPtr = ciphertext.length > 0 ? this.#mod._malloc(ciphertext.length) : 0;
    const outPtr = ciphertext.length > 0 ? this.#mod._malloc(ciphertext.length) : 0;
    const writtenPtr = this.#mod._malloc(4);
    if (!optsPtr || !secretPtr || (ciphertext.length > 0 && (!inPtr || !outPtr)) || !writtenPtr) {
      for (const p of [optsPtr, secretPtr, inPtr, outPtr, writtenPtr]) if (p) this.#mod._free(p);
      throw new Error("decryptWithMode: out of memory");
    }
    try {
      this.#mod.HEAPU8.fill(0, optsPtr, optsPtr + DECRYPT_OPTS_BYTES);
      this.#mod.HEAPU8.set(secret, secretPtr);
      if (ciphertext.length > 0) this.#mod.HEAPU8.set(ciphertext, inPtr);
      const u32 = this.#mod.HEAPU32;
      const base = optsPtr >> 2;
      u32[base + 0] = keyMode;
      u32[base + 1] = maxMemKib;
      u32[base + 2] = secretPtr;
      u32[base + 3] = secret.length;
      u32[writtenPtr >> 2] = 0;

      const rc = this.#mod._fenc_decrypt_buffer(
        this.#ctx, optsPtr, inPtr, ciphertext.length, outPtr, ciphertext.length, writtenPtr
      );
      if (rc !== FENC_OK) throw this.#err("fenc_decrypt_buffer", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      return this.#mod.HEAPU8.slice(outPtr, outPtr + written);
    } finally {
      this.#mod._fenc_memzero(secretPtr, secret.length);
      if (outPtr) this.#mod._fenc_memzero(outPtr, ciphertext.length);
      this.#mod._free(optsPtr);
      this.#mod._free(secretPtr);
      if (inPtr) this.#mod._free(inPtr);
      if (outPtr) this.#mod._free(outPtr);
      this.#mod._free(writtenPtr);
    }
  }

  generateXWingKeypair() {
    this.#assertOpen();
    const pkPtr = this.#mod._malloc(FENC_XWING_PUBLIC_KEY_BYTES);
    const skPtr = this.#mod._malloc(FENC_XWING_SECRET_KEY_BYTES);
    if (!pkPtr || !skPtr) {
      if (pkPtr) this.#mod._free(pkPtr);
      if (skPtr) this.#mod._free(skPtr);
      throw new Error("fenc_xwing_keypair failed: out of memory");
    }
    try {
      const rc = this.#mod._fenc_xwing_keypair(this.#ctx, pkPtr, skPtr);
      if (rc !== FENC_OK) throw this.#err("fenc_xwing_keypair", rc);
      const publicKey = this.#mod.HEAPU8.slice(pkPtr, pkPtr + FENC_XWING_PUBLIC_KEY_BYTES);
      const secretKey = this.#mod.HEAPU8.slice(skPtr, skPtr + FENC_XWING_SECRET_KEY_BYTES);
      return { publicKey, secretKey };
    } finally {
      this.#mod._fenc_memzero(skPtr, FENC_XWING_SECRET_KEY_BYTES);
      this.#mod._free(pkPtr);
      this.#mod._free(skPtr);
    }
  }

  aeadSeal(aeadId, key32, nonce, aad, plaintext) {
    this.#assertOpen();
    const cap = plaintext.length + FENC_PACKET_TAG_BYTES;
    const keyPtr = this.#mod._malloc(32);
    const noncePtr = this.#mod._malloc(nonce.length);
    const aadPtr = aad && aad.length > 0 ? this.#mod._malloc(aad.length) : 0;
    const plainPtr = plaintext.length > 0 ? this.#mod._malloc(plaintext.length) : 0;
    const outPtr = this.#mod._malloc(cap);
    const writtenPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.set(key32, keyPtr);
      this.#mod.HEAPU8.set(nonce, noncePtr);
      if (aadPtr) this.#mod.HEAPU8.set(aad, aadPtr);
      if (plainPtr) this.#mod.HEAPU8.set(plaintext, plainPtr);
      const rc = this.#mod._fenc_aead_seal(
        this.#ctx, aeadId, keyPtr, noncePtr, nonce.length,
        aadPtr, aad ? aad.length : 0, plainPtr, plaintext.length,
        outPtr, cap, writtenPtr
      );
      if (rc !== FENC_OK) throw this.#err("fenc_aead_seal", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      return this.#mod.HEAPU8.slice(outPtr, outPtr + written);
    } finally {
      this.#mod._fenc_memzero(keyPtr, 32);
      if (plainPtr) this.#mod._fenc_memzero(plainPtr, plaintext.length);
      for (const p of [keyPtr, noncePtr, aadPtr, plainPtr, outPtr, writtenPtr]) {
        if (p) this.#mod._free(p);
      }
    }
  }

  aeadOpen(aeadId, key32, nonce, aad, ciphertext) {
    this.#assertOpen();
    if (ciphertext.length < FENC_PACKET_TAG_BYTES) throw new Error("fenc_aead_open: short ciphertext");
    const cap = ciphertext.length - FENC_PACKET_TAG_BYTES;
    const keyPtr = this.#mod._malloc(32);
    const noncePtr = this.#mod._malloc(nonce.length);
    const aadPtr = aad && aad.length > 0 ? this.#mod._malloc(aad.length) : 0;
    const ctPtr = this.#mod._malloc(ciphertext.length);
    const outPtr = cap > 0 ? this.#mod._malloc(cap) : 0;
    const writtenPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.set(key32, keyPtr);
      this.#mod.HEAPU8.set(nonce, noncePtr);
      if (aadPtr) this.#mod.HEAPU8.set(aad, aadPtr);
      this.#mod.HEAPU8.set(ciphertext, ctPtr);
      const rc = this.#mod._fenc_aead_open(
        this.#ctx, aeadId, keyPtr, noncePtr, nonce.length,
        aadPtr, aad ? aad.length : 0, ctPtr, ciphertext.length,
        outPtr, cap, writtenPtr
      );
      if (rc !== FENC_OK) throw this.#err("fenc_aead_open", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      return cap > 0 ? this.#mod.HEAPU8.slice(outPtr, outPtr + written) : new Uint8Array(0);
    } finally {
      this.#mod._fenc_memzero(keyPtr, 32);
      if (outPtr) this.#mod._fenc_memzero(outPtr, cap);
      for (const p of [keyPtr, noncePtr, aadPtr, ctPtr, outPtr, writtenPtr]) {
        if (p) this.#mod._free(p);
      }
    }
  }

  base64Encode(raw) {
    this.#assertOpen();
    if (raw.length === 0) return "";
    const cap = this.#mod._fenc_base64_encoded_size(raw.length);
    const inPtr = this.#mod._malloc(raw.length);
    const outPtr = this.#mod._malloc(cap + 1);
    const writtenPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.set(raw, inPtr);
      const rc = this.#mod._fenc_base64_encode(this.#ctx, inPtr, raw.length, outPtr, cap, writtenPtr);
      if (rc !== FENC_OK) throw this.#err("fenc_base64_encode", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      this.#mod.HEAPU8[outPtr + written] = 0;
      return this.#mod.UTF8ToString(outPtr);
    } finally {
      this.#mod._fenc_memzero(inPtr, raw.length);
      this.#mod._free(inPtr);
      this.#mod._free(outPtr);
      this.#mod._free(writtenPtr);
    }
  }

  base64Decode(b64) {
    this.#assertOpen();
    if (b64.length === 0) return new Uint8Array(0);
    const utf8 = new TextEncoder().encode(b64);
    const cap = this.#mod._fenc_base64_max_decoded_size(utf8.length);
    const inPtr = this.#mod._malloc(utf8.length);
    const outPtr = cap > 0 ? this.#mod._malloc(cap) : 0;
    const writtenPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.set(utf8, inPtr);
      const rc = this.#mod._fenc_base64_decode(this.#ctx, inPtr, utf8.length, outPtr, cap, writtenPtr);
      if (rc !== FENC_OK) throw this.#err("fenc_base64_decode", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      return outPtr ? this.#mod.HEAPU8.slice(outPtr, outPtr + written) : new Uint8Array(0);
    } finally {
      if (outPtr) this.#mod._fenc_memzero(outPtr, cap);
      this.#mod._free(inPtr);
      if (outPtr) this.#mod._free(outPtr);
      this.#mod._free(writtenPtr);
    }
  }

  armorEncode(label, raw) {
    this.#assertOpen();
    const labelBytes = new TextEncoder().encode(label + "\0");
    const labelPtr = this.#mod._malloc(labelBytes.length);
    let inPtr = 0;
    let outPtr = 0;
    const writtenPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.set(labelBytes, labelPtr);
      const cap = this.#mod._fenc_armor_encoded_size(labelPtr, raw.length);
      if (!cap) throw new Error("fenc_armor_encoded_size: invalid label or overflow");
      inPtr = raw.length > 0 ? this.#mod._malloc(raw.length) : 0;
      outPtr = this.#mod._malloc(cap + 1);
      if (inPtr) this.#mod.HEAPU8.set(raw, inPtr);
      const rc = this.#mod._fenc_armor_encode(
        this.#ctx, labelPtr, inPtr, raw.length, outPtr, cap, writtenPtr
      );
      if (rc !== FENC_OK) throw this.#err("fenc_armor_encode", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      this.#mod.HEAPU8[outPtr + written] = 0;
      return this.#mod.UTF8ToString(outPtr);
    } finally {
      if (inPtr) this.#mod._fenc_memzero(inPtr, raw.length);
      this.#mod._free(labelPtr);
      if (inPtr) this.#mod._free(inPtr);
      if (outPtr) this.#mod._free(outPtr);
      this.#mod._free(writtenPtr);
    }
  }

  armorDecode(expectedLabel, armor) {
    this.#assertOpen();
    const labelBytes = new TextEncoder().encode(expectedLabel + "\0");
    const armorBytes = new TextEncoder().encode(armor);
    const labelPtr = this.#mod._malloc(labelBytes.length);
    const inPtr = armorBytes.length > 0 ? this.#mod._malloc(armorBytes.length) : 0;
    const outPtr = armorBytes.length > 0 ? this.#mod._malloc(armorBytes.length) : 0;
    const writtenPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.set(labelBytes, labelPtr);
      if (inPtr) this.#mod.HEAPU8.set(armorBytes, inPtr);
      const rc = this.#mod._fenc_armor_decode(
        this.#ctx, labelPtr, inPtr, armorBytes.length, outPtr, armorBytes.length, writtenPtr
      );
      if (rc !== FENC_OK) throw this.#err("fenc_armor_decode", rc);
      const written = this.#mod.HEAPU32[writtenPtr >> 2];
      return outPtr ? this.#mod.HEAPU8.slice(outPtr, outPtr + written) : new Uint8Array(0);
    } finally {
      if (outPtr) this.#mod._fenc_memzero(outPtr, armorBytes.length);
      this.#mod._free(labelPtr);
      if (inPtr) this.#mod._free(inPtr);
      if (outPtr) this.#mod._free(outPtr);
      this.#mod._free(writtenPtr);
    }
  }

  deriveSubkey(ikm, context, id) {
    this.#assertOpen();
    const ikmPtr = this.#mod._malloc(ikm.length);
    const ctxPtr = context && context.length > 0 ? this.#mod._malloc(context.length) : 0;
    const outPtr = this.#mod._malloc(32);
    try {
      this.#mod.HEAPU8.set(ikm, ikmPtr);
      if (ctxPtr) this.#mod.HEAPU8.set(context, ctxPtr);
      const rc = this.#mod._fenc_kdf_derive_subkey(
        this.#ctx, ikmPtr, ikm.length, ctxPtr, context ? context.length : 0, BigInt(id), outPtr
      );
      if (rc !== FENC_OK) throw this.#err("fenc_kdf_derive_subkey", rc);
      return this.#mod.HEAPU8.slice(outPtr, outPtr + 32);
    } finally {
      this.#mod._fenc_memzero(ikmPtr, ikm.length);
      this.#mod._fenc_memzero(outPtr, 32);
      this.#mod._free(ikmPtr);
      if (ctxPtr) this.#mod._free(ctxPtr);
      this.#mod._free(outPtr);
    }
  }

  createEncryptSession(key32, aeadId = FENC_AEAD_XCHACHA20_POLY1305, chunkSize = 0) {
    this.#assertOpen();
    if (!(key32 instanceof Uint8Array) || key32.length !== 32) {
      throw new Error("createEncryptSession: key32 must be a 32-byte Uint8Array");
    }
    const optsPtr = this.#mod._malloc(ENCRYPT_OPTS_BYTES);
    const keyPtr = this.#mod._malloc(32);
    const outPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.fill(0, optsPtr, optsPtr + ENCRYPT_OPTS_BYTES);
      this.#mod.HEAPU8.set(key32, keyPtr);
      const u32 = this.#mod.HEAPU32;
      const base = optsPtr >> 2;
      u32[base + 0] = FENC_KEY_RAW_256;
      u32[base + 1] = aeadId;
      u32[base + 3] = chunkSize;
      u32[base + 8] = keyPtr;
      u32[base + 9] = 32;
      const rc = this.#mod._fenc_encrypt_session_create(this.#ctx, optsPtr, outPtr);
      if (rc !== FENC_OK) throw this.#err("fenc_encrypt_session_create", rc);
      return new EncryptSession(this.#mod, this.#ctx, this.#mod.HEAPU32[outPtr >> 2]);
    } finally {
      this.#mod._fenc_memzero(keyPtr, 32);
      this.#mod._free(optsPtr);
      this.#mod._free(keyPtr);
      this.#mod._free(outPtr);
    }
  }

  createDecryptSession(key32) {
    this.#assertOpen();
    if (!(key32 instanceof Uint8Array) || key32.length !== 32) {
      throw new Error("createDecryptSession: key32 must be a 32-byte Uint8Array");
    }
    const optsPtr = this.#mod._malloc(DECRYPT_OPTS_BYTES);
    const keyPtr = this.#mod._malloc(32);
    const outPtr = this.#mod._malloc(4);
    try {
      this.#mod.HEAPU8.fill(0, optsPtr, optsPtr + DECRYPT_OPTS_BYTES);
      this.#mod.HEAPU8.set(key32, keyPtr);
      const u32 = this.#mod.HEAPU32;
      const base = optsPtr >> 2;
      u32[base + 0] = FENC_KEY_RAW_256;
      u32[base + 2] = keyPtr;
      u32[base + 3] = 32;
      const rc = this.#mod._fenc_decrypt_session_create(this.#ctx, optsPtr, outPtr);
      if (rc !== FENC_OK) throw this.#err("fenc_decrypt_session_create", rc);
      return new DecryptSession(this.#mod, this.#ctx, this.#mod.HEAPU32[outPtr >> 2]);
    } finally {
      this.#mod._fenc_memzero(keyPtr, 32);
      this.#mod._free(optsPtr);
      this.#mod._free(keyPtr);
      this.#mod._free(outPtr);
    }
  }

  dispose() {
    if (this.#ctx) {
      this.#mod._fenc_ctx_destroy(this.#ctx);
      this.#ctx = 0;
    }
  }
}

export class EncryptSession {
  #mod;
  #ctx;
  #sess;

  constructor(mod, ctx, sess) {
    this.#mod = mod;
    this.#ctx = ctx;
    this.#sess = sess;
  }

  update(input, outCap = input.length + 1024) {
    if (!this.#sess) throw new Error("EncryptSession has been disposed");
    const inPtr = input.length > 0 ? this.#mod._malloc(input.length) : 0;
    const outPtr = outCap > 0 ? this.#mod._malloc(outCap) : 0;
    const progPtr = this.#mod._malloc(16);
    try {
      if (inPtr) this.#mod.HEAPU8.set(input, inPtr);
      this.#mod.HEAPU8.fill(0, progPtr, progPtr + 16);
      const rc = this.#mod._fenc_encrypt_session_update(
        this.#ctx, this.#sess, inPtr, input.length, outPtr, outCap, progPtr
      );
      if (rc !== FENC_OK) {
        throw new Error(`fenc_encrypt_session_update failed: ${this.#mod.UTF8ToString(this.#mod._fenc_strerror(rc))}`);
      }
      const u32 = this.#mod.HEAPU32;
      const base = progPtr >> 2;
      const consumed = u32[base + 0];
      const produced = u32[base + 1];
      const needsMoreOutput = u32[base + 2] !== 0;
      const done = u32[base + 3] !== 0;
      const output = outPtr ? this.#mod.HEAPU8.slice(outPtr, outPtr + produced) : new Uint8Array(0);
      return { output, consumed, produced, needsMoreOutput, done };
    } finally {
      if (inPtr) this.#mod._fenc_memzero(inPtr, input.length);
      if (outPtr) this.#mod._fenc_memzero(outPtr, outCap);
      if (inPtr) this.#mod._free(inPtr);
      if (outPtr) this.#mod._free(outPtr);
      this.#mod._free(progPtr);
    }
  }

  finish(outCap = 1048576 + 1024) {
    if (!this.#sess) throw new Error("EncryptSession has been disposed");
    const outPtr = outCap > 0 ? this.#mod._malloc(outCap) : 0;
    const progPtr = this.#mod._malloc(16);
    try {
      this.#mod.HEAPU8.fill(0, progPtr, progPtr + 16);
      const rc = this.#mod._fenc_encrypt_session_finish(
        this.#ctx, this.#sess, outPtr, outCap, progPtr
      );
      if (rc !== FENC_OK) {
        throw new Error(`fenc_encrypt_session_finish failed: ${this.#mod.UTF8ToString(this.#mod._fenc_strerror(rc))}`);
      }
      const u32 = this.#mod.HEAPU32;
      const base = progPtr >> 2;
      const consumed = u32[base + 0];
      const produced = u32[base + 1];
      const needsMoreOutput = u32[base + 2] !== 0;
      const done = u32[base + 3] !== 0;
      const output = outPtr ? this.#mod.HEAPU8.slice(outPtr, outPtr + produced) : new Uint8Array(0);
      return { output, consumed, produced, needsMoreOutput, done };
    } finally {
      if (outPtr) this.#mod._fenc_memzero(outPtr, outCap);
      if (outPtr) this.#mod._free(outPtr);
      this.#mod._free(progPtr);
    }
  }

  dispose() {
    if (this.#sess) {
      this.#mod._fenc_encrypt_session_destroy(this.#sess);
      this.#sess = 0;
    }
  }
}

export class DecryptSession {
  #mod;
  #ctx;
  #sess;

  constructor(mod, ctx, sess) {
    this.#mod = mod;
    this.#ctx = ctx;
    this.#sess = sess;
  }

  update(input, outCap = input.length + 1024) {
    if (!this.#sess) throw new Error("DecryptSession has been disposed");
    const inPtr = input.length > 0 ? this.#mod._malloc(input.length) : 0;
    const outPtr = outCap > 0 ? this.#mod._malloc(outCap) : 0;
    const progPtr = this.#mod._malloc(16);
    try {
      if (inPtr) this.#mod.HEAPU8.set(input, inPtr);
      this.#mod.HEAPU8.fill(0, progPtr, progPtr + 16);
      const rc = this.#mod._fenc_decrypt_session_update(
        this.#ctx, this.#sess, inPtr, input.length, outPtr, outCap, progPtr
      );
      if (rc !== FENC_OK) {
        throw new Error(`fenc_decrypt_session_update failed: ${this.#mod.UTF8ToString(this.#mod._fenc_strerror(rc))}`);
      }
      const u32 = this.#mod.HEAPU32;
      const base = progPtr >> 2;
      const consumed = u32[base + 0];
      const produced = u32[base + 1];
      const needsMoreOutput = u32[base + 2] !== 0;
      const done = u32[base + 3] !== 0;
      const output = outPtr ? this.#mod.HEAPU8.slice(outPtr, outPtr + produced) : new Uint8Array(0);
      return { output, consumed, produced, needsMoreOutput, done };
    } finally {
      if (inPtr) this.#mod._fenc_memzero(inPtr, input.length);
      if (outPtr) this.#mod._fenc_memzero(outPtr, outCap);
      if (inPtr) this.#mod._free(inPtr);
      if (outPtr) this.#mod._free(outPtr);
      this.#mod._free(progPtr);
    }
  }

  finish() {
    if (!this.#sess) throw new Error("DecryptSession has been disposed");
    const rc = this.#mod._fenc_decrypt_session_finish(this.#ctx, this.#sess);
    if (rc !== FENC_OK) {
      throw new Error(`fenc_decrypt_session_finish failed: ${this.#mod.UTF8ToString(this.#mod._fenc_strerror(rc))}`);
    }
  }

  dispose() {
    if (this.#sess) {
      this.#mod._fenc_decrypt_session_destroy(this.#sess);
      this.#sess = 0;
    }
  }
}
