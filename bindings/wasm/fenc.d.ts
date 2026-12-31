export declare const FENC_OK = 0;
export declare const FENC_KEY_PASSWORD = 1;
export declare const FENC_KEY_RAW_256 = 2;
export declare const FENC_KEY_HYBRID_XWING = 3;

export declare const FENC_AEAD_XCHACHA20_POLY1305 = 1;
export declare const FENC_AEAD_AES256_GCM = 2;

export declare const FENC_XWING_PUBLIC_KEY_BYTES = 1216;
export declare const FENC_XWING_SECRET_KEY_BYTES = 32;
export declare const FENC_XWING_CIPHERTEXT_BYTES = 1120;
export declare const FENC_PACKET_TAG_BYTES = 16;

export interface FencEmscriptenModule {
  _malloc(size: number): number;
  _free(ptr: number): void;
  _fenc_version_string(): number;
  _fenc_version_commit(): number;
  _fenc_strerror(err: number): number;
  _fenc_ctx_create(allocPtr: number, outCtxPtr: number): number;
  _fenc_ctx_destroy(ctx: number): void;
  _fenc_encrypt_max_size(plainLen: number, chunkSize: number): number;
  _fenc_encrypt_max_size_for_mode?(plainLen: number, chunkSize: number, keyMode: number): number;
  _fenc_encrypt_buffer(
    ctx: number, optsPtr: number, plainPtr: number, plainLen: number,
    outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_decrypt_buffer(
    ctx: number, optsPtr: number, cipherPtr: number, cipherLen: number,
    outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_memzero(ptr: number, len: number): void;
  _fenc_xwing_keypair(ctx: number, outPkPtr: number, outSkPtr: number): number;
  _fenc_aead_seal(
    ctx: number, aeadId: number, keyPtr: number, noncePtr: number, nonceLen: number,
    aadPtr: number, aadLen: number, plainPtr: number, plainLen: number,
    outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_aead_open(
    ctx: number, aeadId: number, keyPtr: number, noncePtr: number, nonceLen: number,
    aadPtr: number, aadLen: number, ctPtr: number, ctLen: number,
    outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_base64_encoded_size(rawLen: number): number;
  _fenc_base64_max_decoded_size(b64Len: number): number;
  _fenc_base64_encode(
    ctx: number, rawPtr: number, rawLen: number, outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_base64_decode(
    ctx: number, b64Ptr: number, b64Len: number, outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_armor_encoded_size(labelPtr: number, rawLen: number): number;
  _fenc_armor_encode(
    ctx: number, labelPtr: number, rawPtr: number, rawLen: number,
    outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_armor_decode(
    ctx: number, labelPtr: number, armorPtr: number, armorLen: number,
    outPtr: number, outCap: number, outWrittenPtr: number
  ): number;
  _fenc_kdf_derive_subkey(
    ctx: number, ikmPtr: number, ikmLen: number, ctxPtr: number, ctxLen: number,
    id: bigint, outKey32Ptr: number
  ): number;
  _fenc_encrypt_session_create(ctx: number, optsPtr: number, outSessPtr: number): number;
  _fenc_encrypt_session_update(
    ctx: number, sess: number, inPtr: number, inLen: number, outPtr: number, outCap: number, progPtr: number
  ): number;
  _fenc_encrypt_session_finish(
    ctx: number, sess: number, outPtr: number, outCap: number, progPtr: number
  ): number;
  _fenc_encrypt_session_destroy(sess: number): void;
  _fenc_decrypt_session_create(ctx: number, optsPtr: number, outSessPtr: number): number;
  _fenc_decrypt_session_update(
    ctx: number, sess: number, inPtr: number, inLen: number, outPtr: number, outCap: number, progPtr: number
  ): number;
  _fenc_decrypt_session_finish(ctx: number, sess: number): number;
  _fenc_decrypt_session_destroy(sess: number): void;
  UTF8ToString(ptr: number): string;
  HEAPU8: Uint8Array;
  HEAPU32: Uint32Array;
}

export interface XWingKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface EncryptModeOptions {
  aeadId?: number;
  chunkSize?: number;
  memKib?: number;
  iterations?: number;
  parallelism?: number;
  maxMemKib?: number;
}

export interface DecryptModeOptions {
  maxMemKib?: number;
}

export declare class FencContext {
  constructor(module: FencEmscriptenModule);
  readonly version: string;
  readonly commit: string;
  maxEncryptedSize(plainLen: number, chunkSize?: number, keyMode?: number): number;
  encrypt(plaintext: Uint8Array, key32: Uint8Array, aeadId?: number, chunkSize?: number): Uint8Array;
  encryptWithMode(
    plaintext: Uint8Array, keyMode: number, secret: Uint8Array, options?: EncryptModeOptions
  ): Uint8Array;
  decrypt(ciphertext: Uint8Array, key32: Uint8Array): Uint8Array;
  decryptWithMode(
    ciphertext: Uint8Array, keyMode: number, secret: Uint8Array, options?: DecryptModeOptions
  ): Uint8Array;
  generateXWingKeypair(): XWingKeypair;
  aeadSeal(
    aeadId: number, key32: Uint8Array, nonce: Uint8Array, aad: Uint8Array | null, plaintext: Uint8Array
  ): Uint8Array;
  aeadOpen(
    aeadId: number, key32: Uint8Array, nonce: Uint8Array, aad: Uint8Array | null, ciphertext: Uint8Array
  ): Uint8Array;
  base64Encode(raw: Uint8Array): string;
  base64Decode(b64: string): Uint8Array;
  armorEncode(label: string, raw: Uint8Array): string;
  armorDecode(expectedLabel: string, armor: string): Uint8Array;
  deriveSubkey(ikm: Uint8Array, context: Uint8Array | null, id: number | bigint): Uint8Array;
  createEncryptSession(key32: Uint8Array, aeadId?: number, chunkSize?: number): EncryptSession;
  createDecryptSession(key32: Uint8Array): DecryptSession;
  dispose(): void;
}

export interface SessionResult {
  output: Uint8Array;
  consumed: number;
  produced: number;
  needsMoreOutput: boolean;
  done: boolean;
}

export declare class EncryptSession {
  update(input: Uint8Array, outCap?: number): SessionResult;
  finish(outCap?: number): SessionResult;
  dispose(): void;
}

export declare class DecryptSession {
  update(input: Uint8Array, outCap?: number): SessionResult;
  finish(): void;
  dispose(): void;
}
