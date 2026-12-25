export declare const FENC_OK = 0;
export declare const FENC_KEY_PASSWORD = 1;
export declare const FENC_KEY_RAW_256 = 2;
export declare const FENC_KEY_HYBRID_XWING = 3;

export declare const FENC_XWING_PUBLIC_KEY_BYTES = 1216;
export declare const FENC_XWING_SECRET_KEY_BYTES = 32;
export declare const FENC_XWING_CIPHERTEXT_BYTES = 1120;

export interface FencEmscriptenModule {
  _malloc(size: number): number;
  _free(ptr: number): void;
  _fenc_version_string(): number;
  _fenc_version_commit(): number;
  _fenc_strerror(err: number): number;
  _fenc_ctx_create(allocPtr: number, outCtxPtr: number): number;
  _fenc_ctx_destroy(ctx: number): void;
  _fenc_encrypt_max_size(plainLen: number, chunkSize: number): number;
  _fenc_memzero(ptr: number, len: number): void;
  _fenc_xwing_keypair(ctx: number, outPkPtr: number, outSkPtr: number): number;
  UTF8ToString(ptr: number): string;
  HEAPU8: Uint8Array;
  HEAPU32: Uint32Array;
}

export interface XWingKeypair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export declare class FencContext {
  constructor(module: FencEmscriptenModule);
  readonly version: string;
  readonly commit: string;
  maxEncryptedSize(plainLen: number, chunkSize?: number): number;
  generateXWingKeypair(): XWingKeypair;
  dispose(): void;
}
