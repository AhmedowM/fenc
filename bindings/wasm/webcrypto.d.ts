export declare const FSK2_MAGIC: Uint8Array;
export declare const FSK2_VERSION: 1;
export declare const FSK2_AEAD_AES256_GCM: 2;
export declare const FSK2_HEADER_BYTES: 64;
export declare const FSK2_CHUNK_OVERHEAD_BYTES: 41;
export declare const FSK2_DEFAULT_CHUNK_SIZE: 1048576;
export declare const FSK2_MIN_CHUNK_SIZE: 65536;
export declare const FSK2_MAX_CHUNK_SIZE: 8388608;

export interface Fsk2HeaderInfo {
  version: number;
  aeadId: number;
  chunkSize: number;
  totalPlaintextBytes: bigint;
}

export declare function fsk2ChunkCount(totalPlainBytes: number | bigint, chunkSize?: number): bigint;
export declare function fsk2EncryptedSize(plainLen: number, chunkSize?: number): number;
export declare function fsk2InspectHeader(headerBytes: Uint8Array): Fsk2HeaderInfo;
export declare function fsk2EncryptBufferWebCrypto(
  key32: Uint8Array,
  plaintext: Uint8Array,
  chunkSize?: number
): Promise<Uint8Array>;
export declare function fsk2DecryptBufferWebCrypto(
  key32: Uint8Array,
  container: Uint8Array
): Promise<Uint8Array>;
export declare function fsk2DecryptChunkWebCrypto(
  key32: Uint8Array,
  container: Uint8Array,
  chunkIndex: number | bigint
): Promise<Uint8Array>;
