import assert from "node:assert/strict";
import {
  FSK2_AEAD_AES256_GCM,
  FSK2_MIN_CHUNK_SIZE,
  fsk2DecryptBufferWebCrypto,
  fsk2DecryptChunkWebCrypto,
  fsk2EncryptBufferWebCrypto,
  fsk2EncryptedSize,
  fsk2InspectHeader,
} from "./webcrypto.mjs";

const key = new Uint8Array(32);
for (let i = 0; i < 32; i++) key[i] = (i * 7 + 3) & 0xff;

// 1. Empty payload round-trip.
const emptyCt = await fsk2EncryptBufferWebCrypto(key, new Uint8Array(0), FSK2_MIN_CHUNK_SIZE);
assert.equal(emptyCt.length, fsk2EncryptedSize(0, FSK2_MIN_CHUNK_SIZE));
assert.deepEqual(await fsk2DecryptBufferWebCrypto(key, emptyCt), new Uint8Array(0));
assert.deepEqual(await fsk2DecryptChunkWebCrypto(key, emptyCt, 0), new Uint8Array(0));

// 2. Multi-chunk round-trip + O(1) chunk extraction.
const plain = new Uint8Array(FSK2_MIN_CHUNK_SIZE * 2 + 1234);
for (let i = 0; i < plain.length; i++) plain[i] = (i * 31 + 17) & 0xff;
const ct = await fsk2EncryptBufferWebCrypto(key, plain, FSK2_MIN_CHUNK_SIZE);
const info = fsk2InspectHeader(ct);
assert.equal(info.aeadId, FSK2_AEAD_AES256_GCM);
assert.equal(info.chunkSize, FSK2_MIN_CHUNK_SIZE);
assert.equal(info.totalPlaintextBytes, BigInt(plain.length));

const pt = await fsk2DecryptBufferWebCrypto(key, ct);
assert.deepEqual(pt, plain);

const chunk2 = await fsk2DecryptChunkWebCrypto(key, ct, 2);
assert.deepEqual(chunk2, plain.subarray(FSK2_MIN_CHUNK_SIZE * 2));

// 3. Tamper detection (flipped ciphertext byte & wrong key must reject).
const badCt = ct.slice();
badCt[badCt.length - 1] ^= 0x01;
await assert.rejects(() => fsk2DecryptBufferWebCrypto(key, badCt));

const wrongKey = key.slice();
wrongKey[0] ^= 0xff;
await assert.rejects(() => fsk2DecryptBufferWebCrypto(wrongKey, ct));

console.log("WebCrypto FSK2 AES-256-GCM test: OK");
