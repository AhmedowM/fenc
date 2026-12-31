/**
 * Pure WebCrypto (SubtleCrypto) backend for `fenc` `"FSK2"` v1 (`AES-256-GCM`) containers.
 *
 * Zero WASM or third-party dependencies. Runs in browsers, Node.js 20+, Deno, Bun, and
 * Cloudflare Workers using hardware-accelerated `crypto.subtle`. Produces and verifies
 * containers that are byte-for-byte interoperable with C++ `fenc::seekable::SeekableContainer`
 * and `fenc seekable`.
 */

export const FSK2_MAGIC = new Uint8Array([0x46, 0x53, 0x4b, 0x32]); // "FSK2"
export const FSK2_VERSION = 1;
export const FSK2_AEAD_AES256_GCM = 2;
export const FSK2_HEADER_BYTES = 64;
export const FSK2_STREAM_HEADER_BYTES = 24;
export const FSK2_GCM_NONCE_BYTES = 12;
export const FSK2_GCM_TAG_BYTES = 16;
export const FSK2_AEAD_TAG_BYTES = 17; // flag(1) || tag(16)
export const FSK2_CHUNK_OVERHEAD_BYTES = FSK2_STREAM_HEADER_BYTES + FSK2_AEAD_TAG_BYTES; // 41
export const FSK2_DEFAULT_CHUNK_SIZE = 1048576;
export const FSK2_MIN_CHUNK_SIZE = 65536;
export const FSK2_MAX_CHUNK_SIZE = 8388608;

function getSubtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) {
    throw new Error("WebCrypto (globalThis.crypto.subtle) is not available");
  }
  return c;
}

function writeU32LE(buf, offset, val) {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 16) & 0xff;
  buf[offset + 3] = (val >>> 24) & 0xff;
}

function readU32LE(buf, offset) {
  return (
    (buf[offset] |
      (buf[offset + 1] << 8) |
      (buf[offset + 2] << 16) |
      (buf[offset + 3] << 24)) >>>
    0
  );
}

function writeU64LE(buf, offset, valBig) {
  let v = BigInt(valBig);
  for (let i = 0; i < 8; i++) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function readU64LE(buf, offset) {
  let v = 0n;
  for (let i = 7; i >= 0; i--) {
    v = (v << 8n) | BigInt(buf[offset + i]);
  }
  return v;
}

export function fsk2ChunkCount(totalPlainBytes, chunkSize = FSK2_DEFAULT_CHUNK_SIZE) {
  const total = BigInt(totalPlainBytes);
  const cs = BigInt(chunkSize);
  if (cs <= 0n) return 0n;
  return total === 0n ? 1n : (total - 1n) / cs + 1n;
}

export function fsk2EncryptedSize(plainLen, chunkSize = FSK2_DEFAULT_CHUNK_SIZE) {
  const n = Number(fsk2ChunkCount(plainLen, chunkSize));
  return FSK2_HEADER_BYTES + plainLen + n * FSK2_CHUNK_OVERHEAD_BYTES;
}

export function fsk2InspectHeader(headerBytes) {
  if (!(headerBytes instanceof Uint8Array) || headerBytes.length < FSK2_HEADER_BYTES) {
    throw new Error("FSK2 format error: truncated header");
  }
  for (let i = 0; i < 4; i++) {
    if (headerBytes[i] !== FSK2_MAGIC[i]) {
      throw new Error("FSK2 format error: bad magic");
    }
  }
  const version = headerBytes[4];
  if (version !== FSK2_VERSION) {
    throw new Error(`FSK2 unsupported version: ${version}`);
  }
  const aeadId = headerBytes[5];
  if (headerBytes[6] !== 0 || headerBytes[7] !== 0) {
    throw new Error("FSK2 format error: non-zero reserved header bytes");
  }
  const chunkSize = readU32LE(headerBytes, 8);
  if (chunkSize < FSK2_MIN_CHUNK_SIZE || chunkSize > FSK2_MAX_CHUNK_SIZE) {
    throw new Error(`FSK2 format error: invalid chunk size ${chunkSize}`);
  }
  const totalPlaintextBytes = readU64LE(headerBytes, 12);
  for (let i = 20; i < FSK2_HEADER_BYTES; i++) {
    if (headerBytes[i] !== 0) {
      throw new Error("FSK2 format error: non-zero trailing reserved bytes");
    }
  }
  return { version, aeadId, chunkSize, totalPlaintextBytes };
}

async function importAes256Key(rawKey) {
  if (!(rawKey instanceof Uint8Array) || rawKey.length !== 32) {
    throw new Error("WebCrypto FSK2: key must be a 32-byte Uint8Array");
  }
  return getSubtle().subtle.importKey("raw", rawKey, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}

function buildRecordAad(header, chunkIndex, flag) {
  const aad = new Uint8Array(FSK2_HEADER_BYTES + 8 + 1);
  aad.set(header, 0);
  writeU64LE(aad, FSK2_HEADER_BYTES, chunkIndex);
  aad[FSK2_HEADER_BYTES + 8] = flag;
  return aad;
}

/**
 * Encrypts `plaintext` into a byte-for-byte compatible `"FSK2"` v1 (`AES-256-GCM`) container.
 */
export async function fsk2EncryptBufferWebCrypto(
  key32,
  plaintext,
  chunkSize = FSK2_DEFAULT_CHUNK_SIZE
) {
  if (chunkSize < FSK2_MIN_CHUNK_SIZE || chunkSize > FSK2_MAX_CHUNK_SIZE) {
    throw new Error(`FSK2 usage error: invalid chunk size ${chunkSize}`);
  }
  const c = getSubtle();
  const key = await importAes256Key(key32);
  const plain = plaintext instanceof Uint8Array ? plaintext : new Uint8Array(plaintext);
  const count = Number(fsk2ChunkCount(plain.length, chunkSize));
  const out = new Uint8Array(fsk2EncryptedSize(plain.length, chunkSize));

  const header = out.subarray(0, FSK2_HEADER_BYTES);
  header.set(FSK2_MAGIC, 0);
  header[4] = FSK2_VERSION;
  header[5] = FSK2_AEAD_AES256_GCM;
  writeU32LE(header, 8, chunkSize);
  writeU64LE(header, 12, plain.length);

  let outOff = FSK2_HEADER_BYTES;
  for (let i = 0; i < count; i++) {
    const start = i * chunkSize;
    const end = Math.min(start + chunkSize, plain.length);
    const slice = plain.subarray(start, end);

    const nonce = new Uint8Array(FSK2_GCM_NONCE_BYTES);
    c.getRandomValues(nonce);
    out.set(nonce, outOff); // trailing 12 bytes of 24-byte stream header stay zero

    const aad = buildRecordAad(header, BigInt(i), 0x01);
    const ctWithTag = new Uint8Array(
      await c.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, key, slice)
    );
    const ctLen = ctWithTag.length - FSK2_GCM_TAG_BYTES;
    const bodyOff = outOff + FSK2_STREAM_HEADER_BYTES;
    out.set(ctWithTag.subarray(0, ctLen), bodyOff);
    out[bodyOff + ctLen] = 0x01; // is_final flag
    out.set(ctWithTag.subarray(ctLen), bodyOff + ctLen + 1);
    outOff += FSK2_STREAM_HEADER_BYTES + ctLen + FSK2_AEAD_TAG_BYTES;
  }
  return out;
}

/**
 * Decrypts a `"FSK2"` v1 (`AES-256-GCM`) container produced by C++ `fenc` or WebCrypto.
 */
export async function fsk2DecryptBufferWebCrypto(key32, container) {
  const ct = container instanceof Uint8Array ? container : new Uint8Array(container);
  const info = fsk2InspectHeader(ct);
  if (info.aeadId !== FSK2_AEAD_AES256_GCM) {
    throw new Error(`WebCrypto FSK2 supports only AES-256-GCM (aead_id=2), got ${info.aeadId}`);
  }
  const totalPlain = Number(info.totalPlaintextBytes);
  const expectedSize = fsk2EncryptedSize(totalPlain, info.chunkSize);
  if (ct.length !== expectedSize) {
    throw new Error(`FSK2 format error: expected ${expectedSize} bytes, got ${ct.length}`);
  }

  const c = getSubtle();
  const key = await importAes256Key(key32);
  const header = ct.subarray(0, FSK2_HEADER_BYTES);
  const count = Number(fsk2ChunkCount(totalPlain, info.chunkSize));
  const out = new Uint8Array(totalPlain);

  let inOff = FSK2_HEADER_BYTES;
  let outOff = 0;
  for (let i = 0; i < count; i++) {
    const chunkPlainLen = Math.min(info.chunkSize, totalPlain - outOff);
    const slotLen = chunkPlainLen + FSK2_CHUNK_OVERHEAD_BYTES;
    const slot = ct.subarray(inOff, inOff + slotLen);

    for (let z = FSK2_GCM_NONCE_BYTES; z < FSK2_STREAM_HEADER_BYTES; z++) {
      if (slot[z] !== 0) {
        throw new Error("FSK2 format error: non-zero AES-GCM stream header padding");
      }
    }
    const flag = slot[FSK2_STREAM_HEADER_BYTES + chunkPlainLen];
    if (flag !== 0x01) {
      throw new Error("FSK2 auth error: invalid chunk final flag");
    }
    const nonce = slot.subarray(0, FSK2_GCM_NONCE_BYTES);
    const gcmInput = new Uint8Array(chunkPlainLen + FSK2_GCM_TAG_BYTES);
    gcmInput.set(slot.subarray(FSK2_STREAM_HEADER_BYTES, FSK2_STREAM_HEADER_BYTES + chunkPlainLen), 0);
    gcmInput.set(slot.subarray(FSK2_STREAM_HEADER_BYTES + chunkPlainLen + 1), chunkPlainLen);

    const aad = buildRecordAad(header, BigInt(i), 0x01);
    const pt = new Uint8Array(
      await c.subtle.decrypt({ name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 }, key, gcmInput)
    );
    out.set(pt, outOff);
    inOff += slotLen;
    outOff += chunkPlainLen;
  }
  return out;
}

/**
 * Decrypts a single chunk `chunkIndex` of a `"FSK2"` v1 (`AES-256-GCM`) container in O(1).
 */
export async function fsk2DecryptChunkWebCrypto(key32, container, chunkIndex) {
  const ct = container instanceof Uint8Array ? container : new Uint8Array(container);
  const info = fsk2InspectHeader(ct);
  if (info.aeadId !== FSK2_AEAD_AES256_GCM) {
    throw new Error(`WebCrypto FSK2 supports only AES-256-GCM (aead_id=2), got ${info.aeadId}`);
  }
  const idx = BigInt(chunkIndex);
  const count = fsk2ChunkCount(info.totalPlaintextBytes, info.chunkSize);
  if (idx < 0n || idx >= count) {
    throw new Error(`FSK2 usage error: chunk index ${chunkIndex} out of range`);
  }
  const totalPlain = Number(info.totalPlaintextBytes);
  const startPlain = Number(idx) * info.chunkSize;
  const chunkPlainLen = Math.min(info.chunkSize, totalPlain - startPlain);
  const slotOff = FSK2_HEADER_BYTES + Number(idx) * (info.chunkSize + FSK2_CHUNK_OVERHEAD_BYTES);
  const slotLen = chunkPlainLen + FSK2_CHUNK_OVERHEAD_BYTES;
  if (slotOff + slotLen > ct.length) {
    throw new Error("FSK2 format error: truncated chunk");
  }

  const slot = ct.subarray(slotOff, slotOff + slotLen);
  for (let z = FSK2_GCM_NONCE_BYTES; z < FSK2_STREAM_HEADER_BYTES; z++) {
    if (slot[z] !== 0) {
      throw new Error("FSK2 format error: non-zero AES-GCM stream header padding");
    }
  }
  if (slot[FSK2_STREAM_HEADER_BYTES + chunkPlainLen] !== 0x01) {
    throw new Error("FSK2 auth error: invalid chunk final flag");
  }

  const key = await importAes256Key(key32);
  const nonce = slot.subarray(0, FSK2_GCM_NONCE_BYTES);
  const gcmInput = new Uint8Array(chunkPlainLen + FSK2_GCM_TAG_BYTES);
  gcmInput.set(slot.subarray(FSK2_STREAM_HEADER_BYTES, FSK2_STREAM_HEADER_BYTES + chunkPlainLen), 0);
  gcmInput.set(slot.subarray(FSK2_STREAM_HEADER_BYTES + chunkPlainLen + 1), chunkPlainLen);
  const aad = buildRecordAad(ct.subarray(0, FSK2_HEADER_BYTES), idx, 0x01);

  return new Uint8Array(
    await getSubtle().subtle.decrypt(
      { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
      key,
      gcmInput
    )
  );
}
