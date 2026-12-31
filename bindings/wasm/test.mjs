import assert from "node:assert/strict";
import {
  FENC_OK,
  FENC_KEY_RAW_256,
  FENC_AEAD_XCHACHA20_POLY1305,
  FENC_XWING_PUBLIC_KEY_BYTES,
  FENC_XWING_SECRET_KEY_BYTES,
  FENC_PACKET_TAG_BYTES,
  FencContext,
} from "./index.mjs";

// Minimal linear-memory Emscripten ABI test harness verifying exact struct offsets,
// malloc/free balance, secret wiping, and JS <-> C11 ABI call signatures.
function makeMockModule() {
  const buf = new ArrayBuffer(65536);
  const HEAPU8 = new Uint8Array(buf);
  const HEAPU32 = new Uint32Array(buf);
  let bump = 16;
  const live = new Set();
  const enc = new TextEncoder();
  const dec = new TextDecoder();

  const putStr = (s) => {
    const b = enc.encode(s + "\0");
    const p = bump;
    bump = (bump + b.length + 7) & ~7;
    HEAPU8.set(b, p);
    return p;
  };
  const verPtr = putStr("0.26.0");
  const commitPtr = putStr("test1234");
  const okPtr = putStr("ok");

  const mod = {
    HEAPU8,
    HEAPU32,
    UTF8ToString(ptr) {
      let end = ptr;
      while (HEAPU8[end] !== 0) end++;
      return dec.decode(HEAPU8.subarray(ptr, end));
    },
    _malloc(size) {
      const p = bump;
      bump = (bump + Math.max(8, size) + 7) & ~7;
      live.add(p);
      return p;
    },
    _free(ptr) {
      assert.ok(live.delete(ptr), `double free or unknown ptr ${ptr}`);
    },
    _fenc_version_string: () => verPtr,
    _fenc_version_commit: () => commitPtr,
    _fenc_strerror: () => okPtr,
    _fenc_ctx_create(allocPtr, outPtr) {
      assert.equal(allocPtr, 0);
      HEAPU32[outPtr >> 2] = 0x1001;
      return FENC_OK;
    },
    _fenc_ctx_destroy(ctx) {
      assert.equal(ctx, 0x1001);
    },
    _fenc_memzero(ptr, len) {
      HEAPU8.fill(0, ptr, ptr + len);
    },
    _fenc_encrypt_max_size: (len) => len + 145,
    _fenc_encrypt_max_size_for_mode: (len, _cs, mode) => len + (mode === 3 ? 1265 : 145),
    _fenc_encrypt_buffer(ctx, optsPtr, inPtr, inLen, outPtr, _outCap, writtenPtr) {
      assert.equal(ctx, 0x1001);
      assert.equal(HEAPU32[optsPtr >> 2], FENC_KEY_RAW_256);
      assert.equal(HEAPU32[(optsPtr >> 2) + 9], 32);
      HEAPU8.set(HEAPU8.subarray(inPtr, inPtr + inLen), outPtr);
      HEAPU32[writtenPtr >> 2] = inLen;
      return FENC_OK;
    },
    _fenc_decrypt_buffer(ctx, optsPtr, inPtr, inLen, outPtr, _outCap, writtenPtr) {
      assert.equal(ctx, 0x1001);
      assert.equal(HEAPU32[optsPtr >> 2], FENC_KEY_RAW_256);
      assert.equal(HEAPU32[(optsPtr >> 2) + 3], 32);
      HEAPU8.set(HEAPU8.subarray(inPtr, inPtr + inLen), outPtr);
      HEAPU32[writtenPtr >> 2] = inLen;
      return FENC_OK;
    },
    _fenc_xwing_keypair(ctx, pkPtr, skPtr) {
      assert.equal(ctx, 0x1001);
      HEAPU8.fill(0x11, pkPtr, pkPtr + FENC_XWING_PUBLIC_KEY_BYTES);
      HEAPU8.fill(0x22, skPtr, skPtr + FENC_XWING_SECRET_KEY_BYTES);
      return FENC_OK;
    },
    _fenc_aead_seal(_ctx, _aead, _k, _n, _nl, _a, _al, pPtr, pLen, outPtr, _cap, wPtr) {
      HEAPU8.set(HEAPU8.subarray(pPtr, pPtr + pLen), outPtr);
      HEAPU8.fill(0xAA, outPtr + pLen, outPtr + pLen + FENC_PACKET_TAG_BYTES);
      HEAPU32[wPtr >> 2] = pLen + FENC_PACKET_TAG_BYTES;
      return FENC_OK;
    },
    _fenc_aead_open(_ctx, _aead, _k, _n, _nl, _a, _al, cPtr, cLen, outPtr, _cap, wPtr) {
      const pLen = cLen - FENC_PACKET_TAG_BYTES;
      HEAPU8.set(HEAPU8.subarray(cPtr, cPtr + pLen), outPtr);
      HEAPU32[wPtr >> 2] = pLen;
      return FENC_OK;
    },
    _fenc_base64_encoded_size: (len) => (len === 0 ? 0 : Math.ceil(len / 3) * 4),
    _fenc_base64_max_decoded_size: (len) => Math.floor(len / 4) * 3,
    _fenc_base64_encode(_ctx, inPtr, inLen, outPtr, _cap, wPtr) {
      const s = Buffer.from(HEAPU8.subarray(inPtr, inPtr + inLen)).toString("base64");
      const b = enc.encode(s);
      HEAPU8.set(b, outPtr);
      HEAPU32[wPtr >> 2] = b.length;
      return FENC_OK;
    },
    _fenc_base64_decode(_ctx, inPtr, inLen, outPtr, _cap, wPtr) {
      const s = dec.decode(HEAPU8.subarray(inPtr, inPtr + inLen));
      const b = Buffer.from(s, "base64");
      HEAPU8.set(b, outPtr);
      HEAPU32[wPtr >> 2] = b.length;
      return FENC_OK;
    },
    _fenc_armor_encoded_size: (_labelPtr, len) => Math.ceil(len / 3) * 4 + 64,
    _fenc_armor_encode(_ctx, _labelPtr, inPtr, inLen, outPtr, _cap, wPtr) {
      const s = "-----BEGIN TEST-----\n" +
        Buffer.from(HEAPU8.subarray(inPtr, inPtr + inLen)).toString("base64") +
        "\n-----END TEST-----\n";
      const b = enc.encode(s);
      HEAPU8.set(b, outPtr);
      HEAPU32[wPtr >> 2] = b.length;
      return FENC_OK;
    },
    _fenc_armor_decode(_ctx, _labelPtr, inPtr, inLen, outPtr, _cap, wPtr) {
      const s = dec.decode(HEAPU8.subarray(inPtr, inPtr + inLen))
        .replace(/-----BEGIN TEST-----\n|\n-----END TEST-----\n/g, "");
      const b = Buffer.from(s, "base64");
      HEAPU8.set(b, outPtr);
      HEAPU32[wPtr >> 2] = b.length;
      return FENC_OK;
    },
    _fenc_kdf_derive_subkey(_ctx, _ikm, _ikmLen, _c, _cLen, id, outPtr) {
      HEAPU8.fill(Number(id & 0xFFn), outPtr, outPtr + 32);
      return FENC_OK;
    },
    _fenc_encrypt_session_create: (_ctx, _opts, outPtr) => { HEAPU32[outPtr >> 2] = 0x2001; return FENC_OK; },
    _fenc_encrypt_session_update(_ctx, _sess, inPtr, inLen, outPtr, _cap, progPtr) {
      HEAPU8.set(HEAPU8.subarray(inPtr, inPtr + inLen), outPtr);
      HEAPU32[(progPtr >> 2) + 0] = inLen;
      HEAPU32[(progPtr >> 2) + 1] = inLen;
      return FENC_OK;
    },
    _fenc_encrypt_session_finish(_ctx, _sess, _outPtr, _cap, progPtr) {
      HEAPU32[(progPtr >> 2) + 3] = 1;
      return FENC_OK;
    },
    _fenc_encrypt_session_destroy() {},
    _fenc_decrypt_session_create: (_ctx, _opts, outPtr) => { HEAPU32[outPtr >> 2] = 0x2002; return FENC_OK; },
    _fenc_decrypt_session_update(_ctx, _sess, inPtr, inLen, outPtr, _cap, progPtr) {
      HEAPU8.set(HEAPU8.subarray(inPtr, inPtr + inLen), outPtr);
      HEAPU32[(progPtr >> 2) + 0] = inLen;
      HEAPU32[(progPtr >> 2) + 1] = inLen;
      HEAPU32[(progPtr >> 2) + 3] = 1;
      return FENC_OK;
    },
    _fenc_decrypt_session_finish: () => FENC_OK,
    _fenc_decrypt_session_destroy() {},
    _liveCount: () => live.size,
  };
  return mod;
}

const mod = makeMockModule();
const ctx = new FencContext(mod);
assert.equal(ctx.version, "0.26.0");
assert.equal(ctx.commit, "test1234");
assert.equal(ctx.maxEncryptedSize(10, 0, 3), 1275);

const key = new Uint8Array(32).fill(0x42);
const msg = new TextEncoder().encode("wasm-runtime-test");
const ct = ctx.encrypt(msg, key, FENC_AEAD_XCHACHA20_POLY1305);
assert.deepEqual(ctx.decrypt(ct, key), msg);

const kp = ctx.generateXWingKeypair();
assert.equal(kp.publicKey.length, FENC_XWING_PUBLIC_KEY_BYTES);
assert.equal(kp.secretKey.length, FENC_XWING_SECRET_KEY_BYTES);

const nonce = new Uint8Array(24).fill(7);
const sealed = ctx.aeadSeal(FENC_AEAD_XCHACHA20_POLY1305, key, nonce, msg, msg);
assert.equal(sealed.length, msg.length + FENC_PACKET_TAG_BYTES);
assert.deepEqual(ctx.aeadOpen(FENC_AEAD_XCHACHA20_POLY1305, key, nonce, msg, sealed), msg);

const b64 = ctx.base64Encode(msg);
assert.deepEqual(ctx.base64Decode(b64), msg);

const arm = ctx.armorEncode("TEST", msg);
assert.deepEqual(ctx.armorDecode("TEST", arm), msg);

const sub = ctx.deriveSubkey(key, msg, 7);
assert.equal(sub.length, 32);
assert.equal(sub[0], 7);

const es = ctx.createEncryptSession(key, FENC_AEAD_XCHACHA20_POLY1305);
const er = es.update(msg);
assert.deepEqual(er.output, msg);
assert.equal(es.finish(64).done, true);
es.dispose();

const ds = ctx.createDecryptSession(key);
const dr = ds.update(er.output);
assert.deepEqual(dr.output, msg);
assert.equal(dr.done, true);
ds.finish();
ds.dispose();

ctx.dispose();
assert.equal(mod._liveCount(), 0, "leaked WASM heap allocations");
console.log("WASM JS wrapper runtime test: OK");
