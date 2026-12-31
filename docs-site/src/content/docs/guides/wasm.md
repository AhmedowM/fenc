---
title: WebAssembly & WebCrypto
description: Using fenc in browsers, Node.js, Deno, Bun, and edge workers via Emscripten WASM or zero-dependency WebCrypto.
---

# WebAssembly & WebCrypto

`fenc` ships two JavaScript/TypeScript bindings under `bindings/wasm/`:

1. **Emscripten WASM (`bindings/wasm/index.mjs`):** Thin ESM/TS wrapper over the `fenc` C11 ABI (`XChaCha20-Poly1305` `FENC` streams, `Argon2id` password derivation, `Raw-256` keys, post-quantum hybrid `X-Wing` keygen/encryption, Base64/Armor, and sans-I/O `EncryptSession`/`DecryptSession`).
2. **Zero-Dependency WebCrypto (`bindings/wasm/webcrypto.mjs`):** Pure `crypto.subtle` (`AES-256-GCM`) implementation of the `FSK2` v1 seekable container format—byte-for-byte interoperable with C++ `fenc::seekable::SeekableContainer` and `fenc seekable`.

Try both engines live in the [Web Encrypt / Decrypt Tool](/tool/).

## Emscripten WASM Usage

```js
import createFencModule from './fenc_wasm.js';
import { FencContext } from './index.mjs';

const mod = await createFencModule();
const ctx = new FencContext(mod);

const key = crypto.getRandomValues(new Uint8Array(32));
const plaintext = new TextEncoder().encode('hello from wasm');
const ciphertext = ctx.encrypt(plaintext, key);
const recovered = ctx.decrypt(ciphertext, key);

ctx.dispose();
```

## Zero-Dependency WebCrypto (`FSK2`)

```js
import {
  fsk2EncryptBufferWebCrypto,
  fsk2DecryptBufferWebCrypto,
  fsk2DecryptChunkWebCrypto,
} from './webcrypto.mjs';

const key = crypto.getRandomValues(new Uint8Array(32));
const container = await fsk2EncryptBufferWebCrypto(key, plaintext);
const restored = await fsk2DecryptBufferWebCrypto(key, container);
const chunk0 = await fsk2DecryptChunkWebCrypto(key, container, 0);
```
