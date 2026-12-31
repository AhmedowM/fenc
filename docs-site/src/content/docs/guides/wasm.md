---
title: WebAssembly & WebCrypto
description: Running fenc in browsers, Node.js, Deno, Bun, and edge workers via Emscripten WASM or native WebCrypto.
---

# WebAssembly & WebCrypto

`fenc` provides two JavaScript and TypeScript options under `bindings/wasm/`, depending on whether you need the full `fenc` feature set or zero bundle weight. Both run entirely on the client and produce outputs that interoperate with the native C++ library and CLI.

Try both engines in the [Web Encrypt / Decrypt Tool](/tool/).

## Choosing a browser backend

- **Emscripten WebAssembly (`bindings/wasm/index.mjs`):** Compiles the `fenc` C++23 core, C11 ABI, and `libsodium` to WebAssembly. Use this when you need `FENC` streams (`XChaCha20-Poly1305`), `Argon2id` password derivation, `X-Wing` hybrid post-quantum encryption, ASCII armor, or incremental streaming sessions.
- **Native WebCrypto (`bindings/wasm/webcrypto.mjs`):** Uses the browser's built-in `crypto.subtle` (`AES-256-GCM`) with zero WASM downloads or external dependencies. It reads and writes `FSK2` containers that are byte-for-byte compatible with `fenc seekable` and C++ `SeekableContainer`, including `O(1)` single-chunk decryption.

## Emscripten WebAssembly example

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

For password or `X-Wing` modes, call `ctx.encryptWithMode(...)` and `ctx.decryptWithMode(...)`.

## Native WebCrypto example (`FSK2`)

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
