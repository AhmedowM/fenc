# `@fenc/wasm`

Thin ESM/TypeScript wrappers for WebAssembly and WebCrypto environments.

## 1. Emscripten C11 ABI wrapper (`index.mjs`)

Wraps the `fenc` C11 ABI (`include/fenc.h`) compiled with Emscripten. Use the release archive `fenc-<version>-wasm32.tar.gz`, which bundles:
- `lib/libfenc.a`
- `lib/libfenc_core.a`
- `lib/libfenc_sodium.a`
- `lib/libsodium.a`

Export the required runtime methods (`UTF8ToString,HEAPU8,HEAPU32`) and C ABI symbols via `emcc`:
- Core & memory: `_malloc`, `_free`, `_fenc_version_string`, `_fenc_version_commit`, `_fenc_strerror`, `_fenc_ctx_create`, `_fenc_ctx_destroy`, `_fenc_memzero`
- Buffer encryption & PQ KEM: `_fenc_encrypt_max_size`, `_fenc_encrypt_max_size_for_mode`, `_fenc_encrypt_buffer`, `_fenc_decrypt_buffer`, `_fenc_xwing_keypair`
- Packet AEAD & KDF: `_fenc_aead_seal`, `_fenc_aead_open`, `_fenc_kdf_derive_subkey`
- Encoding & armor: `_fenc_base64_encoded_size`, `_fenc_base64_max_decoded_size`, `_fenc_base64_encode`, `_fenc_base64_decode`, `_fenc_armor_encoded_size`, `_fenc_armor_encode`, `_fenc_armor_decode`
- Sans-I/O sessions: `_fenc_encrypt_session_create`, `_fenc_encrypt_session_update`, `_fenc_encrypt_session_finish`, `_fenc_encrypt_session_destroy`, `_fenc_decrypt_session_create`, `_fenc_decrypt_session_update`, `_fenc_decrypt_session_finish`, `_fenc_decrypt_session_destroy`

Pass the initialized Emscripten module to `new FencContext(module)`.

## 2. Zero-dependency WebCrypto backend (`webcrypto.mjs`)

Uses `globalThis.crypto.subtle` (`AES-256-GCM`) with no WASM bundle required. Works in browsers, Node.js 20+, Deno, Bun, and Cloudflare Workers.

Produces and reads `"FSK2"` v1 containers interoperable byte for byte with C++ `fenc::seekable::SeekableContainer` and `fenc seekable`, including O(1) single-chunk extraction via `fsk2DecryptChunkWebCrypto()`.

## Tests

```sh
node bindings/wasm/test.mjs
node bindings/wasm/test_webcrypto.mjs
```
