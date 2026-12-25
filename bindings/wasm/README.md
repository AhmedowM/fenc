# `@fenc/wasm`

Thin ESM/TypeScript wrapper over the `fenc` C11 ABI (`include/fenc/fenc.h`) compiled with Emscripten.

## Linking
Use the release archive `fenc-<version>-wasm32.tar.gz`, which bundles:
- `lib/libfenc_c_api.a`
- `lib/libfenc_core.a`
- `lib/libfenc_crypto_sodium.a`
- `lib/libsodium.a`

Export the required C ABI symbols (`_fenc_version_string`, `_fenc_version_commit`, `_fenc_strerror`, `_fenc_ctx_create`, `_fenc_ctx_destroy`, `_fenc_encrypt_max_size`, `_fenc_memzero`, `_fenc_xwing_keypair`, `_malloc`, `_free`) via `emcc -sEXPORTED_FUNCTIONS=... -sEXPORTED_RUNTIME_METHODS=UTF8ToString,HEAPU8,HEAPU32`, then pass the initialized module to `new FencContext(module)`.
