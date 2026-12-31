---
title: Build from Source
description: CMake options, presets, cross-compilation for Android/WASM, and Doxygen XML generation.
---

# Build from Source

## CMake Feature Options

| Option | Default | Purpose |
| --- | --- | --- |
| `FENC_BUILD_TESTS` | `ON` | Unit tests, `check_core_boundary`, and `core_no_io` gates |
| `FENC_WITH_SODIUM` | `OFF` | `libsodium` CryptoPort backend (`XChaCha20-Poly1305`, `Argon2id`, `X-Wing`) |
| `FENC_WITH_OPENSSL` | `OFF` | OpenSSL 3.5+ PQ signatures (`ML-DSA`, `SLH-DSA`), `ML-KEM`, `AES-256-GCM` |
| `FENC_WITH_ZSTD` | `OFF` | Single-pass streaming `zstd` compression |
| `FENC_BUILD_C_API` | `OFF` | Secondary C11 ABI (`include/fenc.h`) |
| `FENC_BUILD_SHARED_C_API` | `OFF` | Shared library (`fenc.dll` / `libfenc.so` / `libfenc.dylib`) |
| `FENC_BUILD_FS` | `OFF` | Atomic filesystem I/O adapter (`fenc::io`) |
| `FENC_BUILD_CLI` | `OFF` | Desktop `fenc` CLI |
| `FENC_BUILD_DOCS` | `OFF` | Doxygen HTML and XML API documentation (`doc-check` target) |

## Generating Doxygen XML Locally

```bash
cmake -S . -B build/docs -G Ninja -DFENC_BUILD_DOCS=ON -DFENC_BUILD_TESTS=OFF
cmake --build build/docs --target doc-check
```

Then build the documentation site:

```bash
cd docs-site
npm ci
npm run build
```

## Cross-Building for WebAssembly (Emscripten)

```bash
cmake --preset wasm -DFENC_SODIUM_ROOT=/path/to/sodium-wasm-prefix
cmake --build --preset wasm
```
