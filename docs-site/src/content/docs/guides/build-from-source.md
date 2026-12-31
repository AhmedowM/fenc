---
title: Build from Source
description: CMake configuration options, cross-compilation targets, and local documentation builds.
---

# Build from Source

`fenc` uses CMake 3.25+ with modular feature flags so you only compile the backends and tools you need.

## Main CMake options

| Option | Default | What it enables |
| --- | --- | --- |
| `FENC_BUILD_TESTS` | `ON` | Unit and boundary test suite |
| `FENC_WITH_SODIUM` | `OFF` | `libsodium` backend (`XChaCha20-Poly1305`, `Argon2id`, `X-Wing`) |
| `FENC_WITH_OPENSSL` | `OFF` | OpenSSL 3.5+ backend (`AES-256-GCM`, `ML-DSA`, `SLH-DSA`, `ML-KEM`) |
| `FENC_WITH_ZSTD` | `OFF` | Single-pass streaming `zstd` compression |
| `FENC_BUILD_C_API` | `OFF` | C11 ABI library (`include/fenc.h`) |
| `FENC_BUILD_SHARED_C_API` | `OFF` | Shared library build (`fenc.dll`, `libfenc.so`, `libfenc.dylib`) |
| `FENC_BUILD_FS` | `OFF` | Atomic filesystem I/O adapter |
| `FENC_BUILD_CLI` | `OFF` | Desktop `fenc` command-line tool |
| `FENC_BUILD_DOCS` | `OFF` | Doxygen HTML and XML API documentation (`doc-check` target) |

## Building the documentation locally

First generate the Doxygen XML from `include/`:

```bash
cmake -S . -B build/docs -G Ninja -DFENC_BUILD_DOCS=ON -DFENC_BUILD_TESTS=OFF
cmake --build build/docs --target doc-check
```

Then build the Astro site in `docs-site/`:

```bash
cd docs-site
npm ci
npm run build
```

## Cross-compiling for WebAssembly

With Emscripten (`emsdk`) active and a `libsodium` wasm32 prefix ready:

```bash
cmake --preset wasm -DFENC_SODIUM_ROOT=/path/to/sodium-wasm-prefix
cmake --build --preset wasm
```
