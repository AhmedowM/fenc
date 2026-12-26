# Deferred Decisions & Future Roadmap

This document tracks every feature and design choice intentionally deferred out of **v1**, so nothing is forgotten or silently dropped.

| Item | Target | Reserved Header Slot / Hook | Rationale & Trigger |
|---|---|---|---|
| **Secondary C ABI (`include/fenc/fenc.h`)** | v1 (implemented behind `FENC_BUILD_C_API`) | `src/api/` + `cmake/c_api.cmake` | Thin `extern "C"` wrapper over C++23 API, verified by pure C11 `test_c_api`. |
| **libsodium backend (`CryptoPort`)** | v1 (implemented behind `FENC_WITH_SODIUM`) | `src/crypto_sodium/` | Verified live against `libsodium 1.0.22-3` (`test_sodium` green). |
| **Optional FS adapter (`src/io/`)** | v1 (implemented behind `FENC_BUILD_FS`) | `src/io/` + `cmake/io.cmake` | Atomic temp + fsync + no-replace publish (`Error::Exists`), POSIX & Win32 backends. |
| **Minimal desktop CLI (`src/cli/`)** | v1 (implemented behind `FENC_BUILD_CLI`) | `src/cli/` + `cmake/cli.cmake` | `--version`, `--help`, `selftest`, `info`, `encrypt`, `decrypt`; no-echo prompt, never argv/env. |
| **Fuzz targets (`fuzz/`)** | v1 (implemented behind `FENC_BUILD_FUZZ`) | `fuzz_header`, `fuzz_framing`, `fuzz_stream` | Portable smoke harness in CTest; `libFuzzer` + ASan/UBSan in GitHub Actions CI. |
| **Hybrid PQ public-key recipients (`X-Wing`: `X25519 + ML-KEM-768`)** | v0.6.0 (implemented) | `key_mode = 0x03` (`KeyMode::HybridXWing`) | Single-recipient X-Wing KEM backed by `libsodium 1.0.22`; multi-recipient envelopes remain deferred. |
| **Digital signatures (`ML-DSA-{44,65,87}`, `SLH-DSA-SHA2-{128f,128s}`)** | v0.8.0–v0.17.1 (implemented behind `FENC_WITH_OPENSSL`) | `include/fenc/sign.hpp` + `src/sign_openssl/` | Native OpenSSL 3.5+ FIPS 204 `ML-DSA-{44,65,87}` + FIPS 205 `SLH-DSA-SHA2-{128f,128s}` (no `liboqs`, no `Ed25519`). |
| **Standalone PQ KEM (`ML-KEM-{512,768,1024}`)** | v0.12.0–v0.17.2 (implemented behind `FENC_WITH_OPENSSL`) | `include/fenc/mlkem.hpp` + `src/sign_openssl/mlkem_openssl.cpp` | Native OpenSSL 3.5+ FIPS 203 `ML-KEM-{512,768,1024}` (implicit rejection). |
| **Multi-recipient envelopes** | v0.7.0 (implemented behind `FENC_BUILD_ENVELOPE`) | `include/fenc/envelope.hpp` + `src/envelope/` | Up to 64 `X-Wing` recipients wrapping a random 256-bit DEK (`FENV` v1). |
| **Entry-Stream directory/archive layer (`fenc_archive`)** | v0.5.0 (implemented behind `FENC_BUILD_ARCHIVE`) | `include/fenc/archive.hpp` + `src/archive/` | Pure `Reader`/`Writer` framing with strict path/traversal & cap validation (no symlinks). |
| **Optional `zstd` compression layer (`FENC_WITH_ZSTD`)** | v0.10.0–v0.17.4 (implemented behind `FENC_WITH_ZSTD`) | `include/fenc/compress.hpp` + `src/compress/` | Single-pass streaming `zstd` with hard `max_decompressed_bytes` bomb cap; `CompressionId::Zstd = 1` authenticated header tag. |
| **Second crypto backend (`AES-256-GCM`, hardware accel)** | v0.17.0–v0.17.3 (implemented behind `FENC_WITH_OPENSSL`) | `aead_id = 0x02` routed via `Backend::get_default()` | Private `src/crypto_openssl/`; transparently routed on `Engine::make_default()` alongside `XChaCha20-Poly1305` and `X-Wing`. |
| **WASM build preset & JS/TS wrapper** | v0.11.0 (implemented) | `bindings/wasm/` | Thin ESM/TS wrapper over Emscripten exports. |
| **Mobile bindings (Android Kotlin/JNI, iOS Swift) + toolchains** | v0.11.0 Android, v0.18.3 iOS Swift (implemented) | `bindings/android/`, `bindings/ios/` | Kotlin + JNI bridge over `libfenc.so`; SwiftPM wrapper + `xcframework` guide over `include/fenc/fenc.h`. |
| **Embedded 32-bit ARM/RTOS toolchain verification** | v2+ | `FENC_BUILD_FS=OFF`, `FENC_BUILD_CLI=OFF` | Nice-to-have static/custom-allocator core build. |
| **Seekable / random-access & parallel chunked AEAD** | v0.19.0 (implemented behind `FENC_BUILD_SEEKABLE`) | `include/fenc/seekable.hpp` + `src/seekable/` | `"FSK2"` v1 container with per-chunk headers, `header \|\| chunk_index` AAD, O(1) `decrypt_chunk`, and multi-threaded `encrypt_buffer`/`decrypt_buffer`. |
| **Keyfile / password + keyfile MFA** | v0.4.0 (implemented) | Domain-separated BLAKE2b-256 mixing | Optional `keyfile` span/ptr in Password mode + `--mfa` CLI flag. |
| **Error correction (Reed-Solomon)** | v0.13.0 (implemented behind `FENC_BUILD_ECC`) | `include/fenc/ecc.hpp` + `src/ecc/` | Pure C++23 `GF(2^8)` Cauchy RS erasure-coding layer (up to 255 total shards). |
| **GUI, Explorer integration, persistent config, threads, legacy 0.5.x reader** | Non-goal | — | Explicitly out of scope unless spec changes. |
