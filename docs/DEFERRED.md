# Deferred Decisions & Future Roadmap

This document tracks every feature and design choice intentionally deferred out of **v1**, so nothing is forgotten or silently dropped.

| Item | Target | Reserved Header Slot / Hook | Rationale & Trigger |
|---|---|---|---|
| **Secondary C ABI (`include/fenc.h`)** | v1 (implemented behind `FENC_BUILD_C_API`) | `src/api/` + `cmake/c_api.cmake` | Thin `extern "C"` wrapper over C++23 API, verified by pure C11 `test_c_api`. |
| **libsodium backend (`CryptoPort`)** | v1 (implemented behind `FENC_WITH_SODIUM`) | `src/crypto_sodium/` | Verified live against `libsodium 1.0.23` (`test_sodium` green). |
| **Optional FS adapter (`src/io/`)** | v1 (implemented behind `FENC_BUILD_FS`) | `src/io/` + `cmake/io.cmake` | Atomic temp + fsync + no-replace publish (`Error::Exists`), POSIX & Win32 backends. |
| **Minimal desktop CLI (`src/cli/`)** | v1 (implemented behind `FENC_BUILD_CLI`) | `src/cli/` + `cmake/cli.cmake` | `--version`, `--help`, `selftest`, `info`, `verify`, `encrypt`, `decrypt`, `keygen`, `sign`, `verify-sig`, `envelope`, `archive`, `ecc`; single-pass `zstd`, no-echo prompt, never argv/env. |
| **Fuzz targets (`fuzz/`)** | v1 (implemented behind `FENC_BUILD_FUZZ`) | `fuzz_header`, `fuzz_framing`, `fuzz_stream` | Portable smoke harness in CTest; `libFuzzer` + ASan/UBSan in GitHub Actions CI. |
| **Hybrid PQ public-key recipients (`X-Wing`: `X25519 + ML-KEM-768`)** | v0.6.0 (implemented) | `key_mode = 0x03` (`KeyMode::HybridXWing`) | Single-recipient X-Wing KEM backed by `libsodium 1.0.23`; multi-recipient envelopes shipped in `v0.7.0`. |
| **Digital signatures (`ML-DSA-{44,65,87}`, `SLH-DSA-SHA2-{128f,128s}`)** | v0.8.0–v0.17.1 (implemented behind `FENC_WITH_OPENSSL`) | `include/fenc/sign.hpp` + `src/sign_openssl/` | Native OpenSSL 3.5+ FIPS 204 `ML-DSA-{44,65,87}` + FIPS 205 `SLH-DSA-SHA2-{128f,128s}` (no `liboqs`, no `Ed25519`). |
| **Standalone PQ KEM (`ML-KEM-{512,768,1024}`)** | v0.12.0–v0.17.2 (implemented behind `FENC_WITH_OPENSSL`) | `include/fenc/mlkem.hpp` + `src/sign_openssl/mlkem_openssl.cpp` | Native OpenSSL 3.5+ FIPS 203 `ML-KEM-{512,768,1024}` (implicit rejection). |
| **Multi-recipient envelopes** | v0.7.0 (implemented behind `FENC_BUILD_ENVELOPE`) | `include/fenc/envelope.hpp` + `src/envelope/` | Up to 64 `X-Wing` recipients wrapping a random 256-bit DEK (`FENV` v1). |
| **Entry-Stream directory/archive layer (`fenc_archive`)** | v0.5.0 (implemented behind `FENC_BUILD_ARCHIVE`) | `include/fenc/archive.hpp` + `src/archive/` | Pure `Reader`/`Writer` framing with strict path/traversal & cap validation (no symlinks). |
| **Optional `zstd` compression layer (`FENC_WITH_ZSTD`)** | v0.10.0–v0.17.4 (implemented behind `FENC_WITH_ZSTD`) | `include/fenc/compress.hpp` + `src/compress/` | Single-pass streaming `zstd` with hard `max_decompressed_bytes` bomb cap; `CompressionId::Zstd = 1` authenticated header tag. |
| **Second crypto backend (`AES-256-GCM`, hardware accel)** | v0.17.0–v0.17.3 (implemented behind `FENC_WITH_OPENSSL`) | `aead_id = 0x02` routed via `Backend::get_default()` | Private `src/crypto_openssl/`; transparently routed on `Engine::make_default()` alongside `XChaCha20-Poly1305` and `X-Wing`. |
| **WASM build preset & JS/TS wrapper** | v0.11.0 (implemented) | `bindings/wasm/` | Thin ESM/TS wrapper over Emscripten exports. |
| **Mobile bindings (Android Kotlin/JNI, iOS Swift) + toolchains** | v0.11.0 Android, v0.18.3 iOS Swift (implemented) | `bindings/android/`, `bindings/ios/` | Kotlin + JNI bridge over `libfenc.so`; SwiftPM wrapper + `xcframework` guide over `include/fenc.h`. |
| **Embedded 32-bit ARM/RTOS toolchain verification** | v2+ | `FENC_BUILD_FS=OFF`, `FENC_BUILD_CLI=OFF` | Nice-to-have static/custom-allocator core build. |
| **Seekable / random-access & parallel chunked AEAD** | v0.19.0 (implemented behind `FENC_BUILD_SEEKABLE`) | `include/fenc/seekable.hpp` + `src/seekable/` | `"FSK2"` v1 container with per-chunk headers, `header \|\| chunk_index` AAD, O(1) `decrypt_chunk`, and multi-threaded `encrypt_buffer`/`decrypt_buffer`. |
| **Keyfile / password + keyfile MFA** | v0.4.0 (implemented) | Domain-separated BLAKE2b-256 mixing | Optional `keyfile` span/ptr in Password mode + `--mfa` CLI flag. |
| **Error correction (Reed-Solomon)** | v0.13.0 (implemented behind `FENC_BUILD_ECC`) | `include/fenc/ecc.hpp` + `src/ecc/` | Pure C++23 `GF(2^8)` Cauchy RS erasure-coding layer (up to 255 total shards). |
| **One-shot low-overhead AEAD packet API (`fenc::packet`)** | v0.20.0 (implemented) | `include/fenc/packet.hpp` + C ABI `fenc_aead_seal`/`open` | Single-message AEAD (`16`-byte tag, explicit `nonce` + `aad`) for E2EE P2P chat, RPC, WebRTC/QUIC data channels, and encrypted DB rows. |
| **Domain-separated subkey derivation (`fenc::kdf`)** | v0.20.0 (implemented) | `include/fenc/kdf.hpp` (`derive_subkey`, `expand`) | HMAC-BLAKE2b-256 PRF and HKDF-Expand to split one `X-Wing`/`ML-KEM` shared secret into independent `send_key`, `recv_key`, `auth_key`, `chain_key`, and `storage_key`. |
| **Symmetric hash ratchet helper (`fenc::ratchet`)** | v0.20.0 (implemented) | `include/fenc/ratchet.hpp` (`SymmetricRatchet`) | Minimal forward-secrecy chain ratchet (`chain_key -> (next_chain_key, msg_key)`) with auto-wiping `SecretArray<32>`, composable with `fenc::mlkem` + `fenc::packet` for PQ P2P messaging. |
| **Text armor / Base64 encoding (`fenc::armor`)** | v0.21.0 (implemented) | `include/fenc/armor.hpp` (`encode_base64`, `decode_base64`, `encode_armor`, `decode_armor`) | Strict RFC 4648 Base64 and 64-col PEM-style ASCII armor for public keys, detached signatures, and small encrypted blobs. |
| **Atomic file helpers for `Envelope` / `Seekable` / `Signer`** | v0.21.0 (implemented) | `include/fenc/io.hpp` (`FileEngine::transform`, `with_reader`) | Zero-coupling temp-then-fsync-then-noreplace wrappers usable with envelopes, `"FSK2"` seekable files, `"FSIG"` signed containers, archives, and streams. |
| **Per-entry encrypted archive metadata / random access** | v0.27.0 (implemented) | `IndexedArchiveWriter` / `IndexedArchiveReader` (`"FARC"` v2) | Encrypted central directory + 20-byte `"FRCI"` trailer + per-entry derived subkeys + `read_at` O(1) extraction. |
| **GUI, Explorer integration, persistent config, legacy 0.5.x reader** | Non-goal | — | Explicitly out of scope unless spec changes. |

## Suggested Next Backends (Post-v1)

Because `fenc_core` talks strictly to abstract ports (`CryptoPort`), new backends can be added without touching core logic or wire formats:

| Candidate Backend | Strengths | Tradeoffs / Notes |
|---|---|---|
| **Windows CNG (`bcrypt.dll`) / macOS CommonCrypto + Security.framework** | Zero shipped DLLs, OS-patched crypto, hardware acceleration, FIPS-validated OS modules | Does not provide `X-Wing`, `ML-DSA`, or `SLH-DSA` yet; pair with `libsodium` or `OpenSSL 3.5+` for PQ. |
| **BoringSSL / AWS-LC** | Very fast assembly AES-GCM / ChaCha20, cloud-grade maintenance, native `ML-KEM` / `ML-DSA` support in AWS-LC | Smaller ABI stability guarantees than OpenSSL 3.5 LTS; good opt-in backend for server/cloud builds. |
| **Pure-Rust (`RustCrypto` / `libcrux`) via C ABI** | Memory-safe, formally verified PQ primitives (`libcrux` ML-KEM / ML-DSA), clean WASM story | Adds Rust/Cargo to the build matrix; best as an optional third-party backend crate. |
| **Hardware-backed key providers (HSM / PKCS#11, TPM 2.0, YubiKey/FIDO2)** | Non-extractable private keys for envelope decryption & signing | Integrate as a `KeyProviderPort` above `fenc_core` rather than replacing symmetric streaming `CryptoPort`. |
| **WebCrypto / SubtleCrypto (browser WASM)** | Zero JS/WASM bundle bloat for AES-256-GCM / SHA in browsers | Initial `"FSK2"` v1 `AES-256-GCM` backend shipped in `v0.28.0` (`bindings/wasm/webcrypto.mjs`). Full `CryptoPort` integration remains deferred because the async Promise API clashes with synchronous `CryptoPort`. |
