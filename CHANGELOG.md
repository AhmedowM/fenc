# Changelog

All notable changes to `fenc` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.0.0] - 2027-01-01

### Added
- **Stable v1.0.0 wire-format & ABI freeze with golden test vectors (`tests/vectors/`, `tests/test_golden_vectors.cpp`):** Committed frozen binary fixtures for all 5 canonical formats (`FENC`, `FSK2` XChaCha20-Poly1305 & AES-256-GCM, `FENV` multi-recipient X-Wing, `FARC` v2 indexed archive, and `FSIG` ML-DSA-65 detached signature), verified by CTest and cross-verified by `bindings/wasm/test_webcrypto.mjs`.
- **Documentation site, Doxygen XML API reference, and client-side Web Encrypt / Decrypt Tool (`docs-site/`, `docs/Doxyfile.in`, `cmake/docs.cmake`, `.github/workflows/docs-site.yml`):** Static Astro site deployed to GitHub Pages with 182 generated C++23 & C11 API symbol pages (0 Doxygen warnings enforced by `check_docs.cmake`), interactive 5-format Wire Format Inspector, Post-Quantum Lattice Mesh landing canvas, and 100% client-side WASM (`FENC` Argon2id / Raw-256 / X-Wing + streaming `EncryptSession`) and WebCrypto (`FSK2` AES-256-GCM) workbench.
- **Full-version amalgamation downstream tests (`tests/test_amalgamation_downstream.cpp`, `.github/workflows/{ci,release,release-dry-run}.yml`):** Compiles, links, and executes both zero-dependency lite and full 10-macro (`libsodium`, OpenSSL 3.5+, `zstd`, C11 ABI, all optional layers) downstream binaries against the amalgamated `fenc.hpp` + `fenc.cpp`.
- **Automatic docs-site deployment on release (`.github/workflows/release.yml`):** Automatically dispatches `docs-site.yml` with the newly published `release_tag` right after GitHub Release creation so the site immediately attaches the newest release downloads and SHA-256 checksums.

### Fixed
- **WASM linear memory growth (`bindings/wasm/index.mjs`):** Stopped caching `HEAPU32` across WASM calls so first-call `Argon2id` memory expansion never reads from a detached `ArrayBuffer`.
- **Doxygen cleanliness (`include/fenc.h`, `include/fenc/{async,engine,io,secret,seekable}.hpp`):** Resolved all 7 Doxygen warnings so `doc-check` enforces zero warnings.

## [0.28.1] - 2026-12-31

### Changed
- **Windows trimmed OpenSSL 3.5.10 (`tools/build_openssl_trimmed.ps1`, `.github/workflows/{ci,release,release-dry-run}.yml`):** Switched Windows x64 and arm64 CI/release builds from vcpkg `openssl` to the custom-trimmed OpenSSL 3.5.10 `libcrypto` build (`-minimal2-`), removing `no-ec no-chacha no-poly1305 no-cmac no-ocb no-siv no-ui-console no-srtp no-rfc3779` in addition to the existing minimal profile (`no-rsa` omitted as unsupported in OpenSSL 3.5.10). Reduces `libcrypto-3-x64.dll` from `5,694,976 B` (`5.43 MiB`) to `4,703,744 B` (`4.49 MiB`, **-17.4%**) and `libcrypto-3-arm64.dll` from `5,341,184 B` (`5.09 MiB`) to `4,451,840 B` (`4.25 MiB`, **-16.7%**).

### Fixed
- **Windows CMake install path handling (`cmake/install.cmake`):** Normalized `OPENSSL_ROOT_DIR` with `file(TO_CMAKE_PATH ...)` so `cmake --install` handles Windows backslashes from `${{ runner.temp }}` cleanly.

## [0.28.0] - 2026-12-31

### Added
- **WebCrypto / SubtleCrypto backend (`bindings/wasm/webcrypto.mjs`, `webcrypto.d.ts`, `test_webcrypto.mjs`):** Zero-dependency async ESM backend using native `globalThis.crypto.subtle` (`AES-256-GCM`) for browsers, Node.js 20+, Deno, Bun, and Cloudflare Workers. Byte-for-byte interoperable with C++ `fenc::seekable::SeekableContainer` (`"FSK2"` v1 `AES-256-GCM`) and `fenc seekable` CLI, including O(1) `fsk2DecryptChunkWebCrypto()`. Wired into CI.

## [0.27.0] - 2026-12-31

### Added
- **Indexed, per-entry encrypted `"FARC"` v2 archives (`include/fenc/archive.hpp`, `src/archive/indexed_archive.cpp`, `cmake/ext.cmake`):** Added `IndexedArchiveWriter` and `IndexedArchiveReader` with zero OS/filesystem dependencies (`read_at` callback), per-entry derived subkeys, encrypted central directory index, 20-byte `"FRCI"` trailer, and O(1) single-file extraction. Added comprehensive round-trip and tamper tests in `tests/test_archive.cpp` (both `XChaCha20-Poly1305` and `AES-256-GCM`).
- **Optional `--no-fsync` CLI flag & `FileEngine(..., bool fsync = true)` (`include/fenc/io.hpp`, `src/io/platform_{win32,posix}.cpp`, `src/cli/main.cpp`):** Lets callers skip `FlushFileBuffers` / `fsync` + `MOVEFILE_WRITE_THROUGH` (while keeping crash-safe atomic temp + no-replace rename and all crypto/integrity checks intact). Default remains `fsync = true`.
- **Benchmarks (`docs/BENCHMARKS.md`):** Added end-to-end 256 MiB & 64 MiB CLI comparisons (`fsync` vs `--no-fsync` vs `--pipelined`, vs `age 1.4.0` & `rage 0.13.0`) plus zero-disk-noise in-memory CPU/SIMD/multi-core benchmarks (`FSK2` 1T–8T, CT SIMD `Base64`, SIMD `GF(2^8)` Reed-Solomon).
- **Full `EncryptSession` / `DecryptSession` bindings parity (`bindings/android/`, `bindings/ios/`, `bindings/wasm/`):** Added sans-I/O incremental session wrappers across Android JNI/Kotlin, iOS Swift (`FencEncryptSession`/`FencDecryptSession`), and WASM JS/TS (`EncryptSession`/`DecryptSession` with `test.mjs` coverage).
- **Suggested next backends (`docs/DEFERRED.md`):** Documented post-v1 backend candidates (Windows CNG/CommonCrypto, BoringSSL/AWS-LC, RustCrypto/`libcrux`, HSM/PKCS#11/TPM, WebCrypto) and updated stale `libsodium 1.0.22` references to `1.0.23`.
- **Mobile bindings parity (`bindings/android/`, `bindings/ios/`):** Added `encryptWithPassword`/`decryptWithPassword` (Argon2id + optional MFA), `armorEncode`/`armorDecode`, and `seekableEncrypt`/`seekableDecrypt`/`seekableDecryptChunk` wrappers to Android JNI (`fenc_jni.c`, `Fenc.kt`) and iOS Swift (`Fenc.swift`).
- **Windows trimmed OpenSSL script (`tools/build_openssl_trimmed.ps1`):** Added opt-in PowerShell script to build trimmed OpenSSL 3.5 `libcrypto` (`no-ssl/no-tls/no-deprecated/no-legacy`) on Windows x64/arm64 for smaller DLLs.
- **CI formatting gate (`.github/workflows/ci.yml`):** Formatted all 96 tracked C/C++ files with `clang-format`, fixed `clang-tidy` RAII/member-init warnings in `src/core/{kdf,stream}.cpp`, and promoted the `clang-format` CI job to blocking.

### Changed
- **Windows `vcpkg` cache key (`.github/workflows/ci.yml`, `release.yml`, `release-dry-run.yml`):** Keyed the `vcpkg` binary cache on a SHA-256 of `builtin-baseline`, `dependencies`, and `features` (excluding `version`) with `restore-keys` fallback so version bumps no longer trigger 10–13 min rebuilds.

## [0.26.0] - 2026-12-31

### Changed
- **Unified signature wire format (`10 → 5` magics, breaking pre-1.0 format change):** Collapsed `"FM44"`, `"FM87"`, `"FSLH"`, `"FSLS"`, and `"FSGE"` into a single `"FSIG"` v1 magic (`include/fenc/sign.hpp`, `src/sign_openssl/sign_openssl.cpp`, `docs/SPEC.md`) with explicit `sig_id` and `SigMode` (`Detached = 0`, 7-byte header; `Embedded = 1`, 15-byte header with `payload_len`). Removed the 5 legacy magic constants without read-compat churn. Total wire-format magics across `fenc`: `"FENC"`, `"FSK2"`, `"FENV"`, `"FARC"`, `"FSIG"`.
- **Tests (`tests/test_sign.cpp`, `tests/test_seekable.cpp`):** Added cross-mode confusion checks (`Detached` rejected by `unwrap()`, `Embedded` rejected by `verify()`). Fixed GCC 13 `-Werror=null-dereference` on arm64 and missing `<algorithm>` include in `test_seekable.cpp`.
- **CLI (`src/cli/main.cpp`):** Marked `embedded` `[[maybe_unused]]` when `FENC_CLI_HAS_SIGN` is disabled to fix Clang `-Werror,-Wunused-but-set-variable` in sanitizer/fuzz builds.

## [0.25.1] - 2026-12-30

### Added
- **Extended fuzzing & cross-API interop (`fuzz/`, `tests/test_interop.cpp`, `.github/workflows/sanitizers-fuzz.yml`):** Added 5 new fuzz targets (`fuzz_session`, `fuzz_armor`, `fuzz_archive`, `fuzz_seekable`, `fuzz_envelope`) sharing `fuzz/fuzz_crypto.hpp`, plus `test_interop` verifying byte-identical round-trips across `Engine`, `EncryptSession`/`DecryptSession`, `FileEngine` sync/pipelined, and the C11 ABI.
- **Streaming & O(1) random-access `"FSK2"` (`include/fenc/seekable.hpp`, `src/seekable/seekable.cpp`):** Added `SeekableContainer::encrypt_stream()`, `decrypt_stream()` (`O(chunk_size)` memory), and `decrypt_chunk_at()` (callback-driven O(1) chunk decryption for multi-GB files).
- **CLI parity (`src/cli/main.cpp`, `tests/test_cli_e2e.cmake`):** Added `--json` output on `info`, `verify`, and `seekable info`, plus `fenc seekable decrypt-chunk <input> <output> --key-file <k> --chunk <index>`.
- **WASM runtime test (`bindings/wasm/test.mjs`, `.github/workflows/ci.yml`):** Added a Node.js runtime harness verifying `index.mjs` struct offsets, malloc/free balance, and round-trip APIs on every CI run.
- **Supply-chain hardening (`.github/workflows/release.yml`, `release-dry-run.yml`, `ci.yml`):** Added `SBOM.spdx.json` generation, `actions/attest-build-provenance@v2`, and `apt` archive caching for the Embedded ARM Cortex-M4 CI job.

## [0.25.0] - 2026-12-27

### Changed
- **Consolidated library targets (13 → 6):** Merged targets by external dependency boundary into `fenc_core` (`fenc::core`), `fenc_sodium` (`fenc::sodium`), `fenc_openssl` (`fenc::openssl`, replacing `crypto_openssl` + `sign_openssl` + `mlkem_openssl`), `fenc_zstd` (`fenc::zstd`, replacing `compress`), `fenc_ext` (`fenc::ext`, replacing `io` + `archive` + `envelope` + `ecc` + `seekable` + `async`), and `fenc` (`fenc::c_api`). Added `cmake/ext.cmake`, removed the 6 obsolete per-module `.cmake` files, and kept backwards-compatible `INTERFACE IMPORTED` forwarding targets in `fencConfig.cmake.in`.
- **Top-level umbrella headers:** Moved `include/fenc/fenc.hpp` → `include/fenc.hpp` and `include/fenc/fenc.h` → `include/fenc.h` (`#include <fenc.hpp>` / `#include <fenc.h>`); modular subheaders remain in `include/fenc/*.hpp`. Updated `cmake/install.cmake` so `fenc.h` is installed alongside `fenc.hpp` when `FENC_BUILD_C_API=ON`.
- **Amalgamation (`tools/amalgamate.py`):** Hoisted and deduplicated unconditional system `#include <...>` headers cleanly to the top of `fenc.hpp` and `fenc.cpp` (preserving `#if`-guarded SIMD/platform headers and `<windows.h>` in-place), grouped consecutive optional macro blocks, fixed missing `@FENC_VERSION_FULL_STRING@` substitution (with fail-fast assertion), and wired `FENC_C_API_HAS_SEEKABLE`.

### Added
- **Umbrella CMake target & `pkg-config` (`cmake/install.cmake`, `cmake/fenc.pc.in`, `cmake/fencConfig.cmake.in`):** Added exported `fenc::fenc` `INTERFACE` umbrella target linking all built C++23 library targets, relocatable `fenc.pc` (`libdir/pkgconfig/fenc.pc`), `find_package(fenc COMPONENTS ...)` tracking, and `LICENSE` / `README.md` installation into `share/doc/fenc/`.
- **Single-pass `zstd` stream adapters (`include/fenc/compress.hpp`, `src/compress/compress.cpp`):** Added `with_compressing_reader()` and `with_decompressing_writer()` so `fenc_cli` no longer includes `<zstd.h>` or links `zstd` directly.
- **CI & Release coverage (`.github/workflows/ci.yml`, `release.yml`, `release-dry-run.yml`):** Added amalgamation generation/lite-compile job, `bindings/wasm/index.mjs` syntax check, Android JNI build check, and `fenc-<ver>-amalgamated.tar.gz` release asset publishing.
- **C11 ABI parity (`include/fenc.h`, `src/api/fenc_api.cpp`):** Added `fenc_encrypt_max_size_for_mode`, `fenc_decrypt_session_header_info`, `fenc_sign_embedded_stream`, `fenc_unwrap_embedded_stream`, `fenc_compress_stream_mt`, CT SIMD Base64/ASCII armor (`fenc_base64_*`, `fenc_armor_*`), and seekable `"FSK2"` container APIs (`fenc_seekable_*` behind `FENC_C_API_HAS_SEEKABLE`).
- **Bindings parity (`bindings/android/`, `bindings/ios/`, `bindings/wasm/`):** Brought Kotlin/JNI, SwiftPM, and WASM ESM/TS wrappers to full core C11 ABI parity (`encrypt`/`decrypt`, `aeadSeal`/`aeadOpen`, `deriveSubkey`, `base64Encode`/`base64Decode`, `Ratchet`, `commit`, updated `<fenc.h>` paths and `@fenc/wasm` package metadata).
- **CLI parity (`src/cli/main.cpp`, `cmake/cli.cmake`):** Added `--pipelined` and `--workers <n>` to `encrypt`/`decrypt`, `mlkem512`/`mlkem768`/`mlkem1024` to `keygen`, `--embedded` to `sign`/`verify-sig`, `armor encode|decode`, `seekable encrypt|decrypt|info`, and `--workers <n>` (`ThreadPoolExecutor`) to `envelope encrypt` and `ecc`.

### Fixed
- **CMake target exports & hygiene (`cmake/c_api.cmake`, `cmake/io.cmake`, `cmake/cli.cmake`, `cmake/install.cmake`):** Shared `fenc::c_api` now links `fenc::crypto_sodium` `PRIVATE` and clears `INTERFACE_COMPILE_FEATURES` so pure C11 consumers do not inherit C++23 static archives or `cxx_std_23`; unified `OUTPUT_NAME "fenc"` for static and shared `fenc_c_api`; removed duplicate `INTERFACE_INCLUDE_DIRECTORIES` on `fenc::core`; added `POSITION_INDEPENDENT_CODE` to `fenc_io`; added `INSTALL_RPATH` for Linux/macOS CLI & shared lib; ensured `libsodium.a` is installed with `FENC_SODIUM_ROOT` cross-builds.
- **Dead code & static analysis cleanup:** Removed unused duplicate `struct StackWiper` in `src/compress/compress.cpp`, deleted unneeded `WorkBuffers::operator=(WorkBuffers&&)` in `src/core/stream.cpp`, fixed implicit multiplication widening in `src/seekable/seekable.cpp` and `src/cli/main.cpp`, cleaned dead variables in `tests/test_cli_e2e.cmake`, and fixed stale filename comment in `cmake/packaging.cmake`.

## [0.24.0] - 2026-12-27

### Added
- **Pipelined double-buffered disk I/O (`include/fenc/io.hpp`, `src/io/pipeline.cpp`):** Added `FileEngine::encrypt_pipelined()` and `FileEngine::decrypt_pipelined()` overlapping background file prefetch/flush in auto-wiping `SecretBuffer` slots with streaming AEAD/BLAKE2b computation while preserving exact `"FENC"` v1 wire format, symlink checks, durable sync, and atomic no-replace publication.
- **Optional `fenc::async` worker-pool & offload module (`FENC_BUILD_ASYNC=ON`, `include/fenc/async.hpp`, `src/async/async.cpp`):**
  - `ThreadPoolExecutor`: reusable, bounded, `-fno-exceptions` worker thread pool implementing `fenc::ExecutorPort` (deadlock-free under recursive `parallel_for`, zero per-call `std::thread` spawns when plugged into `SeekableContainer`, `ReedSolomon`, or `Envelope`).
  - `AsyncHandle` + `submit_async`, `derive_key_argon2id_async`, `encrypt_buffer_async`, `decrypt_buffer_async`: reference-counted `-fno-exceptions` completion handles with optional completion callbacks for offloading blocking work off UI/event-loop threads.
- Wired `FENC_BUILD_ASYNC` and `FENC_BUILD_SEEKABLE` into `_all-features` (`CMakePresets.json`), `cmake/install.cmake`, `cmake/tests.cmake`, and `tools/amalgamate.py`.

## [0.23.0] - 2026-12-27

### Added
- **Sans-I/O incremental streaming sessions (`include/fenc/session.hpp`, `src/core/session.cpp`):** Added pure `fenc_core` push/pull state machines `EncryptSession` and `DecryptSession` (`update` / `finish` / `header_info`) with zero OS/I/O/thread dependencies for non-blocking integration with C++23 coroutines, Boost.Asio, libuv, Tokio/Rust FFI, WebAssembly `TransformStream`, and Swift `async/await`. Produces and consumes the exact `"FENC"` v1 wire format as `Engine::encrypt_stream` / `decrypt_stream`, with RAII `SecretBuffer` wiping on drop or failure.
- **C11 ABI sans-I/O session handles (`include/fenc/fenc.h`, `src/api/fenc_api.cpp`):** Added `fenc_encrypt_session_*` and `fenc_decrypt_session_*` (`create` / `update` / `finish` / `destroy`) backed by `ctx->alloc`, plus `tools/amalgamate.py` inclusion.

## [0.22.0] - 2026-12-27

### Added
- **Caller-injectable `ExecutorPort` (`include/fenc/ports.hpp`):** Zero-OS, zero-thread-dependency `parallel_for` work-dispatch port matching `AllocatorPort` so callers can plug reusable thread pools (GCD, Win32 threadpool, Asio, Tokio, TBB, or custom pools) without spawning transient OS threads per call.
- **Parallel dispatch across optional facades:**
  - `SeekableContainer(const Engine&, ExecutorPort)` ([seekable.hpp](include/fenc/seekable.hpp)): dispatches chunk encryption/decryption through the caller's executor when `threads != 1`, falling back to its built-in `std::thread` pool otherwise.
  - `ReedSolomon(..., ExecutorPort executor = {})` ([ecc.hpp](include/fenc/ecc.hpp)): stripes `encode()` and `reconstruct()` in 64 KiB cache-line-aligned blocks through `ExecutorPort` while preserving zero `Threads::Threads` dependency in `fenc::ecc`.
  - `envelope::EncryptOptions::executor` ([envelope.hpp](include/fenc/envelope.hpp)): parallelizes multi-recipient X-Wing encapsulation + DEK wrapping across recipient slots while preserving zero `Threads::Threads` dependency in `fenc::envelope`.
- **Multi-worker zstd compression (`include/fenc/compress.hpp`):** Added optional `int workers = 0` parameter to `compress_stream()` (`ZSTD_c_nbWorkers`, clamped to `MaxWorkers = 64`, graceful fallback if `libzstd` was built single-threaded).

## [0.21.7] - 2026-12-27

### Performance
- **Constant-time SIMD Base64 (`src/core/armor.cpp`):** Accelerated `encode_base64` and `decode_base64` with branchless, table-free Muła–Lemire vectorized kernels using runtime-dispatched x86 **AVX2** and **SSSE3**, compile-time **ARM64 NEON** (`vld3q_u8`/`vqtbl4q_u8`/`vst4q_u8` and `vld4q_u8`/`vst3q_u8`), and portable scalar fallback for Embedded ARM Cortex-M4 and WebAssembly. Zero public API changes; wipes partial decode output on malformed input.

## [0.21.6] - 2026-12-27

### Performance
- **SIMD `GF(2^8)` Reed-Solomon (`src/ecc/ecc.cpp`):** Accelerated `gf_mul_add_row` with nibble-split table shuffles using runtime-dispatched x86 **AVX2** (`_mm256_shuffle_epi8`, 2× unrolled 64B/iter) and **SSSE3** (`_mm_shuffle_epi8`), compile-time **ARM64 NEON** (`vqtbl1q_u8`, 2× unrolled 32B/iter), and portable scalar fallback for bare-metal/WASM targets. Zero public API or thread-dependency changes; removed dead duplicate scalar helper.

## [0.21.5] - 2026-12-27

### Fixed
- **Thread-safe `fenc_ctx` (`src/api/fenc_api.cpp`, `include/fenc/fenc.h`):** Made `fenc_ctx::last_error` `std::atomic<fenc::Error>` (`memory_order_relaxed`) so sharing a single `fenc_ctx*` concurrently across threads is data-race-free under TSan with zero C11 ABI break.

### Performance
- **Multi-lane Argon2id (`src/crypto_openssl/openssl_backend.cpp`, `src/crypto_sodium/sodium_backend.cpp`):** Cached `EVP_KDF*` (`ARGON2ID`) statically, enabled OpenSSL 3.5+ multi-threaded Argon2id (`OSSL_set_max_threads` + `OSSL_KDF_PARAM_THREADS = min(lanes, avail)`), and routed `kdf.parallelism > 1` on the default backend to OpenSSL 3.5 when `FENC_WITH_OPENSSL=ON`.

## [0.21.4] - 2026-12-27

### Fixed
- **C11 ABI optional module wiring (`CMakeLists.txt`, `tools/amalgamate.py`):** Moved `include(c_api)` after all optional library targets (`envelope`, `sign_openssl`, `compress`, `ecc`, `seekable`) so `FENC_C_API_HAS_{SIGN,MLKEM,ENVELOPE,COMPRESS,ECC}` are properly defined when building `fenc::c_api` (`fenc.dll` / `libfenc.so` / `libfenc.dylib`) and in amalgamated builds.
- Added strict `FENC_TEST_EXPECT_*` assertions to `cmake/tests.cmake` and `tests/test_c_api.c` so `test_c_api` verifies optional C11 ABI modules are live whenever enabled at configure time.
- **Shared C API zstd linkage (`cmake/compress.cmake`):** Preferred `zstd::libzstd_shared` over `zstd::libzstd_static` when `FENC_BUILD_SHARED_C_API=ON` or `BUILD_SHARED_LIBS=ON` so platforms whose system `libzstd.a` lacks `-fPIC` (e.g., Linux arm64) link `libfenc.so` cleanly.
- **Amalgamated multi-backend build (`src/crypto_sodium/sodium_backend.cpp`, `src/crypto_openssl/openssl_backend.cpp`):** Scoped internal backend helpers into `sodium_detail` / `openssl_detail` sub-namespaces so `HandleDeleterCtx` and `make_handle` no longer collide in single-TU `amalgamate.py` builds when both `FENC_WITH_SODIUM` and `FENC_WITH_OPENSSL` are defined.

## [0.21.3] - 2026-12-27

### Performance
- **PERF-01 (`fenc::crypto_openssl`, `fenc::sign`):** Cached fetched `EVP_CIPHER*` (`AES-256-GCM`) and `EVP_MD*` (`BLAKE2b512`) once statically, initialized AES-256-GCM key schedules and GHASH tables once in `init()` (updating only the per-record IV in `push`/`pull`), and reused a `thread_local` `EVP_CIPHER_CTX` for one-shot `aead_seal`/`aead_open`.
- **PERF-02 (`fenc::ecc`):** Replaced per-byte branchy 2-lookup `gf_mul` with a hoisted 256-byte row lookup table (and XOR fast-path for `coeff == 1`), and reconstructed missing data shards directly in-place with zero temporary shard-buffer allocation.
- **PERF-03 (`fenc::kdf`):** Precomputed HMAC-BLAKE2b-256 `ipad`/`opad` blocks once outside the `kdf::expand()` loop.
- **PERF-04 (`fenc::seekable`):** Skipped OS worker thread spawning for single-chunk or `< 2 * MinChunkSize` workloads.
- **PERF-05 (`src/common/wire.hpp`):** Increased `IoChunkBytes` from `16 KiB` to `64 KiB` for `compress`, `sign`, and `archive` streaming loops.

### Security & Packaging
- **SEC-14 (CI, Packaging, Bindings, C ABI):**
  - Pinned SHA-256 checksums for `libsodium-1.0.22.tar.gz` and `openssl-3.5.10.tar.gz` across all GitHub Actions workflows (upgrading Linux CI/Release OpenSSL from `3.5.0` to `3.5.10` to match Windows vcpkg), and enabled `FENC_BUILD_SEEKABLE=ON` in `sanitizers-fuzz.yml`.
  - Replaced `std::vector<PublicKey>` in `fenc_envelope_encrypt` (`src/api/fenc_api.cpp`) with allocator-backed RAII storage via `ctx->alloc` (no `-fno-exceptions` OOM abort).
  - Gated `include/fenc/seekable.hpp` installation on `if(TARGET fenc_seekable)`, exported `find_dependency(Threads)` in `fencConfig.cmake.in` when `fenc::seekable` is built, and added `FENC_BUILD_SEEKABLE` support to `tools/amalgamate.py`.
  - Hardened bindings: 32-bit `SIZE_MAX` check in `bindings/android/fenc_jni.c`, OOM checks on `_malloc` in `bindings/wasm/index.mjs`, and `fenc_memzero` cleanup on failure in `bindings/ios/Sources/Fenc/Fenc.swift`.
  - Synced `README.md` (`v0.21.3`, `Engine::make_default()`, complete CMake options table) and `CMakeLists.txt` option description.

## [0.21.2] - 2026-12-27

### Security
- **SEC-04 (`fenc::archive`, CLI):** Hardened `validate_entry_path` to reject colons anywhere (Windows drive letters & Alternate Data Streams), ASCII control characters (`0x00..0x1F`, `0x7F`), trailing dots/spaces on any segment, and Windows reserved device names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`9`, `LPT1`–`9`, with or without extension). Hardened CLI `archive pack` / `unpack` to use symlink-safe `FileEngine::with_reader`, verify intermediate directories aren't symlinks, check `create_directories` errors, and delete partially extracted files on failure.
- **SEC-07 (`fenc::core`, `fenc::archive`, `fenc::compress`, CLI):** Wiped partial decrypted plaintext in `Engine::decrypt_buffer` on stream/trailer error, auto-wiped caller-supplied `opts.scratch` on exit from `Engine::encrypt_stream`/`decrypt_stream`, and zeroed plaintext stack buffers in `archive.cpp`, `compress.cpp`, and CLI `zstd` stream adapters.
- **SEC-08 (CLI):** Routed CLI `encrypt --compress zstd`, `decrypt` (zstd), `envelope encrypt`/`decrypt`, and `sign` through `FileEngine::transform` (atomic sibling temp + durable flush + no-replace publish), routed `verify-sig` and `ecc` reads through `FileEngine::with_reader`, added `total * shard_sz` overflow checks in `ecc`, and cleaned up orphaned public keys on `keygen` failure.
- **SEC-10 (`fenc::core`):** Made `SecretArray<N>::operator==` constant-time (`detail::constant_time_equal`) and replaced table/branch Base64 in `fenc::armor` with branchless constant-time arithmetic (also eliminating the double-scan in `decode_armor` and requiring a newline before `-----END <LABEL>-----`).
- **SEC-11 (`fenc::io`):** Verified `S_ISREG` in `PosixFileReader::open`, `FILE_TYPE_DISK` in `WinFileReader::open`, and `INT_MAX` path-length bounds in Win32 UTF-8 conversion.
- **SEC-13 (CLI):** Switched `read_password` on POSIX and Win32 to unbuffered `read`/`ReadFile` with RAII echo restoration (zero password bytes in `stdio` buffers), hardened Win32 `read_key_file` with `FILE_FLAG_OPEN_REPARSE_POINT` + `FILE_TYPE_DISK`, and disabled POSIX core dumps (`RLIMIT_CORE=0`, Linux `PR_SET_DUMPABLE=0`).
- **PERF-06 (`fenc::core`):** Upgraded `detail::fallback_secure_zero` to 64-bit word-wide volatile stores with byte-wise head/tail.

## [0.21.1] - 2026-12-27

### Security
- **SEC-01 (`fenc::seekable`):** Always emit 1 authenticated 0-byte chunk for empty `"FSK2"` containers (`chunk_count(0, chunk_size) == 1`) so the 64-byte header and symmetric key are always authenticated, preventing unauthenticated empty-container forgery/truncation.
- **SEC-02 (`fenc::seekable`):** Added `total_plaintext_bytes <= SIZE_MAX` and checked `chunk_offset` arithmetic guards in `SeekableContainer::decrypt_chunk` / `decrypt_buffer` (prevents 64-to-32-bit `size_t` truncation on 32-bit platforms) and replaced `std::vector<std::thread>` with stack-allocated `std::array<std::thread, MaxThreads - 1>`. Also zero `out_plain` on decryption failure.
- **SEC-03 (`fenc::crypto_sodium`, `fenc::crypto_openssl`):** Replaced double-allocated `make_handle` with a single `std::align`-aligned allocation respecting over-aligned types (`alignof(SodiumHashState) == 64`), eliminating alignment UB and halving backend handle allocations.
- **SEC-05 (`fenc::core`, `fenc::compress`, CLI):** Added pre-auth Argon2id upper bounds `limits::MaxKdfMemKiB` (`64 GiB`), `limits::MaxKdfIterations` (`64`), and `limits::MaxKdfParallelism` (`16`) in `validate_header` and both crypto backends, plus `ZSTD_d_windowLogMax = 23` (8 MiB cap) in `fenc::compress::decompress_stream` and CLI zstd decompression.
- **SEC-06 (`fenc::sign`):** Upgraded `ML-DSA-65` pre-hash from `BLAKE2b-256` to `BLAKE2b-384` (192-bit collision resistance, NIST Level 3) and `ML-DSA-87` pre-hash to `BLAKE2b-512` (256-bit collision resistance, NIST Level 5), and cleansed stack I/O buffers in `sign_openssl.cpp`.
- **SEC-09 (`fenc::crypto_sodium`):** Explicitly rejected `secretstream` tags other than `TAG_MESSAGE` and `TAG_FINAL` (`Error::Format`) and enforced `finalized_` latches on `SodiumStreamEncryptor` / `SodiumStreamDecryptor`.
- **SEC-12 (`src/common/wire.hpp`, `src/compress/`, `src/crypto_sodium/`):** Added `*got > remaining` bounds checks on `Reader::read` calls in `wire::read_exact` and `compress.cpp`, and guarded empty-span pointers passed to libsodium C functions against `nullptr`.

## [0.21.0] - 2026-12-27

### Added
- Strict RFC 4648 Base64 and PEM-style ASCII armor encoding/decoding (`fenc::armor`: `encode_base64`, `decode_base64`, `encode_armor`, `decode_armor`, `base64_encoded_size`, `armor_encoded_size`) in pure `fenc::core` (`include/fenc/armor.hpp`, `src/core/armor.cpp`), rejecting non-canonical padding bits, invalid labels, and trailing garbage.
- Zero-coupling atomic filesystem helpers `FileEngine::transform` and `FileEngine::with_reader` in `include/fenc/io.hpp` (`src/io/platform_win32.cpp`, `src/io/platform_posix.cpp`) so `Envelope`, `SeekableContainer`, `Signer`, `Archive`, and `compress` operations gain durable temp-then-rename publication in one call without adding dependencies to `fenc::io`.
- Added unit tests (`tests/test_armor.cpp` with RFC 4648 §10 vectors and negative checks, plus `FileEngine::transform`/`with_reader` checks in `tests/test_io.cpp`).

## [0.20.0] - 2026-12-27

### Added
- Domain-separated subkey derivation and HKDF-Expand (`fenc::kdf`: `derive_subkey`, `expand`) over HMAC-BLAKE2b-256 in pure `fenc::core` (`include/fenc/kdf.hpp`, `src/core/kdf.cpp`).
- One-shot, low-overhead AEAD packet API (`fenc::packet`: `seal`, `open`, `nonce_bytes`, `tag_bytes` = `16` bytes) with explicit `nonce` and `aad` (`include/fenc/packet.hpp`, `src/core/packet.cpp`), backed by optional `CryptoPort::aead_seal` / `aead_open` virtuals for `XChaCha20-Poly1305` (24-byte nonce) and `AES-256-GCM` (12-byte nonce).
- Forward-secret symmetric hash ratchet (`fenc::ratchet::SymmetricRatchet`) with auto-wiping `SecretArray<32>` (`include/fenc/ratchet.hpp`, `src/core/ratchet.cpp`).
- Secondary C11 ABI parity: `fenc_kdf_derive_subkey`, `fenc_kdf_expand`, `fenc_aead_nonce_bytes`, `fenc_aead_seal`, `fenc_aead_open`, and opaque `fenc_ratchet_*` handles in `include/fenc/fenc.h` / `src/api/fenc_api.cpp`.
- Unit and integration tests (`tests/test_messaging.cpp`, C11 tests in `tests/test_c_api.c`), including an end-to-end `X-Wing + KDF + SymmetricRatchet + packet` round-trip.

## [0.19.0] - 2026-12-26

### Added
- Seekable / random-access and parallel multi-threaded chunked AEAD layer (`fenc::seekable`, `FENC_BUILD_SEEKABLE=OFF` by default matching optional layers): `include/fenc/seekable.hpp`, `src/seekable/seekable.cpp`, `cmake/seekable.cmake`, and `tests/test_seekable.cpp`.
- `"FSK2"` v1 wire format with per-chunk headers, `header(64) || chunk_index(u64 LE)` AAD binding (preventing chunk reordering/swapping), O(1) `decrypt_chunk`, and multi-threaded `encrypt_buffer` / `decrypt_buffer`.
- Updated `docs/DEFERRED.md` and `cmake/install.cmake` (`fenc::seekable` target).

## [0.18.3] - 2026-12-26

### Added
- iOS / Swift bindings under `bindings/ios/` (`Package.swift`, `Cfenc` modulemap, `Fenc.swift` typed wrapper over `include/fenc/fenc.h`, and `xcframework` build guide).
- Updated `docs/DEFERRED.md` mobile bindings row.

## [0.18.2] - 2026-12-26

### Added
- `Signer::verify_embedded(pk, Reader&)` in `include/fenc/sign.hpp` / `src/sign_openssl/sign_openssl.cpp` and `fenc_verify_embedded_stream` in the C11 ABI for two-pass verification of `"FSGE"` v1 containers without emitting unverified payload bytes.
- Added `test_verify_embedded` in `tests/test_sign.cpp` (valid, tampered payload, trailing byte rejection).

## [0.18.1] - 2026-12-26

### Added
- Unconditional CLI subcommands `envelope` (`encrypt`/`decrypt`), `archive` (`pack`/`unpack`), and `ecc` (`encode`/`reconstruct`) in `src/cli/main.cpp` (always registered regardless of build flags; print `unsupported` cleanly when a module is compiled out).
- Added E2E tests for `envelope`, `archive`, and `ecc` CLI subcommands in `tests/test_cli_e2e.cmake`.

## [0.18.0] - 2026-12-26

### Added
- `Envelope::EncryptOptions::aead_id` (default `AeadId::XChaCha20Poly1305`) allowing multi-recipient `X-Wing` envelopes to select `AeadId::Aes256Gcm` for the bulk payload stream (`include/fenc/envelope.hpp`, `src/envelope/envelope.cpp`, `tests/test_envelope.cpp`).
- Updated `fenc_envelope_encrypt` in the C11 ABI (`include/fenc/fenc.h`, `src/api/fenc_api.cpp`) with explicit `fenc_aead_id aead_id` (`0` => default).

### Changed
- Synced `docs/SPEC.md` wire-format table with `KeyMode::HybridXWing`, `AeadId::Aes256Gcm`, `CompressionId::Zstd`, `SignatureId` `1..5`, `stream_header[12..23] == 0`, and the `64 GiB` `kdf_mem_kib` sanity bound.

## [0.17.9] - 2026-12-26

### Changed
- Replaced temporary `.fenc-tmp-*` files in CLI `--compress zstd` encrypt/decrypt with true single-pass in-process `zstd` streaming adapters (`ZstdCompressingReader` / `ZstdDecompressingWriter` with bomb cap) so unencrypted intermediate data never touches disk.
- Added a `64 GiB` upper sanity bound on `kdf_mem_kib` in `src/core/header.cpp` (`validate_header`) so malformed headers are rejected during `inspect_header()` as well as decryption.
- Added POSIX `0600` mode check on generated `ds.sk` secret keys in `tests/test_cli_e2e.cmake`.

## [0.17.8] - 2026-12-26

### Security
- **FIND-001:** Documented unverified streaming output contract on `Engine::decrypt_stream` and `Signer::unwrap` (`@warning` requiring transactional/atomic sinks).
- **FIND-005:** Removed early slot-skip in `Envelope::decrypt` so decapsulation executes uniformly across all recipient slots (mitigates recipient-slot timing leak).
- **FIND-006:** Passed `FILE_FLAG_OPEN_REPARSE_POINT` in Windows `WinFileReader::open` and rejected reparse points and directories (matching POSIX `O_NOFOLLOW`).
- **FIND-007:** Validated unused trailing bytes `[12..23]` of the `AES-256-GCM` 24-byte `stream_header` are zero in `OpenSslGcmDecryptor::init`.
- **FIND-008:** Opened POSIX `--key-file` with `O_RDONLY | O_NOFOLLOW | O_CLOEXEC` and verified `S_ISREG` via `fstat`.

## [0.17.7] - 2026-12-26

### Security
- **FIND-002:** Created CLI output and secret-key files exclusively with `0600` + `O_NOFOLLOW` on POSIX (`open_file_new_wb`) and randomized sibling temporary filenames via `CryptoPort::random_bytes()` for `--compress zstd`.
- **FIND-003:** Added overflow-checked `data_shards * shard_size`, `parity_shards * shard_size`, and `total * shard_size` guards in `fenc_ecc_encode` / `fenc_ecc_reconstruct` before constructing any `std::span`.
- **FIND-004:** Prevented 32-bit `params.mem_kib * 1024U` integer overflow in `SodiumCryptoPort::derive_key_argon2id` (WASM32 / ARMv7 / x86).

## [0.17.6] - 2026-12-26

### Added
- CLI parity in `src/cli/main.cpp` and `cmake/cli.cmake`:
  - `--aead xchacha20|aes256gcm` on `encrypt`
  - `--compress none|zstd` on `encrypt` (auto-decompressing on `decrypt` when the authenticated header carries `CompressionId::Zstd`)
  - `keygen <xwing|mldsa44|mldsa65|mldsa87|slhdsa128f|slhdsa128s> <pub> <sec>`
  - `sign <alg> <sec> <input> <sig>` and `verify-sig <alg> <pub> <input> <sig>`
  - Human-readable `aead_id` and `compression_id` labels in `fenc info`
- Extended `tests/test_cli_e2e.cmake` for `--aead aes256gcm`, `--compress zstd`, `keygen`, `sign`, and `verify-sig`.

## [0.17.5] - 2026-12-26

### Added
- Full C11 ABI parity in `include/fenc/fenc.h` and `src/api/fenc_api.cpp`:
  - `FENC_AEAD_AES256_GCM = 2`
  - `fenc_sig_id`, `fenc_sig_*_bytes`, `fenc_sig_keypair`, `fenc_sign_stream`, `fenc_verify_sig_stream` (`ML-DSA-{44,65,87}`, `SLH-DSA-SHA2-{128f,128s}`)
  - `fenc_kem_id`, `fenc_kem_*_bytes`, `fenc_kem_keypair`, `fenc_kem_encapsulate`, `fenc_kem_decapsulate` (`ML-KEM-{512,768,1024}`)
  - `fenc_envelope_encrypt`, `fenc_envelope_decrypt`
  - `fenc_compress_stream`, `fenc_decompress_stream`
  - `fenc_ecc_encode`, `fenc_ecc_reconstruct`
- Optional layers automatically return `FENC_E_UNSUPPORTED` when disabled at build time (`cmake/c_api.cmake`).

## [0.17.4] - 2026-12-26

### Added
- `CompressionId::Zstd = 1` in `include/fenc/types.hpp`, `src/core/header.cpp`, and `FENC_COMPRESSION_ZSTD = 1` in `include/fenc/fenc.h` so container headers can authenticate pre-encryption `zstd` compression.

### Changed (Breaking — pre-1.0)
- Renamed `BackendKind::Sodium` to `BackendKind::Default` in `include/fenc/backend.hpp` (removing the last vendor library name from public C++23 headers).
- Updated `docs/DEFERRED.md` to reflect implemented `AES-256-GCM` routing, `ML-DSA-{44,65,87}`, `SLH-DSA-SHA2-{128f,128s}`, `ML-KEM-{512,768,1024}`, and `CompressionId::Zstd`.

## [0.17.3] - 2026-12-26

### Added
- Composite internal routing inside `Backend::get_default()` (`Engine::make_default()`): when OpenSSL 3.5+ is compiled in (`FENC_WITH_OPENSSL=ON`), `AeadId::Aes256Gcm` is transparently routed alongside `AeadId::XChaCha20Poly1305` and `X-Wing` on a single `Engine` instance without exposing any backend header or vendor enum in `include/fenc/`.
- Added `test_default_engine_routes_aes256gcm` coverage in `test_openssl_backend`.

### Changed (Breaking — pre-1.0)
- Removed `include/fenc/openssl_backend.hpp` from the public API and moved it to internal `src/crypto_openssl/openssl_backend.hpp` (no longer installed; `test_openssl_backend` includes it privately matching `test_codec`).
- Removed vendor/implementation-detail mentions (`OpenSSL 3.5+`, `libsodium`, `ZSTD_*`, `FENC_WITH_*`, `liboqs`) from public header doc comments in `backend.hpp`, `compress.hpp`, `sign.hpp`, `mlkem.hpp`, `types.hpp`, and `fenc.h`.
- Updated `tools/amalgamate.py` (ordering OpenSSL units before `sodium_backend.cpp` for composite routing) and `cmake/install.cmake` accordingly.

## [0.17.2] - 2026-12-26

### Added
- `fenc::mlkem::KemId` (`MlKem512`, `MlKem768`, `MlKem1024`), `constexpr` size helpers, and enum-dispatched `generate_keypair`, `encapsulate`, and `decapsulate` overloads in `include/fenc/mlkem.hpp` (keeping existing typed `ML-KEM-1024` overloads intact).
- Extended `test_sign` to verify all 3 FIPS 203 `ML-KEM` parameter sets with wrong-key and tampered-ciphertext implicit rejection.

## [0.17.1] - 2026-12-26

### Added
- Additional OpenSSL 3.5+ PQ signature variants on `fenc::SignatureId`: `MlDsa44` (`"FM44"`), `MlDsa87` (`"FM87"`), and `SlhDsaSha2_128s` (`"FSLS"`), with matching byte-size constants and `test_sign` coverage.

## [0.17.0] - 2026-12-26

### Added
- Native OpenSSL 3.5+ `CryptoPort` backend (`fenc::crypto_openssl`, `include/fenc/openssl_backend.hpp`, `src/crypto_openssl/openssl_backend.cpp`) implementing `AES-256-GCM` streaming AEAD (`AeadId::Aes256Gcm = 2`), `Argon2id` KDF (`EVP_KDF` with pre-allocation `max_mem_kib` enforcement), and `BLAKE2b-256` hashing (`EVP_MD`).
- Added `test_openssl_backend` verifying RFC 7693 `BLAKE2b-256` KAT, `AES-256-GCM` streaming round-trips (0B, 42B, multi-chunk), tamper rejection, and `Argon2id` `max_mem_kib` enforcement.

## [0.16.2] - 2026-12-26

### Added
- Amalgamation generator `tools/amalgamate.py` producing standalone 1-header (`fenc.hpp`) + 1-source (`fenc.cpp`) output (verified in both `lite` GCC and `full` MSVC builds with warnings-as-errors).

### Changed
- Merged duplicate `IoChunkBytes` and `KeyWiper` helpers into `src/common/wire.hpp` (and renamed local wipers in `src/core/stream.cpp` to `EncKeyWiper`/`DecKeyWiper`).

## [0.16.1] - 2026-12-26

### Changed
- Moved `fenc::detail::fallback_secure_zero` body from `include/fenc/secret.hpp` into `src/core/error.cpp`.
- Moved `fenc::Engine::make_default` definitions from `include/fenc/backend.hpp` into `src/crypto_sodium/sodium_backend.cpp`, leaving `backend.hpp` purely declarations.

## [0.16.0] - 2026-12-26

### Changed (Breaking — pre-1.0, no deprecation shims)
- Folded `fenc::EngineFactory::make_default` directly into `fenc::Engine::make_default` (declared in `include/fenc/engine.hpp`, inline-defined in `include/fenc/backend.hpp`), removing the `EngineFactory` class.
- Demoted `fenc::fallback_secure_zero` into `namespace fenc::detail`.
- Removed unused public members: `fenc::envelope::RecipientSlot`, `fenc::sign::Signer::algorithm()`, and `fenc::ecc::ReedSolomon::{data_shards, parity_shards, total_shards}()`.

## [0.15.0] - 2026-12-26

### Changed (Breaking — pre-1.0, no deprecation shims)
- Replaced dependency-taking free functions with lightweight domain classes matching `fenc::Engine`:
  - `fenc::io::FileEngine(const Engine&)` (`encrypt`, `decrypt`, `verify`, static `inspect`)
  - `fenc::envelope::Envelope(const Engine&)` (`encrypt`, `decrypt`)
  - `fenc::sign::Signer(SignatureId, const Engine&)` (`generate_keypair`, `sign`, `verify`, `wrap`, `unwrap`)
  - `fenc::ecc::ReedSolomon(data_shards, parity_shards, AllocatorPort)` (`encode`, `reconstruct`)
- Kept stateless transforms (`fenc::mlkem`, `fenc::compress`, `fenc::archive::validate_entry_path`, `fenc::sign::*_bytes`) as free functions.

## [0.14.0] - 2026-12-26

### Changed (Breaking — pre-1.0, no deprecation shims)
- Added `fenc::SecretArray<N>` in `include/fenc/secret.hpp` (non-copyable, movable, explicit `.copy()`, auto-wiping on drop) and switched `fenc::envelope::SecretKey`, `fenc::mlkem::SecretKey`, `fenc::mlkem::SharedSecret`, `fenc::sign::MlDsa65SecretKey`, and `fenc::sign::SlhDsa128fSecretKey` to use it.
- Added `fenc::BackendKind` (`Auto`, `Sodium`) to `fenc::BackendConfig` (`include/fenc/backend.hpp`), rejecting unknown values with `Error::Unsupported`.
- Unified `fenc::sign` onto `fenc::SignatureId`-dispatched entry points (`generate_keypair`, `sign_stream`, `verify_stream`, `wrap_signed_stream`, `verify_and_unwrap_signed_stream` with pinned `expected_alg`), removing the 6 algorithm-specific functions and old key aliases.

## [0.13.1] - 2026-12-26

### Changed
- Split `fenc::mlkem` into its own CMake target (`fenc_mlkem_openssl` / `EXPORT_NAME mlkem`) under `FENC_WITH_OPENSSL`.
- Extracted shared internal helpers `src/common/wire.hpp` (`read_exact`, `*_u{16,32,64}_le`) and `src/sign_openssl/ossl_util.hpp` (`UniquePtr` + OpenSSL deleters), eliminating duplication across `archive.cpp`, `envelope.cpp`, `sign_openssl.cpp`, and `mlkem_openssl.cpp`.
- Added `.gitattributes` to normalize line endings (`eol=lf`, CRLF for Windows scripts).
- Cleaned stale comments in `include/fenc/types.hpp` and updated `README.md` status/C ABI scope note.
- Added `examples/08_ecc_erasure.cpp` (`fenc::ecc` Reed-Solomon `4+2` erasure recovery).

## [0.13.0] - 2026-12-25

### Added
- Optional pure C++23 `GF(2^8)` Cauchy Reed-Solomon erasure-coding layer (`fenc::ecc`, `FENC_BUILD_ECC=OFF`, enabled in `_all-features`): `include/fenc/ecc.hpp`, `src/ecc/ecc.cpp`, `cmake/ecc.cmake`, `tests/test_ecc.cpp`.
- Supports configurable `(data_shards, parity_shards)` with `data_shards + parity_shards <= 255` and zero external dependencies.

## [0.12.0] - 2026-12-25

### Added
- FIPS 205 `SLH-DSA-SHA2-128f` stateless hash-based detached PQ signatures (`fenc::sign::generate_slhdsa128f_keypair`, `sign_stream_slhdsa128f`, `verify_stream_slhdsa128f`, `"FSLH"` v1) and `SignatureId::SlhDsaSha2_128f = 2`.
- FIPS 203 `ML-KEM-1024` post-quantum KEM (`include/fenc/mlkem.hpp`, `src/sign_openssl/mlkem_openssl.cpp`) backed strictly by native OpenSSL 3.5+ (`generate_keypair`, `encapsulate`, `decapsulate`).
- MIT `LICENSE` file, README license badge, full desktop CI/Release wiring (OpenSSL 3.5+ & `zstd`), downstream `examples/` CI job, and bare-metal ARM Cortex-M4 (`lite`) CI job.
- Fixed exported CMake target names (`fenc::*`), transitive `find_dependency(...)` calls in `fencConfig.cmake.in`, Windows OpenSSL/zstd runtime DLL installation, and `FENC_SODIUM_ROOT` static downstream linking.
- Added curated C++23 & C11 standalone examples under `examples/` and expanded edge-case coverage across `test_io`, `test_archive`, `test_envelope`, `test_sign`, `test_compress`, `test_sodium`, and `test_cli_e2e`.

## [0.11.0] - 2026-12-25

### Added
- Thin WebAssembly JS/TS wrapper under `bindings/wasm/` (`package.json`, `fenc.d.ts`, `index.mjs`, `README.md`).
- Thin Android Kotlin/JNI wrapper under `bindings/android/` (`Fenc.kt`, `fenc_jni.c`, `CMakeLists.txt`, `README.md`).

## [0.10.0] - 2026-12-25

### Added
- Optional single-pass streaming `zstd` compression layer (`FENC_WITH_ZSTD=ON`, `include/fenc/compress.hpp`, `src/compress/compress.cpp`, `cmake/compress.cmake`) using `ZSTD_compressStream2` / `ZSTD_decompressStream` in constant memory with a hard `max_decompressed_bytes` bomb cap.
- Added `test_compress` verifying round-trip compression, bomb cap rejection (`Error::NoMem`), empty streams, corrupted frames, and `compress -> encrypt -> decrypt -> decompress` composition.
- Gated `include/fenc/compress.hpp` installation on `if(TARGET fenc_compress)`.

## [0.9.0] - 2026-12-25

### Added
- Embedded single-file `ML-DSA-65` signed container layer (`"FSGE"` v1): `fenc::sign::wrap_signed_stream` and `fenc::sign::verify_and_unwrap_signed_stream` in `include/fenc/sign.hpp`.
- Enabled `SignatureId::MlDsa65 = 1` enumerator in `include/fenc/types.hpp`.
- Added embedded signed container round-trip, wrong-key, tamper, and trailing-byte tests to `test_sign`.

## [0.8.0] - 2026-12-25

### Added
- Optional `vcpkg.json` features `openssl` (OpenSSL 3.5+) and `zstd` so default builds stay lightweight.
- Optional post-quantum `ML-DSA-65` (FIPS 204) detached `.sig` signature layer (`FENC_WITH_OPENSSL=ON`, `include/fenc/sign.hpp`, `src/sign_openssl/sign_openssl.cpp`, `cmake/sign_openssl.cmake`) backed strictly by native OpenSSL 3.5+ (no `liboqs`).
- Added `test_sign` verifying keygen, detached sign/verify, wrong key, tampered payload, tampered signature, and bad magic.
- Gated `include/fenc/sign.hpp` installation on `if(TARGET fenc_sign_openssl)`.

## [0.7.0] - 2026-12-25

### Added
- Optional multi-recipient hybrid PQ `X-Wing` envelope layer (`FENC_BUILD_ENVELOPE=ON`, `include/fenc/envelope.hpp`, `src/envelope/envelope.cpp`, `cmake/envelope.cmake`) supporting up to 64 recipients with per-slot AEAD-authenticated DEK wrapping and `test_envelope`.
- Gated `include/fenc/envelope.hpp` installation on `if(TARGET fenc_envelope)`.

## [0.6.0] - 2026-12-25

### Added
- Hybrid post-quantum public-key recipient encryption (`X-Wing`: `X25519 + ML-KEM-768`, `KeyMode::HybridXWing = 3`) backed natively by `libsodium 1.0.22`.
- Added `Engine::generate_xwing_keypair`, `CryptoPort::xwing_{keypair,enc,dec}`, `limits::XWing*` constants, and optional `key_mode` parameter on `Engine::max_encrypted_size`.
- Added `FENC_KEY_HYBRID_XWING`, `FENC_XWING_*` byte-size macros, and `fenc_xwing_keypair` to `include/fenc/fenc.h`.
- Added X-Wing round-trip, header-inspection, wrong-key, and tampered-KEM-ciphertext tests to `test_sodium` and `test_c_api`.

## [0.5.0] - 2026-12-25

### Added
- Optional Entry-Stream directory/archive framing layer (`FENC_BUILD_ARCHIVE=ON`, `include/fenc/archive.hpp`, `src/archive/archive.cpp`, `cmake/archive.cmake`) with `ArchiveWriter` / `ArchiveReader`, strict relative path validation (`validate_entry_path`), entry/size safety caps, and `test_archive`.
- Gated `include/fenc/archive.hpp` installation on `if(TARGET fenc_archive)`.

## [0.4.0] - 2026-12-25

### Added
- Password + keyfile MFA support (`KeyMode::Password` with optional `keyfile` span in `fenc::EncryptOptions` / `fenc::DecryptOptions`, `keyfile` / `keyfile_len` in `fenc_encrypt_opts` / `fenc_decrypt_opts`, and `--mfa` CLI flag).
- Domain-separated BLAKE2b-256 keyfile mixing (`fenc-keyfile-v1\0` + `fenc-mfa-v1\0`) preserving full backwards compatibility with password-only containers.

## [0.3.3] - 2026-12-25

### Changed
- **Breaking (C++23 API):** Removed `k*` prefixes from all public and internal constants in favor of `PascalCase` (e.g., `fenc::limits::DefaultChunkSize`, `fenc::version::String`).
- Deduplicated CLI flag parsing and secret loading across `verify`, `encrypt`, and `decrypt`.
- Upgraded GitHub Actions workflows to latest majors (`checkout@v7`, `upload-artifact@v7`, `download-artifact@v8`, `action-gh-release@v3`, `setup-emsdk@v16`).
- Rewrote `README.md` with support status, quickstarts, CMake options table, CLI/library usage, and troubleshooting.

### Added
- C11 ABI parity: `fenc_verify_stream` and `fenc_version_commit` in `include/fenc/fenc.h`.
- CLI encryption tuning flags: `--chunk-size`, `--kdf-mem-kib`, `--kdf-iterations`, and `--kdf-parallelism`.
- Expanded `tests/test_c_api.c` (streaming, `fenc_inspect_header`, `fenc_verify_stream`, password mode + `max_mem_kib`, custom allocator, I/O errors) and `tests/test_cli_e2e.cmake` (tamper, wrong key, invalid flags, custom chunk size).
- `.github/dependabot.yml` for weekly grouped GitHub Actions updates.

## [0.3.2] - 2026-12-25

### Added
- Cross-platform `CPack` packaging module (`cmake/packaging.cmake`) used by both release workflows.
- Expanded CI and release matrices to include Linux `arm64`, Windows `arm64`, and all 4 Android ABIs (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`).
- Wired `libsodium` backend and C ABI into Android and WebAssembly cross-builds via `FENC_SODIUM_ROOT`.
- Full Doxygen API documentation across all public headers under `include/fenc/`.
- Repository `.clang-tidy` configuration and updated `.clang-format` for C++23.
- Mandatory public API documentation, formatting, and static-analysis rules in `AGENTS.md` and `CONTRIBUTING.md`.

### Fixed
- Windows CI/Release workflows now fetch the `vcpkg` registry baseline on shallow clones and fail fast on non-zero `$LASTEXITCODE`.
- Passed `NO_CMAKE_FIND_ROOT_PATH` for `FENC_SODIUM_ROOT` discovery in cross-builds and `--with-pic` to `libsodium` `configure` for Android `x86`.
- Windows release packages now build the shared C ABI (`fenc.dll`) and install runtime DLLs (including `libsodium.dll`) into `bin/`.
- WASM release packages now bundle `libsodium.a` into `lib/` when using `FENC_SODIUM_ROOT`.
- Gated installation of `include/fenc/io.hpp` on `if(TARGET fenc_io)` so Android and WASM packages omit the unbuilt header.

## [0.3.1] - 2026-12-24

### Added
- GitHub Actions release workflow (`.github/workflows/release.yml`) and matching dry-run workflow (`.github/workflows/release-dry-run.yml`) packaging Linux, macOS, Windows, Android `arm64-v8a` core, and WebAssembly core with `SHA256SUMS.txt`.

### Fixed
- Enabled `POSITION_INDEPENDENT_CODE` (`-fPIC`) on `fenc_core` and `fenc_crypto_sodium` when `FENC_BUILD_SHARED_C_API=ON` so Linux ELF `libfenc.so` links cleanly.
- Guarded `tampered` index bounds in `tests/test_sodium.cpp` and `tests/test_stream.cpp` to fix GCC `-O3 -Werror=null-dereference` CI failure.

## [0.3.0] - 2026-12-20

### Added
- Fuzz targets (`fuzz_header`, `fuzz_framing`, `fuzz_stream`) with dual-mode `cmake/fuzz.cmake` (`libFuzzer` + ASan/UBSan on Linux/Clang CI, portable smoke harness on desktop CTest).
- GitHub Actions CI matrix (`.github/workflows/ci.yml`): Linux Clang+ASan/UBSan+libFuzzer, Linux GCC+shared C ABI+install, macOS Clang (`F_FULLFSYNC`), Windows MSVC+vcpkg, Android `arm64-v8a` core, and Emscripten WASM core.
- Optional shared-library build support for the secondary C ABI (`FENC_BUILD_SHARED_C_API`, `FENC_API` visibility/export macro in `include/fenc/fenc.h`).
- Ergonomic C++23 `fenc::Engine` facade (`include/fenc/engine.hpp`) wrapping `CryptoPort` + `AllocatorPort` (with `verify_stream`).
- CLI `verify <archive>` command, `fenc::io::verify_file`, and portable end-to-end CTest suite (`tests/test_cli_e2e.cmake`).
- CMake `install()` and `fencConfig.cmake` package export rules (`cmake/install.cmake`, `cmake/fencConfig.cmake.in`).
- Optional atomic filesystem adapter (`FENC_BUILD_FS`, `include/fenc/io.hpp`, `src/io/platform_{win32,posix}.cpp`, `cmake/io.cmake`) with Win32/POSIX non-overwriting publish (`Error::Exists`), temp-file cleanup on failure, and `test_io`.
- Optional minimal desktop CLI (`FENC_BUILD_CLI`, `src/cli/main.cpp`, `src/cli/prompt.hpp`, `src/cli/prompt_{win32,posix}.cpp`, `cmake/cli.cmake`) supporting `--version`, `--help`, `selftest`, `info`, `verify`, `encrypt`, `decrypt` with no-echo `SecretBuffer` password prompt and CTest CLI smoke checks.

### Changed
- Moved internal wire-format headers (`codec.hpp`, `header.hpp`, `framing.hpp`) from `include/fenc/` to private `src/core/`.
- Made `fenc::Engine` the single public C++23 stream/buffer API (removed duplicate free functions and `include/fenc/stream.hpp`).
- Replaced public `include/fenc/sodium_backend.hpp` with backend-agnostic `include/fenc/backend.hpp` (`fenc::Backend::get_default()`, `fenc::Allocator::system()`, `fenc::EngineFactory::make_default()`, `BackendConfig`).
- Split `#ifdef _WIN32` blocks in `src/io/` and `src/cli/` into `#ifdef`-free per-platform source files (`platform_win32.cpp`/`platform_posix.cpp`, `prompt_win32.cpp`/`prompt_posix.cpp`), selected in CMake.
- Hardened POSIX I/O adapter with `O_NOFOLLOW`, macOS `F_FULLFSYNC` fallback, and parent-directory `fsync`.

## [0.2.0] - 2026-12-20

### Added
- `libsodium` backend (`FENC_WITH_SODIUM`, `vcpkg.json` with pinned `builtin-baseline`, `cmake/crypto_sodium.cmake`, `sodium_backend.hpp/.cpp`) implementing `CryptoPort` with `XChaCha20-Poly1305` secretstream, `Argon2id13`, `BLAKE2b-256`, `sodium_memzero`, and `test_sodium` KAT/round-trip suite.
- Secondary C ABI wrapper (`FENC_BUILD_C_API`, `include/fenc/fenc.h`, `src/api/fenc_api.cpp`, `cmake/c_api.cmake`) with pure C11 smoke test (`test_c_api`).

### Fixed
- Scoped MSVC warning `C4324` on `SodiumHashState` (caused by `libsodium`'s 64-byte aligned BLAKE2b state).

## [0.1.0] - 2026-12-20

### Added
- Initial C++23 rewrite skeleton (`-fno-exceptions -fno-rtti`, `std::expected`, `std::span`).
- Modular CMake structure (`cmake/version.cmake`, `warnings.cmake`, `core.cmake`, `tests.cmake`) and `CMakePresets.json`.
- `version.hpp.in` template preferring Git tag `vX.Y.Z` with fallback to CMake `PROJECT_VERSION`.
- Core boundary gate (`tools/check_core.cmake`) and `core_no_io` verification test.
- Initial core headers: `version.hpp`, `error.hpp`, `types.hpp`, `limits.hpp`, `secret.hpp`, `ports.hpp`, and umbrella `fenc.hpp`.
- Repository governance docs: `AGENTS.md`, `README.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `docs/SPEC.md`, `docs/DEFERRED.md`.
- Explicit little-endian codecs (`codec.hpp`), 64-byte metadata header codec (`header.hpp/.cpp`), and length-prefixed record framing + trailer codec (`framing.hpp/.cpp`) with unit and 512-bit-flip tests (`test_codec`).
- Pure C++23 streaming encryption/decryption engine (`stream.hpp/.cpp`) and in-memory buffer API (`buffer.hpp/.cpp`) over abstract `CryptoPort` / `HashState` / `StreamEncryptor` / `StreamDecryptor` ports, verified with `test_stream`.

### Changed
- Replaced the earlier untracked C11 prototype with a clean C++23-first architecture (secondary C ABI planned as a thin wrapper).
