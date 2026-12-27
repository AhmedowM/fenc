# fenc

[![CI](https://github.com/AhmedowM/fenc/actions/workflows/ci.yml/badge.svg)](https://github.com/AhmedowM/fenc/actions/workflows/ci.yml)
[![Release](https://github.com/AhmedowM/fenc/actions/workflows/release.yml/badge.svg)](https://github.com/AhmedowM/fenc/actions/workflows/release.yml)
[![Sanitizers & Fuzz](https://github.com/AhmedowM/fenc/actions/workflows/sanitizers-fuzz.yml/badge.svg)](https://github.com/AhmedowM/fenc/actions/workflows/sanitizers-fuzz.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
![C++23](https://img.shields.io/badge/C%2B%2B-23-blue)
![CMake](https://img.shields.io/badge/CMake-3.25%2B-064F8C)

Fast, misuse-resistant, post-quantum-ready **C++23** streaming encryption library with a secondary **C11 ABI** and optional CLI.

> **Status:** `v0.24.0` — Core (`Engine`, sans-I/O `EncryptSession`/`DecryptSession`, `ExecutorPort`, `kdf`, `packet`, `ratchet`, constant-time SIMD `armor`) + `libsodium 1.0.22` + OpenSSL 3.5+ `CryptoPort` (`AES-256-GCM`, multi-lane `Argon2id`, `BLAKE2b-256`) + Password/MFA + Hybrid PQ `X-Wing` + Domain facades (`Engine`, `FileEngine` + pipelined I/O + `transform`/`with_reader`, `Envelope`, `Signer`, `ReedSolomon`, `SeekableContainer`, `ThreadPoolExecutor` / `fenc::async`) + `ML-DSA-{44,65,87}` / `SLH-DSA-SHA2-{128f,128s}` (`fenc::sign`) + `ML-KEM-{512,768,1024}` (`fenc::mlkem`) + Multi-worker streaming `zstd` (`fenc::compress`) + Entry-Stream `fenc::archive` + SIMD `GF(2^8)` Reed-Solomon `fenc::ecc` + `SecretArray<N>` + 1-header/1-source amalgamation + WASM/Android/iOS Swift bindings + thread-safe static/shared C11 ABI + CLI + fuzz targets + 10-target release packaging + bare-metal ARM Cortex-M4 CI. See [docs/SPEC.md](docs/SPEC.md) and [docs/DEFERRED.md](docs/DEFERRED.md).

## Contents

- [Highlights](#highlights)
- [Support status](#support-status)
- [Prerequisites](#prerequisites)
- [Quick start](#quick-start)
- [CLI usage](#cli-usage)
- [Use as a library](#use-as-a-library)
- [CMake options](#cmake-options)
- [Development & testing](#development--testing)
- [Packaging & releases](#packaging--releases)
- [Troubleshooting](#troubleshooting)
- [Contributing & documentation](#contributing--documentation)

## Highlights

- **Authenticated streaming AEAD:** `XChaCha20-Poly1305` (`secretstream`) with the full 88-byte header authenticated as AAD on every record and a 40-byte `TAG_FINAL` integrity trailer (`BLAKE2b-256 || u64 length`).
- **Hardened password KDF:** `Argon2id` with explicit `max_mem_kib` caps enforced before allocation and zero silent parameter downgrades.
- **Strict C++23 first-class API:** `-fno-exceptions -fno-rtti` (MSVC `/EHs-c- /GR-`), `std::expected`, `std::span`, RAII `SecretBuffer` wiping, and zero OS/IO dependencies inside `src/core/`.
- **Secondary C11 ABI:** Thin `extern "C"` wrapper (`include/fenc.h`) for static or shared (`fenc.dll` / `libfenc.so` / `libfenc.dylib`) distribution and language bindings.
- **Atomic, non-overwriting file I/O:** Optional `fenc_io` adapter using sibling temp files, durable sync (`FlushFileBuffers` / `fsync` + `F_FULLFSYNC` on macOS), `O_NOFOLLOW`, and no-replace publication (`Error::Exists`).
- **PQ-ready header:** Symmetric 256-bit primitives are quantum-resistant today; header fields reserve explicit IDs for future hybrid PQ public keys (`X-Wing`: `X25519 + ML-KEM-768`) and `ML-DSA-65` signatures.

## Support status

The targets below are built and packaged continuously in GitHub Actions CI and Release workflows:

| Platform | Architectures / ABIs | Output |
| --- | --- | --- |
| Linux | `x86_64`, `arm64` | `fenc` CLI, `libfenc.so`, static libs, headers, CMake config |
| macOS | `arm64` | `fenc` CLI, `libfenc.dylib`, static libs, headers, CMake config |
| Windows | `x64`, `arm64` | `fenc.exe`, `fenc.dll`, `libsodium.dll`, import/static libs, headers, CMake config |
| Android (API 26+) | `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64` | `libfenc.so` (statically links `libsodium.a`), static libs, headers (no `io.hpp`) |
| WebAssembly (Emscripten) | `wasm32` | Static libs (incl. `libsodium.a`), headers (no `io.hpp`) |

## Prerequisites

- **CMake 3.25+** and **Ninja** (recommended) or Visual Studio generator for MSVC.
- **C++23 compiler:** GCC, Clang, or MSVC.
- **`libsodium`** (only when `FENC_WITH_SODIUM=ON`):
  - **Linux (Debian/Ubuntu):** `sudo apt-get install -y ninja-build pkg-config libsodium-dev`
  - **macOS:** `brew install ninja pkg-config libsodium`
  - **Windows:** vcpkg manifest (`vcpkg.json`, pinned `builtin-baseline`) or MSYS2 `libsodium`.
  - **Cross-builds (Android / WASM):** Pass `-DFENC_SODIUM_ROOT=<prefix>` pointing at a prefix with `include/sodium.h` and `lib/libsodium.a`.

## Quick start

```sh
git clone https://github.com/AhmedowM/fenc.git
cd fenc

# Pure core only (zero external dependencies)
cmake --preset lite
cmake --build --preset lite

# Full dev suite (all optional targets + tests + fuzz smoke)
cmake --preset dev
cmake --build --preset dev
ctest --preset dev --output-on-failure
```

Expected result: all core unit tests and the `check_core_boundary` / `core_no_io` gates pass.

To build the full desktop suite (crypto backend, C ABI, atomic I/O, CLI, and fuzz smoke tests):

```sh
cmake -B build/full -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DFENC_WITH_SODIUM=ON -DFENC_BUILD_C_API=ON -DFENC_BUILD_SHARED_C_API=ON \
  -DFENC_BUILD_FS=ON -DFENC_BUILD_CLI=ON -DFENC_BUILD_FUZZ=ON
cmake --build build/full
ctest --test-dir build/full --output-on-failure
```

On Windows with MSVC and vcpkg:

```powershell
$vcpkg = "$env:VCPKG_INSTALLATION_ROOT/scripts/buildsystems/vcpkg.cmake"
cmake -B build/msvc -A x64 -DCMAKE_TOOLCHAIN_FILE="$vcpkg" `
  -DFENC_WITH_SODIUM=ON -DFENC_BUILD_C_API=ON -DFENC_BUILD_SHARED_C_API=ON `
  -DFENC_BUILD_FS=ON -DFENC_BUILD_CLI=ON -DFENC_BUILD_FUZZ=ON
cmake --build build/msvc --config Release
ctest --test-dir build/msvc -C Release --output-on-failure
```

## CLI usage

Passwords are **never** accepted on `argv` or from environment variables. Interactive prompts read directly into a wiped `SecretBuffer` with terminal echo disabled.

```sh
fenc --version
fenc selftest
# -> selftest: ok

# Encrypt / inspect / verify / decrypt with a 32-byte raw key file
fenc encrypt input.txt input.fenc --key-file key.bin
fenc info input.fenc
fenc verify input.fenc --key-file key.bin
# -> verify: ok
fenc decrypt input.fenc output.txt --key-file key.bin

# Interactive passphrase mode (with optional Argon2id memory cap)
fenc encrypt input.txt input.fenc
fenc decrypt input.fenc output.txt --max-mem-kib 262144
```

Existing destination files are never overwritten (`Error::Exists`), and failed decryptions remove their temporary file without creating the output file.

## Use as a library

### CMake consumer

```cmake
find_package(fenc CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE fenc::fenc) # umbrella for all built C++23 targets
# Or link individual components: fenc::core, fenc::crypto_sodium, fenc::io,
# fenc::envelope, fenc::sign, fenc::mlkem, fenc::archive, fenc::compress,
# fenc::ecc, fenc::seekable, fenc::async, or fenc::c_api (C11 ABI)
```

For runnable end-to-end samples covering core basics, buffer & password+MFA streaming, `X-Wing` multi-recipient envelopes, `ML-DSA-65` signing, `archive -> compress -> encrypt` pipelines, and the C11 ABI, see [examples/](examples/README.md).

### C++23 API

```cpp
#include <fenc.hpp>
#include <fenc/backend.hpp>

#include <cstdint>
#include <span>
#include <vector>

int example(std::span<const std::uint8_t> key32,
            std::span<const std::uint8_t> plaintext) {
    auto engine = fenc::Engine::make_default();
    if (!engine.has_value()) {
        return 1;
    }

    auto max_ct = fenc::Engine::max_encrypted_size(plaintext.size());
    if (!max_ct.has_value()) {
        return 1;
    }
    std::vector<std::uint8_t> cipher(*max_ct);

    fenc::EncryptOptions opts{};
    opts.key_mode = fenc::KeyMode::RawKey256;
    opts.secret = key32;

    auto ct_len = engine->encrypt_buffer(opts, plaintext, cipher);
    return ct_len.has_value() ? 0 : 1;
}
```

### C11 ABI

```c
#include <fenc.h>

fenc_ctx* ctx = NULL;
if (fenc_ctx_create(NULL, &ctx) == FENC_OK) {
    /* fenc_encrypt_buffer / fenc_decrypt_buffer / fenc_encrypt_stream / ... */
    fenc_ctx_destroy(ctx);
}
```

See [include/fenc.hpp](include/fenc.hpp), [include/fenc/engine.hpp](include/fenc/engine.hpp), [include/fenc/backend.hpp](include/fenc/backend.hpp), and [include/fenc.h](include/fenc.h) for full Doxygen documentation.

## CMake options

| Option | Default | Description |
| --- | --- | --- |
| `FENC_BUILD_TESTS` | `ON` | Build unit tests, boundary gates, and CLI E2E checks |
| `FENC_WITH_SODIUM` | `OFF` | Build the `libsodium` `CryptoPort` backend (`fenc::crypto_sodium`) |
| `FENC_BUILD_C_API` | `OFF` | Build the secondary C11 ABI (`fenc::c_api`; requires `FENC_WITH_SODIUM=ON`) |
| `FENC_BUILD_SHARED_C_API` | `OFF` | Build `fenc::c_api` as a shared library (`fenc.dll` / `libfenc.so` / `libfenc.dylib`) |
| `FENC_BUILD_FS` | `OFF` | Build the optional atomic filesystem adapter (`fenc::io`) |
| `FENC_BUILD_ARCHIVE` | `OFF` | Build the optional Entry-Stream archive layer (`fenc::archive`) |
| `FENC_BUILD_ENVELOPE` | `OFF` | Build the optional multi-recipient `X-Wing` envelope layer (`fenc::envelope`) |
| `FENC_WITH_OPENSSL` | `OFF` | Build optional OpenSSL 3.5+ PQ signatures (`fenc::sign`), `ML-KEM` (`fenc::mlkem`), and `AES-256-GCM` (`fenc::crypto_openssl`) |
| `FENC_WITH_ZSTD` | `OFF` | Build the optional single-pass streaming `zstd` layer (`fenc::compress`) |
| `FENC_BUILD_ECC` | `OFF` | Build the optional `GF(2^8)` Reed-Solomon erasure-coding layer (`fenc::ecc`) |
| `FENC_BUILD_SEEKABLE` | `OFF` | Build the optional seekable / parallel chunked AEAD layer (`fenc::seekable`) |
| `FENC_BUILD_ASYNC` | `OFF` | Build the optional `ThreadPoolExecutor` and `-fno-exceptions` async offload layer (`fenc::async`) |
| `FENC_BUILD_CLI` | `OFF` | Build the optional desktop CLI executable (`fenc`) |
| `FENC_BUILD_FUZZ` | `OFF` | Build fuzz targets (`fuzz_header`, `fuzz_framing`, `fuzz_stream`) |
| `FENC_USE_LIBFUZZER` | `OFF` | Link fuzz targets with `libFuzzer` + ASan/UBSan (Linux/Clang) |
| `FENC_SODIUM_ROOT` | — | Explicit `libsodium` prefix for Android/WASM cross-compiles |

## Repository layout

```text
include/        # Top-level umbrella headers (fenc.hpp, fenc.h) + modular include/fenc/*.hpp
src/core/       # Pure C++23 engine (zero OS/IO/exceptions/RTTI)
src/crypto_sodium/ # libsodium implementation of CryptoPort
src/api/        # Thin extern "C" wrapper implementing include/fenc.h
src/io/         # Optional atomic Win32/POSIX filesystem adapter
src/cli/        # Optional minimal desktop CLI + no-echo password prompt
cmake/          # Modular CMake definitions, install, and CPack packaging
tools/          # Core boundary gate (check_core.cmake) & changelog extractor
tests/          # CTest unit, C11 ABI, I/O, and CLI E2E suites
fuzz/           # Header, framing, and stream fuzz targets
docs/           # SPEC.md and DEFERRED.md
```

## Development & testing

- **Presets:** `dev`, `release`, `release-lto`, `release-debug`, `minsize`, `minsize-lto`, `lite`, `lite-sodium`, `asan`, `ubsan`, `tsan`, `msan`, `fuzz`, `wasm`, and `android-{arm64-v8a,armeabi-v7a,x86,x86_64}`.
- **Architecture gate:** `check_core_boundary` and `core_no_io` verify that `src/core/` stays free of OS, filesystem, console, and third-party dependencies.
- **Formatting & lint:** Keep changes formatted with `.clang-format` and clean against `.clang-tidy`.
- **Fuzzing:** On Linux/Clang, configure with `-DFENC_BUILD_FUZZ=ON -DFENC_USE_LIBFUZZER=ON` and `-fsanitize=address,undefined` to run `libFuzzer` directly.

## Packaging & releases

Release archives are built with CPack (`cmake/packaging.cmake`) and published on `v*` tag pushes via [release.yml](.github/workflows/release.yml) with `SHA256SUMS.txt`. Release notes are extracted automatically from [CHANGELOG.md](CHANGELOG.md) using [tools/extract-changelog.py](tools/extract-changelog.py).

```sh
cmake --install build/full --prefix stage
cpack --config build/full/CPackConfig.cmake -G TGZ -B dist
```

## Troubleshooting

- **`libsodium was not found`:** Install `libsodium` via your package manager, enable the vcpkg toolchain on Windows, pass `-DFENC_SODIUM_ROOT=<prefix>`, or configure with `-DFENC_WITH_SODIUM=OFF` for a core-only build.
- **Windows vcpkg shallow clone missing baseline commit:** Fetch the repository history and check out the `builtin-baseline` commit listed in [vcpkg.json](vcpkg.json).
- **`Error::Exists` on `encrypt` / `decrypt`:** Intentional safeguard — choose a new destination path or remove the existing file first.
- **`Error::NoMem` on `decrypt` / `verify`:** The archive's Argon2id memory parameter exceeded `--max-mem-kib` (or allocation failed). Increase the cap only if you trust the archive.

## Contributing & documentation

- [docs/SPEC.md](docs/SPEC.md) — Normative wire format and security specification
- [docs/DEFERRED.md](docs/DEFERRED.md) — v2 roadmap (hybrid PQ `X-Wing`, `ML-DSA-65`, `fenc_archive`, `zstd`, bindings)
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [CONTRIBUTING.md](CONTRIBUTING.md) — Build rules, style, and PR checklist
- [AGENTS.md](AGENTS.md) — Architecture and governance rules
