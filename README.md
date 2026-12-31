# fenc

[![CI](https://github.com/AhmedowM/fenc/actions/workflows/ci.yml/badge.svg)](https://github.com/AhmedowM/fenc/actions/workflows/ci.yml)
[![Release](https://github.com/AhmedowM/fenc/actions/workflows/release.yml/badge.svg)](https://github.com/AhmedowM/fenc/actions/workflows/release.yml)
[![Sanitizers & Fuzz](https://github.com/AhmedowM/fenc/actions/workflows/sanitizers-fuzz.yml/badge.svg)](https://github.com/AhmedowM/fenc/actions/workflows/sanitizers-fuzz.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

`fenc` is a C++23 streaming encryption library with a C11 ABI and an optional desktop CLI. Current release: `v0.28.1`.

It encrypts streams and files with `XChaCha20-Poly1305` (via `libsodium 1.0.23`) or `AES-256-GCM` (via OpenSSL 3.5+), derives password keys with `Argon2id`, and supports post-quantum hybrid encryption (`X-Wing`), signatures (`ML-DSA`, `SLH-DSA`), and KEMs (`ML-KEM`).

## Key properties

- Authenticated streaming AEAD: every record authenticates the full 88-byte header as AAD, and `TAG_FINAL` carries a 40-byte integrity trailer (`BLAKE2b-256 || u64 length`).
- Hardened password KDF: `Argon2id` enforces `max_mem_kib` before allocation and never silently downgrades parameters.
- Strict C++23 library core: compiled with `-fno-exceptions -fno-rtti` (`/EHs-c- /GR-`), using `std::expected`, `std::span`, and RAII `SecretBuffer`/`SecretArray` wiping. `src/core/` has zero OS or I/O dependencies.
- Secondary C11 ABI: `include/fenc.h` wraps the C++23 API for static or shared distribution (`fenc.dll`, `libfenc.so`, `libfenc.dylib`) and language bindings (WASM, Android, iOS Swift).
- Atomic file I/O: the optional `fenc::io` adapter writes to sibling temp files, flushes durably (`FlushFileBuffers` / `fsync` + `F_FULLFSYNC` on macOS, opt-out via `--no-fsync`), refuses symlinks (`O_NOFOLLOW`), and never overwrites existing destination files (`Error::Exists`).
- Optional layers: multi-recipient `X-Wing` envelopes (`FENV`), indexed per-entry encrypted archives (`FARC` v2), seekable parallel chunked containers (`FSK2`), single-pass `zstd` compression, SIMD `GF(2^8)` Reed-Solomon erasure coding, constant-time SIMD Base64/armor, and a zero-dependency WebCrypto backend for `FSK2` `AES-256-GCM`.

## Support status

GitHub Actions CI and Release workflows build and package these targets:

| Platform | Architectures / ABIs | Outputs |
| --- | --- | --- |
| Linux | `x86_64`, `arm64` | `fenc` CLI, `libfenc.so`, static libs, headers, CMake config |
| macOS | `arm64` | `fenc` CLI, `libfenc.dylib`, static libs, headers, CMake config |
| Windows | `x64`, `arm64` | `fenc.exe`, `fenc.dll`, `libsodium.dll`, trimmed `libcrypto-3-{x64,arm64}.dll`, `zstd.dll`, import/static libs, headers, CMake config |
| Android (API 26+) | `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64` | `libfenc.so` (statically links `libsodium.a`), static libs, headers (no `io.hpp`) |
| WebAssembly (Emscripten) | `wasm32` | Static libs (incl. `libsodium.a`), headers (no `io.hpp`) |
| Single-file amalgamation | Any C++23 target | 1 header + 1 source release archive |

## Prerequisites

- CMake 3.25+ and Ninja (or Visual Studio on Windows).
- A C++23 compiler (GCC, Clang, or MSVC).
- `libsodium` 1.0.23 (only when `FENC_WITH_SODIUM=ON`):
  - Linux (Debian/Ubuntu): `sudo apt-get install -y ninja-build pkg-config libsodium-dev`
  - macOS: `brew install ninja pkg-config libsodium`
  - Windows: vcpkg manifest (`vcpkg.json`, pinned `builtin-baseline`) or MSYS2 `libsodium`.
  - Cross-builds (Android / WASM): pass `-DFENC_SODIUM_ROOT=<prefix>` pointing at a prefix with `include/sodium.h` and `lib/libsodium.a`.
- Optional: OpenSSL 3.5+ (when `FENC_WITH_OPENSSL=ON`) for `ML-DSA`, `SLH-DSA`, `ML-KEM`, and `AES-256-GCM`.
- Optional: `zstd` (when `FENC_WITH_ZSTD=ON`) for streaming compression.

## Quick start

```sh
git clone https://github.com/AhmedowM/fenc.git
cd fenc

# Pure core only (no external dependencies)
cmake --preset lite
cmake --build --preset lite

# Full dev suite (optional targets, tests, and fuzz smoke tests)
cmake --preset dev
cmake --build --preset dev
ctest --preset dev --output-on-failure
```

Expected result: all unit tests and the `check_core_boundary` and `core_no_io` gates pass.

To build the desktop suite manually:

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

Passwords are never accepted on `argv` or from environment variables. Interactive prompts read directly into a wiped `SecretBuffer` with terminal echo disabled.

```sh
fenc --version
fenc selftest
# -> selftest: ok

# Encrypt, inspect, verify, and decrypt with a 32-byte raw key file
fenc encrypt input.txt input.fenc --key-file key.bin
fenc info input.fenc
fenc info input.fenc --json
fenc verify input.fenc --key-file key.bin
# -> verify: ok
fenc decrypt input.fenc output.txt --key-file key.bin

# Higher throughput with pipelined I/O and opt-out fsync (atomic no-replace rename stays on)
fenc encrypt large.bin large.fenc --key-file key.bin --pipelined --no-fsync

# Interactive passphrase mode (with optional Argon2id memory cap)
fenc encrypt input.txt input.fenc
fenc decrypt input.fenc output.txt --max-mem-kib 262144

# Seekable container (random-access O(1) chunk decrypt)
fenc seekable decrypt-chunk container.fsk2 chunk0.bin --key-file key.bin --chunk 0
```

Existing destination files are never overwritten (`Error::Exists`), and failed decryptions remove their temporary file without creating the output path. Run `fenc --help` for `keygen`, `sign`, `verify-sig`, `envelope`, `archive`, `ecc`, and `seekable` subcommands.

## Use as a library

### CMake consumer

```cmake
find_package(fenc CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE fenc::fenc) # umbrella for all built C++23 targets
# Or link consolidated targets directly:
# fenc::core, fenc::sodium, fenc::openssl, fenc::zstd, fenc::ext, fenc::c_api
```

For runnable end-to-end samples covering core basics, buffer and password+MFA streaming, `X-Wing` multi-recipient envelopes, `ML-DSA-65` signing, `archive -> compress -> encrypt` pipelines, Reed-Solomon erasure coding, and the C11 ABI, see [examples/README.md](examples/README.md).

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

Full Doxygen comments live in [include/fenc.hpp](include/fenc.hpp), [include/fenc/engine.hpp](include/fenc/engine.hpp), [include/fenc/backend.hpp](include/fenc/backend.hpp), and [include/fenc.h](include/fenc.h).

## CMake options

| Option | Default | Description |
| --- | --- | --- |
| `FENC_BUILD_TESTS` | `ON` | Build unit tests, boundary gates, and CLI E2E checks |
| `FENC_WITH_SODIUM` | `OFF` | Build the `libsodium` `CryptoPort` backend (`fenc::sodium`) |
| `FENC_BUILD_C_API` | `OFF` | Build the secondary C11 ABI (`fenc::c_api`; requires `FENC_WITH_SODIUM=ON`) |
| `FENC_BUILD_SHARED_C_API` | `OFF` | Build `fenc::c_api` as a shared library (`fenc.dll` / `libfenc.so` / `libfenc.dylib`) |
| `FENC_BUILD_FS` | `OFF` | Build the optional atomic filesystem adapter (`fenc::ext` / `fenc::io` alias) |
| `FENC_BUILD_ARCHIVE` | `OFF` | Build the optional Entry-Stream and indexed `"FARC"` v2 archive layer (`fenc::archive` alias) |
| `FENC_BUILD_ENVELOPE` | `OFF` | Build the optional multi-recipient `X-Wing` envelope layer (`fenc::envelope` alias) |
| `FENC_WITH_OPENSSL` | `OFF` | Build optional OpenSSL 3.5+ PQ signatures, `ML-KEM`, and `AES-256-GCM` (`fenc::openssl`) |
| `FENC_WITH_ZSTD` | `OFF` | Build the optional single-pass streaming `zstd` layer (`fenc::zstd`) |
| `FENC_BUILD_ECC` | `OFF` | Build the optional `GF(2^8)` Reed-Solomon erasure-coding layer (`fenc::ecc` alias) |
| `FENC_BUILD_SEEKABLE` | `OFF` | Build the optional seekable / parallel chunked AEAD layer (`fenc::seekable` alias) |
| `FENC_BUILD_ASYNC` | `OFF` | Build the optional `ThreadPoolExecutor` and async offload layer (`fenc::async` alias) |
| `FENC_BUILD_CLI` | `OFF` | Build the optional desktop CLI executable (`fenc`) |
| `FENC_BUILD_FUZZ` | `OFF` | Build all 8 fuzz targets (`header`, `framing`, `stream`, `session`, `armor`, `archive`, `seekable`, `envelope`) |
| `FENC_USE_LIBFUZZER` | `OFF` | Link fuzz targets with `libFuzzer` + ASan/UBSan (Linux/Clang) |
| `FENC_SODIUM_ROOT` | — | Explicit `libsodium` prefix for Android/WASM cross-compiles |

## Repository layout

```text
include/            # Umbrella headers (fenc.hpp, fenc.h) and modular include/fenc/*.hpp
src/core/           # Pure C++23 engine (no OS, I/O, exceptions, or RTTI)
src/crypto_sodium/  # libsodium implementation of CryptoPort
src/crypto_openssl/ # Optional OpenSSL 3.5+ AES-256-GCM backend
src/sign_openssl/   # Optional OpenSSL 3.5+ ML-DSA, SLH-DSA, and ML-KEM implementations
src/archive/        # Optional FARC v1 streaming and FARC v2 indexed archives
src/envelope/       # Optional FENV v1 multi-recipient X-Wing envelopes
src/compress/       # Optional streaming zstd wrapper
src/ecc/            # Optional GF(2^8) Reed-Solomon erasure coding
src/seekable/       # Optional FSK2 seekable and parallel chunked AEAD container
src/async/          # Optional ThreadPoolExecutor and async helpers
src/api/            # Thin extern "C" wrapper implementing include/fenc.h
src/io/             # Optional atomic Win32/POSIX filesystem adapter
src/cli/            # Optional desktop CLI and no-echo password prompt
bindings/           # Android Kotlin/JNI, iOS Swift, and WASM JS/TS + WebCrypto wrappers
examples/           # Standalone downstream CMake examples
cmake/              # Modular CMake definitions, install, and CPack packaging
tools/              # Core boundary gate, OpenSSL trim script, and changelog extractor
tests/              # CTest unit, C11 ABI, interop, I/O, and CLI E2E suites
fuzz/               # 8 fuzz targets sharing fuzz_crypto.hpp
docs/               # SPEC.md, BENCHMARKS.md, and DEFERRED.md
```

## Development and testing

- Presets: `dev`, `release`, `release-lto`, `release-debug`, `minsize`, `minsize-lto`, `lite`, `lite-sodium`, `asan`, `ubsan`, `tsan`, `msan`, `fuzz`, `wasm`, and `android-{arm64-v8a,armeabi-v7a,x86,x86_64}`.
- Architecture gate: `check_core_boundary` and `core_no_io` verify that `src/core/` stays free of OS, filesystem, console, and third-party dependencies.
- Formatting and lint: format C/C++ with `.clang-format` and check against `.clang-tidy`. CI enforces `clang-format`.
- Fuzzing: on Linux/Clang, configure with `-DFENC_BUILD_FUZZ=ON -DFENC_USE_LIBFUZZER=ON` and `-fsanitize=address,undefined` to run `libFuzzer` directly.
- Benchmarks: see [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for in-memory CPU/SIMD/multi-core numbers and 256 MiB / 64 MiB CLI comparisons against `age 1.4.0` and `rage 0.13.0`.

## Packaging and releases

Release archives are built with CPack (`cmake/packaging.cmake`) and published on `v*` tag pushes via [release.yml](.github/workflows/release.yml) with `SHA256SUMS.txt` and SPDX SBOMs. Release notes are extracted from [CHANGELOG.md](CHANGELOG.md) with [tools/extract-changelog.py](tools/extract-changelog.py).

Windows CI and release builds compile a trimmed OpenSSL 3.5.10 `libcrypto` via [tools/build_openssl_trimmed.ps1](tools/build_openssl_trimmed.ps1), reducing `libcrypto-3-x64.dll` to 4.49 MiB and `libcrypto-3-arm64.dll` to 4.25 MiB.

```sh
cmake --install build/full --prefix stage
cpack --config build/full/CPackConfig.cmake -G TGZ -B dist
```

## Troubleshooting

- `libsodium was not found`: install `libsodium` via your package manager, enable the vcpkg toolchain on Windows, pass `-DFENC_SODIUM_ROOT=<prefix>`, or configure with `-DFENC_WITH_SODIUM=OFF` for a core-only build.
- Windows vcpkg shallow clone missing baseline commit: fetch the repository history and check out the `builtin-baseline` commit listed in [vcpkg.json](vcpkg.json).
- `Error::Exists` on `encrypt` or `decrypt`: intentional safeguard. Choose a new destination path or remove the existing file first.
- `Error::NoMem` on `decrypt` or `verify`: the archive's Argon2id memory parameter exceeded `--max-mem-kib` (or allocation failed). Increase the cap only if you trust the archive.

## Documentation and contributing

- [docs/SPEC.md](docs/SPEC.md): normative wire format and security specification
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md): throughput and CLI variance benchmarks
- [docs/DEFERRED.md](docs/DEFERRED.md): completed milestones, remaining deferred items, and candidate post-v1 backends
- [CHANGELOG.md](CHANGELOG.md): release history
- [CONTRIBUTING.md](CONTRIBUTING.md): build rules, style, and PR checklist
- [AGENTS.md](AGENTS.md): architecture and governance rules
