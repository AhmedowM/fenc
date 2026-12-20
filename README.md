# fenc

A fast, misuse-resistant, post-quantum-ready **C++23** streaming encryption library with a secondary **C ABI** for bindings and distribution.

> **Status:** `v0.3.0` — Complete v1 vertical slice (Core + `libsodium` + static/shared C ABI + atomic FS adapter + desktop CLI + fuzz targets + GitHub Actions CI). See [docs/SPEC.md](docs/SPEC.md) and [docs/DEFERRED.md](docs/DEFERRED.md) for the v2 roadmap.

## Design Goals
- **Security & reliability first:** AEAD streaming (`XChaCha20-Poly1305` via `secretstream`), full header authentication as AAD, `Argon2id` password KDF, `BLAKE2b-256` tail commitment, RAII secret wiping, zero-downgrade policy.
- **C++23 first-class API:** Strict `-fno-exceptions -fno-rtti` subset with `std::expected`, `std::span`, and concepts. Installed headers live under `include/fenc/`.
- **C ABI for bindings:** Secondary `extern "C"` wrapper (`include/fenc/fenc.h`) for mobile, WASM, and foreign-language callers.
- **Portable core:** Pure `src/core` with zero OS/filesystem dependencies, supporting desktop (Linux, macOS, Windows, FreeBSD), mobile (Android, iOS), WASM, and embedded targets.
- **PQ-ready header:** Symmetric 256-bit primitives are already quantum-resistant; header fields reserve explicit IDs for future hybrid PQ public keys (`X-Wing`: `X25519 + ML-KEM-768`) and `ML-DSA-65` signatures.

## Repository Layout
```text
include/fenc/   # First-class C++23 public headers (umbrella: fenc.hpp) + C ABI (fenc.h)
src/core/       # Pure C++23 engine (no OS/IO/exceptions/RTTI)
cmake/          # Modular CMake build definitions & helpers
tools/          # Automated checks (e.g. core boundary gate)
tests/          # CTest unit and boundary tests
docs/           # SPEC.md, DEFERRED.md
```

## Build & Test
Requires CMake 3.25+, Ninja (or Visual Studio generator for MSVC), and a C++23 compiler (GCC, Clang, or MSVC).

```sh
# Configure, build, and test (default Ninja/GCC or Clang)
cmake --preset dev
cmake --build --preset dev
ctest --preset dev --output-on-failure

# Release build
cmake --preset release
cmake --build --preset release
ctest --preset release --output-on-failure

# MSVC build (Visual Studio generator auto-detects MSVC via vswhere)
cmake --preset dev-msvc
cmake --build --preset dev-msvc --config Debug
ctest --preset dev-msvc -C Debug --output-on-failure
```

## Contributing & Documentation
See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md). Keep `README.md`, `CHANGELOG.md`, `docs/SPEC.md`, and `docs/DEFERRED.md` updated whenever relevant code changes land.
