---
title: Installation
description: Prebuilt archives, system dependencies, and CMake integration for fenc.
---

# Installation

## Prebuilt archives

Prebuilt SDK and CLI archives with SHA-256 checksums are published on the [Download](/download/) page for:

- Linux (`x86_64`, `arm64`)
- Windows (`x64`, `arm64`, bundled with `libsodium.dll`, trimmed `libcrypto-3-*.dll`, and `zstd.dll`)
- macOS (`arm64`)
- Android NDK (API 26+, `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`)
- WebAssembly (`wasm32` static archives for Emscripten)
- Single-file amalgamation (`fenc_amalgamated.hpp` and `fenc_amalgamated.cpp`)

## Building from source

To compile `fenc` yourself, install:

- CMake 3.25 or newer and Ninja (or Visual Studio on Windows)
- A C++23 compiler (GCC 13+, Clang 17+, or MSVC 19.38+)
- `libsodium` 1.0.23 when building with `FENC_WITH_SODIUM=ON`:
  - Debian and Ubuntu: `sudo apt-get install -y ninja-build pkg-config libsodium-dev`
  - macOS: `brew install ninja pkg-config libsodium`
  - Windows: vcpkg (`vcpkg.json` manifest) or MSYS2 `libsodium`
- OpenSSL 3.5 or newer (optional, for `FENC_WITH_OPENSSL=ON`)
- `zstd` (optional, for `FENC_WITH_ZSTD=ON`)

## Linking from CMake

After installing a prebuilt package or running `cmake --install`, find `fenc` in your `CMakeLists.txt`:

```cmake
find_package(fenc CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE fenc::core fenc::sodium)
```

If you are consuming the C11 ABI from C, Rust, Swift, or another FFI layer, link `fenc::fenc` instead:

```cmake
find_package(fenc CONFIG REQUIRED)
target_link_libraries(my_c_app PRIVATE fenc::fenc)
```
