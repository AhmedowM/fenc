---
title: Installation
description: Prerequisites, prebuilt archives, and CMake integration for fenc.
---

# Installation

## Prebuilt Packages

Download prebuilt SDK + CLI archives (with SHA-256 checksums) from the [Download](/download/) page for:

- **Linux** (`x86_64`, `arm64`)
- **Windows** (`x64`, `arm64` — ships with trimmed `libcrypto-3-*.dll`, `libsodium.dll`, `zstd.dll`)
- **macOS** (`arm64`)
- **Android NDK** (API 26+, all 4 ABIs)
- **WebAssembly** (`wasm32` static libraries)
- **Single-file amalgamation** (`fenc_amalgamated.hpp` + `fenc_amalgamated.cpp`)

## Prerequisites (Building from Source)

- CMake 3.25+ and Ninja (or Visual Studio on Windows)
- A C++23 compiler (GCC 13+, Clang 17+, or MSVC 19.38+)
- `libsodium` 1.0.23 (only when `FENC_WITH_SODIUM=ON`):
  - Debian / Ubuntu: `sudo apt-get install -y ninja-build pkg-config libsodium-dev`
  - macOS: `brew install ninja pkg-config libsodium`
  - Windows: vcpkg manifest (`vcpkg.json`) or MSYS2 `libsodium`
- Optional: OpenSSL 3.5+ (`FENC_WITH_OPENSSL=ON`) for `ML-DSA`, `SLH-DSA`, `ML-KEM`, and `AES-256-GCM`
- Optional: `zstd` (`FENC_WITH_ZSTD=ON`) for streaming compression

## CMake Consumer

```cmake
find_package(fenc CONFIG REQUIRED)
target_link_libraries(my_app PRIVATE fenc::core fenc::sodium)
```

For C11 ABI consumers:

```cmake
find_package(fenc CONFIG REQUIRED)
target_link_libraries(my_c_app PRIVATE fenc::fenc)
```
