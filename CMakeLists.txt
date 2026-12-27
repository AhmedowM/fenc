cmake_minimum_required(VERSION 3.25)

project(fenc
    VERSION 0.24.0
    DESCRIPTION "Misuse-resistant, PQ-ready C++23 streaming encryption library"
    LANGUAGES CXX
)

# Options
option(FENC_BUILD_TESTS "Build fenc unit and boundary tests" ON)
option(FENC_WITH_SODIUM "Build libsodium CryptoPort backend" OFF)
option(FENC_BUILD_C_API "Build secondary C ABI wrapper" OFF)
option(FENC_BUILD_SHARED_C_API "Build secondary C ABI wrapper as a shared library" OFF)
option(FENC_BUILD_FS "Build optional filesystem adapter" OFF)
option(FENC_BUILD_ARCHIVE "Build optional Entry-Stream archive layer" OFF)
option(FENC_BUILD_ENVELOPE "Build optional multi-recipient X-Wing envelope layer" OFF)
option(FENC_WITH_OPENSSL "Build optional OpenSSL 3.5+ PQ signatures, ML-KEM, and AES-256-GCM backend" OFF)
option(FENC_WITH_ZSTD "Build optional single-pass streaming zstd compression layer" OFF)
option(FENC_BUILD_ECC "Build optional GF(2^8) Reed-Solomon erasure-coding layer" OFF)
option(FENC_BUILD_SEEKABLE "Build optional seekable / parallel chunked AEAD layer" OFF)
option(FENC_BUILD_ASYNC "Build optional ThreadPoolExecutor and async offload layer" OFF)
option(FENC_BUILD_CLI "Build optional desktop CLI" OFF)
option(FENC_BUILD_FUZZ "Build fuzz targets (header, framing, stream)" OFF)
option(FENC_USE_LIBFUZZER "Link fuzz targets with libFuzzer + ASan/UBSan (Linux/Clang)" OFF)

# Modular CMake helpers & components
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")

include(version)
include(warnings)

# Resolve version: prefer Git tag vX.Y.Z, fall back to PROJECT_VERSION.
# Keep PROJECT_VERSION in sync with every Git release tag.
fenc_resolve_version(FENC_RESOLVED_VERSION FENC_RESOLVED_COMMIT)
fenc_configure_version_header(
    "${CMAKE_CURRENT_SOURCE_DIR}/include/fenc/version.hpp.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/fenc/version.hpp"
    "${FENC_RESOLVED_VERSION}"
    "${FENC_RESOLVED_COMMIT}"
)

include(core)

if(FENC_WITH_SODIUM)
    include(crypto_sodium)
endif()

if(FENC_BUILD_FS)
    include(io)
endif()

if(FENC_BUILD_ARCHIVE)
    include(archive)
endif()

if(FENC_BUILD_ENVELOPE)
    include(envelope)
endif()

if(FENC_WITH_OPENSSL)
    include(sign_openssl)
endif()

if(FENC_WITH_ZSTD)
    include(compress)
endif()

if(FENC_BUILD_ECC)
    include(ecc)
endif()

if(FENC_BUILD_SEEKABLE)
    include(seekable)
endif()

if(FENC_BUILD_ASYNC)
    include(async)
endif()

if(FENC_BUILD_C_API)
    include(c_api)
endif()

if(FENC_BUILD_CLI)
    include(cli)
endif()

if(FENC_BUILD_TESTS)
    include(tests)
endif()

if(FENC_BUILD_FUZZ)
    include(fuzz)
endif()

include(install)
include(packaging)
