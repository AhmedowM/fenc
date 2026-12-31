# fenc Examples

Standalone downstream CMake project consuming an installed `fenc` prefix via
`find_package(fenc CONFIG REQUIRED)`. Examples are built with standard C++23
consumer flags (default exceptions/RTTI) and automatically skipped when their
optional `fenc` target is not installed.

| Example | Required targets | Demonstrates |
| --- | --- | --- |
| `01_core_basics.cpp` | `fenc::core` | Version metadata, `Engine::max_encrypted_size`, `SecretBuffer`, `SpanReader`/`SpanWriter`, malformed-header rejection |
| `02_buffer_encrypt.cpp` | `fenc::crypto_sodium` | `EngineFactory::make_default()`, raw 256-bit key in-memory encrypt/decrypt, header inspection, tamper detection |
| `03_password_mfa_stream.cpp` | `fenc::crypto_sodium` | Streaming `Password` + `keyfile` MFA, `max_mem_kib` enforcement, `verify_stream` |
| `04_xwing_envelope.cpp` | `fenc::envelope`, `fenc::crypto_sodium` | Hybrid PQ `X-Wing` (`X25519 + ML-KEM-768`) single- and multi-recipient envelopes |
| `05_mldsa65_sign.cpp` | `fenc::sign`, `fenc::crypto_sodium` | FIPS 204 `ML-DSA-65` detached `.sig` and embedded `"FSIG"` (mode=1) signed containers |
| `06_archive_compress_encrypt.cpp` | `fenc::archive`, `fenc::compress`, `fenc::crypto_sodium` | Full `archive -> zstd compress -> encrypt -> decrypt -> decompress -> extract` pipeline |
| `07_c_api_consumer.c` | `fenc::c_api` | Secondary C11 ABI (`fenc.h`) buffer, stream verification, and `X-Wing` keygen |
| `08_ecc_erasure.cpp` | `fenc::ecc` | Pure C++23 `GF(2^8)` Cauchy Reed-Solomon `(4+2)` erasure encoding and recovery |

## Build & Run

```sh
# 1. Install fenc to a prefix (e.g. build/install)
cmake --install build/dev --prefix build/install

# 2. Configure, build, and run examples against that prefix
cmake -S examples -B build/examples -G Ninja -DCMAKE_PREFIX_PATH="$PWD/build/install"
cmake --build build/examples
ctest --test-dir build/examples --output-on-failure
```

On Windows, make sure any runtime DLLs (`fenc.dll`, `libsodium.dll`, etc.) are
on `PATH` or beside the executables when running tests.
