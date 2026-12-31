---
title: C++23 & C11 Integration
description: How to embed the fenc C++23 library or link the C11 ABI in your application.
---

# C++23 & C11 Integration

`fenc` ships two public interfaces: a native C++23 API (`include/fenc.hpp`) and a thin C11 wrapper (`include/fenc.h`) for C codebases, shared libraries, and language bindings.

## C++23 API

The C++23 library compiles without exceptions or RTTI (`-fno-exceptions -fno-rtti` on GCC/Clang, `/EHs-c- /GR-` on MSVC). Operations return `std::expected` instead of throwing, inputs and outputs use `std::span`, and secret buffers wipe their memory automatically when they go out of scope.

```cpp
#include <fenc.hpp>

fenc::SodiumCrypto crypto;
fenc::Engine engine(crypto);

fenc::EncryptOptions opts;
opts.key_mode = fenc::KeyMode::RawKey256;
opts.aead_id = fenc::AeadId::XChaCha20Poly1305;
opts.secret = key_span; // 32 bytes

auto ct = engine.encrypt_buffer(plaintext_span, opts);
if (!ct) {
    // Inspect ct.error()
}
```

For large files or network streams where you cannot hold the entire payload in memory, use `EncryptSession` and `DecryptSession`. They consume and produce caller-supplied buffers incrementally without doing any file or socket I/O themselves.

## C11 ABI

If you distribute a shared library (`fenc.dll`, `libfenc.so`, `libfenc.dylib`) or call `fenc` from another language (Swift, Kotlin/JNI, JavaScript/WASM, Python, Go), include `fenc.h` and link `fenc::fenc`:

```c
#include <fenc.h>

fenc_ctx* ctx = NULL;
if (fenc_ctx_create(NULL, &ctx) == FENC_OK) {
    /* Encrypt, decrypt, generate X-Wing keys, or drive streaming sessions. */
    fenc_ctx_destroy(ctx);
}
```

Every C++23 class and C11 function is documented in the [API Reference](/reference/api/).
