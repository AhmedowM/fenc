---
title: C++23 & C11 Integration
description: Embedding fenc in C++23 applications or linking the stable C11 ABI.
---

# C++23 & C11 Integration

## C++23 First-Class API (`include/fenc.hpp`)

Library code is compiled with `-fno-exceptions -fno-rtti` (`/EHs-c- /GR-`) and uses `std::expected` for error propagation and RAII `SecretBuffer` / `SecretArray` for automatic zeroization.

```cpp
#include <fenc.hpp>

fenc::SodiumCrypto crypto;
fenc::Engine engine(crypto);

fenc::EncryptOptions opts;
opts.key_mode = fenc::KeyMode::Raw256;
opts.aead = fenc::AeadId::XChaCha20Poly1305;
opts.secret = key_span; // 32 bytes

auto ct = engine.encrypt_buffer(plaintext_span, opts);
if (!ct) {
    // Handle fenc::Error without exceptions
}
```

## Secondary C11 ABI (`include/fenc.h`)

`include/fenc.h` provides a thin `extern "C"` wrapper for FFI, shared libraries (`fenc.dll` / `libfenc.so` / `libfenc.dylib`), and WebAssembly:

```c
#include <fenc.h>

fenc_ctx* ctx = NULL;
if (fenc_ctx_create(NULL, &ctx) == FENC_OK) {
    /* Use fenc_encrypt_buffer, fenc_decrypt_buffer, fenc_xwing_keypair, etc. */
    fenc_ctx_destroy(ctx);
}
```

See the full generated [API Reference](/reference/api/) for every C++23 class and C11 function.
