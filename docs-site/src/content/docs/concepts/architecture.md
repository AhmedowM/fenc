---
title: Architecture
description: Clean Architecture dependency boundaries and zero-OS-dependency C++23 core.
---

# Architecture

`fenc` follows strict Clean Architecture layering so the cryptographic core stays portable across desktop, mobile, embedded, and WebAssembly targets.

## Dependency Rule

1. **Core (`src/core/`):** Pure C++23 (`-fno-exceptions -fno-rtti`) with **zero OS, filesystem, console, or `<cstdio>` dependencies**. Enforced automatically by `tools/check_core.cmake` and the `core_no_io` test.
2. **Crypto Ports (`src/crypto_sodium/`, `src/sign_openssl/`):** Implement internal `CryptoPort` / `SignPort` interfaces without ever leaking third-party headers into `include/fenc/*.hpp` or `src/core/`.
3. **Optional Extensions (`src/ext/`):** Seekable containers (`FSK2`), multi-recipient envelopes (`FENV`), archives (`FARC`), Reed-Solomon ECC, `zstd` compression, and `ThreadPoolExecutor` async offload.
4. **Outer Adapters (`src/io/`, `src/cli/`, `src/c_api/`):** Atomic filesystem I/O, interactive desktop CLI, and the secondary `extern "C"` C11 ABI.

## Sans-I/O Streaming Sessions

`EncryptSession` and `DecryptSession` operate on caller-supplied input/output byte spans with zero blocking I/O, making them directly usable in event loops, WebAssembly workers, and mobile runtimes.
