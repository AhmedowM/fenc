---
title: Architecture
description: How fenc separates its portable C++23 core from cryptographic backends, optional formats, and OS adapters.
---

# Architecture

`fenc` is split into distinct layers so the same streaming encryption engine runs on desktop systems, mobile apps, embedded targets, and WebAssembly without pulling in OS dependencies.

## Layers

1. **Core (`fenc::core`):** Pure C++23 compiled without exceptions or RTTI. It handles framing, header serialization, AEAD state machines, and streaming sessions using only standard value types and caller-provided spans. It never touches the filesystem, console, or OS APIs.
2. **Cryptographic backends (`fenc::sodium`, `fenc::openssl`):** Implement internal crypto interfaces using `libsodium` 1.0.23 and OpenSSL 3.5+ without exposing third-party headers in `include/fenc/`.
3. **Optional container and utility layers:** Seekable containers (`FSK2`), multi-recipient `X-Wing` envelopes (`FENV`), encrypted archives (`FARC`), `zstd` streaming compression, SIMD Reed-Solomon erasure coding, and a multi-threaded worker pool.
4. **Outer adapters (`fenc::io`, CLI, C11 ABI):** Atomic filesystem I/O, the `fenc` desktop CLI, and the `extern "C"` wrapper in `include/fenc.h`.

## Sans-I/O sessions

`EncryptSession` and `DecryptSession` process caller-supplied byte spans without performing reads or writes of their own. That makes them straightforward to integrate into async event loops, network protocols, mobile runtimes, and WebAssembly workers.
