---
title: Introduction
description: What fenc does, which platforms it runs on, and where to start.
---

# Introduction

`fenc` is an encryption library written in C++23, paired with a C11 ABI, a desktop CLI, and browser bindings for WebAssembly and WebCrypto.

You can use it in three ways:

- Encrypt and decrypt files from the terminal with the `fenc` CLI.
- Embed the C++23 library (`include/fenc.hpp`) or the C11 shared/static library (`include/fenc.h`) inside desktop, server, mobile, or embedded applications.
- Run encryption directly in the browser or JavaScript runtimes using the WebAssembly or WebCrypto packages.

## Cryptography and tech stack

`fenc` uses `libsodium` (1.0.23) for `XChaCha20-Poly1305` authenticated encryption, `Argon2id` password key derivation, and `X-Wing` hybrid post-quantum key encapsulation (`ML-KEM-768` combined with `X25519`). When you enable the optional OpenSSL 3.5+ backend, it adds hardware-accelerated `AES-256-GCM`, `ML-KEM`, and post-quantum signatures (`ML-DSA-65` and `SLH-DSA`). Optional `zstd` support provides single-pass streaming compression before encryption.

Public-key operations are restricted to post-quantum and hybrid post-quantum algorithms. Standalone `RSA`, `ECDSA`, `Ed25519`, and `X25519` are intentionally omitted.

## Where to go next

- Try client-side encryption right now in the [Web Encrypt / Decrypt Tool](/tool/).
- Download prebuilt binaries or configure CMake in [Installation](/getting-started/installation).
- Run your first encrypt, inspect, and decrypt commands in [Quick Start](/getting-started/quickstart).
- Look up C++23 and C11 symbols in the [API Reference](/reference/api/).
