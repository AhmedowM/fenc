---
title: Introduction
description: What fenc is, how its C++23 architecture works, and where to begin.
---

# Introduction to fenc

`fenc` is a misuse-resistant, post-quantum-ready C++23 streaming encryption library with a stable C11 ABI, a desktop CLI, and browser-native WebAssembly + WebCrypto bindings.

## What makes fenc different

- **Authenticated streaming AEAD (`FENC`):** Every chunk authenticates the full 88-byte metadata header as AAD, and `TAG_FINAL` carries a 40-byte integrity trailer (`BLAKE2b-256 || u64 length`).
- **Post-quantum-only public-key cryptography:** No standalone `Ed25519`, `X25519`, RSA, or ECDSA. Public-key encryption uses hybrid **X-Wing** (`ML-KEM-768 + X25519`), and signatures use **ML-DSA-65** (FIPS 204) and **SLH-DSA** (FIPS 205) via OpenSSL 3.5+.
- **Zero-OS-dependency core:** `src/core/` compiles with `-fno-exceptions -fno-rtti`, `std::expected`, `std::span`, and RAII `SecretBuffer` wiping—enforced in CI by `check_core_boundary` and `core_no_io`.
- **Runs everywhere:** Linux, Windows, macOS, Android NDK, Emscripten WebAssembly, and pure browser WebCrypto (`FSK2` AES-256-GCM).

## Where to go next

- Try encryption right now with zero installation in the [Web Encrypt / Decrypt Tool](/tool/).
- Follow [Installation](/getting-started/installation) or [Quick Start](/getting-started/quickstart) to build and run locally.
- Browse the generated [API Reference](/reference/api/) or inspect the [Wire Formats](/reference/wire-formats).
