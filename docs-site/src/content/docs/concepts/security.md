---
title: Post-Quantum Security
description: Non-negotiable cryptographic rules and threat model in fenc.
---

# Post-Quantum Security

## Post-Quantum-Only Public-Key Policy

`fenc` refuses to ship standalone non-PQ-resistant public-key algorithms (no standalone `Ed25519`, `X25519`, RSA, ECDSA, or ECDH). Classical curves only appear inside standardized hybrid PQ constructions:

- **Key Encapsulation & Envelopes:** **X-Wing** (`X25519 + ML-KEM-768`) and **ML-KEM-768 / ML-KEM-1024** (FIPS 203).
- **Digital Signatures:** **ML-DSA-65** (FIPS 204) and **SLH-DSA** (FIPS 205), backed by production **OpenSSL 3.5+** (never `liboqs`).

## Secret Memory Hygiene

- Passwords and keys are never stored in `std::string`.
- Every secret buffer (`SecretBuffer`, `SecretArray`) is wiped on drop via `fenc_memzero` / `sodium_memzero`.
- In the browser Web Tool, temporary WASM heap buffers are wiped with `_fenc_memzero` in `finally` blocks, and typed array keys are zeroed after operations.

## Atomic, Fail-Closed File I/O

- Writes target a sibling temporary file, flush durably (`fsync` / `F_FULLFSYNC` / `FlushFileBuffers`), and atomically link/rename without overwriting existing files (`Error::Exists`).
- Symlinks are refused (`O_NOFOLLOW`), and any authentication failure deletes the temporary file so unauthenticated plaintext is never left on disk.
