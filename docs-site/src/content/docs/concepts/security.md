---
title: Post-Quantum Security
description: Post-quantum public-key rules, secret memory wiping, and atomic file handling in fenc.
---

# Post-Quantum Security

## Post-quantum public-key policy

`fenc` omits standalone classical public-key algorithms (no standalone `Ed25519`, `X25519`, `RSA`, `ECDSA`, or `ECDH`). Classical curves only appear inside standardized hybrid constructions:

- Key encapsulation and multi-recipient envelopes use **X-Wing** (`X25519 + ML-KEM-768`) and **ML-KEM-768 / ML-KEM-1024** (FIPS 203).
- Digital signatures use **ML-DSA-65** (FIPS 204) and **SLH-DSA** (FIPS 205), backed by OpenSSL 3.5+ rather than experimental wrappers.

## Secret memory handling

- Passwords and keys are kept in dedicated zeroizing buffers instead of `std::string`, and wiped automatically when dropped.
- In the browser [Web Tool](/tool/), temporary WebAssembly heap allocations are wiped in `finally` blocks and typed-array keys are zeroed after each run.

## Fail-closed file I/O

- File writes go to a sibling temporary file, flush to disk (unless `--no-fsync` is requested), and rename into place without overwriting existing files.
- Symlinks are rejected, and failed decryptions delete the temporary file so unauthenticated plaintext is never left behind.
