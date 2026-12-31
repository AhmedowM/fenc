---
title: Wire Formats (SPEC)
description: The five versioned authenticated binary formats in fenc.
---

# Wire Formats

`fenc` defines five binary formats, each starting with a 4-byte ASCII magic and a version byte. Every format authenticates its header as associated data (AAD) and rejects truncated or modified streams.

| Magic | Purpose | Primitives | Key properties |
| --- | --- | --- | --- |
| `FENC` | Authenticated streaming encryption | `XChaCha20-Poly1305` or `AES-256-GCM`, `Argon2id`, `Raw-256`, `X-Wing` | 88 B header, 24 B stream header, 40 B `TAG_FINAL` (`BLAKE2b-256 \|\| u64 len`) |
| `FSK2` | Seekable chunked container | `XChaCha20-Poly1305` or `AES-256-GCM` | 64 B header, 41 B per chunk, `O(1)` random chunk decryption, WebCrypto compatible |
| `FENV` | Multi-recipient PQ envelope | Hybrid `X-Wing` (`ML-KEM-768 + X25519`) wrapping a `FENC` stream | 1,168 B per recipient slot wrapping a 32-byte data encryption key |
| `FARC` | Authenticated archive (v1 stream / v2 indexed) | Encrypted entry stream with encrypted footer TOC (v2) | `O(1)` single-entry extraction without decrypting the full archive |
| `FSIG` | Detached and streaming PQ signatures | `ML-DSA-65` (FIPS 204), `SLH-DSA` (FIPS 205) | Backed by OpenSSL 3.5+ native post-quantum providers |

## Protocol guarantees

- Every encrypted record binds the complete metadata header and stream header as AAD. Changing any header field (AEAD ID, KDF parameters, chunk size, or flags) causes authentication to fail.
- Length fields read from untrusted input are checked against hard limits before allocation.
- Password decryption checks `max_mem_kib` before allocating `Argon2id` memory and never retries weaker parameters.
- For exact byte offsets and state machines, read [`docs/SPEC.md`](https://github.com/AhmedowM/fenc/blob/main/docs/SPEC.md) in the repository.
