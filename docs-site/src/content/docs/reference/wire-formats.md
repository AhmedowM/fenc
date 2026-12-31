---
title: Wire Formats (SPEC)
description: The 5 versioned authenticated binary wire formats in fenc.
---

# Wire Formats

`fenc` defines **5 canonical binary formats**, each beginning with a 4-byte ASCII magic and version byte. Every format binds its header as authenticated associated data (AAD) and rejects unauthenticated or truncated streams.

| Magic | Purpose | Cipher / Primitives | Overhead / Property |
| --- | --- | --- | --- |
| `FENC` | Authenticated streaming encryption | `XChaCha20-Poly1305` / `AES-256-GCM`, `Argon2id`, `Raw-256`, `X-Wing` | 88 B header + 24 B stream header + 40 B `TAG_FINAL` (`BLAKE2b-256 \|\| u64 len`) |
| `FSK2` | Seekable / parallel chunked container | `XChaCha20-Poly1305` / `AES-256-GCM` | 64 B header + 41 B/chunk; `O(1)` random chunk decrypt; WebCrypto compatible |
| `FENV` | Multi-recipient PQ envelope | Hybrid `X-Wing` (`ML-KEM-768 + X25519`) + `FENC` payload | 1,168 B per recipient slot wrapping a 32-byte DEK |
| `FARC` | Authenticated archive (v1 stream / v2 indexed) | Encrypted entry stream + encrypted footer TOC (v2) | `O(1)` single-entry extraction without decrypting whole archive |
| `FSIG` | Detached / streaming PQ signatures | `ML-DSA-65` (FIPS 204), `SLH-DSA` (FIPS 205) | OpenSSL 3.5+ native PQ signature verification |

## Security Invariants

1. **Full header AAD:** Every encrypted record authenticates the complete metadata header and stream header as AAD. Mutating any header byte (AEAD ID, KDF parameters, chunk size, flags) causes immediate authentication failure.
2. **Bounded parsing:** Every length field read from untrusted input is checked against hard protocol ceilings before any allocation or read.
3. **No silent KDF downgrades:** Password decryption validates `max_mem_kib` before allocating Argon2id memory and never retries weaker parameters.
4. **Normative source:** See [`docs/SPEC.md`](https://github.com/AhmedowM/fenc/blob/main/docs/SPEC.md) in the repository for exact byte offsets and state machines.
