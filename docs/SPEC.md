# fenc v1 — Normative Specification

> **Status:** Active v1 spec (C++23 rewrite).
> **Companion:** [../REVIEW.md](../REVIEW.md) (security rationale), [DEFERRED.md](DEFERRED.md) (deferred items).

## 1. Locked Decisions
- **L1 — Language:** Strict C++23 subset (`-fno-exceptions -fno-rtti`, MSVC `/EHs-c- /GR-`), `std::expected`, `std::span`, concepts, RAII, no raw `new`/`delete`, no C-style casts.
- **L2 — API Priority:** C++23 headers (`include/fenc.hpp` + `include/fenc/*.hpp`) are the first-class installed API. A thin `extern "C"` ABI (`include/fenc.h`) is secondary for bindings and distribution.
- **L3 — Layering:** `src/core/` is pure C++23 with zero OS/filesystem/console calls. Compression (`zstd`), directory archiving, filesystem I/O, and CLI live outside the core.
- **L4 — Payload v1:** Raw Blob mode only (`payload_mode = 0x01`). Directory/archive framing (`0x02`) is deferred to a separate upper layer.
- **L5 — Crypto v1:** `libsodium` behind an abstract `CryptoPort` (`XChaCha20-Poly1305` secretstream, `Argon2id`, `BLAKE2b-256`). Symmetric 256-bit primitives provide post-quantum resistance against Grover's algorithm.
- **L6 — Key Modes v1:** Password (`Argon2id`, `key_mode = 0x01`) and Raw 256-bit Key (`key_mode = 0x02`). Header reserves IDs for hybrid PQ public keys (`X-Wing = 0x03`) and signatures (`ML-DSA-65 = 0x01`).
- **L7 — Streaming:** Pure sequential streaming via `Reader`/`Writer` ports, plus thin in-memory buffer helpers and optional caller-provided `AllocatorPort`.
- **L8 — Memory Safety:** RAII `SecretBuffer` wipes secrets on drop (`fenc_memzero` / `sodium_memzero`). Enforced `max_mem_kib` cap before Argon2id allocation; never retry with weaker parameters.
- **L9 — Versioning:** `cmake/version.cmake` configures `version.hpp.in`, preferring Git tag `vX.Y.Z` and falling back to CMake `PROJECT_VERSION`. Keep `PROJECT_VERSION` synchronized with every release tag.
- **L10 — Portability:** Requires `CHAR_BIT == 8`, `sizeof(uint64_t) == 8`, `sizeof(size_t) >= 4` (enforced via `static_assert`). Explicit little-endian codecs only.

## 2. Container Wire Format (v1, Little-Endian)

### 2.1 Fixed 64-Byte Metadata Header (Authenticated as AAD)
| Offset | Size | Field | v1 Value / Notes |
|---:|---:|---|---|
| 0 | 4 | `magic` | `"FENC"` (`0x46 0x45 0x4E 0x43`) |
| 4 | 1 | `version` | `0x01` (unknown -> `Error::Unsupported`) |
| 5 | 1 | `payload_mode` | `0x01` = Raw Blob (`0x02` reserved) |
| 6 | 1 | `key_mode` | `0x01` = Password/Argon2id, `0x02` = Raw 256-bit Key, `0x03` = Hybrid PQ `X-Wing` (`X25519 + ML-KEM-768`) |
| 7 | 1 | `aead_id` | `0x01` = `XChaCha20-Poly1305` secretstream, `0x02` = `AES-256-GCM` streaming AEAD (trailing `stream_header[12..23]` MUST be zero) |
| 8 | 1 | `compression_id` | `0x00` = None, `0x01` = `zstd` (external streaming layer) |
| 9 | 1 | `sig_id` | `0x00` = None, `0x01` = `ML-DSA-65`, `0x02` = `SLH-DSA-SHA2-128f`, `0x03` = `ML-DSA-44`, `0x04` = `ML-DSA-87`, `0x05` = `SLH-DSA-SHA2-128s` |
| 10 | 2 | `flags` | `0x0000` (must be zero in v1) |
| 12 | 4 | `chunk_size` | `u32` LE plaintext record size (`65536` .. `8388608`, default `1048576`) |
| 16 | 4 | `kdf_m_kib` | `u32` LE Argon2id memory in KiB (`8192` .. `67108864` [64 GiB] in Password mode; `0` otherwise) |
| 20 | 4 | `kdf_t` | `u32` LE Argon2id iterations (`1` .. `64` in Password mode; `0` otherwise) |
| 24 | 4 | `kdf_p` | `u32` LE Argon2id parallelism (`1` .. `16` in Password mode; `0` otherwise) |
| 28 | 16 | `salt` | Random 128-bit salt (all zeros in Raw Key mode) |
| 44 | 20 | `reserved` | Must be zero in v1 |

Immediately followed by the **24-byte `secretstream` header**. Both headers together (88 bytes) are authenticated as AAD.

### 2.2 Record Stream & Tail Commitment
- Repeated frames: `[u32 LE ct_len][ciphertext]`, with `ct_len <= chunk_size + 17`.
- Final record carries `TAG_FINAL`; any trailing bytes after `TAG_FINAL` fail with `Error::Format`.
- Stream integrity ends with a 32-byte `BLAKE2b-256` digest + 8-byte `u64` LE total plaintext length trailer.

### 2.3 Unified Signature Format (`"FSIG"` v1)
All post-quantum signature algorithms (`ML-DSA-{44,65,87}`, `SLH-DSA-SHA2-{128f,128s}`) and both detached/embedded modes share a single `"FSIG"` (`0x46 0x53 0x49 0x47`) magic:
- **Detached (`mode = 0x00`, 7-byte header):** `magic(4) | version(1) | sig_id(1) | mode(1) | raw_sig`
- **Embedded (`mode = 0x01`, 15-byte header):** `magic(4) | version(1) | sig_id(1) | mode(1) | payload_len(u64 LE) | payload | raw_sig`
- Detached and embedded modes use distinct pre-hash domain strings to prevent cross-mode replay.

Total wire-format magics across `fenc`: **`"FENC"`** (streaming AEAD), **`"FSK2"`** (seekable/parallel AEAD), **`"FENV"`** (multi-recipient `X-Wing` envelope), **`"FARC"`** (Entry-Stream archive), and **`"FSIG"`** (unified PQ signatures).

### 2.4 Indexed Encrypted Archive Format (`"FARC"` v2)
- Header (6 bytes): `"FARC"` | `0x02` | `aead_id(1)`.
- Entry payloads: independently AEAD-sealed with `subkey = KDF(archive_key, "fenc-farc-entry-v2", entry_id)` and AAD binding header, `entry_id`, `kind`, `mode`, and validated path.
- Encrypted central directory index: sealed with `subkey = KDF(archive_key, "fenc-farc-index-v2", 0)` and AAD binding header + `index_offset`.
- Fixed 20-byte EOF trailer: `index_offset(u64 LE) | index_ct_len(u32 LE) | "FRCI"(4) | reserved(4)`.

## 3. Platform Tiers
- **Tier 1 (first-class):** Linux, macOS 12+, Windows 10+ x64 (MSVC), FreeBSD 15+.
- **Tier 2 (first-class):** Android API 26+, iOS 13+ (library only).
- **Tier 3 (supported):** WebAssembly (WASM) via streaming/buffer core.
- **Tier 4 (nice-to-have):** Embedded 32-bit ARM/RTOS core (`FENC_BUILD_FS=OFF`, `FENC_BUILD_CLI=OFF`).
