---
title: Release Notes
description: Recent fenc releases, improvements, and highlights.
---

# Release Notes

For the complete commit-by-commit history, see [`CHANGELOG.md`](https://github.com/AhmedowM/fenc/blob/main/CHANGELOG.md) on GitHub.

## v0.28.1

- Aggressive OpenSSL 3.5.10 build trim on Windows release archives (`libcrypto-3-x64.dll` reduced from 5.43 MiB to 4.49 MiB, `-17.4%`; `arm64` reduced `-16.7%`).
- All platform packages verified with trimmed dependencies and RPATH handling.

## v0.28.0

- Full C11 ABI and WASM bindings parity including sans-I/O `EncryptSession` and `DecryptSession`.
- Per-entry indexed archive (`FARC` v2) random-access extraction.
- Zero-dependency WebCrypto (`FSK2` `AES-256-GCM`) backend interoperable with C++ `SeekableContainer`.

## v0.27.0

- Consolidated wire formats down to 5 canonical authenticated magics (`FENC`, `FSK2`, `FENV`, `FARC`, `FSIG`).
- Added `--no-fsync` opt-out and pipelined CLI I/O for high-throughput workloads.
