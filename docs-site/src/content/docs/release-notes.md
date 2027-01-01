---
title: Release Notes
description: Recent fenc releases and notable changes.
---

# Release Notes

The full commit history is in [`CHANGELOG.md`](https://github.com/AhmedowM/fenc/blob/main/CHANGELOG.md) on GitHub.

## v1.0.0

- First stable release locking the five canonical wire formats (`FENC`, `FSK2`, `FENV`, `FARC` v1/v2, `FSIG`) and C11 ABI with committed golden test vectors verified in C++ and WebCrypto.
- Launched the documentation site, Doxygen XML API reference (182 public symbols, zero Doxygen warnings), and client-side WebAssembly + WebCrypto encryption tool at `/tool/`.
- Added full-version amalgamation downstream tests in CI and automatic GitHub Pages rebuilds on every release.

## v0.28.1

- Trimmed OpenSSL 3.5.10 Windows builds (`libcrypto-3-x64.dll` reduced from 5.43 MiB to 4.49 MiB, and `arm64` from 5.09 MiB to 4.25 MiB).
- Verified trimmed dependency bundling and RPATH configuration across all desktop release archives.

## v0.28.0

- Brought the C11 ABI and WebAssembly bindings to parity, including sans-I/O `EncryptSession` and `DecryptSession`.
- Added `FARC` v2 indexed archives with single-entry random-access extraction.
- Added the zero-dependency WebCrypto backend for `FSK2` (`AES-256-GCM`) containers.

## v0.27.0

- Consolidated wire formats down to five authenticated magics (`FENC`, `FSK2`, `FENV`, `FARC`, `FSIG`).
- Added `--no-fsync` and pipelined CLI I/O for higher throughput on large files.
