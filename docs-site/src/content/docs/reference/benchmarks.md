---
title: Benchmarks
description: Real Release throughput measurements for fenc in-memory SIMD/multi-core and 256 MiB CLI workloads.
---

# Benchmarks

> Measured on Windows 11 (`MSVC 19.51`, `/O2`, `x64-windows`, `libsodium 1.0.23`, `OpenSSL 3.5.10`, 8 logical cores). See [`docs/BENCHMARKS.md`](https://github.com/AhmedowM/fenc/blob/main/docs/BENCHMARKS.md) for full logs.

## In-Memory CPU / SIMD / Multi-Core (64 MiB, Zero Disk I/O)

| Workload | Time (ms) | Throughput (MiB/s) | Notes |
| --- | ---: | ---: | --- |
| `Engine` stream ENC (`xchacha20`) | 246.4 | **259.8** | Includes sequential `BLAKE2b-256` trailer digest |
| `Engine` stream DEC (`xchacha20`) | 242.8 | **263.5** | Includes sequential `BLAKE2b-256` trailer digest |
| `Engine` stream ENC (`aes256gcm`) | 161.0 | **397.6** | Capped by sequential `BLAKE2b-256` trailer digest |
| `Engine` stream DEC (`aes256gcm`) | 130.0 | **492.4** | Capped by sequential `BLAKE2b-256` trailer digest |
| `FSK2` ENC (`xchacha20`, 8T) | 27.1 | **2,365.1** | `ThreadPoolExecutor` (`4.8×` vs 1T) |
| `FSK2` DEC (`aes256gcm`, 8T) | 10.8 | **5,946.9** | **~5.81 GiB/s** (AES-NI + GHASH) |
| `Base64` SIMD ENC (constant-time) | 25.1 | **2,552.6** | Canonical RFC 4648 |
| `Reed-Solomon` GF(2^8) SIMD (`16+4`, 4T) | 7.7 | **8,320.5** | **~8.13 GiB/s** |

## 256 MiB End-to-End CLI Comparison

Non-repeating incompressible 256 MiB payload, median of 3 timed runs after 1 warmup:

| Tool / Mode | Median (ms) | Median (MiB/s) |
| --- | ---: | ---: |
| `fenc` stream `aes256gcm` ENC (`--pipelined --no-fsync`) | 770.5 | **332.2** |
| `fenc` stream `aes256gcm` DEC (`--no-fsync`) | 957.4 | **267.4** |
| `fenc` stream `xchacha20` ENC (`--pipelined --no-fsync`) | 1,178.0 | **217.3** |
| `age 1.4.0` (`MLKEM768+X25519` PQ) ENC *(no fsync)* | 1,022.5 | **250.4** |
| `age 1.4.0` (`MLKEM768+X25519` PQ) DEC *(no fsync)* | 1,323.2 | **193.5** |
| `rage 0.13.0` (`X25519`) ENC *(no fsync)* | 1,733.6 | **147.7** |
| `rage 0.13.0` (`X25519`) DEC *(no fsync)* | 1,546.3 | **165.6** |

## Wire Overhead

At 64 MiB, `fenc` adds **+1,493 B** (`FENC` stream) or **+2,693 B** (`X-Wing` hybrid PQ) compared to `age`/`rage`'s **+18,027 B** (~6.7×–12× smaller).
