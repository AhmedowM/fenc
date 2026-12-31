# fenc Benchmarks

> Real Release measurements (`MSVC 19.51`, `/O2`, `x64-windows`, `libsodium 1.0.23`, `OpenSSL 3.5.10`) on Windows 11 (`10.0.26200`, Intel64 Family 6 Model 140 Stepping 1, `8` logical cores).

## 1. In-Memory CPU / SIMD / Multi-Core (64 MiB, Zero Disk I/O)

Pure compute throughput with zero NTFS, Defender, or `fsync` noise:

| Workload | Time (ms) | Throughput (MiB/s) | Notes |
|---|---:|---:|---|
| **`Engine` stream ENC (`xchacha20`)** | 246.4 | **259.8** | Includes sequential `BLAKE2b-256` trailer digest |
| **`Engine` stream DEC (`xchacha20`)** | 242.8 | **263.5** | Includes sequential `BLAKE2b-256` trailer digest |
| **`Engine` stream ENC (`aes256gcm`)** | 161.0 | **397.6** | Capped by sequential `BLAKE2b-256` trailer digest |
| **`Engine` stream DEC (`aes256gcm`)** | 130.0 | **492.4** | Capped by sequential `BLAKE2b-256` trailer digest |
| **`FSK2` ENC (`xchacha20`, 1T)** | 130.2 | **491.6** | No global serial hash |
| **`FSK2` DEC (`xchacha20`, 1T)** | 127.2 | **503.3** | No global serial hash |
| **`FSK2` ENC (`xchacha20`, 2T)** | 44.4 | **1,442.3** | `ThreadPoolExecutor` (`2.9×` vs 1T) |
| **`FSK2` DEC (`xchacha20`, 2T)** | 44.2 | **1,448.6** | `ThreadPoolExecutor` (`2.9×` vs 1T) |
| **`FSK2` ENC (`xchacha20`, 4T)** | 32.4 | **1,973.9** | `ThreadPoolExecutor` (`4.0×` vs 1T) |
| **`FSK2` DEC (`xchacha20`, 4T)** | 34.8 | **1,836.7** | `ThreadPoolExecutor` (`3.6×` vs 1T) |
| **`FSK2` ENC (`xchacha20`, 8T)** | 27.1 | **2,365.1** | `ThreadPoolExecutor` (`4.8×` vs 1T) |
| **`FSK2` DEC (`xchacha20`, 8T)** | 33.0 | **1,938.5** | `ThreadPoolExecutor` (`3.9×` vs 1T) |
| **`FSK2` ENC (`aes256gcm`, 1T)** | 19.4 | **3,302.5** | AES-NI + GHASH |
| **`FSK2` DEC (`aes256gcm`, 1T)** | 20.1 | **3,187.5** | AES-NI + GHASH |
| **`FSK2` ENC (`aes256gcm`, 4T)** | 13.7 | **4,662.3** | `ThreadPoolExecutor` |
| **`FSK2` DEC (`aes256gcm`, 4T)** | 11.1 | **5,790.8** | `ThreadPoolExecutor` |
| **`FSK2` DEC (`aes256gcm`, 8T)** | 10.8 | **5,946.9** | **~5.8 GiB/s** |
| **`Base64` SIMD ENC (constant-time)** | 25.1 | **2,552.6** | Canonical RFC 4648 |
| **`Base64` SIMD DEC (constant-time)** | 35.5 | **1,804.6** | Canonical RFC 4648 |
| **`Reed-Solomon` GF(2^8) SIMD (`16+4`, 1T)** | 19.3 | **3,317.0** | Erasure coding |
| **`Reed-Solomon` GF(2^8) SIMD (`16+4`, 4T)** | 7.7 | **8,320.5** | **~8.1 GiB/s** |

## 2. 256 MiB End-to-End CLI (`fsync` vs `--no-fsync` vs `--pipelined` vs `age 1.4.0`)

Non-repeating incompressible `256 MiB` payload, `1` warmup + `3` timed runs (`min / median / max`):

| Tool / Mode | Min (ms) | Med (ms) | Max (ms) | Med (MiB/s) |
|---|---:|---:|---:|---:|
| **`fenc` stream `xchacha20` ENC (`fsync`)** | 2,831.6 | 3,085.3 | 3,609.3 | 83.0 |
| **`fenc` stream `xchacha20` ENC (`--no-fsync`)** | 1,404.6 | 1,407.4 | 1,539.3 | **181.9** |
| **`fenc` stream `xchacha20` ENC (`--pipelined --no-fsync`)** | 1,129.1 | 1,241.8 | 1,383.5 | **206.1** |
| **`fenc` stream `aes256gcm` ENC (`--no-fsync`)** | 859.0 | 2,211.7 | 2,388.8 | 115.7 |
| **`fenc` stream `aes256gcm` ENC (`--pipelined --no-fsync`)** | 562.2 | 754.1 | 2,539.8 | **339.5** |
| **`fenc` stream `aes256gcm` DEC (`--no-fsync`)** | 1,041.8 | 1,132.9 | 1,363.7 | **226.0** |
| **`fenc` stream `aes256gcm` DEC (`--pipelined --no-fsync`)** | 911.5 | 953.6 | 2,285.5 | **268.4** |
| `fenc` FSK2 `aes256gcm` 1T ENC *(always `fsync`)* | 3,919.7 | 4,156.7 | 5,593.4 | 61.6 |
| `fenc` FSK2 `aes256gcm` 4T ENC *(always `fsync`)* | 3,942.4 | 4,806.4 | 5,388.2 | 53.3 |
| `fenc` FSK2 `aes256gcm` 8T ENC *(always `fsync`)* | 3,909.9 | 4,261.1 | 5,054.1 | 60.1 |
| `fenc` FSK2 `aes256gcm` 4T DEC *(always `fsync`)* | 3,961.9 | 4,345.3 | 4,502.8 | 58.9 |
| `age 1.4.0` (`X25519`) ENC *(no `fsync`)* | 1,302.3 | 2,728.3 | 3,745.9 | 93.8 |
| `age 1.4.0` (`X25519`) DEC *(no `fsync`)* | 760.4 | 833.2 | 1,038.2 | **307.3** |

*(Note: `age 1.4.0` PQ and `rage 0.13.0` did not complete at 256 MiB due to temporary disk space exhaustion on `C:` during that run.)*

## 3. 64 MiB CLI Variance Diagnostic (`5` timed runs + `1` warmup)

| Tool / Mode | Min (ms) | Med (ms) | Max (ms) | Med (MiB/s) | Overhead |
|---|---:|---:|---:|---:|---:|
| **`fenc` stream `xchacha20` ENC (`fsync`)** | 775.4 | 871.3 | 887.9 | 73.5 | **+1,493 B** |
| **`fenc` stream `xchacha20` DEC (`fsync`)** | 775.1 | 842.4 | 944.6 | 76.0 | — |
| **`fenc` FSK2 `xchacha20` 1T ENC (`fsync`)** | 579.8 | 637.0 | 694.9 | 100.5 | +2,688 B |
| **`fenc` FSK2 `xchacha20` 4T ENC (`fsync`)** | 513.9 | 527.1 | 834.0 | 121.4 | +2,688 B |
| **`fenc` FSK2 `xchacha20` 4T DEC (`fsync`)** | 493.3 | 510.9 | 600.1 | 125.3 | — |
| `age 1.4.0` (`X25519`) ENC *(no `fsync`)* | 163.0 | 173.8 | 715.6 | **368.1** | +18,027 B |
| `age 1.4.0` (`X25519`) DEC *(no `fsync`)* | 204.9 | 238.2 | 465.7 | **268.6** | — |
| `rage 0.13.0` (`X25519`) ENC *(no `fsync`)* | 231.2 | 242.4 | 663.5 | **264.0** | +18,027 B |
| `rage 0.13.0` (`X25519`) DEC *(no `fsync`)* | 418.3 | 544.1 | 871.2 | 117.6 | — |

## Key Findings

1. **`FlushFileBuffers` (`fsync`) dominates CLI disk time on Windows NTFS:** Skipping `fsync` alone (`--no-fsync`, preserving full crypto + atomic no-replace rename) jumped `256 MiB` `fenc stream xchacha20` from **`83.0 → 181.9 MiB/s` (`2.2×`)**. A raw `64 MiB` Python write measured `476.4 ms` without `fsync` vs `667.5 ms` with `fsync` (`+191 ms` pure flush tax).
2. **`--pipelined` async I/O shines at 256 MiB:** Double-buffered async I/O + `--no-fsync` lifted `fenc` `aes256gcm` encrypt to **`339.5 MiB/s` median (`455.4 MiB/s` best)** — faster than `age 1.4.0` (`93.8 MiB/s` median / `196.6 MiB/s` best) on the exact same 256 MiB encrypt workload.
3. **Wire overhead:** `fenc` adds **`+1,493 B`** (`stream`) or **`+2,693 B`** (`X-Wing` hybrid PQ) vs `age`/`rage`'s **`+18,027 B`** (~6.7×–12× smaller).
4. **CPU/SIMD headroom is huge:** In memory, `fenc` delivers **`2.37 GiB/s`** (`XChaCha20-Poly1305`, 8T), **`5.81 GiB/s`** (`AES-256-GCM`, 8T), **`2.55 GiB/s`** constant-time SIMD `Base64`, and **`8.13 GiB/s`** SIMD `GF(2^8)` Reed-Solomon (`16+4`, 4T).
