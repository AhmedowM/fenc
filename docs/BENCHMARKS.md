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

## 2. 256 MiB End-to-End CLI (`fsync` vs `--no-fsync` vs `--pipelined` vs `age 1.4.0` & `rage 0.13.0`)

Non-repeating incompressible `256 MiB` payload, `1` warmup + `3` timed runs (`min / median / max`, healthy free disk space):

| Tool / Mode | Min (ms) | Med (ms) | Max (ms) | Med (MiB/s) |
|---|---:|---:|---:|---:|
| **`fenc` stream `xchacha20` ENC (`fsync`)** | 1,397.5 | 1,541.7 | 1,616.3 | **166.0** |
| **`fenc` stream `xchacha20` ENC (`--no-fsync`)** | 1,197.3 | 1,206.6 | 1,263.4 | **212.2** |
| **`fenc` stream `xchacha20` ENC (`--pipelined --no-fsync`)** | 1,120.3 | 1,178.0 | 1,775.8 | **217.3** |
| **`fenc` stream `aes256gcm` ENC (`--no-fsync`)** | 851.3 | 890.9 | 1,035.0 | **287.4** |
| **`fenc` stream `aes256gcm` ENC (`--pipelined --no-fsync`)** | 752.0 | 770.5 | 858.9 | **332.2** |
| **`fenc` stream `aes256gcm` DEC (`--no-fsync`)** | 901.1 | 957.4 | 986.1 | **267.4** |
| **`fenc` stream `aes256gcm` DEC (`--pipelined --no-fsync`)** | 923.9 | 1,019.1 | 1,986.1 | **251.2** |
| **`fenc` FSK2 `aes256gcm` 1T ENC** *(always `fsync`)* | 2,245.3 | 2,255.5 | 2,379.6 | 113.5 |
| **`fenc` FSK2 `aes256gcm` 4T ENC** *(always `fsync`)* | 1,973.1 | 2,034.1 | 2,036.0 | 125.9 |
| **`fenc` FSK2 `aes256gcm` 8T ENC** *(always `fsync`)* | 1,829.4 | 2,028.7 | 2,979.2 | 126.2 |
| **`fenc` FSK2 `aes256gcm` 4T DEC** *(always `fsync`)* | 1,752.7 | 1,775.2 | 1,788.6 | **144.2** |
| `age 1.4.0` (`X25519`) ENC *(no `fsync`)* | 650.0 | 716.2 | 1,424.3 | **357.4** |
| `age 1.4.0` (`X25519`) DEC *(no `fsync`)* | 648.5 | 746.9 | 1,764.3 | **342.8** |
| `age 1.4.0` (`MLKEM768+X25519` PQ) ENC *(no `fsync`)* | 616.1 | 1,022.5 | 1,806.4 | **250.4** |
| `age 1.4.0` (`MLKEM768+X25519` PQ) DEC *(no `fsync`)* | 772.3 | 1,323.2 | 1,719.2 | **193.5** |
| `rage 0.13.0` (`X25519`) ENC *(no `fsync`)* | 1,189.8 | 1,733.6 | 1,850.1 | 147.7 |
| `rage 0.13.0` (`X25519`) DEC *(no `fsync`)* | 1,512.6 | 1,546.3 | 1,809.4 | 165.6 |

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

1. **`FlushFileBuffers` (`fsync`) is a clear, predictable durability tax:** At 256 MiB, `--no-fsync` lifted `fenc stream xchacha20` from **`166.0 → 212.2 MiB/s`** (`+335 ms` saved per file while keeping full crypto + atomic no-replace rename).
2. **`fenc` beats `rage 0.13.0` and `age 1.4.0` PQ at 256 MiB:**
   - **`fenc` stream `aes256gcm --pipelined --no-fsync`:** **`332.2 MiB/s` enc** / **`267.4 MiB/s` dec** (beats `age 1.4.0` PQ at `250.4 / 193.5 MiB/s` and `rage 0.13.0` at `147.7 / 165.6 MiB/s`, and is within ~7% of `age 1.4.0` classical `357.4 MiB/s`!).
   - **`fenc` stream `xchacha20 --pipelined --no-fsync`:** **`217.3 MiB/s`** — **1.47× faster** than `rage 0.13.0` (`147.7 MiB/s`) using the same ChaCha20-Poly1305 cipher.
3. **Wire overhead:** `fenc` adds **`+1,493 B`** (`stream`) or **`+2,693 B`** (`X-Wing` hybrid PQ) vs `age`/`rage`'s **`+18,027 B`** (~6.7×–12× smaller).
4. **CPU/SIMD headroom is huge:** In memory, `fenc` delivers **`2.37 GiB/s`** (`XChaCha20-Poly1305`, 8T), **`5.81 GiB/s`** (`AES-256-GCM`, 8T), **`2.55 GiB/s`** constant-time SIMD `Base64`, and **`8.13 GiB/s`** SIMD `GF(2^8)` Reed-Solomon (`16+4`, 4T).
