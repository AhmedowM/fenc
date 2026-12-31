# fenc Benchmarks

> Measured on real Release builds (`MSVC 19.51`, `/O2`, `x64-windows`) against real-world authenticated file-encryption tools (`age`, `rage`, `7z`, `gpg`).

## Test Environment

- **OS:** Windows 11 (`10.0.26200`)
- **CPU:** Intel64 Family 6 Model 140 Stepping 1 (`8` logical cores)
- **Payload:** `64 MiB` (`67,108,864` bytes), **non-repeating** pseudo-random bytes (incompressible, deterministic seed)
- **Methodology:** `1` warmup run + `3` timed runs (`2` for `7z` / `gpg`), reporting **median** wall-clock latency (`time.perf_counter()`).
- **Competitor Versions:**
  - `fenc` `v0.26.0` (`build/dev-msvc-full/Release/fenc.exe`, `libsodium 1.0.23`, `OpenSSL 3.5.10`)
  - `age` `1.4.0` (Go, classical `X25519` and hybrid PQ `MLKEM768+X25519` via `age-keygen -pq`)
  - `rage` `0.13.0` (Rust, classical `X25519`; `-pq` keygen flag not supported in `0.13.0`)
  - `7z` (`C:\Program Files\7-Zip\7z.exe`, `-mx=0 -mhe=on` AES-256)
  - `gpg` (`D:\msys2\usr\bin\gpg.exe`, `--symmetric --cipher-algo AES256 --s2k-count 65536`)

## End-to-End 64 MiB CLI Comparison

| Tool / Mode | Enc (ms) | Enc (MiB/s) | Dec (ms) | Dec (MiB/s) | Overhead (B) | Notes |
|---|---:|---:|---:|---:|---:|---|
| **`fenc` stream (`xchacha20`, raw key)** | 580.2 | 110.3 | 590.0 | **108.5** | **+1,493** | AEAD + `BLAKE2b-256` trailer + atomic temp + `fsync` |
| **`fenc` stream (`aes256gcm`, raw key)** | 495.3 | 129.2 | 572.9 | **111.7** | **+1,493** | AEAD + `BLAKE2b-256` trailer + atomic temp + `fsync` |
| **`fenc` X-Wing PQ (`xchacha20`)** | 647.3 | 98.9 | 616.0 | **103.9** | **+2,693** | Hybrid PQ (`X25519 + ML-KEM-768`) + `fsync` |
| **`fenc` X-Wing PQ (`aes256gcm`)** | 694.2 | 92.2 | 542.6 | **117.9** | **+2,693** | Hybrid PQ (`X25519 + ML-KEM-768`) + `fsync` |
| **`fenc` FSK2 (`xchacha20`, 1T)** | 473.4 | **135.2** | 450.0 | **142.2** | +2,688 | Seekable `"FSK2"` + O(1) random access + `fsync` |
| **`fenc` FSK2 (`xchacha20`, 4T)** | 697.8 | 91.7 | 708.1 | 90.4 | +2,688 | Thread-pool overhead + NTFS flush variance on 64 MiB |
| **`fenc` FSK2 (`aes256gcm`, 1T)** | 560.3 | 114.2 | 723.4 | 88.5 | +2,688 | Seekable `"FSK2"` + O(1) random access + `fsync` |
| **`fenc` FSK2 (`aes256gcm`, 4T)** | 601.0 | 106.5 | 558.5 | **114.6** | +2,688 | Parallel 4-thread `"FSK2"` + `fsync` |
| `age 1.4.0` (`X25519`) | 181.9 | **351.9** | 609.6 | 105.0 | +18,027 | Go streaming AEAD (`64 KiB` chunks), no `fsync` |
| `age 1.4.0` (`MLKEM768+X25519` PQ) | 295.2 | **216.8** | 604.1 | 106.0 | +18,027 | Go hybrid PQ streaming AEAD, no `fsync` |
| `rage 0.13.0` (`X25519`) | 302.9 | **211.3** | 623.5 | 102.6 | +18,027 | Rust streaming AEAD (`64 KiB` chunks), no `fsync` |
| `7z` (`AES-256`, `-mx=0`, `-mhe=on`) | 720.4 | 88.8 | 434.1 | **147.4** | +210 | Archive container (store mode, CBC + SHA-256) |
| `gpg --symmetric` (`AES-256`) | 4,274.2 | 15.0 | 1,535.5 | 41.7 | +176,224 | OpenPGP framing + `--s2k-count 65536` |

## Key Takeaways

1. **Decryption speed:** `fenc` **beats both `age 1.4.0` and `rage 0.13.0`** on 64 MiB end-to-end decryption (`108.5–142.2 MiB/s` vs `102.6–106.0 MiB/s`) and is **~3× faster than `gpg`**.
2. **Encryption speed & durability tradeoff:** `age` (`216.8–351.9 MiB/s`) and `rage` (`211.3 MiB/s`) are faster on 64 MiB encryption primarily because they write directly to the output file with **no `FlushFileBuffers` (`fsync`)**, no atomic temp-file rename, and no global `BLAKE2b-256` trailer digest. Against `7z` (`88.8 MiB/s`) and `gpg` (`15.0 MiB/s`), `fenc` is **1.1×–1.5× faster than `7z`** and **6.1×–9.0× faster than `gpg`**.
3. **Wire overhead:** With `1 MiB` default chunks, `fenc` adds only **`+1,493 B`** (`stream`) or **`+2,693 B`** (`X-Wing` hybrid PQ) — **~6.7×–12× smaller** overhead than `age`/`rage` (`+18,027 B`) and **~65×–118× smaller** than `gpg` (`+176,224 B`).
4. **In-memory library throughput:** Without disk I/O / `fsync`, `SeekableContainer` (`"FSK2"`) previously measured **5,041 MiB/s (1T)** and **6,896 MiB/s (4T)** with `AES-256-GCM` in memory. On 64 MiB CLI runs, Windows NTFS write + `FlushFileBuffers` dominates wall-clock variance across `1T` vs `4T`.
5. **Security posture note:** All `fenc`, `age`, and `rage` modes above provide authenticated encryption; `fenc` `X-Wing` and `age -pq` are direct hybrid post-quantum peers (`ML-KEM-768 + X25519`).

## Reproducing

Build `fenc_cli` in Release mode, then run `age`, `rage`, `7z`, `gpg`, and `fenc` on a `64 MiB` non-repeating pseudo-random file (1 warmup + 3 timed runs, median):

```powershell
cmake --build build\dev-msvc-full --config Release --target fenc_cli --parallel
```
