# fenc Benchmarks

> Measured on real Release builds (`MSVC 19.51`, `/O2`, `x64-windows`) with end-to-end CLI file I/O unless otherwise noted.

## Test Environment

- **OS:** Windows 11 (`10.0.26200`)
- **CPU:** Intel64 Family 6 Model 140 Stepping 1 (`8` logical cores)
- **Payload:** `64 MiB` (`67,108,864` bytes), deterministic pseudo-random `1 MiB` block repeated `64×`
- **Methodology:** `1` warmup run + `3` timed runs (`2` for `7z` / `gpg`), reporting **median** wall-clock latency (`time.perf_counter()`). All `fenc` runs use raw 256-bit keys (`--key-file`) so results measure streaming/disk/AEAD throughput rather than Argon2id KDF cost.
- **Tools:**
  - `fenc` (`build/dev-msvc-full/Release/fenc.exe`, `v0.26.0`, `libsodium 1.0.23`, `OpenSSL 3.5.10`)
  - `openssl` (`D:\msys2\usr\bin\openssl.exe`)
  - `7z` (`C:\Program Files\7-Zip\7z.exe`)
  - `gpg` (`D:\msys2\usr\bin\gpg.exe`)
  - `zstd` (`D:\msys2\ucrt64\bin\zstd.exe`)
  - *Not installed locally:* `age`, `rage`

## End-to-End 64 MiB CLI Comparison

| Tool / Mode | Enc (ms) | Enc (MiB/s) | Dec (ms) | Dec (MiB/s) | Output (bytes) | Security / Durability Notes |
|---|---:|---:|---:|---:|---:|---|
| **`fenc` stream (`xchacha20`, raw key)** | 609.3 | **105.0** | 583.0 | **109.8** | 67,110,357 | Authenticated (`secretstream`) + `BLAKE2b-256` trailer + atomic temp + `fsync` |
| **`fenc` stream (`aes256gcm`, raw key)** | 522.9 | **122.4** | 520.7 | **122.9** | 67,110,357 | Authenticated (`AES-256-GCM`) + `BLAKE2b-256` trailer + atomic temp + `fsync` |
| **`fenc` FSK2 (`xchacha20`, 1T)** | 644.3 | 99.3 | 558.0 | 114.7 | 67,111,552 | Seekable `"FSK2"` + O(1) chunk random access + `fsync` |
| **`fenc` FSK2 (`xchacha20`, 4T)** | 333.6 | **191.9** | 429.0 | **149.2** | 67,111,552 | Parallel 4-thread `"FSK2"` (1.8× faster enc vs 1T) |
| **`fenc` FSK2 (`aes256gcm`, 1T)** | 401.1 | 159.6 | 516.7 | 123.9 | 67,111,552 | Seekable `"FSK2"` + O(1) chunk random access + `fsync` |
| **`fenc` FSK2 (`aes256gcm`, 4T)** | 428.3 | 149.4 | 313.7 | **204.0** | 67,111,552 | Parallel 4-thread `"FSK2"` (faster dec than `openssl enc -chacha20`) |
| `openssl enc` (`aes-256-cbc`, unauth) | 213.5 | 299.8 | 122.8 | 521.2 | 67,108,880 | **Unauthenticated** raw cipher, no `fsync` / atomic replace |
| `openssl enc` (`chacha20`, unauth) | 261.8 | 244.4 | 337.0 | 189.9 | 67,108,864 | **Unauthenticated** raw cipher, no `fsync` / atomic replace |
| `7z` (`AES-256`, `-mx=0`, `-mhe=on`) | 344.2 | 185.9 | 137.3 | 466.1 | 67,109,074 | Archive container, CBC + SHA-256 KDF |
| `gpg --symmetric` (`AES-256`) | 4,377.7 | 14.6 | 1,526.5 | 41.9 | 67,284,765 | OpenPGP framing + `--s2k-count 65536` |
| `zstd -3` *(compression baseline)* | 78.3 | 816.9 | 144.7 | 442.4 | 6,615,565 | No encryption; repeated 1 MiB block compressed ~10× |

## Key Takeaways

1. **vs. `gpg`:** `fenc` CLI is **7×–13× faster** encrypting and **2.6×–4.9× faster** decrypting (even single-threaded with full `fsync` + atomic write).
2. **Parallel `"FSK2"` scaling:** Moving from 1T → 4T lifts CLI throughput to **`191.9 MiB/s` enc (`xchacha20`)** and **`204.0 MiB/s` dec (`aes256gcm`)**, matching or exceeding `7z` encryption and `openssl enc -chacha20` decryption while providing per-chunk AEAD authentication and O(1) random access.
3. **Why CLI ≠ raw cipher peak:** End-to-end `fenc` CLI wall-clock time includes atomic temp-file creation, `FlushFileBuffers` (`fsync`), no-replace rename, and (for `"FENC"` stream mode) the sequential `BLAKE2b-256` trailer digest. In-memory library benchmarks (without disk `fsync` or the serial trailer hash) are dramatically higher — `SeekableContainer` (`"FSK2"`) previously measured **5,041 MiB/s (1T)** and **6,896 MiB/s (4T)** in memory with `AES-256-GCM`.
4. **Fairness note on `zstd`:** Because the test fixture repeated a `1 MiB` pseudo-random chunk `64×`, `zstd -3` deduplicated it across its window down to `6.6 MiB`. It is included strictly as a local compression baseline, not as an apples-to-apples encryption competitor.
5. **Fairness note on `openssl enc`:** `openssl enc` performs **no authentication** (no MAC/AEAD tag, malleable ciphertext) and no crash-safe atomic write/`fsync`.

## Reproducing

Run `fenc` against local tools with Python 3.12+ after building `fenc_cli` in Release mode:

```powershell
cmake --build build\dev-msvc-full --config Release --target fenc_cli --parallel
```

Then run your preferred timing loop (1 warmup + 3 timed runs, median) using a `64 MiB` fixture and `--key-file` for `fenc`.
