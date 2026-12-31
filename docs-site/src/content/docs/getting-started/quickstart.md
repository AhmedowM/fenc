---
title: Quick Start
description: Build fenc, run the test suite, and encrypt your first file in 60 seconds.
---

# Quick Start

## 1. Clone and Build

```bash
git clone https://github.com/AhmedowM/fenc.git
cd fenc

# Pure zero-dependency core
cmake --preset lite
cmake --build --preset lite

# Full desktop suite + tests
cmake --preset dev
cmake --build --preset dev
ctest --preset dev --output-on-failure
```

## 2. Verify CLI Self-Test

```bash
fenc --version
fenc selftest
# -> selftest: ok
```

## 3. Encrypt, Inspect, Verify, and Decrypt

```bash
# Generate a 32-byte raw key
fenc keygen --raw key.bin

# Encrypt and inspect header metadata
fenc encrypt input.txt input.fenc --key-file key.bin
fenc info input.fenc --json

# Verify authenticity without writing plaintext
fenc verify input.fenc --key-file key.bin

# Decrypt atomically (refuses to overwrite existing files)
fenc decrypt input.fenc output.txt --key-file key.bin
```

## Next Steps

- Encrypt a file directly in your browser using the [Web Encrypt / Decrypt Tool](/tool/).
- Explore [CLI Usage](/guides/cli) for envelopes, archives, signatures, and seekable containers.
- Integrate the C++23 or C11 library in [C++23 & C11 Integration](/guides/library).
