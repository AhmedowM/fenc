---
title: Quick Start
description: Build fenc, run the self-test, and encrypt and decrypt your first file.
---

# Quick Start

## 1. Clone and build

```bash
git clone https://github.com/AhmedowM/fenc.git
cd fenc

# Pure core with no external libraries
cmake --preset lite
cmake --build --preset lite

# Full desktop build with tests
cmake --preset dev
cmake --build --preset dev
ctest --preset dev --output-on-failure
```

## 2. Check the CLI

```bash
fenc --version
fenc selftest
# -> selftest: ok
```

## 3. Encrypt, inspect, verify, and decrypt

```bash
# Generate a 32-byte raw key
fenc keygen --raw key.bin

# Encrypt a file and read its header metadata
fenc encrypt input.txt input.fenc --key-file key.bin
fenc info input.fenc --json

# Check authenticity without writing plaintext to disk
fenc verify input.fenc --key-file key.bin

# Decrypt to a new output file
fenc decrypt input.fenc output.txt --key-file key.bin
```

`fenc` refuses to overwrite existing output files and removes temporary files if authentication fails.

## Next steps

- Try encryption directly in the browser with the [Web Encrypt / Decrypt Tool](/tool/).
- Read [CLI Usage](/guides/cli) for multi-recipient envelopes, archives, seekable containers, and signatures.
- See [C++23 & C11 Integration](/guides/library) to embed `fenc` in your own project.
