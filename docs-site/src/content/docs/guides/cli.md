---
title: CLI Usage
description: Practical workflows for the fenc command-line interface.
---

# CLI Usage

> Passwords are never accepted on `argv` or from environment variables. Interactive prompts read directly into a wiped `SecretBuffer` with terminal echo disabled.

## Streaming File Encryption (`FENC`)

```bash
# Interactive passphrase mode (Argon2id)
fenc encrypt secret.pdf secret.fenc
fenc decrypt secret.fenc restored.pdf --max-mem-kib 262144

# Raw 32-byte key file + pipelined I/O
fenc encrypt large.bin large.fenc --key-file key.bin --pipelined --no-fsync
fenc decrypt large.fenc large.out --key-file key.bin --pipelined --no-fsync
```

Existing destination files are never overwritten (`Error::Exists`), and failed decryptions remove their temporary file cleanly.

## Post-Quantum Multi-Recipient Envelopes (`FENV`)

```bash
# Generate an X-Wing (ML-KEM-768 + X25519) keypair
fenc keygen --xwing alice.pub alice.sk

# Encrypt to one or more recipients
fenc envelope encrypt data.bin data.fenv -r alice.pub

# Decrypt with recipient secret key
fenc envelope decrypt data.fenv data.out --sk alice.sk
```

## Seekable Random-Access Containers (`FSK2`)

```bash
fenc seekable encrypt archive.bin archive.fsk2 --key-file key.bin --threads 4
fenc seekable decrypt-chunk archive.fsk2 chunk0.bin --key-file key.bin --chunk 0
```

## Indexed Encrypted Archives (`FARC` v2)

```bash
fenc archive create backup.farc ./docs ./configs --key-file key.bin
fenc archive list backup.farc --key-file key.bin
fenc archive extract-entry backup.farc docs/readme.md readme.md --key-file key.bin
```

## Post-Quantum Signatures (`FSIG`)

```bash
fenc keygen --mldsa release.pub release.sk
fenc sign build.tar.gz build.fsig --sk release.sk
fenc verify-sig build.tar.gz build.fsig --pk release.pub
```
