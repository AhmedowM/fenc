---
title: CLI Usage
description: Practical workflows for encrypting files, envelopes, archives, seekable containers, and signatures with the fenc CLI.
---

# CLI Usage

The `fenc` CLI covers everyday file encryption, multi-recipient sharing, encrypted archives, random-access containers, and post-quantum signing. Passwords are never accepted as command-line arguments or environment variables; interactive prompts turn off terminal echo and clear the password buffer when finished.

## Encrypting and decrypting files

Use passphrase mode when you want human-entered secrets derived with `Argon2id`:

```bash
fenc encrypt secret.pdf secret.fenc
fenc decrypt secret.fenc restored.pdf --max-mem-kib 262144
```

Passing `--max-mem-kib` caps how much memory `Argon2id` may allocate when decrypting untrusted files.

For automated backups or large transfers, use a 32-byte key file. Adding `--pipelined` overlaps disk reads with encryption, and `--no-fsync` skips the final disk flush while keeping atomic no-overwrite file creation:

```bash
fenc encrypt large.bin large.fenc --key-file key.bin --pipelined --no-fsync
fenc decrypt large.fenc large.out --key-file key.bin --pipelined --no-fsync
```

If the destination path already exists, `fenc` stops instead of overwriting it. If a ciphertext fails authentication, no output file is created.

## Multi-recipient envelopes

When a file needs to be decrypted by several people, create an `X-Wing` hybrid post-quantum envelope (`FENV`). Each recipient generates a keypair and shares only their public key:

```bash
fenc keygen --xwing alice.pub alice.sk
fenc envelope encrypt data.bin data.fenv -r alice.pub -r bob.pub
fenc envelope decrypt data.fenv data.out --sk alice.sk
```

## Seekable containers for random access

Standard streams must be read from the start. When you need to decrypt individual chunks of a large file in any order, or want multi-threaded throughput, use a seekable `FSK2` container:

```bash
fenc seekable encrypt archive.bin archive.fsk2 --key-file key.bin --threads 4
fenc seekable decrypt-chunk archive.fsk2 chunk0.bin --key-file key.bin --chunk 0
```

`FSK2` containers encrypted with `AES-256-GCM` are interoperable with the browser WebCrypto backend and the [Web Tool](/tool/).

## Encrypted archives

Package multiple files or directories into an authenticated archive (`FARC`), list its contents, or extract a single file without decrypting the rest:

```bash
fenc archive create backup.farc ./docs ./configs --key-file key.bin
fenc archive list backup.farc --key-file key.bin
fenc archive extract-entry backup.farc docs/readme.md readme.md --key-file key.bin
```

## Post-quantum signatures

When built with OpenSSL 3.5+, `fenc` signs and verifies files with `ML-DSA-65` or `SLH-DSA`:

```bash
fenc keygen --mldsa release.pub release.sk
fenc sign build.tar.gz build.fsig --sk release.sk
fenc verify-sig build.tar.gz build.fsig --pk release.pub
```
