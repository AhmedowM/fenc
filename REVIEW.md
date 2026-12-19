# fenc — Security Review and Rewrite Design

**Subject:** `github.com/AhmedowM/fenc-python` @ `ae88311`, version 0.5.2
**Method:** static analysis, dependency audit, manual review of all 2,581 LOC, six local proofs of concept
**Companion:** `SPEC.md` — the same decisions written as an agent-executable specification
**Date:** 2026-11-25

---

## 0. Scope, authorization, and method

### 0.1 Authorization

The repository is the user's own (competition prototype). The review was performed on a **local clone** at
`C:\Users\Admin\AppData\Local\Temp\fenc-python`. Every proof of concept ran on **temporary copies with synthetic
data**; no remote system, no third-party data, no persistence outside the temp directory. Testing was limited to
demonstrating each defect — no weaponization, no service disruption. The secret scan found **no real credentials**
(all hits are literal `"password"` strings in test fixtures).

### 0.2 What was run

| Activity | Tool | Result |
|---|---|---|
| SAST | `bandit 1.9.4 -r src` | 2,581 LOC, 11 findings: **2 High** (B202 `extractall`), 9 Low (6× B105 i18n strings, 3× B110 `except: pass`) |
| Secrets | `detect-secrets scan --all-files` | 24 hits, all in tests (`password = "..."` fixtures) — false positives |
| Dependencies | `pip-audit -r requirements.txt` | **Failed**: `PySide2==5.15.2` has no distribution for Python 3.12 |
| Dependencies (fallback) | OSV API per pinned package | `cryptography 41.0.0`: **20 advisories**; `PySide2 5.15.2`: 0 advisories but EOL |
| Manual review | all source + tests | findings below, tool output triaged by hand |
| Dynamic | 5 probes + 1 traversal PoC on temp files | all six reproduced |

Not run: semgrep, gitleaks, trivy (binaries not installed; the two Python scanners cover the same ground for this
stack), `npm audit` (no JavaScript). This is stated rather than implied.

### 0.3 Assumptions (stated so they can be challenged)

- **A1 — New format.** The rewrite does not need to read 0.5.x files. If that changes, ADR-001 is void and the cost
  of legacy decryption must be re-estimated.
- **A2 — Threat model.** Lost/stolen media, archives sent over chat/email, shared multi-user machines,
  attacker-supplied `.fenc` files, and a malicious local user are in scope. A compromised OS, physical attacks,
  and side-channel labs are out.
- **A3 — Targets.** Tier 1 desktop (Linux, macOS, Windows, FreeBSD) with a CLI; Tier 2 iOS/Android as a
  library; Tier 3 freestanding core as a compile-only target. One local user per invocation.
- **A4 — Secret.** The passphrase is the only secret. No keys, PKI, revocation, or multi-recipient support.
- **A5 — Definition of correct.** No silent corruption, no silent overwrite, no path escape, no plaintext residue,
  and no password on the command line.

If an assumption is wrong, the dependent ADR must be revisited before implementation.

### 0.4 Severity

CVSS 3.1 base score, with a qualitative override where the probability is structural rather than attacker-driven
(cryptographic design flaws). Reliability defects that cause data loss are rated by impact and marked "no CVSS"
because no attacker is required.

---

## 1. Executive summary

**The primitives are fine. The container and the trust boundaries are not.** AES-256-GCM, Argon2id, and
`os.urandom` are used correctly. What fails is everything around them: the header is not fully authenticated, the
chunked stream has no end marker, nonce domains overlap, and decrypted metadata is used as a filesystem path
without validation.

**Overall risk: High** when archives are exchanged with other people or decrypted on shared machines; Medium for
personal offline use. There is **no Critical finding and no remote-code-execution path**.

| Severity | Count | Findings |
|---|---|---|
| Critical | 0 | — |
| High | 2 | SEC-01 path traversal via metadata, SEC-02 unsafe TAR extraction |
| Medium | 6 | SEC-03 truncation undetected, SEC-04 nonce overlap, SEC-05 unauthenticated header, SEC-06 pre-auth allocation, SEC-07 password in argv, SEC-09 stale crypto dependency |
| Low | 3 | SEC-08 plaintext bundle residue, SEC-10 debug logs, SEC-11 symlink following |

Two of the Medium findings (SEC-03, SEC-04) are **structural**: they cannot be fixed by a patch, only by changing
the format. That is the main argument for a clean rewrite rather than incremental repair.

### 1.1 Top actions, in order

1. **Never use decrypted metadata as a path.** Output location comes from the CLI or the archive filename only
   (SEC-01, ADR-012). This single rule removes the highest-impact finding.
2. **Replace the framing with `crypto_secretstream_xchacha20poly1305`.** Ordering counter, 24-byte nonces, and a
   FINAL tag eliminate SEC-03, SEC-04, and the empty-payload variant of SEC-05 by construction (ADR-002).
3. **Authenticate the whole 64-byte header as AAD for every record, including metadata** (SEC-05).
4. **Cap every length before reading or allocating** — `meta_len` ≤ 64 KiB, record ≤ 8 MiB + 17 (SEC-06).
5. **Write atomically and never overwrite**: temp file, `fsync`, rename or `ReplaceFileW` (REL-03, REL-04).
6. **Remove the password from argv.** Prompt on the terminal, `--password-file` for scripts (SEC-07).
7. **Validate every extracted path** (no `..`, absolute, drive, UNC, reserved names, symlinks) and extract only into
   a fresh directory (SEC-01, SEC-02).
8. **Upgrade and pin dependencies**, add OSV scanning to CI, drop the EOL GUI toolkit (SEC-09).
9. **Add a full-stream integrity check**: BLAKE2b-256 over the entry stream plus a length commitment (REL-06).
10. **Fuzz the parser from milestone 2**, not "later" (INV-16).

---

## 2. Threat model

### 2.1 Assets and adversaries

| Asset | Why it matters | Adversary | Entry point |
|---|---|---|---|
| Plaintext of encrypted files | The product's only purpose | Thief of the `.fenc` file; observer of backups | Stolen media, cloud sync, email |
| Integrity of decrypted data | Silent corruption is worse than failure | Anyone who can modify the ciphertext in transit | Chat, email, file shares |
| The host filesystem | A decryptor that writes outside its target is a write primitive | Sender of a malicious `.fenc` who supplies the password ("here, use `hunter2`") | Social engineering, shared password |
| The passphrase | Reused across files; often the user's main secret | Local user, shell history reader, process-list reader | `-p` on the command line |
| Plaintext residue | Copies left on disk defeat encryption | Local user on a shared machine | Temp/bundle directories |

The last row is the one most often missed: **a MAC proves who wrote a field, not that the value is safe to use.**
The metadata is authenticated under a password the *sender* may have chosen, so every field is attacker-controlled
from the consumer's point of view. This is the root cause of SEC-01.

### 2.2 Out of scope

Password strength policy (GUI concern), Argon2 timing side channels (library responsibility), OS compromise
(an attacker with the user's privileges can read plaintext anyway), and physical attacks.

---

## 3. Security findings

### 3.1 Summary

| ID | Severity | CVSS | Title | Location |
|---|---|---|---|---|
| SEC-01 | High | 8.1 | Metadata filename used as output path → arbitrary file write | `src/fenc/tasks/decrypt_file.py:72,80,121` |
| SEC-02 | High | 8.1 | `tarfile.extractall` without member validation | `src/fenc/io/archiver.py:105` |
| SEC-03 | Medium | 6.5 | Truncation at a record boundary decrypts successfully | `src/fenc/tasks/decrypt_file.py:86-100` |
| SEC-04 | Medium | 5.9 | Overlapping nonce domains between metadata and content | `src/fenc/tasks/encrypt_file.py:90`, `src/fenc/core/metadata.py:83` |
| SEC-05 | Medium | 4.3 | Header not authenticated for empty payloads | `src/fenc/core/metadata.py:83` |
| SEC-06 | Medium | 6.5 | Pre-authentication allocation from header lengths | `src/fenc/tasks/decrypt_file.py:52,88` |
| SEC-07 | Medium | 5.5 | Password passed on the command line | `src/fenc/cli/args.py:15` |
| SEC-08 | Low | 3.3 | Plaintext bundle copies left behind | `src/fenc/tasks/encrypt_file.py:186-230` |
| SEC-09 | Medium | n/a | Stale crypto dependency; EOL GUI toolkit | `requirements.txt:1,8` |
| SEC-10 | Low | 3.3 | Debug log discloses paths and operations | `src/fenc/io/logger_handler.py:42-54` |
| SEC-11 | Low | 2.2 | Symlinks followed while encrypting | `src/fenc/core/metadata.py:44-69` |

CVSS strings are given per finding. SEC-09 has no reachable exploit path in the current code, so no score is
assigned; it is a maintenance/supply-chain finding.

---

### SEC-01 — Metadata filename used as output path (High, CVSS 8.1)

**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H`
**CWE:** CWE-22 (path traversal), CWE-73 (external control of file name)
**OWASP:** A01:2021 Broken Access Control

**Location:** `src/fenc/tasks/decrypt_file.py:72` (`input_path.parent / file_meta.filename`), `:80`
(`mkdir(parents=True)`), `:121` (`file_handler.write_bytes`, which opens `'wb'` and overwrites).

**Description.** The decrypted `FileMetadata.filename` is joined to the input directory and written. It is
authenticated by GCM, but authentication only proves the *writer* knew the password. In the realistic case — a
colleague or attacker sends a `.fenc` file *and its password* — the sender controls the string. `../` escapes the
directory; an absolute path (`C:/...` or `/...`) replaces the base entirely because `Path.parent / absolute`
returns the absolute path.

**Evidence (reproduced).** A file encrypted with metadata `filename = "../escaped_<id>.txt"` produced:

```
decrypt returned: ...\fenc-poc\inner\..\escaped_e6bf9170.txt
escaped outside input dir: True -> ...\fenc-poc\escaped_e6bf9170.txt
escaped content: victim plaintext
```

**Impact.** Arbitrary file creation/overwrite with the victim's privileges, triggered by decrypting a
supplied archive. Combined with SEC-03 (no truncation detection) and REL-03 (silent overwrite), the write is also
silent.

**Remediation.** The output path must never come from metadata. Use `-o` if given, otherwise the archive filename
without `.fenc`. Keep `metadata.filename` as **display-only data** (JSON-escaped, never opened). For trees, treat
entries as validated relative paths under a freshly created destination (ADR-012, SPEC §8.2).

**Prevented by:** ADR-012, INV-7, INV-9, test `cli_traversal_*`.

---

### SEC-02 — Unsafe TAR extraction (High, CVSS 8.1)

**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:H`
**CWE:** CWE-22, CWE-59 (link following)
**OWASP:** A01:2021

**Location:** `src/fenc/io/archiver.py:105` (`tarf.extractall(output_path)`). Bandit also flags `zipfile` at `:91`,
but manual triage shows `zipfile.extractall` strips absolute paths and `..` components on all supported Python
versions, so that hit is a **false positive**; `tarfile` is not sanitized.

**Description.** The TAR inside a ZSTD-compressed folder archive is extracted with default `filter=None`
("fully trusted"). Members can contain `../`, absolute paths, symlinks, hardlinks, device nodes, and mode bits.
A malicious archive can write outside the destination, replace a file the user will later execute, or create a
symlink and write through it.

**Impact.** Same as SEC-01 but with more primitives (symlink, mode, device), and no metadata-crafting needed —
just a folder encrypted by the attacker.

**Remediation.** v1 has no archive format at all: the rewrite uses a validated entry stream (ADR-004). If archives
are ever reintroduced, extract with `filter="data"`, reject links/devices, and validate each member path.

**Prevented by:** ADR-004, SPEC §8.2, fuzz target `fuzz_entry_stream`.

---

### SEC-03 — Truncation at a record boundary is accepted (Medium, CVSS 6.5)

**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N` — qualitative **High** (failure is silent)
**CWE:** CWE-354 (improper validation of integrity check), CWE-345
**OWASP:** A08:2021 Software and Data Integrity Failures

**Location:** `src/fenc/tasks/decrypt_file.py:86-100`. The generator stops at EOF; every chunk that *is* present
decrypts and authenticates, so a prefix is accepted as the whole file.

**Evidence.** A 3,145,851-byte file cut on a record boundary decrypted without error:

```
[2] boundary-truncated chunked file decrypted OK: got 2097152 of 3145851 bytes, silent_loss=True
```

**Impact.** A truncated or partially written ciphertext (crash, full disk, interrupted copy, malicious edit)
restores a **shorter but valid-looking** file. If the user then deletes the archive, the data is gone. This is the
most dangerous class of bug for a backup tool because nothing reports an error.

**Remediation.** `crypto_secretstream` FINAL tag on the last record; the reader fails with `FENC_E_AUTH` if the
stream ends without it or if bytes remain after it (SPEC §4.3, INV-5, INV-6). Also compare the decrypted
`payload_size` and BLAKE2b digest with the metadata.

**Prevented by:** ADR-002, INV-5, INV-6, INV-13, tests `trunc_*` (every record boundary).

---

### SEC-04 — Overlapping nonce domains (Medium, CVSS 5.9)

**CVSS:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N` — qualitative **High** (crypto design)
**CWE:** CWE-323 (reusing a nonce/key pair), CWE-1204
**OWASP:** A02:2021 Cryptographic Failures

**Locations:** `src/fenc/tasks/encrypt_file.py:90` (`get_nonce(nonce, 1)` for content);
`src/fenc/core/metadata.py:83` (metadata encrypted with the raw 12-byte header nonce);
`src/fenc/core/engine.py:96-107` (`get_nonce` = `N[0:8] || BE32(counter)`).

**Description.** Metadata is encrypted with nonce `N` (all 12 bytes). Content chunk `c` uses
`N[0:8] || BE32(c)` for `c ≥ 1`. The two domains are **not disjoint**: if `N[8:12] == BE32(c)` for some chunk
counter `c` in the file, the same key encrypts two different plaintexts with the same nonce. For a random `N` the
chance is ≈ `C / 2^32` per file (`C` = number of chunks): ≈ 2⁻²⁰ for a 4 GiB file, ≈ 2⁻¹² for 1 TiB. Cross-file
collisions do not apply because each file has its own key from a random 16-byte salt.

**Evidence.** With `N[8:12]` forced to 1 (probability 2⁻³² for a random `N`), the probe confirms keystream reuse
and plaintext recovery from the known metadata prefix:

```
metadata nonce == content nonce: True
C_meta XOR C_content == P_meta XOR P_content (keystream reuse): True
leaked first bytes of plaintext given known meta prefix: True
```

**Impact.** When it occurs, the XOR of two plaintexts is exposed; because the metadata has a known JSON prefix,
the first bytes of file content are recoverable. Low probability, catastrophic and silent outcome.

**Remediation.** Do not build nonces by hand. `crypto_secretstream` owns a 24-byte nonce and a 64-bit counter, uses
a fresh random stream header per file, and rekeys on demand (ADR-002). No counter is ever reused across messages.

**Prevented by:** ADR-002, INV-4, SPEC §5.1.

---

### SEC-05 — Header not authenticated for empty payloads (Medium, CVSS 4.3)

**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`
**CWE:** CWE-345 (insufficient verification of data authenticity)
**OWASP:** A08:2021

**Location:** `src/fenc/core/metadata.py:83` — `associated_data=b""`. The header is only AAD for *content* records.

**Description.** For a non-empty file the header becomes AAD on the first content chunk, so tampering is caught.
For an **empty** payload there is no content chunk: the 72-byte header is never authenticated, and metadata
authenticates only its own bytes. Fields that do not feed the key or nonce (`comp_type`, `chunked`, `meta_len`
where it still points at valid ciphertext) can be altered.

**Evidence.**

```
[4] tampered comp_type on empty file -> decrypt SUCCEEDED; header unauthenticated: True
```

**Impact.** Algorithm confusion and parser-state divergence on empty files; a foothold for future format bugs.
Limited today, but it violates the "every byte is authenticated" invariant the format claims.

**Remediation.** Use the 64-byte header as AAD for **every** record, including metadata, and include a final record
so a stream always has at least one authenticated message (SPEC §4.3).

**Prevented by:** INV-4, tests `header_bitflip_*` (all 512 bits).

---

### SEC-06 — Pre-authentication allocation from header lengths (Medium, CVSS 6.5)

**CVSS:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H`
**CWE:** CWE-400 (uncontrolled resource consumption), CWE-789 (memory allocation with excessive size)
**OWASP:** A04:2021 Insecure Design

**Locations:** `src/fenc/tasks/decrypt_file.py:52` (`infile.read(head.meta_len)`, `meta_len` is an unauthenticated
u32), `:88` (`read(chunk_len + 16)` where `chunk_len` comes from the header), `:103` (whole remaining file).

**Description.** The header is parsed before authentication, and its length fields drive allocations. A crafted
file can request up to ~4 GiB for metadata, or a multi-gigabyte chunk, before any key is derived or any tag is
verified. The outcome is a `MemoryError`/OOM (DoS) or severe swapping on memory-constrained machines.

**Impact.** Denial of service against the user or an automated pipeline that decrypts untrusted uploads. No
confidentiality or integrity impact.

**Remediation.** Validate on the fixed 64-byte header **before** the KDF: `meta_len ≤ 65535`, record `ct_len` in
`[17, 8,388,625]`, `chunk` bounds, `kdf_m` in `[8192, 1,048,576]`, `t` in `[1,64]`, reserved fields zero. Read
exactly the capped amount; never `read()` to EOF (SPEC §4.6, INV-1, INV-3).

**Prevented by:** INV-1, INV-3, fuzz target `fuzz_header`, test `huge_meta_len`.

---

### SEC-07 — Password on the command line (Medium, CVSS 5.5)

**CVSS:** `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
**CWE:** CWE-214 (process argument disclosure), CWE-522
**OWASP:** A04:2021

**Location:** `src/fenc/cli/args.py:15` — `-p/--password` is required; there is no prompt.

**Description.** The passphrase is visible in `ps`/Task Manager to other local users, captured in shell history,
and commonly logged by CI systems. It is also the *only* way to use the CLI, so every user is exposed.

**Impact.** Disclosure of the passphrase, which protects every archive encrypted with it.

**Remediation.** No literal password option. Read from a TTY without echo (`readpassphrase` on POSIX;
`GetConsoleMode`/`ReadConsoleW` on Windows), or from `--password-file`/stdin for automation. Disable core dumps
and, on Linux, `PR_SET_DUMPABLE=0`; wipe the buffer (ADR-006, SPEC §5.6, §7.2).

**Prevented by:** INV-10, CLI tests `password_never_in_argv`.

---

### SEC-08 — Plaintext bundle copies left behind (Low, CVSS 3.3)

**CVSS:** `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`
**CWE:** CWE-212 (improper removal of sensitive information), CWE-377
**OWASP:** A04:2021

**Location:** `src/fenc/tasks/encrypt_file.py:186` (bundle created next to the inputs), `:199-204` (full plaintext
copies), `:218-230` (removed only on success; on failure the log explicitly says the bundle "has been left for
inspection").

**Description.** Multi-file encryption copies every input into a bundle directory, encrypts the copy, and deletes
it only on success. A failure (disk full, crash, kill) leaves a complete plaintext duplicate on disk at a
predictable name, in addition to the doubles disk usage. On a shared machine this is a new copy to protect.

**Impact.** Plaintext residue and unnecessary duplication. Low because permissions are preserved by `copy2`, so
it rarely grants access that did not already exist; the risk is persistence and disk exhaustion.

**Remediation.** Do not copy. Walk the inputs and stream them directly into the entry stream (ADR-007). The v1
library never deletes or moves originals (INV-9).

**Prevented by:** ADR-007, INV-9.

---

### SEC-09 — Stale crypto dependency and EOL GUI toolkit (Medium, no CVSS)

**CWE:** CWE-1104 (use of unmaintained third-party components), CWE-1395
**OWASP:** A06:2021 Vulnerable and Outdated Components

**Locations:** `requirements.txt:1` (`cryptography==41.0.0`, June 2023), `:8` (`PySide2==5.15.2`).

**Evidence.** OSV reports **20 advisories** for `cryptography 41.0.0`. Manual triage: the app uses only
`AESGCM` and `PBKDF2HMAC`, so the X.509, PKCS#12, SSH-certificate, SECT-curve, DNS-constraint, and path-building
issues are not reachable. Three advisories concern the OpenSSL bundled in the wheels (fixed in 41.0.3/41.0.4/
43.0.1/48.0.1); none names AES-GCM with valid key/IV lengths as the vector. `PySide2 5.15.2` has no OSV entry but
Qt 5.15 open-source is end-of-life, and the pin **cannot even be installed on Python 3.12** (pip-audit failed for
this reason), so the project is already pinned to an old interpreter.

**Impact.** No demonstrated exploit today; a growing maintenance and supply-chain risk, and an unbuildable
environment on current Python.

**Remediation.** Rewrite removes Python and PySide2 entirely. CI adds an OSV/Dependabot gate, a lockfile, and an
SBOM (SPEC §11.3).

**Prevented by:** SPEC §11.3, no dynamic runtime dependencies beyond three audited C libraries.

---

### SEC-10 — Debug logs disclose paths (Low, CVSS 3.3)

**CVSS:** `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N`
**CWE:** CWE-532 (insertion of sensitive information into log files)
**OWASP:** A09:2021 Security Logging Failures

**Location:** `src/fenc/io/logger_handler.py:42-54` (file handler under `~/.fenc/logs`, created with the default
umask), `:35` (human-readable logs also go to stdout).

**Description.** Every operation logs file names, sizes, and chunk sizes to a persistent file; the file's mode is
not restricted. Machine-readable output on stdout is also polluted by log lines.

**Impact.** Path disclosure to other local users; scriptability problems.

**Remediation.** Libraries do not log. The CLI writes diagnostics to stderr only when `--verbose` is set, never
includes paths by default, and never writes persistent logs (ADR-006, SPEC §7.4).

---

### SEC-11 — Symlinks followed during encryption (Low, CVSS 2.2)

**CVSS:** `CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N`
**CWE:** CWE-59, CWE-61

**Location:** `src/fenc/core/metadata.py:44-69` — `path.stat()` and directory iteration follow links; content
reading follows them too.

**Description.** Encrypting a directory archives the *targets* of symlinks inside it (e.g., a link to an SSH key or
`/etc/shadow` if permissions allow), which may surprise the user and place unrelated secrets into an archive that
is then shared.

**Impact.** Unintended disclosure through a file the user chose to encrypt; requires a hostile or unusual
directory layout.

**Remediation.** `lstat`-based walk, never follow links, skip links by default and report them; the entry stream
has no link type in v1 (SPEC §8.1).

---

## 4. Reliability and correctness findings

These are not attacker-driven, so they carry impact ratings rather than CVSS. Several combine with SEC-03 into
**permanent, silent data loss**, which is why they matter as much as the security findings.

| ID | Impact | Finding | Location |
|---|---|---|---|
| REL-01 | High | Version string inside the magic → every release rejects every old file | `src/fenc/core/constants.py:6`, `src/fenc/core/header.py:94` |
| REL-02 | High | `chunk_size_mb=0` encrypts zero bytes and decrypts to an empty file, no error | `src/fenc/cli/args.py:20`, `src/fenc/tasks/encrypt_file.py:100-126` |
| REL-03 | High | Decrypt silently overwrites an existing file | `src/fenc/tasks/decrypt_file.py:121`, `src/fenc/io/file_handler.py:13` |
| REL-04 | High | No temp+fsync+rename; a crash leaves a valid-looking truncated archive | `src/fenc/tasks/encrypt_file.py:96-98` |
| REL-05 | Medium | Whole file/archive in RAM (non-chunked, or compressed chunked path) | `src/fenc/tasks/encrypt_file.py:103,131`, `src/fenc/io/archiver.py` |
| REL-06 | Medium | `original_hash` is never populated; GUI deletes originals without verification | `src/fenc/core/metadata.py:23,62-69`, `src/fenc/gui/actions.py:280-286` |
| REL-07 | Low | Timestamps misapplied (`atime=created_at`, `mtime=modified_at`) | `src/fenc/tasks/decrypt_file.py:126` |
| REL-08 | Low | `info` prints N× for N inputs; every failure exits 1 | `src/fenc/cli/main.py:79-94` |
| REL-09 | Medium | Global settings file changes crypto parameters silently | `src/fenc/io/settings_handler.py:57`, `src/fenc/settings.py:4` |
| REL-10 | Info | Dead code (`select_file`), unused imports | `src/fenc/gui/actions.py:144` |

### REL-01 — Version in the magic

`MAGIC = b"FENC" + __version_short__` produces `FENCv052`; the reader requires exact equality
(`if magic != constants.MAGIC`). Upgrading the app changes the magic, so **every previously encrypted file becomes
unreadable** — the opposite of what a backup tool must guarantee. The version must be a separate, stable field
(SPEC header offset 8), and the magic must be a constant checked byte-for-byte.

### REL-02 — Chunk size zero

`chunk_len = int(chunk_size_mb * 1024 * 1024)`; with `0`, the generator yields nothing and the plaintext is
discarded:

```
[1] chunk_size_mb=0: input=100000 encrypted_payload=0 decrypted=0 silent_loss=True
```

The value is accepted both from settings and `--chunk-size` without validation. The rewrite removes the CLI knob
entirely (ADR-009) and validates the internal option.

### REL-03 — Silent overwrite

`write_bytes` opens `'wb'`; decrypting into an existing path replaces it:

```
[5] decrypt over existing file overwrote it: replacement
```

The rewrite refuses to overwrite without `--force`, writes to a temp file in the destination directory, and uses
`ReplaceFileW`/`rename(2)` only after a successful authenticated stream (ADR-011).

### REL-04 — No atomicity

The header is written first, then records. A crash mid-write leaves a structurally valid header followed by a
partial stream. Because of SEC-03 that file **decrypts successfully to a prefix**. Atomic writes and a FINAL tag
close this chain together; fixing only one is insufficient.

### REL-05 — Unbounded memory

The non-chunked path reads the entire ciphertext (`infile.read()`); the compressed chunked path compresses the
whole file into memory before chunking; folder archives are built in memory. A 10 GB file or a 100k-file tree
will exhaust RAM. The rewrite is streaming end to end with a fixed 1 MiB record buffer (N5).

### REL-06 — No integrity check

`original_hash` exists in the schema but is never set. Nothing proves a round trip; the GUI nevertheless deletes
originals after encryption. v1 stores a BLAKE2b-256 of the uncompressed entry stream, cross-checks
`payload_size`, and `verify` recomputes both without writing output.

### REL-09 — Global configuration changes crypto

Importing the crypto path imports `settings`, which loads `~/.fenc/settings.json` through a singleton. The KDF
choice therefore depends on mutable user state, making encryption non-reproducible and untestable without
monkeypatching. v1 has **no configuration file**: everything that affects the output is an explicit option and is
recorded in the header (ADR-003, ADR-006).

---

## 5. Requirements

### 5.1 Functional

| ID | Requirement |
|---|---|
| F1 | Encrypt one or more files, or a directory tree, into a single `.fenc` stream |
| F2 | Decrypt to a fresh destination; never overwrite without an explicit flag |
| F3 | Report header fields (and, with the password, full metadata) as text or JSON |
| F4 | Verify a `.fenc` without writing output: full decrypt, digest, and size check |
| F5 | Self-test: known-answer vectors for header, framing, KDF (real parameters), and round trip |

### 5.2 Non-functional, with numbers

| ID | Target |
|---|---|
| N1 | Confidentiality: XChaCha20-Poly1305, 256-bit key, Argon2id with 16-byte salt |
| N2 | Integrity: every byte authenticated; truncation, reorder, splice, and tag substitution detected; **zero silent corruption** |
| N3 | KDF: 0.5–1.0 s on a 2020-class x86-64 desktop at t=3, m=256 MiB, p=1; ≤ 2.5 s on a low-end laptop |
| N4 | Throughput: AEAD ≥ 300 MB/s; zstd level 3 ≥ 300 MB/s; end-to-end ≥ 150 MB/s on NVMe, ≥ 80 MB/s on HDD |
| N5 | Memory: ≤ 4×1 MiB + 8 MiB working set, excluding the Argon2 arena; ≤ 1.1 GiB peak with default KDF |
| N6 | Binary: ≤ 1.5 MB stripped static (libsodium + zstd, LTO); ≤ 2.5 MB with UTF-8 and JSON support; startup ≤ 20 ms |
| N7 | Durability: no partial plaintext on failure; ciphertext atomic; no overwrite; originals never modified or deleted |
| N8 | Portability: Tier 1 Linux (x86-64/aarch64/i686), macOS arm64/x86-64, Windows 10+ x64, FreeBSD 15+; Tier 2 Android 8+/iOS 13+ library; Tier 3 freestanding ARM core; C11, 32/64-bit |
| N9 | Operability: stable exit codes 0–7 (plus 130/70), diagnostics on stderr, no config file, no network |
| N10 | Supply chain: two required libraries (libsodium, zstd) plus two optional CLI-only ones (utf8proc, yyjson), pinned and OSV-scanned |
| N11 | Compatibility: format v1 only; v0.5.x files rejected with a clear, actionable error |
| N12 | Assurance: ASan/UBSan/Valgrind clean; four fuzz targets; 24 h clean fuzz run before 1.0 |

### 5.3 Non-goals (deliberately deferred)

GUI, network or cloud sync, multi-recipient or public-key mode, key rotation/revocation, incremental or resumable
archives, in-place encryption, plugins, threads, and a streaming push/pull API. Also excluded: legacy decryption
(ADR-001), a memory-backed API for embedded (the v1 API is path-based), the CLI on mobile/embedded, and bare-metal
targets without a C library or hardware RNG. Each would add a failure mode the MVP does not need.

---

## 6. Architecture

### 6.1 Module diagram

```mermaid
flowchart LR
    CLI["cli/main.c\nargv, prompt, exit codes"] --> API["fenc.h\nuse cases: encrypt / decrypt / info / verify"]
    API --> CORE["src/core\nformat rules, header, metadata, entry stream, framing"]
    API --> IO["src/io\nwalk, read/write pump, atomic replace, paths"]
    IO --> STREAM["secretstream\n(libsodium)"]
    IO --> ZSTD["zstd\n(compress / decompress)"]
    CORE --> STREAM
    CORE --> HASH["BLAKE2b-256\n(libsodium)"]
```

### 6.2 Layers and the dependency rule

| Ring | Contents | May depend on | Must not include |
|---|---|---|---|
| Core (entities) | Header codec, metadata TLV, entry-stream state machine, record framing, limits, error mapping | libc (`memcpy`, `memset`), libsodium | `stdio.h`, `unistd.h`, `fcntl.h`, `windows.h`, any path or file API |
| I/O (adapters) | Directory walk, stream pump, zstd wrapper, atomic file/dir creation, platform path rules | Core, OS APIs, zstd | CLI parsing, `printf` to the user |
| CLI (delivery) | Argument parsing, password prompt, progress rendering, JSON output, exit codes | I/O, Core | Business rules |

Data crossing a boundary is a plain struct (`fenc_info`, `fenc_opts`), never a file handle or OS path inside core.
This is the "how much clean architecture do you need" answer: three rings and no dependency-injection framework.
`libsodium` is treated as part of the runtime, like libc — it is not hidden behind a port because there is exactly
one implementation and no intent to swap it (over-abstraction otherwise).

### 6.3 Enforcement, not convention

- `src/core` is built as its own static library; the CLI and I/O library link it, never the reverse.
- CI runs a boundary check that fails on forbidden includes in core:
  `grep -RE '#include <(stdio|unistd|fcntl|sys/stat|windows)\.h>' src/core/ && exit 1`
- A `core_no_io` test links only `core` + libsodium and runs format/known-answer tests from memory buffers. If
  someone adds a filesystem call to core, this target stops linking.
- One composition root: `src/cli/main.c` is the only file that parses argv or touches the environment.

### 6.4 Encrypt path

1. Parse and validate options; open the password source; create the secret.
2. Walk inputs (two passes; ADR-007), rejecting links and unreadable entries; compute `payload_size` and entry count.
3. Derive the key (Argon2id with the header's salt and parameters); init `secretstream`, write its 24-byte header
   into the container header.
4. Write the 64-byte header, then push the metadata record (AAD = header).
5. For each entry: write the entry header, then stream file data through zstd → BLAKE2b → secretstream `MESSAGE`
   records of ≤ 1 MiB plaintext.
6. Push the empty `FINAL` record; `fsync`; rename into place (no overwrite unless forced).

### 6.5 Decrypt path

1. Read **exactly** 64 bytes; validate version, suite, KDF bounds, reserved fields — **before** the KDF.
2. Read `meta_len` (≤ 64 KiB) of metadata ciphertext; derive the key; pull and authenticate metadata with the
   header as AAD.
3. Choose the destination from `-o` or the archive stem — never from metadata. Create a fresh temp directory.
4. Pull records one at a time; reject any tag other than `MESSAGE`/`FINAL`; decompress with a 23-bit window cap;
   hash and write; verify `payload_size` as data arrives.
5. Require `FINAL`; reject trailing bytes; compare the digest; `fsync`; rename the temp tree into place.

---

## 7. Architecture decisions

#### ADR-001 — Break the format; do not read 0.5.x files
**Status:** Accepted.
**Context:** The defects (version-in-magic, nonce layout, framing, header authentication) are structural.
**Decision:** v1 defines a new container and rejects old files with `FENC_E_UNSUPPORTED` and a message pointing to
the Python tool.
**Alternatives:** Auto-detect both formats (doubles the parser and the fuzz surface); a converter tool (extra
project).
**Consequences:** Clean format, smaller parser. Users must keep the Python tool for old archives.
**Trade-off:** Short-term inconvenience for long-term correctness.

#### ADR-002 — `crypto_secretstream_xchacha20poly1305` instead of raw AES-GCM
**Status:** Accepted.
**Context:** Hand-built nonces caused SEC-03/SEC-04/SEC-05.
**Decision:** Use libsodium secretstream; it provides a 24-byte nonce, an internal 64-bit counter, and explicit
`MESSAGE`/`FINAL` tags, with the 64-byte header as AAD on every push/pull.
**Alternatives:** OpenSSL AES-256-GCM (fastest, but we would re-implement exactly the framing that failed);
XChaCha20-Poly1305 without secretstream (still hand-rolled ordering).
**Consequences:** ~1–3 GB/s on AVX2, no FIPS, misuse-resistant API.
**Trade-off:** No AES-NI peak throughput; correctness wins for a file format.

#### ADR-003 — Store KDF parameters in the header
**Status:** Accepted.
**Context:** Constants in code freeze the format and make cost tuning impossible.
**Decision:** Store `kdf_id`, `t`, `m_kib`, `p`, and the 16-byte salt in the header; validate ranges on read.
**Alternatives:** Fixed parameters (brittle); parameters in metadata (unauthenticated until after KDF).
**Consequences:** Future cost increases remain readable by old files.
**Trade-off:** A malicious file can request up to 1 GiB of Argon2 memory; the cap bounds the damage.

#### ADR-004 — One validated entry stream instead of ZIP/TAR
**Status:** Accepted.
**Context:** SEC-02 and the memory cost of archives.
**Decision:** A TLV entry stream (`type, name_len, name, mode, attrs, mtime, size, data`) inside the encrypted
payload; no archive library, no links, no devices.
**Alternatives:** ZIP + `filter="data"` (still a large parser and an extraction API); TAR + manual validation
(easy to miss a member type).
**Consequences:** Small parser, streaming, fuzzable, path validation in one place.
**Trade-off:** Not openable by generic tools; `fenc decrypt` is required.

#### ADR-005 — C11, not C23
**Status:** Accepted.
**Context:** The stated goals are low-level discipline, minimal binary, and top performance.
**Decision:** C11 with `-std=c11`, no compiler extensions in portable code, 32/64-bit, 8-bit bytes, explicit
little-endian codecs.
**Alternatives:** C23 (toolchain and libc gaps, no needed feature); C++23 (bigger binary, more complexity, still
unsafe); Rust (memory-safe, but different learning goal and a larger binary).
**Consequences:** Maximum control and the smallest dependency set; the team owns memory safety. The core can build
freestanding; OS services stay behind `src/io`.
**Trade-off:** Parser bugs are on us — mitigated by a small parser, fuzzing from M2, and sanitizers (N12). 32-bit
targets add `size_t` truncation checks and a required 32-bit CTest job.

#### ADR-006 — Pure library, thin CLI, no global state
**Status:** Accepted.
**Context:** REL-09 and SEC-10: import-time settings and logging made behavior non-reproducible.
**Decision:** No configuration file, no logging inside the library, no environment reads, no globals. Options are
explicit; diagnostics are returned to the caller; the CLI formats them.
**Alternatives:** Keep a settings file (convenient, non-reproducible); log to a file (leaks paths).
**Consequences:** Deterministic, testable, embeddable.
**Trade-off:** Users cannot set defaults persistently; that is a deliberate MVP scope cut.

#### ADR-007 — Two-pass walk, streaming encryption
**Status:** Accepted.
**Context:** `payload_size` and the digest must be known before writing the header; archives must not buffer.
**Decision:** Pass 1 stats and validates, computing sizes; pass 2 streams and re-checks size/mtime, truncating
reads at the recorded size and failing on change.
**Alternatives:** Single pass with `payload_size = 0` (no progress, weaker checks); archive to temp (doubles I/O
and disk).
**Consequences:** Exact progress and bounds; one extra directory walk.
**Trade-off:** ~1–3 s per million files on NTFS; acceptable.

#### ADR-008 — Platform allocator plus an arena, not mimalloc
**Status:** Accepted (revised from the first draft).
**Context:** The workload allocates three large buffers and a small parse tree; allocation is not hot.
**Decision:** Use libc `malloc` for the buffers and a bump arena for parsing; no third-party allocator in v1.
Keep the allocator behind internal wrappers so mimalloc can be enabled later if profiling justifies it.
**Alternatives:** mimalloc/jemalloc/tcmalloc (10–20% on allocation-heavy multithreaded workloads; +100 KB–5 MB
and a new failure mode here).
**Consequences:** Fewer dependencies, smaller binary.
**Trade-off:** No allocator-level hardening; large buffers are page-aligned and `madvise`-friendly anyway.

#### ADR-009 — No `--chunk-size` CLI flag
**Status:** Accepted.
**Context:** REL-02: a user-visible chunk size produced silent data loss.
**Decision:** The record size is a library constant (1 MiB); `fenc_opts.chunk_size` exists for tests/embedders and
is validated (`0` = default, else 64 KiB–8 MiB, multiple of 4 KiB). No CLI flag.
**Alternatives:** Keep the flag with validation (still a footgun, still more tests).
**Consequences:** Removes an entire bug class and simplifies the CLI.
**Trade-off:** No tuning for very low-memory devices; 1 MiB is already small.

#### ADR-010 — NFC normalization in the CLI only
**Status:** Accepted.
**Context:** The same password typed on different platforms/IMEs can differ in Unicode normalization, producing
different keys.
**Decision:** The CLI applies NFC (utf8proc) before handing bytes to the library; the library treats bytes verbatim.
This is locked now and documented in FORMAT.md, because adding it later changes every derived key.
**Alternatives:** No normalization (age-style; simple, but a permanent UX papercut); NFKC (changes password
semantics too aggressively).
**Consequences:** Consistent keys across input methods.
**Trade-off:** One more dependency, and other implementations must match; documented.

#### ADR-011 — Atomic, non-overwriting writes
**Status:** Accepted.
**Context:** REL-03/REL-04: silent overwrite and valid-looking truncated archives.
**Decision:** Write to `dest.tmp.<rand>` in the destination directory; flush/fsync it; publish with a platform
no-replace primitive (Linux/Android `renameat2(RENAME_NOREPLACE)`, macOS/iOS `renamex_np(RENAME_EXCL)`,
Windows `MoveFileExW` without replace, hard-link fallback for files). Refuse to replace unless `--force`; use
`ReplaceFileW` only for an existing file on Windows. macOS/iOS use `F_FULLFSYNC` for data.
**Alternatives:** Direct write (current behavior); write-then-copy (not atomic); plain `rename(2)` (silently
replaces an existing destination).
**Consequences:** No partial outputs; crash-safe; no race that overwrites `dest`.
**Trade-off:** Requires free space for the temp file and same-volume temp placement. Platforms without an atomic
no-replace directory primitive fail closed for tree publication rather than take a replacement race.

#### ADR-012 — Metadata is data, never a path
**Status:** Accepted.
**Context:** SEC-01: authenticated does not mean trusted.
**Decision:** Output names come from `-o` or the archive stem. Metadata names are display-only, JSON-escaped, and
validated for the entry stream as relative components; absolute paths, drive letters, `..`, UNC, reserved names,
and control characters are rejected on both write and read.
**Alternatives:** Sanitize the metadata name (still attacker-influenced, still surprising); prompt per file (bad UX).
**Consequences:** Eliminates arbitrary writes and makes behavior predictable.
**Trade-off:** A single-file archive cannot restore its original name automatically; the `.fenc` stem is used.

#### ADR-013 — Platform tiers: desktop CLI, mobile library, freestanding core
**Status:** Accepted.
**Context:** The library must build on Linux, FreeBSD, macOS, Windows, Android, and iOS, with embedded as a
best-effort target. These platforms differ in filesystem semantics, terminal APIs, entropy sources, and memory
budgets.
**Decision:** Support three tiers (SPEC §1.1). Keep `src/core` free of OS calls and use explicit little-endian
codecs; keep filesystem/console code in `platform_posix.c` / `platform_win32.c`; build the CLI only on desktop
(`FENC_BUILD_CLI=OFF` elsewhere); make zstd optional (`FENC_WITH_ZSTD=OFF`); treat the 256 MiB KDF default as a
desktop default and return `FENC_E_NOMEM` rather than weakening stored parameters. Tier 3 is compile-only: a
memory-backed API is required before embedded is a supported archiver.
**Alternatives:** Desktop-only (smaller scope, fails the requirement); POSIX-only (drops Windows); one universal
binary (impossible across these ABIs).
**Consequences:** A 32-bit CTest job, FreeBSD/Android/iOS CI, and platform-specific atomic-publication code. The
core remains testable from memory buffers and fuzzable without a filesystem.
**Trade-off:** More CI and platform edge cases; mobile apps cannot shell out to the CLI; embedded remains a
portability target, not a shipping product, in v1.

---

## 8. Numbers, failure modes, and rollout

### 8.1 Cost model (per 1 GiB file, desktop NVMe)

| Stage | Time | Notes |
|---|---|---|
| Argon2id 256 MiB, t=3, p=1 | 0.5–1.0 s | once per archive, not per file |
| zstd level 3 | 1.7–3.3 s | 300–600 MB/s; less for incompressible data |
| XChaCha20-Poly1305 | 0.3–0.7 s | 1.5–3 GB/s with AVX2 |
| Read + write | 0.6–1.0 s | 2–3 GB/s NVMe; 80–150 MB/s HDD |
| **Total** | **3–5 s** | I/O-bound; HDD ≈ 15–25 s |

Binary (estimate, verify at M1): libsodium 250–400 KB + zstd 600–800 KB + our code 60–100 KB → **1.0–1.3 MB**
stripped with LTO; +utf8proc/yyjson ≈ 1.3–1.6 MB.

Overhead: 64 B header + ~100 B metadata + 21 B per 1 MiB record ≈ **0.002%**. A million-file tree adds 27 B + name
per entry (~50 MB for 100-byte names) and one extra walk.

### 8.2 Failure modes

| Failure | Detection | Behavior |
|---|---|---|
| Wrong password | GCM tag on metadata | `FENC_E_AUTH`, exit 3, no output |
| Truncated archive | Missing FINAL / short record | `FENC_E_AUTH`, exit 3, temp removed |
| Bit flip anywhere | AEAD tag | `FENC_E_AUTH`, exit 3 |
| Reordered/spliced records | secretstream counter | `FENC_E_AUTH`, exit 3 |
| Tag substitution (PUSH/REKEY) | Explicit tag check | `FENC_E_FORMAT`, exit 4 |
| Old format | Magic/version | `FENC_E_UNSUPPORTED`, exit 6, migration hint |
| Future version | `fmt_version` | `FENC_E_UNSUPPORTED`, exit 6 |
| Huge claimed length | Header validation | `FENC_E_FORMAT`, exit 4, before allocation |
| Disk full | Write/`fsync` | `FENC_E_IO`, exit 5, temp removed, destination untouched |
| Crash/power loss | Nothing to detect | Destination absent or old; a `dst.tmp.<hex>` orphan may remain (never named `dst`) |
| File changed during read | Size/mtime recheck | `FENC_E_IO`, exit 5 |
| Path escape in entry | Validation | `FENC_E_FORMAT`, exit 4 |
| Existing destination | `O_EXCL`/rename | `FENC_E_EXISTS`, exit 2, unless `--force` |
| Decompression bomb | Window cap + `payload_size` | `FENC_E_FORMAT`, bounded memory |
| Interrupted by user | SIGINT | temp removed, exit 130 |

### 8.3 Capacity and scale

The design is constant-memory, so "10×" means 10× time, not 10× RAM. At 1 TB the only new concern is the two-pass
walk and the 64-bit sizes (already 64-bit). At 100× (100 TB), resume and index are needed; explicitly out of scope
and documented. There is no server, no QPS, and no availability SLO: the relevant SLO is **zero silent data loss**,
enforced by tests, not monitoring.

### 8.4 Rollout and migration

No state, no service, no migration. Ship a standalone binary; old files fail with an actionable message. Provide
`docs/MIGRATION.md` describing decrypt-with-Python → re-encrypt-with-v1. Rollback is "use the previous binary" for
new files; v1 never modifies inputs.

### 8.5 Why the distributed-systems playbook does not apply

This is a single-user, single-process, offline CLI: no services, no network, no database, no shared state, no
multi-tenancy. Circuit breakers, sagas, service discovery, distributed tracing, blue/green deploys, and per-service
databases have no meaning here and would be over-engineering (explicitly rejected). What does transfer from that
discipline:

- **Bounded everything** at the I/O boundary (buffers, lengths, memory) — the bulkhead idea applied to RAM.
- **Explicit failure semantics** (exit codes, error taxonomy) — the CLI equivalent of correlation IDs.
- **Atomic state transitions** (temp + rename) — the single-node version of a transaction.
- **Failure-mode thinking** (§8.2) and **observability of errors** (`--json`, stable messages).

---

## 9. Language and library choices

### 9.1 Should you change language?

| | C11 | C++23 | Rust | Go | Zig |
|---|---|---|---|---|---|
| Static binary (est.) | 1.0–1.3 MB | 1.5–2.5 MB | 1.2–1.6 MB | 2–5 MB | 0.8–1.5 MB |
| Runtime safety | Manual | Manual (RAII helps leaks, not UB) | Memory-safe | Memory-safe + GC | Manual + safety features |
| Crypto/compression FFI | Native | Native | Excellent (`-sys` crates) | cgo, awkward | Native C ABI |
| Learning cost for you | Goal | High, little payoff | High but valuable | Low | Medium, immature |
| Ecosystem for this task | Small but sufficient | Large | Large | Large | Very small |

**Verdict: keep C11.** The stated goals — low-level discipline, smallest binary, top performance — are real, and
the actual performance of this tool is dominated by Argon2 and disk, not by language. The honest risk is memory
safety in the parser; mitigate it with a small parser, fuzzing from M2, and sanitizers, not by switching languages.
**Rust is the rational alternative** if the goal changes to "distribute to non-experts without a hardening
budget": it removes the parser bug class and still meets the size target. C++23 is the worst of both worlds here
(larger binary, more complexity, no safety). Go is ruled out by binary size and cgo. Zig is interesting but too
immature for a format you expect to read in ten years.

### 9.2 Crypto

| Library | Construction | Size | Learning curve | Pros | Cons |
|---|---|---|---|---|---|
| **libsodium** (chosen) | XChaCha20-Poly1305 secretstream, Argon2id, BLAKE2b | ~300 KB | Medium | Misuse-resistant, one API for everything, constant-time, excellent docs | No FIPS; ChaCha not AES-NI |
| OpenSSL 3 | AES-256-GCM, providers | 2–3 MB static | High | Fastest AES-GCM, FIPS | You must build framing/nonce discipline — the exact bug class here |
| mbedTLS | AES-GCM | 300–600 KB | Medium | Small, readable, good for embedded | No Argon2; needs libargon2; slower |
| BearSSL | AES-GCM | <100 KB | Medium | Tiny, constant-time, no allocations | Static buffers, slow, low maintenance |
| wolfSSL | AES-GCM | 300–700 KB | Medium | FIPS, small | GPLv2/commercial; no Argon2 |
| AWS-LC | AES-GCM | Large | High | FIPS, optimized | Heavy build, OpenSSL-like complexity |
| monocypher | XChaCha20-Poly1305, Argon2i | ~50 KB | Low | Single file, audited | Argon2i only (no id), no secretstream |
| libargon2 | Argon2id | ~100 KB | Low | Reference implementation | KDF only; pairs with OpenSSL/mbedTLS |

**Why libsodium:** it is the only option that supplies the *whole* primitive set **and** a misuse-resistant
streaming construction, so the two structural findings disappear by design instead of by careful code review.
On Tier 3 it needs a minimal build and an application-provided hardware RNG; Argon2id memory still has to fit the
device. That is why embedded stays compile-only until a memory-backed API and explicit allocator/RNG ports exist.

### 9.3 Compression

| Library | Ratio | Speed (compress) | Streaming | Verdict |
|---|---|---|---|---|
| **zstd 1.5** (chosen) | High | 300–600 MB/s (L3) | Yes | Best ratio/speed balance, window cap, content size |
| libdeflate | Medium | Very high | No (one-shot) | Fastest DEFLATE, wrong API for streaming |
| zlib-ng | Medium | High | Yes | Drop-in zlib; lower ratio than zstd |
| lz4 | Low (~2.1×) | 400–700 MB/s | Yes | Great for speed; poor for archives |
| brotli | Highest (text) | Slow | Yes | Ratio at 10–50× the CPU cost |
| xz/liblzma | Highest | 1–5 MB/s | Yes | Too slow; complex |

zstd at level 3, `ZSTD_c_contentSizeFlag=1`, `ZSTD_d_windowLogMax=23`, and a pledged source size. `--store`
disables compression for already-compressed inputs.

### 9.4 Allocation

| Allocator | Binary cost | Benefit here | Verdict |
|---|---|---|---|
| **libc malloc + arena** (chosen) | 0 | Large buffers go to `mmap`; parse tree fits an arena | Right-sized |
| mimalloc | ~100 KB | 10–20% on allocation-heavy MT workloads | Optional, not default |
| jemalloc | 2–5 MB | Many-thread scaling | Overkill |
| tcmalloc | 1–2 MB + C++ runtime | Same | Overkill |

"Prefer mimalloc over malloc" is good advice for allocation-heavy servers. This tool allocates three 1 MiB
buffers and a small tree; an allocator swap would add a dependency and a failure mode for no measurable gain.
Revisit only with a profile (ADR-008).

### 9.5 Support libraries

| Need | Choice | Alternative | Why |
|---|---|---|---|
| Tests | Unity + CTest | µnit, greatest | 3 files, no deps, C-friendly |
| Fuzzing | libFuzzer | AFL++ | In-process, fast, coverage-guided |
| Build | CMake 3.25 + Ninja + vcpkg manifest | Meson + Conan | Ubiquitous CI/IDE support, reproducible manifests |
| Unicode NFC | utf8proc (CLI only) | none | Correct password handling; lock the decision now |
| JSON output | yyjson (optional) | 60-line emitter | Correct escaping of hostile filenames |
| Password prompt | `readpassphrase` / Win32 console | `getpass` | No echo, no argv |
| Formatting/analysis | clang-format, clang-tidy (`cert-*`, `bugprone-*`), scan-build | cppcheck | Standard, CI-friendly |
| Supply chain | OSV-Scanner, Dependabot, SBOM | Trivy | Cheap and blocking |

### 9.6 Presets

| Preset | Crypto | KDF | Compression | Allocator | Binary (est.) |
|---|---|---|---|---|---|
| **Balanced** (chosen) | libsodium secretstream | Argon2id 256 MiB, t=3, p=1 | zstd L3 | libc + arena | 1.1–1.5 MB |
| Max performance | OpenSSL AES-256-GCM | libargon2 p=4 | zstd | mimalloc | 2.5–3.5 MB |
| Max security | libsodium + padding | Argon2id 512 MiB, t=4, p=1 | zstd | libc + arena | 1.2–1.6 MB |
| Minimal | libsodium | Argon2id 64 MiB, t=2, p=1 | store only | libc | 0.7–1.0 MB |

The max-performance preset is explicitly **not recommended**: it reintroduces hand-built framing, which is the
root cause of the worst findings.

---

## 10. Roadmap and verification gates

| Milestone | Deliverable | Done when (verifiable) |
|---|---|---|
| M0 | Scaffold, CMake presets, CI (Linux GCC/Clang, macOS, Windows, FreeBSD), boundary check | CI green; a deliberate `#include <stdio.h>` in core fails the build |
| M1 | Header codec + `info` (no crypto) | 64-byte round trip; all 512 single-bit flips rejected; binary size measured |
| M2 | Secretstream single-file encrypt/decrypt + truncation/tamper tests + fuzz header/records | All negative tests exit 3/4; 1 h fuzz clean; ASan clean |
| M3 | Entry stream + two-pass walk + atomic writes + path validation | Path-escape suite passes; crash-injection leaves no destination; RSS ≤ N5 |
| M4 | CLI (no argv password), JSON, exit codes, progress | CLI matrix passes; `password_never_in_argv` test passes |
| M5 | `verify`, `selftest`, digest + `payload_size` checks | Selftest uses real KDF; corrupt archive detected by digest |
| M6 | Hardening + portability: 24 h fuzz × 4 targets, Valgrind, perf gates, 32-bit/Android/iOS/embedded matrix | N4/N5/N12 met on CI hardware; zero leaks; Tier 1/2 green |
| M7 | FORMAT.md, SECURITY.md, MIGRATION.md, PORTABILITY.md, 1.0 | Docs match tests; reproduce build hash; support matrix matches CI |

Total: ~11 working days. No commit or push is part of this task.

---

## Appendix A — Evidence

### A.1 Bandit (2,581 LOC)

```
SEVERITY.HIGH 2, SEVERITY.LOW 9
B202 HIGH/HIGH  src\fenc\io\archiver.py:91   extractall used without validation
B202 HIGH/HIGH  src\fenc\io\archiver.py:105  extractall used without validation
B110 LOW/HIGH   src\fenc\gui\actions.py:139  try/except/pass
B110 LOW/HIGH   src\fenc\gui\widgets.py:339  try/except/pass
B110 LOW/HIGH   src\fenc\io\metadata_windows.py:82  try/except/pass
B105 LOW/MEDIUM src\fenc\gui\languages.py:21,23,93,95,165,167  "password" UI strings
```

Manual triage: the `zipfile` hit (`:91`) is a false positive (Python sanitizes zip member paths); the `tarfile`
hit (`:105`) is real. The B105 hits are translation strings.

### A.2 Secrets

24 `Secret Keyword` hits across 5 test files, all literal fixtures such as `password = "test"`. No API keys,
tokens, or private keys.

### A.3 Dependencies (OSV)

`cryptography 41.0.0`: 20 advisories, including CVE-2023-50782 (Bleichenbacher, fixed 42.0.0), CVE-2023-49083
(PKCS7 NULL deref, fixed 41.0.6), CVE-2024-0727 / CVE-2024-26130 (PKCS12, fixed 42.0.2/42.0.4), plus bundled-OpenSSL
advisories (fixed 41.0.3, 41.0.4, 43.0.1, 48.0.1). None reachable through `AESGCM`/`PBKDF2HMAC` usage.
`PySide2 5.15.2`: no advisories, but EOL and uninstallable on Python 3.12.

### A.4 Probes (verbatim)

```
[1] chunk_size_mb=0: input=100000 encrypted_payload=0 decrypted=0 silent_loss=True
[2] boundary-truncated chunked file decrypted OK: got 2097152 of 3145851 bytes, silent_loss=True
[3] metadata nonce == content nonce: True
    metadata/tag len: 180 same key reused with same nonce
    C_meta XOR C_content == P_meta XOR P_content (keystream reuse): True
    leaked first bytes of plaintext given known meta prefix: True
[4] tampered comp_type on empty file -> decrypt SUCCEEDED; header unauthenticated: True
[5] decrypt over existing file overwrote it: replacement
```

Probe 3 forces `N[8:12] = BE32(1)` to make the collision deterministic (2⁻³² for a random `N` per chunk).
Probe 2 truncates exactly on a record boundary; mid-record truncation is correctly rejected by the GCM tag.

### A.5 Path traversal PoC (new)

```
archive: doc.txt.fenc
decrypt returned: ...\fenc-poc\inner\..\escaped_e6bf9170.txt
escaped outside input dir: True
escaped content: victim plaintext
```

### A.6 Commands

```
bandit -q -r src -f json -o bandit.json
detect-secrets scan --all-files .
pip-audit -r requirements.txt            # failed: PySide2 has no wheel for py3.12
OSV: POST https://api.osv.dev/v1/query   # per pinned package/version
```

---

## Appendix B — Changes from the first draft of this report

Kept honest, because these are decisions, not typos:

1. **Allocator default changed.** mimalloc is no longer in the default stack; the workload is not
   allocation-heavy (ADR-008).
2. **`--chunk-size` removed from the CLI.** It existed only to reproduce a bug; the library constant is safer
   (ADR-009).
3. **`fenc_info` has a fixed 4 KiB name buffer** and no free function; simpler ownership, no heap in the API.
4. **Metadata is explicitly "data, not a path"** and is now an ADR, because it is the highest-impact finding
   (ADR-012).
5. **NFC normalization is locked now**, not left optional; adding it later would change every key (ADR-010).
6. **Nonce-collision probability corrected.** Cross-file collisions do not occur (unique salt per file); the
   per-file risk is `C/2^32`, not a birthday bound across files.
7. **Stream tags are explicitly restricted** to `MESSAGE`/`FINAL`; `PUSH`/`REKEY` are rejected as format errors.
