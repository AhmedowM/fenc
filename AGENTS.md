# AGENTS.md — Repository Rules for AI Agents

## 1. Architecture & Language
- **C++23 is the first-class platform.** Public modular headers live under `include/fenc/*.hpp` with the top-level umbrella `include/fenc.hpp`.
- **C ABI (`include/fenc.h`) is secondary** for distribution and language bindings; it is a thin `extern "C"` wrapper over the C++23 API.
- **Strict C++23 subset** for library code: `-fno-exceptions -fno-rtti` (MSVC `/EHs-c- /GR-`), `std::expected` for error propagation, `std::span` for views, RAII everywhere, no raw `new`/`delete`, no C-style casts, no `using namespace std;` in headers.
- **Clean Architecture dependency rule:**
  - `src/core/` is pure C++23 with **zero OS, filesystem, console, or `stdio.h` dependencies**. Enforced by `tools/check_core.cmake` and the `core_no_io` test.
  - Crypto backends (`src/crypto_sodium/`) implement internal ports (`CryptoPort`) and never leak third-party headers into `include/fenc/*.hpp` or `src/core/`.
  - Optional filesystem adapter (`src/io/`) and desktop CLI (`src/cli/`) sit strictly outside `src/core/`.

## 2. Security Rules (Non-Negotiable)
- **Post-quantum-only cryptography:** Never add, enable, or propose standalone non-PQ-resistant public-key algorithms (e.g., standalone `Ed25519`, `X25519`, RSA, ECDSA, ECDH). Classical curves may only appear inside standardized hybrid PQ constructions such as `X-Wing` (`X25519 + ML-KEM-768`).
- **Production-grade crypto libraries only:** Do not depend on `liboqs` or `oqs-provider` (explicitly discouraged for production by OQS). Prefer `libsodium` and native **OpenSSL 3.5+** implementations for PQ algorithms (`ML-DSA-65`, `SLH-DSA`, `ML-KEM`).
- Authenticate the full metadata header + stream header as AAD on every record.
- Never silently downgrade or retry weaker KDF parameters; enforce `max_mem_kib` before allocation.
- Wipe every secret buffer on drop (`fenc_memzero` / `sodium_memzero`). Never store passwords or keys in `std::string`.
- Never accept passwords on argv or from environment variables.
- Cap every length read from untrusted input before reading or allocating.

## 3. Build & CMake Organization
- Top-level `CMakeLists.txt` stays minimal and delegates to modular `cmake/*.cmake` files (`version.cmake`, `warnings.cmake`, `core.cmake`, `c_api.cmake`, `io.cmake`, `cli.cmake`, `tests.cmake`).
- Version resolution lives in `cmake/version.cmake` and configures `version.hpp.in`:
  - Prefers Git tag `vX.Y.Z`.
  - Falls back to CMake `PROJECT_VERSION` when no tag exists.
  - **Whenever creating a Git release tag `vX.Y.Z`, `PROJECT_VERSION` in `CMakeLists.txt` MUST be updated to match.**
- Warnings are errors (`/WX` on MSVC, `-Werror` on GCC/Clang).

## 4. Commits, Versioning & Milestones
- Use **Conventional Commits** (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `build:`, `chore:`).
- Work in small verified batches; build and run CTest before committing each batch.
- At major milestones (e.g., core complete), **stop and ask the user** before creating a version tag.

## 5. Mandatory Documentation Sync
- **Public API doc comments (required):** Every public header, class, struct, enum, enumerator, constant, method, and free function under `include/` (`include/fenc.hpp`, `include/fenc.h`, and `include/fenc/*.hpp`) **must** carry clear Doxygen doc comments (`/** ... */`, `@file`, `@brief`, `@param`, `@return`, `@note`/`@warning` for security invariants).
- **Formatting & static analysis:** Keep code formatted with `.clang-format` and clean against `.clang-tidy` (C++23 `-fno-exceptions -fno-rtti` checks).
- Whenever a change alters public APIs, behavior, architecture, build options, versions, or deferred scope, **you MUST update all affected files in the same batch**:
  - `README.md` (overview, features, build/test commands, usage)
  - `CHANGELOG.md` (under `[Unreleased]` or the new version heading)
  - `CONTRIBUTING.md` (if build, tooling, or contribution rules change)
  - `docs/SPEC.md` (normative specification — edit before/with any deviation)
  - `docs/DEFERRED.md` (when a deferred item is implemented, changed, or newly deferred)
  - `AGENTS.md` (if architecture or agent rules change)
