# Contributing to fenc

Thank you for contributing to `fenc`!

## Requirements
- **C++23** compiler (GCC, Clang, or MSVC)
- **CMake 3.25+** and **Ninja** (or Visual Studio generator on Windows)
- Follow the strict library subset: `-fno-exceptions -fno-rtti` (`/EHs-c- /GR-`), no raw `new`/`delete`, no C-style casts, warnings-as-errors.

## Cryptography Policy
- **No standalone non-PQ algorithms:** Contributions must not add or propose standalone quantum-vulnerable public-key algorithms (e.g., standalone `Ed25519`, `X25519`, RSA, ECDSA, ECDH). Classical curves are permitted only inside standardized hybrid PQ constructions such as `X-Wing` (`X25519 + ML-KEM-768`).
- **Production-grade libraries only:** Do not add `liboqs` or `oqs-provider` as dependencies; prefer `libsodium` and native **OpenSSL 3.5+** for PQ algorithms (`ML-DSA-65`, `SLH-DSA`, `ML-KEM`).

## Architecture Rules
- `src/core/` must remain free of OS, filesystem, console, and `stdio.h` headers. Run CTest to verify the `check_core_boundary` and `core_no_io` gates pass.
- C++23 headers (`include/fenc.hpp` + `include/fenc/*.hpp`) are the primary public API. The C ABI (`include/fenc.h`) is a thin secondary wrapper over the C++23 API.
- Build logic belongs in modular `cmake/*.cmake` files rather than crowding the top-level `CMakeLists.txt`.

## Workflow
1. Make focused, minimal changes in a batch.
2. Run the relevant CMake preset build and `ctest --output-on-failure` with zero warnings.
3. Follow **Conventional Commits** (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `build:`, `chore:`).
4. **Release tags:** Whenever creating a Git release tag `vX.Y.Z`, update `PROJECT_VERSION` in `CMakeLists.txt` to match `X.Y.Z`.

## Code Style & Documentation
- **Public API doc comments (required):** Every public header, class, struct, enum, enumerator, constant, method, and free function under `include/` (`include/fenc.hpp`, `include/fenc.h`, and `include/fenc/*.hpp`) **must** have Doxygen doc comments (`/** ... */` with `@file`, `@brief`, `@param`, `@return`, and `@note`/`@warning` for security invariants).
- **Formatting:** Format C/C++ changes with `clang-format` using the repository [`.clang-format`](.clang-format).
- **Static analysis:** Run `clang-tidy` against your changes using [`.clang-tidy`](.clang-tidy) (tuned for our `-fno-exceptions -fno-rtti` C++23 subset).

## Mandatory Documentation Sync
Any contributor (human or AI agent) **must** update all relevant documentation files in the same change/PR when modifying code, APIs, build options, versions, or scope:
- `README.md` — features, layout, build/test instructions
- `CHANGELOG.md` — record user-facing or structural changes under `[Unreleased]`
- `CONTRIBUTING.md` — if workflow, tooling, or style rules change
- `docs/SPEC.md` — normative specification (update before/with deviations)
- `docs/DEFERRED.md` — track newly deferred or completed roadmap items
- `AGENTS.md` — if repository rules or architecture invariants change
