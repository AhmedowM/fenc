---
title: Contributing
description: How to build, format, test, and contribute to fenc.
---

# Contributing

Contributions are welcome. Before opening a pull request, please follow the repository rules in [`CONTRIBUTING.md`](https://github.com/AhmedowM/fenc/blob/main/CONTRIBUTING.md) and [`AGENTS.md`](https://github.com/AhmedowM/fenc/blob/main/AGENTS.md):

## Requirements

- **Strict C++23:** Library targets build with `-fno-exceptions -fno-rtti` (`/EHs-c- /GR-`) and warnings as errors (`-Werror` / `/WX`).
- **Core boundary:** Never add OS, filesystem, console, or `<cstdio>` dependencies inside `src/core/`. Run `ctest --preset dev` to verify `check_core_boundary` and `core_no_io`.
- **PQ-only rule:** Never add standalone classical public-key algorithms.
- **Documentation:** Every public header and symbol under `include/` must carry Doxygen doc comments (`@brief`, `@param`, `@return`), and docs changes must be kept in sync.
- **Conventional Commits:** Use `feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `build:`, `chore:`.
