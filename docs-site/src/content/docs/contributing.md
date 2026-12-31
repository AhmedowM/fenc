---
title: Contributing
description: Development rules, build checks, and commit conventions for contributing to fenc.
---

# Contributing

Pull requests are welcome. Full repository guidelines live in [`CONTRIBUTING.md`](https://github.com/AhmedowM/fenc/blob/main/CONTRIBUTING.md) and [`AGENTS.md`](https://github.com/AhmedowM/fenc/blob/main/AGENTS.md).

## Checklist before opening a PR

- Build library targets with strict C++23 (`-fno-exceptions -fno-rtti` on GCC/Clang, `/EHs-c- /GR-` on MSVC) and zero warnings.
- Keep `src/core/` free of OS, filesystem, console, and `stdio.h` dependencies (`ctest --preset dev` enforces this automatically).
- Do not introduce standalone non-post-quantum public-key algorithms.
- Add Doxygen comments (`@brief`, `@param`, `@return`) for any new public header or symbol under `include/`.
- Format commits with Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `build:`, `chore:`).
