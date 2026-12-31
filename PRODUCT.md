# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

Custom Astro static site in `docs-site/` (matching `AhmedowM/kanariv`'s architecture), deployed to GitHub Pages (`https://ahmedowm.github.io/fenc/`).

## Users

1. **C++23 / C / systems developers** evaluating and integrating `fenc` into desktop, server, mobile (Android/iOS), embedded, or WebAssembly applications.
2. **CLI and security-conscious users** encrypting files, backups, archives, or secrets locally via the `fenc` CLI or directly in the browser without uploading data.

## Product Purpose

Provide a clear, fast, self-contained documentation site and interactive client-side cryptography workbench for `fenc` — a misuse-resistant, post-quantum-ready C++23 streaming encryption library.

## Positioning

`fenc` is a zero-OS-dependency C++23 core (`-fno-exceptions -fno-rtti`) with post-quantum-only public-key cryptography (`X-Wing`, `ML-DSA-65`, `SLH-DSA`), five versioned authenticated wire formats (`FENC`, `FSK2`, `FENV`, `FARC`, `FSIG`), a C11 ABI, and browser-native WebAssembly + WebCrypto bindings. The docs site lets developers both read the generated Doxygen API reference and immediately test local encryption/decryption right in the browser with zero network transmission.

## Operating Context

- Repository: `https://github.com/AhmedowM/fenc`
- Built via `npm run build` in `docs-site/` using Doxygen XML generated from `include/`.
- Hosted on GitHub Pages via `.github/workflows/docs-site.yml`.
- Client-side tool runs 100% locally in-browser using the `fenc` Emscripten WASM module (`FENC` streaming: password/Argon2id, raw 256-bit key, post-quantum hybrid X-Wing, Base64/Armor) and zero-dependency WebCrypto (`FSK2` AES-256-GCM).

## Capabilities and Constraints

- Dual light/dark theme with instant `light-dark()` switching and fallback.
- Static Doxygen XML → JSON API reference covering all 25 public headers under `include/`.
- Full client-side search (`Cmd/Ctrl+K` modal + `/search/` page).
- Prebuilt release artifact listing with SHA-256 checksums on `/download/`.
- Interactive client-side encrypt/decrypt tool on `/tool/` that never transmits plaintext, passwords, or keys over the network and wipes secret buffers after use.
- Strict PQ-only security posture: never advertise or offer standalone non-PQ public-key algorithms.

## Brand Commitments

- Distinct `fenc` visual identity (dark-first cryptographic palette + dual light/dark theme) matching `kanariv`'s layout discipline and engineering clarity.
- No marketing fluff, no invented testimonials, no fabricated benchmarks — cite real measured numbers from `docs/BENCHMARKS.md` and real wire formats from `docs/SPEC.md`.

## Evidence on Hand

- `README.md`, `docs/SPEC.md`, `docs/BENCHMARKS.md`, `docs/DEFERRED.md`, `CHANGELOG.md`, `CONTRIBUTING.md`
- 25 documented public headers under `include/` (`include/fenc.h`, `include/fenc.hpp`, `include/fenc/*.hpp`)
- `bindings/wasm/index.mjs`, `bindings/wasm/webcrypto.mjs`, `bindings/wasm/fenc.d.ts`, `bindings/wasm/webcrypto.d.ts`

## Product Principles

- **Zero-trust client-side execution:** The browser tool proves `fenc`'s value immediately while keeping 100% of data and keys on the user's machine.
- **Documentation as code:** API docs come straight from Doxygen XML of `include/`, and prose stays grounded in `docs/SPEC.md` and `docs/BENCHMARKS.md`.
- **Precision over ornament:** Clean hierarchy, high-contrast typography, semantic browser UI theming, and restrained motion.
