#!/usr/bin/env python3
"""Generate single-header + single-source amalgamation for fenc.

Produces:
  <out>/fenc.hpp  - Public C++23 header (core always included; optional layers guarded by macros)
  <out>/fenc.cpp  - Implementation unit (compile once and link; zero external deps in lite mode)

Optional feature macros when compiling fenc.cpp / including fenc.hpp:
  FENC_WITH_SODIUM    - libsodium backend + Engine::make_default
  FENC_BUILD_C_API    - C11 ABI wrapper (fenc.h)
  FENC_BUILD_FS       - atomic Win32/POSIX FileEngine (fenc::io)
  FENC_BUILD_ARCHIVE  - Entry-Stream v1 archive layer (fenc::archive)
  FENC_BUILD_ENVELOPE - multi-recipient X-Wing envelope (fenc::envelope)
  FENC_WITH_OPENSSL   - native OpenSSL 3.5+ Signer, ML-KEM, AES-256-GCM & multi-lane Argon2id
  FENC_WITH_ZSTD      - streaming zstd compression (fenc::compress)
  FENC_BUILD_ECC      - pure C++23 GF(2^8) Reed-Solomon (fenc::ecc)
  FENC_BUILD_SEEKABLE - seekable / parallel chunked AEAD (fenc::seekable)
  FENC_BUILD_ASYNC    - reusable ThreadPoolExecutor & async offload (fenc::async)
"""

from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent

INTERNAL_INCLUDE_RE = re.compile(
    r'^\s*#\s*include\s*(?:<fenc(?:/[^>]+|\.hpp|\.h)>|"(?:\.\./)?[^"]+\.(?:hpp|h)")\s*$'
)
SYSTEM_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*<([^>]+)>\s*$')

IF_OPEN_RE = re.compile(r'^\s*#\s*(?:if|ifdef|ifndef)\b')
IF_CLOSE_RE = re.compile(r'^\s*#\s*endif\b')

GUARD_IFNDEF_RE = re.compile(r'^\s*#\s*ifndef\s+(FENC_[A-Z0-9_]+)\s*$')
GUARD_DEFINE_RE = re.compile(r'^\s*#\s*define\s+(FENC_[A-Z0-9_]+)\s*$')

# Headers that must stay in-place because preceding #define macros control them
# (e.g., WIN32_LEAN_AND_MEAN / NOMINMAX before <windows.h>).
IN_PLACE_SYSTEM_HEADERS = frozenset({"windows.h"})


def resolve_version(explicit: str | None) -> tuple[str, int, int, int, str]:
    ver = explicit
    if not ver:
        cmake_txt = (ROOT / "CMakeLists.txt").read_text(encoding="utf-8")
        m = re.search(r"VERSION\s+(\d+)\.(\d+)\.(\d+)", cmake_txt)
        if not m:
            raise RuntimeError("Could not parse PROJECT_VERSION from CMakeLists.txt")
        ver = f"{m.group(1)}.{m.group(2)}.{m.group(3)}"
    major, minor, patch = (int(x) for x in ver.split("."))
    try:
        commit = subprocess.check_output(
            ["git", "rev-parse", "--short=8", "HEAD"],
            cwd=ROOT,
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except (subprocess.SubprocessError, OSError):
        commit = "unknown"
    return ver, major, minor, patch, commit


def render_version_hpp(ver: str, major: int, minor: int, patch: int, commit: str) -> str:
    tpl = (ROOT / "include/fenc/version.hpp.in").read_text(encoding="utf-8")
    rendered = (
        tpl.replace("@FENC_VERSION_MAJOR@", str(major))
        .replace("@FENC_VERSION_MINOR@", str(minor))
        .replace("@FENC_VERSION_PATCH@", str(patch))
        .replace("@FENC_VERSION_STRING@", ver)
        .replace("@FENC_VERSION_COMMIT@", commit)
        .replace("@FENC_VERSION_FULL_STRING@", f"{ver}-{commit}")
    )
    if "@FENC_" in rendered:
        raise RuntimeError("Unreplaced @FENC_*@ template placeholder in version.hpp.in")
    return rendered


def process_unit(text: str, hoist_system_includes: bool = True) -> tuple[set[str], str]:
    """Strip outermost header guard, drop internal includes, and optionally hoist
    unconditional (depth-0) system `#include <...>` directives.

    Conditional `#include <...>` inside `#if`/`#ifdef`/`#ifndef` blocks (such as
    SIMD intrinsics or platform headers) and headers in IN_PLACE_SYSTEM_HEADERS
    are preserved verbatim at their exact location.
    """
    lines = text.splitlines()
    for i, line in enumerate(lines):
        if line.strip() == "" or line.lstrip().startswith(("/*", "*", "//")):
            continue
        m = GUARD_IFNDEF_RE.match(line)
        if m:
            guard = m.group(1)
            if i + 1 < len(lines) and GUARD_DEFINE_RE.match(lines[i + 1]):
                lines[i] = ""
                lines[i + 1] = ""
                for j in range(len(lines) - 1, i + 1, -1):
                    if lines[j].strip().startswith("#endif"):
                        if guard in lines[j] or j == len(lines) - 1:
                            lines[j] = ""
                            break
        break

    hoisted: set[str] = set()
    out: list[str] = []
    if_depth = 0
    for line in lines:
        if IF_OPEN_RE.match(line):
            if_depth += 1
            out.append(line)
            continue
        if IF_CLOSE_RE.match(line):
            if_depth = max(0, if_depth - 1)
            out.append(line)
            continue
        if INTERNAL_INCLUDE_RE.match(line):
            continue
        if hoist_system_includes and if_depth == 0:
            sm = SYSTEM_INCLUDE_RE.match(line)
            if sm and sm.group(1) not in IN_PLACE_SYSTEM_HEADERS:
                hoisted.add(sm.group(1))
                continue
        out.append(line)

    # Collapse runs of 3+ blank lines created by include removal.
    cleaned: list[str] = []
    blank_run = 0
    for line in out:
        if line.strip() == "":
            blank_run += 1
            if blank_run <= 1:
                cleaned.append("")
        else:
            blank_run = 0
            cleaned.append(line)
    return hoisted, "\n".join(cleaned).strip() + "\n"


def read_unit(rel: str, hoist_system_includes: bool = True) -> tuple[set[str], str]:
    return process_unit((ROOT / rel).read_text(encoding="utf-8"), hoist_system_includes)


def format_includes(headers: set[str]) -> list[str]:
    if not headers:
        return []
    return [f"#include <{h}>" for h in sorted(headers)] + [""]


def build_header(ver: str, major: int, minor: int, patch: int, commit: str) -> tuple[str, set[str]]:
    core_sources: list[tuple[str, str]] = [
        ("include/fenc/version.hpp (generated)", render_version_hpp(ver, major, minor, patch, commit)),
        ("include/fenc/limits.hpp", (ROOT / "include/fenc/limits.hpp").read_text(encoding="utf-8")),
        ("include/fenc/error.hpp", (ROOT / "include/fenc/error.hpp").read_text(encoding="utf-8")),
        ("include/fenc/types.hpp", (ROOT / "include/fenc/types.hpp").read_text(encoding="utf-8")),
        ("include/fenc/ports.hpp", (ROOT / "include/fenc/ports.hpp").read_text(encoding="utf-8")),
        ("include/fenc/secret.hpp", (ROOT / "include/fenc/secret.hpp").read_text(encoding="utf-8")),
        ("include/fenc/buffer.hpp", (ROOT / "include/fenc/buffer.hpp").read_text(encoding="utf-8")),
        ("include/fenc/engine.hpp", (ROOT / "include/fenc/engine.hpp").read_text(encoding="utf-8")),
        ("include/fenc/session.hpp", (ROOT / "include/fenc/session.hpp").read_text(encoding="utf-8")),
        ("include/fenc/kdf.hpp", (ROOT / "include/fenc/kdf.hpp").read_text(encoding="utf-8")),
        ("include/fenc/packet.hpp", (ROOT / "include/fenc/packet.hpp").read_text(encoding="utf-8")),
        ("include/fenc/ratchet.hpp", (ROOT / "include/fenc/ratchet.hpp").read_text(encoding="utf-8")),
        ("include/fenc/armor.hpp", (ROOT / "include/fenc/armor.hpp").read_text(encoding="utf-8")),
        ("include/fenc/backend.hpp", (ROOT / "include/fenc/backend.hpp").read_text(encoding="utf-8")),
    ]

    core_includes: set[str] = set()
    core_sections: list[tuple[str, str]] = []
    for label, raw in core_sources:
        incs, body = process_unit(raw, hoist_system_includes=True)
        core_includes |= incs
        core_sections.append((label, body))

    # Optional header groups (consecutive headers sharing a macro are grouped once).
    optional_groups: list[tuple[str, list[str]]] = [
        ("FENC_BUILD_FS", ["include/fenc/io.hpp"]),
        ("FENC_BUILD_ARCHIVE", ["include/fenc/archive.hpp"]),
        ("FENC_BUILD_ENVELOPE", ["include/fenc/envelope.hpp"]),
        ("FENC_WITH_OPENSSL", ["include/fenc/sign.hpp", "include/fenc/mlkem.hpp"]),
        ("FENC_WITH_ZSTD", ["include/fenc/compress.hpp"]),
        ("FENC_BUILD_ECC", ["include/fenc/ecc.hpp"]),
        ("FENC_BUILD_SEEKABLE", ["include/fenc/seekable.hpp"]),
        ("FENC_BUILD_ASYNC", ["include/fenc/async.hpp"]),
        ("FENC_BUILD_C_API", ["include/fenc.h"]),
    ]

    parts = [
        f"// fenc {ver} (commit {commit}) - amalgamated public header",
        "// Generated by tools/amalgamate.py. Do not edit by hand.",
        "#ifndef FENC_AMALGAMATED_HPP",
        "#define FENC_AMALGAMATED_HPP",
        "",
        *format_includes(core_includes),
    ]
    for label, content in core_sections:
        parts.append(f"// ===== {label} =====")
        parts.append(content)

    for macro, rels in optional_groups:
        grp_includes: set[str] = set()
        grp_sections: list[tuple[str, str]] = []
        for rel in rels:
            incs, body = read_unit(rel, hoist_system_includes=True)
            grp_includes |= incs
            grp_sections.append((rel, body))
        extra_includes = grp_includes - core_includes
        parts.append(f"#ifdef {macro}")
        if extra_includes:
            parts.extend(format_includes(extra_includes))
        for rel, body in grp_sections:
            parts.append(f"// ===== {rel} =====")
            parts.append(body)
        parts.append(f"#endif // {macro}")
        parts.append("")

    parts.append("#endif // FENC_AMALGAMATED_HPP\n")
    return "\n".join(parts), core_includes


def build_source(ver: str, commit: str, header_includes: set[str]) -> str:
    core_units = [
        "src/core/codec.hpp",
        "src/core/header.hpp",
        "src/core/framing.hpp",
        "src/core/error.cpp",
        "src/core/buffer.cpp",
        "src/core/header.cpp",
        "src/core/framing.cpp",
        "src/core/stream.cpp",
        "src/core/session.cpp",
        "src/core/kdf.cpp",
        "src/core/packet.cpp",
        "src/core/ratchet.cpp",
        "src/core/armor.cpp",
        "src/common/wire.hpp",
    ]
    core_src_includes: set[str] = set()
    core_sections: list[tuple[str, str]] = []
    for rel in core_units:
        incs, body = read_unit(rel, hoist_system_includes=True)
        core_src_includes |= incs
        core_sections.append((rel, body))

    base_includes = header_includes | core_src_includes
    top_cpp_includes = core_src_includes - header_includes

    parts = [
        f"// fenc {ver} (commit {commit}) - amalgamated implementation source",
        "// Generated by tools/amalgamate.py. Do not edit by hand.",
        '#include "fenc.hpp"',
        "",
        *format_includes(top_cpp_includes),
    ]
    for rel, body in core_sections:
        parts.append(f"// ===== {rel} =====")
        parts.append(body)

    # OpenSSL 3.5+ units share ossl_util.hpp; placed before sodium_backend.cpp so
    # Backend::get_default() can route AeadId::Aes256Gcm and multi-lane Argon2id.
    openssl_units = [
        "src/sign_openssl/ossl_util.hpp",
        "src/sign_openssl/sign_openssl.cpp",
        "src/sign_openssl/mlkem_openssl.cpp",
        "src/crypto_openssl/openssl_backend.hpp",
        "src/crypto_openssl/openssl_backend.cpp",
    ]
    ossl_incs: set[str] = set()
    ossl_sections: list[tuple[str, str]] = []
    for rel in openssl_units:
        incs, body = read_unit(rel, hoist_system_includes=True)
        ossl_incs |= incs
        ossl_sections.append((rel, body))

    parts.append("#ifdef FENC_WITH_OPENSSL")
    parts.extend(format_includes(ossl_incs - base_includes))
    for rel, body in ossl_sections:
        parts.append(f"// ===== {rel} =====")
        parts.append(body)
    parts.append("#endif // FENC_WITH_OPENSSL\n")

    optional_units: list[tuple[str, str]] = [
        ("FENC_WITH_SODIUM", "src/crypto_sodium/sodium_backend.cpp"),
        ("FENC_BUILD_ARCHIVE", "src/archive/archive.cpp"),
        ("FENC_BUILD_ENVELOPE", "src/envelope/envelope.cpp"),
        ("FENC_WITH_ZSTD", "src/compress/compress.cpp"),
        ("FENC_BUILD_ECC", "src/ecc/ecc.cpp"),
        ("FENC_BUILD_SEEKABLE", "src/seekable/seekable.cpp"),
        ("FENC_BUILD_ASYNC", "src/async/async.cpp"),
    ]
    for macro, rel in optional_units:
        incs, body = read_unit(rel, hoist_system_includes=True)
        parts.append(f"#ifdef {macro}")
        parts.extend(format_includes(incs - base_includes))
        parts.append(f"// ===== {rel} =====")
        parts.append(body)
        parts.append(f"#endif // {macro}")
        parts.append("")

    # Secondary C11 ABI wrapper placed after all optional layers so feature macros are wired.
    c_api_incs, c_api_body = read_unit("src/api/fenc_api.cpp", hoist_system_includes=True)
    parts.append("#ifdef FENC_BUILD_C_API")
    parts.extend(format_includes(c_api_incs - base_includes))
    for feat_macro, c_macro in (
        ("FENC_WITH_OPENSSL", "FENC_C_API_HAS_SIGN"),
        ("FENC_WITH_OPENSSL", "FENC_C_API_HAS_MLKEM"),
        ("FENC_BUILD_ENVELOPE", "FENC_C_API_HAS_ENVELOPE"),
        ("FENC_WITH_ZSTD", "FENC_C_API_HAS_COMPRESS"),
        ("FENC_BUILD_ECC", "FENC_C_API_HAS_ECC"),
        ("FENC_BUILD_SEEKABLE", "FENC_C_API_HAS_SEEKABLE"),
    ):
        parts.append(f"#if defined({feat_macro}) && !defined({c_macro})")
        parts.append(f"#define {c_macro} 1")
        parts.append("#endif")
    parts.append("// ===== src/api/fenc_api.cpp =====")
    parts.append(c_api_body)
    parts.append("#endif // FENC_BUILD_C_API\n")

    # Filesystem adapter selects Win32 or POSIX implementation + pipelined double-buffered I/O.
    # Win32 keeps WIN32_LEAN_AND_MEAN/NOMINMAX + <windows.h> in-place.
    win_incs, win_body = read_unit("src/io/platform_win32.cpp", hoist_system_includes=True)
    posix_incs, posix_body = read_unit("src/io/platform_posix.cpp", hoist_system_includes=True)
    pipe_incs, pipe_body = read_unit("src/io/pipeline.cpp", hoist_system_includes=True)

    parts.append("#ifdef FENC_BUILD_FS")
    parts.extend(format_includes(pipe_incs - base_includes))
    parts.append("#ifdef _WIN32")
    parts.extend(format_includes(win_incs - base_includes - pipe_incs))
    parts.append("// ===== src/io/platform_win32.cpp =====")
    parts.append(win_body)
    parts.append("#else")
    parts.extend(format_includes(posix_incs - base_includes - pipe_incs))
    parts.append("// ===== src/io/platform_posix.cpp =====")
    parts.append(posix_body)
    parts.append("#endif // _WIN32")
    parts.append("// ===== src/io/pipeline.cpp =====")
    parts.append(pipe_body)
    parts.append("#endif // FENC_BUILD_FS\n")

    return "\n".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate fenc 1-header + 1-source amalgamation.")
    parser.add_argument("--out", default="amalgamated", help="Output directory (default: amalgamated)")
    parser.add_argument("--version", default=None, help="Override semantic version string")
    args = parser.parse_args()

    ver, major, minor, patch, commit = resolve_version(args.version)
    out_dir = pathlib.Path(args.out)
    if not out_dir.is_absolute():
        out_dir = ROOT / out_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    hdr_txt, hdr_incs = build_header(ver, major, minor, patch, commit)
    src_txt = build_source(ver, commit, hdr_incs)

    (out_dir / "fenc.hpp").write_text(hdr_txt, encoding="utf-8", newline="\n")
    (out_dir / "fenc.cpp").write_text(src_txt, encoding="utf-8", newline="\n")
    print(f"Generated {out_dir / 'fenc.hpp'} and {out_dir / 'fenc.cpp'} (fenc {ver}, {commit})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
