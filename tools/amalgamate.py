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
  FENC_WITH_OPENSSL   - native OpenSSL 3.5+ Signer & ML-KEM-1024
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
    r'^\s*#\s*include\s*(?:<fenc/[^>]+>|"(?:\.\./)?[^"]+\.(?:hpp|h)")\s*$'
)
SYSTEM_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*<([^>]+)>\s*$')

# Strip outer include guards (#ifndef FENC_..._HPP / #define FENC_..._HPP ... #endif)
GUARD_IFNDEF_RE = re.compile(r'^\s*#\s*ifndef\s+(FENC_[A-Z0-9_]+)\s*$')
GUARD_DEFINE_RE = re.compile(r'^\s*#\s*define\s+(FENC_[A-Z0-9_]+)\s*$')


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
    number = major * 1_000_000 + minor * 1_000 + patch
    return (
        tpl.replace("@FENC_VERSION_MAJOR@", str(major))
        .replace("@FENC_VERSION_MINOR@", str(minor))
        .replace("@FENC_VERSION_PATCH@", str(patch))
        .replace("@FENC_VERSION_NUMBER@", str(number))
        .replace("@FENC_VERSION_STRING@", ver)
        .replace("@FENC_VERSION_COMMIT@", commit)
    )


def strip_guard_and_internal_includes(text: str) -> str:
    lines = text.splitlines()
    # Remove matching outermost header guard if present
    start = 0
    end = len(lines)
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

    out: list[str] = []
    for line in lines[start:end]:
        if INTERNAL_INCLUDE_RE.match(line):
            continue
        out.append(line)
    return "\n".join(out).strip() + "\n"


def read_src(rel: str) -> str:
    return strip_guard_and_internal_includes((ROOT / rel).read_text(encoding="utf-8"))


def build_header(ver: str, major: int, minor: int, patch: int, commit: str) -> str:
    core_headers = [
        ("include/fenc/version.hpp (generated)", strip_guard_and_internal_includes(
            render_version_hpp(ver, major, minor, patch, commit)
        )),
        ("include/fenc/limits.hpp", read_src("include/fenc/limits.hpp")),
        ("include/fenc/error.hpp", read_src("include/fenc/error.hpp")),
        ("include/fenc/types.hpp", read_src("include/fenc/types.hpp")),
        ("include/fenc/ports.hpp", read_src("include/fenc/ports.hpp")),
        ("include/fenc/secret.hpp", read_src("include/fenc/secret.hpp")),
        ("include/fenc/buffer.hpp", read_src("include/fenc/buffer.hpp")),
        ("include/fenc/engine.hpp", read_src("include/fenc/engine.hpp")),
        ("include/fenc/session.hpp", read_src("include/fenc/session.hpp")),
        ("include/fenc/kdf.hpp", read_src("include/fenc/kdf.hpp")),
        ("include/fenc/packet.hpp", read_src("include/fenc/packet.hpp")),
        ("include/fenc/ratchet.hpp", read_src("include/fenc/ratchet.hpp")),
        ("include/fenc/armor.hpp", read_src("include/fenc/armor.hpp")),
        ("include/fenc/backend.hpp", read_src("include/fenc/backend.hpp")),
    ]
    optional_headers = [
        ("FENC_BUILD_FS", "include/fenc/io.hpp"),
        ("FENC_BUILD_ARCHIVE", "include/fenc/archive.hpp"),
        ("FENC_BUILD_ENVELOPE", "include/fenc/envelope.hpp"),
        ("FENC_WITH_OPENSSL", "include/fenc/sign.hpp"),
        ("FENC_WITH_OPENSSL", "include/fenc/mlkem.hpp"),
        ("FENC_WITH_ZSTD", "include/fenc/compress.hpp"),
        ("FENC_BUILD_ECC", "include/fenc/ecc.hpp"),
        ("FENC_BUILD_SEEKABLE", "include/fenc/seekable.hpp"),
        ("FENC_BUILD_ASYNC", "include/fenc/async.hpp"),
        ("FENC_BUILD_C_API", "include/fenc/fenc.h"),
    ]

    parts = [
        f"// fenc {ver} (commit {commit}) - amalgamated public header",
        "// Generated by tools/amalgamate.py. Do not edit by hand.",
        "#ifndef FENC_AMALGAMATED_HPP",
        "#define FENC_AMALGAMATED_HPP",
        "",
    ]
    for label, content in core_headers:
        parts.append(f"// ===== {label} =====")
        parts.append(content)
    for macro, rel in optional_headers:
        parts.append(f"#ifdef {macro}")
        parts.append(f"// ===== {rel} =====")
        parts.append(read_src(rel))
        parts.append(f"#endif // {macro}")
        parts.append("")
    parts.append("#endif // FENC_AMALGAMATED_HPP\n")
    return "\n".join(parts)


def build_source(ver: str, commit: str) -> str:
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
    optional_units = [
        ("FENC_WITH_SODIUM", "src/crypto_sodium/sodium_backend.cpp"),
        ("FENC_BUILD_ARCHIVE", "src/archive/archive.cpp"),
        ("FENC_BUILD_ENVELOPE", "src/envelope/envelope.cpp"),
        ("FENC_WITH_ZSTD", "src/compress/compress.cpp"),
        ("FENC_BUILD_ECC", "src/ecc/ecc.cpp"),
        ("FENC_BUILD_SEEKABLE", "src/seekable/seekable.cpp"),
        ("FENC_BUILD_ASYNC", "src/async/async.cpp"),
    ]

    parts = [
        f"// fenc {ver} (commit {commit}) - amalgamated implementation source",
        "// Generated by tools/amalgamate.py. Do not edit by hand.",
        '#include "fenc.hpp"',
        "",
    ]
    for rel in core_units:
        parts.append(f"// ===== {rel} =====")
        parts.append(read_src(rel))

    # OpenSSL 3.5+ units share ossl_util.hpp; placed before sodium_backend.cpp so
    # Backend::get_default() can route AeadId::Aes256Gcm when both macros are enabled.
    parts.append("#ifdef FENC_WITH_OPENSSL")
    for rel in (
        "src/sign_openssl/ossl_util.hpp",
        "src/sign_openssl/sign_openssl.cpp",
        "src/sign_openssl/mlkem_openssl.cpp",
        "src/crypto_openssl/openssl_backend.hpp",
        "src/crypto_openssl/openssl_backend.cpp",
    ):
        parts.append(f"// ===== {rel} =====")
        parts.append(read_src(rel))
    parts.append("#endif // FENC_WITH_OPENSSL\n")

    for macro, rel in optional_units:
        parts.append(f"#ifdef {macro}")
        parts.append(f"// ===== {rel} =====")
        parts.append(read_src(rel))
        parts.append(f"#endif // {macro}")
        parts.append("")

    # Secondary C11 ABI wrapper placed after all optional layers so feature macros are wired.
    parts.append("#ifdef FENC_BUILD_C_API")
    parts.append("#if defined(FENC_WITH_OPENSSL) && !defined(FENC_C_API_HAS_SIGN)")
    parts.append("#define FENC_C_API_HAS_SIGN 1")
    parts.append("#endif")
    parts.append("#if defined(FENC_WITH_OPENSSL) && !defined(FENC_C_API_HAS_MLKEM)")
    parts.append("#define FENC_C_API_HAS_MLKEM 1")
    parts.append("#endif")
    parts.append("#if defined(FENC_BUILD_ENVELOPE) && !defined(FENC_C_API_HAS_ENVELOPE)")
    parts.append("#define FENC_C_API_HAS_ENVELOPE 1")
    parts.append("#endif")
    parts.append("#if defined(FENC_WITH_ZSTD) && !defined(FENC_C_API_HAS_COMPRESS)")
    parts.append("#define FENC_C_API_HAS_COMPRESS 1")
    parts.append("#endif")
    parts.append("#if defined(FENC_BUILD_ECC) && !defined(FENC_C_API_HAS_ECC)")
    parts.append("#define FENC_C_API_HAS_ECC 1")
    parts.append("#endif")
    parts.append("// ===== src/api/fenc_api.cpp =====")
    parts.append(read_src("src/api/fenc_api.cpp"))
    parts.append("#endif // FENC_BUILD_C_API\n")

    # Filesystem adapter selects Win32 or POSIX implementation + pipelined double-buffered I/O
    parts.append("#ifdef FENC_BUILD_FS")
    parts.append("#ifdef _WIN32")
    parts.append("// ===== src/io/platform_win32.cpp =====")
    parts.append(read_src("src/io/platform_win32.cpp"))
    parts.append("#else")
    parts.append("// ===== src/io/platform_posix.cpp =====")
    parts.append(read_src("src/io/platform_posix.cpp"))
    parts.append("#endif // _WIN32")
    parts.append("// ===== src/io/pipeline.cpp =====")
    parts.append(read_src("src/io/pipeline.cpp"))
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

    (out_dir / "fenc.hpp").write_text(
        build_header(ver, major, minor, patch, commit), encoding="utf-8", newline="\n"
    )
    (out_dir / "fenc.cpp").write_text(
        build_source(ver, commit), encoding="utf-8", newline="\n"
    )
    print(f"Generated {out_dir / 'fenc.hpp'} and {out_dir / 'fenc.cpp'} (fenc {ver}, {commit})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
