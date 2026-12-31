<#
.SYNOPSIS
    Builds a trimmed OpenSSL 3.5 libcrypto on Windows (no SSL/TLS/legacy/deprecated).
.DESCRIPTION
    Optional alternative to vcpkg's full OpenSSL build for shipping smaller
    libcrypto-3-*.dll binaries on Windows. Requires Strawberry Perl (or ActivePerl),
    NASM, and an MSVC Developer Command Prompt (vcvars64.bat / vcvarsarm64.bat).
.PARAMETER Version
    OpenSSL release version (default: 3.5.10).
.PARAMETER Arch
    Target architecture: x64 (VC-WIN64A) or arm64 (VC-WIN64-ARM).
.PARAMETER Prefix
    Install prefix directory (default: .\build\openssl-3.5-trimmed).
.PARAMETER Sha256
    Expected SHA-256 hash of the downloaded tarball.
#>
[CmdletBinding()]
param(
    [string]$Version = "3.5.10",
    [ValidateSet("x64", "arm64")]
    [string]$Arch = "x64",
    [string]$Prefix = "$PWD\build\openssl-3.5-trimmed",
    [string]$Sha256 = "809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03"
)

$ErrorActionPreference = "Stop"

foreach ($tool in @("perl", "nmake", "cl")) {
    if (-not (Get-Command $tool -ErrorAction SilentlyContinue)) {
        throw "Required tool '$tool' not found in PATH. Run from an MSVC Developer Prompt with Perl and NASM."
    }
}
if ($Arch -eq "x64" -and -not (Get-Command "nasm" -ErrorAction SilentlyContinue)) {
    throw "Required tool 'nasm' not found in PATH for x64 assembly builds."
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) "fenc-openssl-$Version-$Arch"
New-Item -ItemType Directory -Force -Path $work | Out-Null
$tarball = Join-Path $work "openssl-$Version.tar.gz"
$url = "https://github.com/openssl/openssl/releases/download/openssl-$Version/openssl-$Version.tar.gz"

Write-Host "Downloading OpenSSL $Version..."
Invoke-WebRequest -Uri $url -OutFile $tarball
$actual = (Get-FileHash -Path $tarball -Algorithm SHA256).Hash.ToLowerInvariant()
if ($actual -ne $Sha256.ToLowerInvariant()) {
    throw "SHA-256 mismatch: expected $Sha256, got $actual"
}

tar -xzf $tarball -C $work
$src = Join-Path $work "openssl-$Version"
$target = if ($Arch -eq "arm64") { "VC-WIN64-ARM" } else { "VC-WIN64A" }

Push-Location $src
try {
    $cfgArgs = @(
        $target,
        "--prefix=$Prefix",
        "--openssldir=$Prefix\ssl",
        "no-tests", "no-docs", "no-apps", "no-ssl", "no-tls", "no-dtls", "no-quic",
        "no-http", "no-cmp", "no-cms", "no-ocsp", "no-ts", "no-srp", "no-psk", "no-ct",
        "no-deprecated", "no-legacy", "no-comp", "no-zlib", "no-dso", "no-engine",
        "no-bf", "no-camellia", "no-cast", "no-des", "no-idea", "no-md2", "no-md4", "no-mdc2",
        "no-rc2", "no-rc4", "no-rc5", "no-rmd160", "no-seed", "no-sm2", "no-sm3", "no-sm4",
        "no-whirlpool", "no-aria", "no-gost", "no-dsa", "no-dh", "no-scrypt", "no-siphash",
        "no-ec", "no-rsa", "no-chacha", "no-poly1305", "no-cmac", "no-ocb", "no-siv",
        "no-ui-console", "no-srtp", "no-rfc3779"
    )
    & perl Configure @cfgArgs
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & nmake
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    & nmake install_sw
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
} finally {
    Pop-Location
}

Write-Host "Installed trimmed OpenSSL $Version ($Arch) to: $Prefix"
Get-ChildItem -Path "$Prefix\bin\libcrypto-*.dll" -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host ("  {0}: {1:N0} bytes ({2:N2} MiB)" -f $_.Name, $_.Length, ($_.Length / 1MB))
}
Write-Host "Configure fenc with: -DOPENSSL_ROOT_DIR=`"$Prefix`""
