#!/usr/bin/env pwsh
<#
.SYNOPSIS
  Build the maskd Node-API addon and stage it as a loadable `.node` file.

.DESCRIPTION
  The addon is built as its own workspace because it needs `panic = "unwind"`
  while the main maskd workspace builds with `panic = "abort"`. The artifact is
  renamed to Node's conventional `<platform>-<arch>` form so a host can load the
  same directory on more than one platform.

.PARAMETER OutDir
  Directory receiving the renamed addon. Defaults to the built artifact's own
  release directory.

.PARAMETER DebugBuild
  Build the debug profile instead of release. (`-Debug` is reserved by
  PowerShell's common parameters.)

.PARAMETER Toolchain
  Cargo toolchain to use. Defaults to nightly because the maskd workspace sets
  `rust-version = "1.100"`.

.EXAMPLE
  ./scripts/build-napi.ps1 -OutDir D:\Workspace\dsh-maskd\native
#>
[CmdletBinding()]
param(
    [string]$OutDir = '',
    [switch]$DebugBuild,
    [string]$Toolchain = 'nightly'
)

$ErrorActionPreference = 'Stop'
# Cargo writes progress to stderr; keep that from being treated as a terminating
# PowerShell error while the process exit code stays authoritative.
$PSNativeCommandUseErrorActionPreference = $false
$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$crateDir = Join-Path $repoRoot 'crates/maskd-napi'
$profileName = if ($DebugBuild) { 'debug' } else { 'release' }
$profileFlag = if ($DebugBuild) { @('--debug') } else { @('--release') }

# Host triple -> the platform-arch name Node's loader conventions use.
$hostTriple = (& rustc "+$Toolchain" -vV | Select-String '^host:' | ForEach-Object { $_.Line.Split(':')[1].Trim() })
if (-not $hostTriple) { throw 'Unable to determine the host target triple from rustc.' }

$artifact = switch -Wildcard ($hostTriple) {
    '*windows*' { 'maskd_napi.dll' }
    '*darwin*' { 'libmaskd_napi.dylib' }
    default { 'libmaskd_napi.so' }
}

Write-Host "==> building maskd-napi ($profileName, $hostTriple)" -ForegroundColor Cyan
Push-Location $crateDir
try {
    Write-Verbose "cargo build in $((Get-Location).Path)"
    # Explicit switch rather than splatting so the argument list is unambiguous
    # in every PowerShell host.
    if ($DebugBuild) {
        & cargo "+$Toolchain" build "--debug"
    } else {
        & cargo "+$Toolchain" build "--release"
    }
    if ($LASTEXITCODE -ne 0) {
        throw "cargo build failed with exit code $LASTEXITCODE in $((Get-Location).Path)"
    }
}
finally {
    Pop-Location
}

$built = Join-Path $crateDir "target/$profileName/$artifact"
if (-not (Test-Path $built)) { throw "Expected artifact not found: $built" }

$platform = switch -Wildcard ($hostTriple) {
    '*windows*' { 'win32' }
    '*darwin*' { 'darwin' }
    '*linux*' { 'linux' }
    default { throw "Unsupported host triple: $hostTriple" }
}
$arch = switch -Wildcard ($hostTriple) {
    'x86_64*' { 'x64' }
    'aarch64*' { 'arm64' }
    default { throw "Unsupported host architecture: $hostTriple" }
}

if (-not $OutDir) {
    $OutDir = Split-Path -Parent $built
}
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
$destination = Join-Path $OutDir "maskd_napi.$platform-$arch.node"
Copy-Item -Force $built $destination

$sizeMb = [math]::Round((Get-Item $destination).Length / 1MB, 1)
Write-Host "==> staged $destination ($sizeMb MiB)" -ForegroundColor Green
