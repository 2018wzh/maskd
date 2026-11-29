#!/usr/bin/env pwsh
# Build the process-isolated OPF worker (and the GGML runtime it links) on Windows.
#
#   ./scripts/build-opf-worker.ps1                       # -> ./build/opf-worker
#   ./scripts/build-opf-worker.ps1 -OutDir "$env:DSH_HOME\maskd\bin"
#
# The worker links `privacy-filter.cpp`, a third-party checkout pinned by
# `worker/opf-worker/CMakeLists.txt`. On MSVC that library needs two one-line
# fixes; they live in `worker/opf-worker/patches/msvc-cmake.patch` and are applied
# here idempotently. The transport (named shared memory + named pipe) is what the
# Rust supervisor in `crates/maskd-detect-opf` speaks on Windows.

[CmdletBinding()]
param(
  [string]$OutDir = $(Join-Path $PSScriptRoot '..\build\opf-worker'),
  [string]$Checkout = $(Join-Path $PSScriptRoot '..\worker\opf-worker\third_party\privacy-filter.cpp'),
  [string]$BuildDir = $(Join-Path $PSScriptRoot '..\worker\opf-worker\build-win'),
  [switch]$SkipFetch
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# Pinned in worker/opf-worker/CMakeLists.txt (GIT_TAG).
$PfCommit = '3b87bf8793f440a20fe8b2dcd00f6f27e3bfd69d'
$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Find-VcVars {
  $candidates = @()
  $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
  if (Test-Path $vswhere) {
    $install = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($install) { $candidates += (Join-Path $install 'VC\Auxiliary\Build\vcvars64.bat') }
  }
  $candidates += @(
    'D:\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat',
    'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat',
    'C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat',
    'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
  )
  foreach ($path in $candidates) {
    if ($path -and (Test-Path $path)) { return $path }
  }
  throw 'vcvars64.bat not found; install Visual Studio Build Tools with the C++ workload'
}

function Invoke-InVcEnvironment([string]$Command) {
  $vcvars = Find-VcVars
  $full = "`"$vcvars`" >nul 2>&1 && $Command"
  cmd /c $full
  if ($LASTEXITCODE -ne 0) { throw "build step failed (exit $LASTEXITCODE): $Command" }
}

if (-not $SkipFetch) {
  if (-not (Test-Path (Join-Path $Checkout 'CMakeLists.txt'))) {
    Write-Host "cloning privacy-filter.cpp into $Checkout"
    New-Item -ItemType Directory -Force (Split-Path $Checkout) | Out-Null
    git clone --quiet -c core.autocrlf=false https://github.com/localai-org/privacy-filter.cpp.git $Checkout
  }
  Push-Location $Checkout
  try {
    $head = (git rev-parse HEAD).Trim()
    if ($head -ne $PfCommit) { git checkout --quiet $PfCommit }
    git submodule update --init --recursive --depth 1 --quiet
  } finally {
    Pop-Location
  }
}

# MSVC needs the warning-flag and math-constant fixes; keep them in the checkout
# so the change is reviewable (see `worker/opf-worker/patches/msvc-cmake.patch`).
$cmakeLists = Join-Path $Checkout 'CMakeLists.txt'
$text = Get-Content $cmakeLists -Raw
if ($text -notmatch '_USE_MATH_DEFINES') {
  Write-Host 'applying MSVC fixes to privacy-filter.cpp'
  $patched = $text -replace '(?m)^target_compile_options\(pf PRIVATE -Wall -Wextra\)\r?
if (MSVC)
    target_compile_options(pf PRIVATE /W4)
    target_compile_definitions(pf PRIVATE _USE_MATH_DEFINES)
else()
    target_compile_options(pf PRIVATE -Wall -Wextra)
endif()
"@
  if ($patched -eq $text) {
    throw 'could not apply the MSVC fixes; see worker/opf-worker/patches/msvc-cmake.patch'
  }
  Set-Content -Path $cmakeLists -Value $patched -NoNewline
}

$src = Join-Path $RepoRoot 'worker\opf-worker'
Invoke-InVcEnvironment "cmake -B `"$BuildDir`" -S `"$src`" -G Ninja -DCMAKE_BUILD_TYPE=Release -DOPF_PORTABLE=ON"
Invoke-InVcEnvironment "cmake --build `"$BuildDir`" --target opf-worker"

$exe = Join-Path $BuildDir 'opf-worker.exe'
if (-not (Test-Path $exe)) { throw "opf-worker.exe not found at $exe" }
New-Item -ItemType Directory -Force $OutDir | Out-Null
Copy-Item $exe $OutDir -Force

# The GGML backends are shared libraries; their bin directory differs between a
# FetchContent build and a pre-cloned checkout, so search both trees.
$runtime = @()
foreach ($root in @($BuildDir, $Checkout)) {
  if (-not (Test-Path $root)) { continue }
  $runtime += Get-ChildItem $root -Recurse -Filter 'ggml*.dll' -File -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notlike '*CMakeFiles*' }
}
$runtime = $runtime | Sort-Object FullName -Unique
if ($runtime.Count -eq 0) {
  Write-Warning 'no GGML runtime found next to the worker; it will fail to load'
} else {
  foreach ($dll in $runtime) {
    Copy-Item $dll.FullName (Join-Path $OutDir $dll.Name) -Force
  }
}

Write-Host "opf-worker installed to $OutDir"
Get-ChildItem $OutDir | Select-Object Name, Length | Format-Table -AutoSize | Out-String
Write-Host 'Point the plugin at it with opf.workerBin, or leave the default (%DSH_HOME%\maskd\bin).'
, @"
if (MSVC)
    target_compile_options(pf PRIVATE /W4)
    target_compile_definitions(pf PRIVATE _USE_MATH_DEFINES)
else()
    target_compile_options(pf PRIVATE -Wall -Wextra)
endif()
"@
  if ($patched -eq $text) {
    throw 'could not apply the MSVC fixes; see worker/opf-worker/patches/msvc-cmake.patch'
  }
  Set-Content -Path $cmakeLists -Value $patched -NoNewline
}

$src = Join-Path $RepoRoot 'worker\opf-worker'
Invoke-InVcEnvironment "cmake -B `"$BuildDir`" -S `"$src`" -G Ninja -DCMAKE_BUILD_TYPE=Release -DOPF_PORTABLE=ON"
Invoke-InVcEnvironment "cmake --build `"$BuildDir`" --target opf-worker"

$exe = Join-Path $BuildDir 'opf-worker.exe'
if (-not (Test-Path $exe)) { throw "opf-worker.exe not found at $exe" }
New-Item -ItemType Directory -Force $OutDir | Out-Null
Copy-Item $exe $OutDir -Force

# The GGML backends are shared libraries; their bin directory differs between a
# FetchContent build and a pre-cloned checkout, so search both trees.
$runtime = @()
foreach ($root in @($BuildDir, $Checkout)) {
  if (-not (Test-Path $root)) { continue }
  $runtime += Get-ChildItem $root -Recurse -Filter 'ggml*.dll' -File -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -notlike '*CMakeFiles*' }
}
$runtime = $runtime | Sort-Object FullName -Unique
if ($runtime.Count -eq 0) {
  Write-Warning 'no GGML runtime found next to the worker; it will fail to load'
} else {
  foreach ($dll in $runtime) {
    Copy-Item $dll.FullName (Join-Path $OutDir $dll.Name) -Force
  }
}

Write-Host "opf-worker installed to $OutDir"
Get-ChildItem $OutDir | Select-Object Name, Length | Format-Table -AutoSize | Out-String
Write-Host 'Point the plugin at it with opf.workerBin, or leave the default (%DSH_HOME%\maskd\bin).'
