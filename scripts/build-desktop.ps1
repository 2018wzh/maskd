$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$UiDir = Join-Path $Root "crates\maskd-admin-ui"

if (-not (Get-Command dx -ErrorAction SilentlyContinue)) {
    Write-Error "Dioxus CLI (dx) not found. Install via: cargo binstall dioxus-cli"
    exit 1
}

Push-Location $UiDir
try {
    dx bundle --platform desktop --release --no-default-features --features desktop --package-types msi --package-types nsis
} finally {
    Pop-Location
}
