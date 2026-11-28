#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UI_DIR="$ROOT/crates/maskd-admin-ui"

if ! command -v dx >/dev/null 2>&1; then
  echo "error: Dioxus CLI (dx) not found. Install via: curl -sSL https://dioxus.dev/install.sh | bash" >&2
  echo "       or: cargo binstall dioxus-cli" >&2
  exit 1
fi

cd "$UI_DIR"
OS="$(uname -s)"
case "$OS" in
  Darwin)
    dx bundle --platform desktop --release --no-default-features --features desktop --package-types macos --package-types dmg
    ;;
  Linux)
    dx bundle --platform desktop --release --no-default-features --features desktop --package-types deb --package-types appimage
    ;;
  *)
    dx bundle --platform desktop --release --no-default-features --features desktop
    ;;
esac
