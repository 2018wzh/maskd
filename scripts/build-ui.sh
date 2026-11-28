#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WBG="${WASM_BINDGEN_BIN:-$(command -v wasm-bindgen || true)}"

if [[ -z "$WBG" || ! -x "$WBG" ]]; then
  echo "error: wasm-bindgen CLI not found. Install it with: cargo install --locked wasm-bindgen-cli" >&2
  echo "       or set WASM_BINDGEN_BIN=/path/to/wasm-bindgen" >&2
  exit 1
fi

if [[ -n "${WASM_BINDGEN_SHA256:-}" ]]; then
  ACTUAL_SHA="$(sha256sum "$WBG" | awk '{print $1}')"
  if [[ "$ACTUAL_SHA" != "$WASM_BINDGEN_SHA256" ]]; then
    echo "error: wasm-bindgen SHA-256 mismatch (expected $WASM_BINDGEN_SHA256, got $ACTUAL_SHA)" >&2
    exit 1
  fi
fi

if [[ -n "${WASM_BINDGEN_VERSION:-}" ]]; then
  ACTUAL_VER="$("$WBG" --version | awk '{print $2}')"
  if [[ "$ACTUAL_VER" != "$WASM_BINDGEN_VERSION" ]]; then
    echo "error: wasm-bindgen version mismatch (expected $WASM_BINDGEN_VERSION, got $ACTUAL_VER)" >&2
    exit 1
  fi
fi

cargo build --locked --manifest-path "$ROOT/crates/maskd-admin-ui/Cargo.toml" \
  --target wasm32-unknown-unknown --release

"$WBG" --target web --no-typescript \
  --out-dir "$ROOT/crates/maskd-admin-api/dist" \
  "$ROOT/crates/maskd-admin-ui/target/wasm32-unknown-unknown/release/maskd-admin-ui.wasm"

ls -lh "$ROOT/crates/maskd-admin-api/dist"
