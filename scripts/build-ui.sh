#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WBG="${WASM_BINDGEN_BIN:-$(command -v wasm-bindgen || true)}"

if [[ -z "$WBG" || ! -x "$WBG" ]]; then
  echo "error: wasm-bindgen CLI not found. Install it with: cargo install wasm-bindgen-cli" >&2
  echo "       or set WASM_BINDGEN_BIN=/path/to/wasm-bindgen" >&2
  exit 1
fi

cargo build --manifest-path "$ROOT/crates/maskd-admin-ui/Cargo.toml" \
  --target wasm32-unknown-unknown --release

"$WBG" --target web --no-typescript \
  --out-dir "$ROOT/crates/maskd-admin-api/dist" \
  "$ROOT/crates/maskd-admin-ui/target/wasm32-unknown-unknown/release/maskd-admin-ui.wasm"

ls -lh "$ROOT/crates/maskd-admin-api/dist"
