#!/usr/bin/env bash
# Build the maskd Node-API addon and stage it as a loadable .node file.
#
# The addon is its own workspace because it needs `panic = "unwind"` while the
# main workspace builds with `panic = "abort"`. The artifact is renamed to
# Node's conventional <platform>-<arch> form so one directory can serve more
# than one platform.
#
# Usage:
#   ./scripts/build-napi.sh [--out-dir DIR] [--debug] [--toolchain nightly]
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
crate_dir="$repo_root/crates/maskd-napi"
out_dir=""
profile="release"
cargo_flags=(--release)
toolchain="nightly"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) out_dir="$2"; shift 2 ;;
    --debug) profile="debug"; cargo_flags=(--debug); shift ;;
    --toolchain) toolchain="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

host_triple="$(rustc "+$toolchain" -vV | awk '/^host:/ { print $2 }')"
if [[ -z "$host_triple" ]]; then
  echo "unable to determine the host target triple from rustc" >&2
  exit 1
fi

case "$host_triple" in
  *windows*) artifact="maskd_napi.dll" ;;
  *darwin*) artifact="libmaskd_napi.dylib" ;;
  *) artifact="libmaskd_napi.so" ;;
esac

echo "==> building maskd-napi ($profile, $host_triple)"
(cd "$crate_dir" && cargo "+$toolchain" build "${cargo_flags[@]}")

built="$crate_dir/target/$profile/$artifact"
[[ -f "$built" ]] || { echo "expected artifact not found: $built" >&2; exit 1; }

case "$host_triple" in
  *windows*) platform="win32" ;;
  *darwin*) platform="darwin" ;;
  *linux*) platform="linux" ;;
  *) echo "unsupported host triple: $host_triple" >&2; exit 1 ;;
esac

case "$host_triple" in
  x86_64*) arch="x64" ;;
  aarch64*) arch="arm64" ;;
  *) echo "unsupported host architecture: $host_triple" >&2; exit 1 ;;
esac

[[ -n "$out_dir" ]] || out_dir="$(dirname "$built")"
mkdir -p "$out_dir"
destination="$out_dir/maskd_napi.$platform-$arch.node"
cp -f "$built" "$destination"
echo "==> staged $destination ($(du -h "$destination" | cut -f1))"
