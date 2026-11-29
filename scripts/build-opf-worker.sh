#!/usr/bin/env bash
# Build and install the process-isolated OPF worker on Linux/macOS.
#
#   ./scripts/build-opf-worker.sh                  # -> ./build/opf-worker
#   ./scripts/build-opf-worker.sh "$HOME/.dsh/maskd/bin"
#
# `privacy-filter.cpp` is fetched by `worker/opf-worker/CMakeLists.txt` at a
# pinned commit; no patches are needed on these platforms.

set -euo pipefail

out_dir="${1:-$(cd "$(dirname "$0")/.." && pwd)/build/opf-worker}"
root="$(cd "$(dirname "$0")/.." && pwd)"
build_dir="$root/worker/opf-worker/build"

extra=()
if [[ -n "${OPF_ARCH:-}" ]]; then
  extra+=("-DCMAKE_OSX_ARCHITECTURES=$OPF_ARCH")
fi

cmake -B "$build_dir" -S "$root/worker/opf-worker" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DOPF_PORTABLE=ON "${extra[@]}"
cmake --build "$build_dir" --target opf-worker

mkdir -p "$out_dir"
install -m 0755 "$build_dir/opf-worker" "$out_dir/opf-worker"

# GGML is built shared; keep its backends next to the worker.
find "$build_dir" \( -type f -o -type l \) \
  \( -name 'libggml*.so*' -o -name 'libggml*.dylib' \) \
  -exec cp -a {} "$out_dir/" \;

echo "opf-worker installed to $out_dir"
ls -l "$out_dir"
echo "Point the plugin at it with opf.workerBin, or leave the default (\$DSH_HOME/maskd/bin)."
