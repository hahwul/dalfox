#!/usr/bin/env bash
set -euo pipefail

# Preview by default, including when invoked outside Ruto.
case "${1-preview}" in
    preview) set -- --dry-run ;;
    apply) set -- ;;
    *) echo "Expected preview or apply" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
if [[ -L target || -L target/debug ]]; then
    echo "Refusing to clean through a symlink." >&2
    exit 1
fi
if [[ ! -d target/debug ]]; then
    echo "No local target/debug directory."
    exit 0
fi
if [[ ! -f target/CACHEDIR.TAG || -L target/CACHEDIR.TAG ]] || \
   [[ $(head -c 43 target/CACHEDIR.TAG) != 'Signature: 8a477f597d28d172789f06886806bc55' ]]; then
    echo "Refusing to clean a directory without a valid Cargo cache tag." >&2
    exit 1
fi
# Avoid updating .rustc_info.json during a preview.
export CARGO_CACHE_RUSTC_INFO=0
# Cargo can store intermediate files separately. Keep both roots local.
cargo clean --frozen --profile dev --target-dir target \
    --config 'build.build-dir="target"' "$@"
