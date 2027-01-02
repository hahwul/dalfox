#!/usr/bin/env bash
# Check the development commands without a Rust build, a Nix store or a live site.
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{bin,scripts,target/debug}
cp Rutofile "$work/"
cp scripts/clean-debug.sh "$work/scripts/"
cd "$work"
export PATH="$PWD/bin:$PATH"
cat > bin/probe <<'PROBE'
#!/bin/sh
printf '%s %s\n' "${0##*/}" "$*" >> calls
PROBE
chmod +x bin/probe
for tool in cargo crystal nix hwaro brew; do ln -s probe "bin/$tool"; done

expect() {
    local expected=$1
    shift
    : > calls
    ruto "$@"
    diff -u <(printf '%s\n' "$expected") calls
}

expect 'cargo build --release' b
expect 'cargo build' build -- debug
expect $'cargo fmt\ncargo clippy --fix --allow-dirty' f
expect $'cargo fmt --all -- --check\ncargo clippy --all-targets --all-features -- -D warnings' lint
expect 'cargo test -- --include-ignored' t -- all
expect 'crystal run --single-module scripts/version_check.cr' version -- check
expect 'hwaro serve -i docs --base-url=http://localhost:3000' docs -- serve
expect 'nix flake check --no-build --all-systems' nix -- check

: > calls
if ruto build -- typo 2>/dev/null || ruto fix -- extra 2>/dev/null || ruto version 2>/dev/null; then
    exit 1
fi
if ruto clean-debug -- apply 2>/dev/null; then exit 1; fi
test ! -s calls
echo 'Signature: 8a477f597d28d172789f06886806bc55' > target/CACHEDIR.TAG
clean='cargo clean --frozen --profile dev --target-dir target --config build.build-dir="target"'
expect "$clean --dry-run" clean-debug
expect "$clean" clean-debug -- apply
