#!/usr/bin/env bash
set -euo pipefail

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"

# CI runs these groups on separate runners. Cargo builds just the selected
# targets. The integration group also builds the CLI for CARGO_BIN_EXE_dalfox.
case "${1:-all}" in
    library)
        exec cargo test --locked --lib -- --test-threads=4
        ;;
    integration)
        cargo test --locked --bins --test '*' -- --test-threads=4
        exec cargo test --locked --doc
        ;;
    all) cargo_args=(--locked "${@:2}") ;;
    *) echo "usage: $0 [library|integration|all [cargo options...]]" >&2; exit 2 ;;
esac

# On a single runner, finish linking before launching the test processes.
cargo test "${cargo_args[@]}" --no-run

# Overlap the library tests with the CLI subprocesses and loopback I/O in
# the integration tests. Bound both pools even on hosts with many cores.
# Buffer the shorter log so diagnostic lines from the two suites stay intact.
integration_log=$(mktemp)
trap 'rm -f "$integration_log"' EXIT
cargo test "${cargo_args[@]}" --test '*' -- --test-threads=3 >"$integration_log" 2>&1 &
integration=$!

status=0
cargo test "${cargo_args[@]}" --lib --bins -- --test-threads=4 || status=1
wait "$integration" || status=1
cat "$integration_log"
cargo test "${cargo_args[@]}" --doc || status=1
exit "$status"
