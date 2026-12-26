#!/usr/bin/env bash
set -euo pipefail

# Several integration binaries can link while rustc compiles the large
# library harness. Limit concurrent builds and finish them before the tests.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
cargo test --locked --no-run

# Overlap the library tests with the CLI subprocesses and loopback I/O in
# the integration tests. Bound both pools even on hosts with many cores.
# Buffer the shorter log so diagnostic lines from the two suites stay intact.
integration_log=$(mktemp)
trap 'rm -f "$integration_log"' EXIT
cargo test --locked --test '*' -- --test-threads=3 >"$integration_log" 2>&1 &
integration=$!

status=0
cargo test --locked --lib --bins -- --test-threads=4 || status=1
wait "$integration" || status=1
cat "$integration_log"
cargo test --locked --doc || status=1
exit "$status"
