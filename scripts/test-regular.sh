#!/usr/bin/env bash
# Use the four test slots on a typical CI runner across both test suites.
set -euo pipefail

# Finish linking before starting the tests so rustc and memory-intensive
# fixtures do not compete for the same memory.
cargo test --locked --no-run

# Cargo normally waits for the library harness to exit before starting
# integration tests. The latter include CLI subprocesses and loopback I/O.
cargo test --locked --lib --bins -- --test-threads=3 &
unit=$!
cargo test --locked --test '*' -- --test-threads=1 &
integration=$!

status=0
cargo test --locked --doc || status=1
wait "$unit" || status=1
wait "$integration" || status=1
exit "$status"
