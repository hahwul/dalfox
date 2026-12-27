#!/usr/bin/env bash
set -euo pipefail

export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"
# Bound each Tokio pool, including the ones in CLI subprocesses.
export TOKIO_WORKER_THREADS="${TOKIO_WORKER_THREADS:-2}"

cargo_args=(--locked)
case "${1:-all}" in
    library)
        exec cargo test --locked --lib -- --test-threads=6
        ;;
    integration) unit_targets=(--bins) ;;
    all)
        unit_targets=(--lib --bins)
        cargo_args+=("${@:2}")
        ;;
    *) echo "usage: $0 [library|integration|all [cargo options...]]" >&2; exit 2 ;;
esac

# Keep the large library test build from competing with multiple integration
# linkers for memory. Finish both builds before starting the test processes.
cargo test "${cargo_args[@]}" "${unit_targets[@]}" --no-run
cargo test "${cargo_args[@]}" --test '*' --no-run

# Cargo runs integration binaries serially. Balance discovery_memory_test,
# form_session_test and unit_tests against analyze_test, scan_run_paths_test
# and stored_pages_test. Complementary globs cover new targets exactly once.
# Keep the four integration slots split evenly and each group's output intact.
logs=$(mktemp -d)
trap 'rm -f "$logs"/*.log; rmdir "$logs"' EXIT
pids=()
initials=dfu
for pattern in "[$initials]*" "[!$initials]*"; do
    cargo test "${cargo_args[@]}" --test "$pattern" -- --test-threads=2 \
        >"$logs/${#pids[@]}.log" 2>&1 &
    pids+=("$!")
done

status=0
cargo test "${cargo_args[@]}" "${unit_targets[@]}" -- --test-threads=6 || status=1
for pid in "${pids[@]}"; do
    wait "$pid" || status=1
done
cat "$logs"/*.log
cargo test "${cargo_args[@]}" --doc || status=1
exit "$status"
