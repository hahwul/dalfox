#!/usr/bin/env bash
# Run the extended CI suite locally with bash scripts/test-ignored.sh.
set -euo pipefail
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-3}"

# --ignored filters after linking. Keep these targets in sync with new
# ignored tests. Scheduled and manual runs check every target.
targets=(--test unit_tests --test request_count_probe)
if [[ ${ALL_TARGETS:-false} == true ]]; then
    targets=()
fi
cargo test --locked "${targets[@]}" --no-run

# RUN_SCAN_LOCK serializes the fixture scans inside a process. Run the
# three long path tests separately so each has its own request counters.
# Use the same filter to exclude each group from the remaining tests.
pids=()
skip=()
for group in test_path_reflection_v2 test_path_reflection_diverse_xss_contexts_v2 test_path_reflection_advanced_xss_coverage_v2; do
    name="functional::xss_mock_server::$group"
    skip+=(--skip "$name")
    cargo test --locked --test unit_tests -- --ignored "$name" &
    pids+=("$!")
done

# The four detection-rate benchmarks are tracked separately. See their
# #[ignore = "benchmark: ..."] reasons in xss_mock_server.rs.
cargo test --locked "${targets[@]}" -- --ignored "${skip[@]}" \
    --skip test_realworld_xss_ \
    --skip test_query_reflection_category_baselines_v2 \
    --skip test_query_reflection_v2 &
pids+=("$!")

status=0
for pid in "${pids[@]}"; do
    wait "$pid" || status=1
done
exit "$status"
