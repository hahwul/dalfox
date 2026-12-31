# Validation and review

Runtime source: `1d6714220aa520c20694aa4a410985482b8f1f94`. The final measurement and validation
commits change the harness, reports and Nix source selection; runtime source and dependency versions
remain identical to that revision. The final harness is recorded at `7ca90456379fd4008c0294005f1a8ecb1dd5f85d`.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Passed |
| `cargo clippy --all-targets --all-features -- -D warnings` | Passed, including the final harness |
| `bash scripts/test-regular.sh` | 4,973 passed across 24 harnesses; 4,506 library tests |
| `bash scripts/test-ignored.sh` | 19 passed across 5 harnesses, using the project's CI selection |
| `cargo build --release --locked` | Passed with the original release LTO configuration |
| `target/release/dalfox --version` | 3.4.0 |
| `BENCH_ASSERT_ALLOCATIONS=1 cargo bench --bench resource_loop` | 41 workloads completed; configured allocation ceilings passed; profile overrides are in metadata |
| Alternating baseline/final executions | Three pairs; allocation counts and byte traffic stable in all runs |
| Historical baseline cross-check | All 27 common allocation fingerprints matched |
| `git diff --check` | Passed |

Local tests used `TOKIO_WORKER_THREADS=2`, `MALLOC_ARENA_MAX=4`, and test
incremental compilation. Benchmark timings used an idle local task, the same
compiler, disabled bench LTO and 16 codegen units; the shared host can still
vary. See `performance/metadata.json` and `performance/timing-samples.jsonl`.
The CI scripts intentionally exclude the separate detection-rate benchmarks.

The final code review checked output escaping and separators, opt-in request/
response details, JSON key precedence and canonical array indices, Unicode
boundaries, exact repeated URL spelling, case-insensitive detection vocabulary,
and target-import limits. Cancellation, concurrency limits, per-job HTTP clients,
request counts, CLI defaults and public schemas have no changes in this diff.

Review findings were addressed: HAR reservation now waits for a valid entry and
has a small speculative bound; sparse/rejected captures have regression coverage.
URL and zero-width prepasses that slowed encoding were removed after measurement.
Comments describe the current origin/key handling. Large additional fixtures run
after all common workloads to keep the baseline comparison order consistent.
No blocking findings remain in the final diff review.

PR CI found that the Nix source filter omitted the newly declared benchmark,
which made Cargo reject the filtered manifest before compilation. The filter
now includes `benches/`; Cargo metadata validates every target in a copy of
that filtered source. Packaging review also includes `benches/` in Docker's
build context filter; AUR and Snap use the full source.
An actual Docker scratch-image build copied the manifest, declared benchmark
and its source dependency using that Dockerfile-specific ignore filter.

These measurements establish fixture-level allocation reductions. They do not
measure peak RSS or prove a network scan throughput improvement. Positive time
changes in the comparison table remain visible rather than being omitted.
