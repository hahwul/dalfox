# Resource performance loop

Base: `6d1c59d15237a72bc3303021c6793068f2d9efb9` on `main`.
Every numbered round has a separate English commit and a record in
`performance/rounds.tsv`.

```sh
cargo bench --bench resource_loop
```

`BENCH_CASE` selects workload names containing that text. The offline harness
warms caches, reports median time over seven samples, and counts allocation
calls and total requested heap bytes per operation. These are allocation
traffic measurements, not peak RSS. Constructed inputs are outside measurement;
result consumption and destruction are inside. Compare timings on the same
machine and profile; noisy timing alone is not evidence of improvement.

The loop preserves findings, output contracts, cancellation and resource caps.
Focused verification is followed by the complete Rust suite, formatting,
Clippy and a final diff review before merging.

For fast encoding rounds, `python3 performance/check_module.py encoding`
compiles the unchanged production encoding/pipeline sources and their existing
unit tests in a small generated crate. Encoder names come from the CLI source;
dependency versions come from the repository lockfile. Pre-encoding and scan
integration are verified in the full crate, since they depend on scan state.

The `json` checker mode runs the original JSON field tests, using the central
parameter cap and a formatting-only debug logger; full tests cover logging.

Set `BENCH_ASSERT_ALLOCATIONS=1` to enforce allocation ceilings for the core
encoders, cookie assembly, target parsing and allocation-free search. Wall time
remains diagnostic rather than a CI threshold.

Document-kind detection preserves the partial-input contract and retains one
parser error allocation when it stops at a decisive key. Its ceiling is one,
while direct case-insensitive search and borrowing normalized text allocate zero.

Review added sparse/rejected HAR captures and deferred initial target storage
until a valid request exists, with a bounded reservation.
`performance/import-before.jsonl` records the intermediate pre-review version,
not the original main baseline. It also records the dense HAR workload.
The URL pipeline now shares the optimized canonical URL encoder.

Measured results

Final measurements cover 41 offline workloads at code commit `1d6714220aa5`.
The main baseline and final binaries use the same toolchain, common fixtures and
bench profile (LTO disabled, 16 codegen units). Three alternating paired executions
reduce run-order noise; each result is the median of three seven-sample medians.
The baseline allocation fingerprint matches the historical baseline in every case.
Timing samples and executable hashes are recorded for review. The 27 common
workloads run first in their original order; large extra fixtures are built
afterwards so they do not change the common workloads’ allocator/cache state.

| Workload | Allocation calls | Requested bytes | Median time change |
|---|---:|---:|---:|
| encoder_catalog | 3399 → 1732 | 312852 → 172712 | -33.5% |
| adaptive_markup | 68 → 20 | 295832 → 92249 | -56.4% |
| cookie_header | 124 → 1 | 5044 → 692 | -90.9% |
| url_plain | 2 → 1 | 6927 → 3456 | -5.4% |
| url_markup | 3 → 2 | 8237 → 5133 | +60.9% |
| postman_import | 1884 → 1436 | 206447 → 196419 | -4.9% |
| raw_http_import | 91 → 83 | 4729 → 3858 | +1.7% |
| target_long_query | 4 → 3 | 82291 → 41303 | +22.9% |
| markdown_report | 1284 → 324 | 1272374 → 931820 | +8.7% |
| sarif_report | 9718 → 9526 | 3138178 → 3028994 | +3.3% |

The same-run large-body search comparison used 245760 bytes of allocation
traffic for the lowercase reference and 0 for direct search, with
medians of 19836 ns and 4177 ns respectively.

Review rejected an exact-size URL prepass: although it saved allocation calls,
it doubled the scan cost on long plain inputs. The final encoder copies the
safe prefix, starts with the dependency's small spare capacity, and grows when
needed. The markup ceiling is consequently two allocations (three for four URL
layers), while plain and sparse URL fixtures use one. Dense/sparse cases and a
long Unicode-prefix reference test cover the tradeoff.

Zero-width insertion also avoids a full counting pass. Dense and markup inputs
retain the original growth allowance; plain inputs and a late insertion reserve
less storage. Its sparse/dense fixtures exercise that compromise.

The paired medians increased for individual cases, including URL markup,
HTML markup and long-query parsing. Their allocation traffic decreased, but
these results do not support a claim that every operation became faster.

Times vary on this shared machine and describe these offline workloads only.
These changes do not establish an end-to-end network scan speedup or peak-RSS
reduction. The allocation reductions are reproducible for the fixed fixtures.

See [all paired baseline comparisons](performance/comparison.md),
[raw timing samples](performance/timing-samples.jsonl),
[the intermediate import review](performance/import-review.md), and
[measurement metadata](performance/metadata.json).

Full local checks and review findings are recorded in
[validation and review](performance/validation.md).
