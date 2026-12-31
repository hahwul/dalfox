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

Final measurements cover 35 offline workloads at code commit `64d74823b6d1`.
The main baseline and final run use the same toolchain, fixtures and bench profile
with LTO disabled and 16 codegen units. Times are diagnostic medians;
allocation traffic is the reproducible resource metric.

| Workload | Allocation calls | Requested bytes | Median time change |
|---|---:|---:|---:|
| encoder_catalog | 3399 → 1476 | 312852 → 160714 | -46.7% |
| adaptive_markup | 68 → 15 | 295832 → 63928 | -43.2% |
| cookie_header | 124 → 1 | 5044 → 692 | -90.3% |
| postman_import | 1884 → 1436 | 206447 → 196419 | +6.2% |
| raw_http_import | 91 → 83 | 4729 → 3858 | +66.0% |
| target_long_query | 4 → 3 | 82291 → 41303 | +13.8% |
| markdown_report | 1284 → 324 | 1272374 → 931820 | +99.3% |
| sarif_report | 9718 → 9526 | 3138178 → 3028994 | -21.5% |

The additional same-run large-body search comparison used 245760 bytes of
allocation traffic for the lowercase reference and 0 for direct search,
with medians of 15865 ns and 4346 ns respectively.

See [all baseline comparisons](performance/comparison.md),
[the intermediate import review](performance/import-review.md), and
[measurement metadata](performance/metadata.json).
