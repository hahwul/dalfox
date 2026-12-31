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
