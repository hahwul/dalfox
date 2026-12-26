# Contributing

Thanks for helping make Dalfox better! Here's the short version.

## Workflow

1. Fork it (<https://github.com/hahwul/dalfox/fork>)
2. Create a feature branch (`git checkout -b my-new-feature`)
3. Commit your changes (`git commit -am 'feat: add some feature'`)
4. Push to the branch (`git push origin my-new-feature`)
5. Open a Pull Request against `main`

## Development

Dalfox v3 is written in Rust. The Go (v2.x) sources live on the [`v2` branch](https://github.com/hahwul/dalfox/tree/v2) and only receive critical security backports.

Use [just](https://just.systems/) 1.45 or newer and Bash. Run `just` to list the tasks.
The shortcuts `b`, `t` and `f` stand for `build`, `test` and `fix` and accept the same arguments.

```bash
just build         # cargo build --release
just build debug   # cargo build (debug)
just test          # unit + integration tests
just test all      # include ignored tests
just lint          # check formatting and lints without changing files
```

`just test` runs the same regular tests as CI using `bash scripts/test-regular.sh`.
Both CI test scripts default to three concurrent build jobs. Set `CARGO_BUILD_JOBS` to override this.
The regular suite runs up to four library or binary tests alongside three integration tests.
Use `cargo test` for automatic thread selection or to pass a test filter.
For full debug information, set `CARGO_PROFILE_TEST_DEBUG=2`.
Run `bash scripts/test-ignored.sh` for the extended CI tests, which exclude four detection benchmarks.

| Task | Actions |
| --- | --- |
| `just docs` | `serve` to preview locally, `deps` to install hwaro on macOS |
| `just nix` | `check`, `build`, `update` |
| `just version` | `check` for consistency, `update` to bump the version |
| `just harness` | Run every gate or pass a gate name such as `docs-lint` |

When chaining tasks, supply optional arguments explicitly so the next task name is unambiguous.
For example, `just build release test` builds the release binary and runs the default tests.

See [scripts/README.md](../scripts/README.md) for the full list of gates, benchmarks and labs.

The hidden `dalfox man` subcommand renders a roff man page directly from the Clap command definition. To preview it locally:

```bash
just man                  # writes target/man/dalfox.1
man target/man/dalfox.1
```

The man page is **not** committed. Every packaging path (`.deb`/`.rpm`, AUR, Homebrew, Nix) renders it from the freshly built binary, so it can never drift from the CLI definition.

Before opening a PR, please run `just fix` (runs `cargo fmt` + `cargo clippy --fix`) and `just test`. To check formatting and lints without modifying files, run `just lint`.

## Reporting Issues

* Bugs and feature requests: [GitHub Issues](https://github.com/hahwul/dalfox/issues)
* Security issues: see [SECURITY.md](./SECURITY.md)

## Code of Conduct

Be respectful. Assume good intent. Keep discussions on-topic.
