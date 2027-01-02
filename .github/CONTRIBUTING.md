# Contributing

Thanks for helping make Dalfox better! Here's the short version.

## Workflow

1. [Fork Dalfox](https://github.com/hahwul/dalfox/fork) and clone your fork locally. Replace `YOUR-USERNAME` with your GitHub username.

   ```bash
   git clone https://github.com/YOUR-USERNAME/dalfox.git
   cd dalfox
   ```

2. Create a feature branch from `main`: `git checkout -b test/add-example`
3. Make your changes. Replace the example paths below with the files you edited or created. Review the staged changes before committing.

   ```bash
   git add src/example.rs tests/example_test.rs
   git diff --staged
   git commit -m 'test: cover the new example'
   ```

4. Push the branch to your fork: `git push origin test/add-example`
5. Open a Pull Request against `hahwul/dalfox`'s `main` branch

## Development

Dalfox v3 is written in Rust. The Go (v2.x) sources live on the [`v2` branch](https://github.com/hahwul/dalfox/tree/v2) and only receive critical security backports.

Use [Ruto](https://github.com/hahwul/ruto/) 0.2.0 or newer and Bash. Run `ruto` to list the tasks.
The shortcuts `b`, `t` and `f` stand for `build`, `test` and `fix` and accept the same arguments.
Preview a command with `ruto --dry-run fix`. Run `scripts/spec/test_rutofile.sh` to check the development tasks with stand-in tools.

```bash
ruto build         # cargo build --release
ruto build -- debug   # cargo build (debug)
ruto test          # unit + integration tests
ruto test -- all      # include ignored tests
ruto lint          # check formatting and lints without changing files
```

`ruto test` builds library and binary tests before linking the integration tests
to limit peak memory. It then runs up to six library or binary tests alongside
two groups of integration tests, each with two test threads. The groups split
by target name so a slow test binary does not hold up the entire suite.
`TOKIO_WORKER_THREADS` defaults to two per multi-threaded runtime, including
CLI subprocesses. Use `cargo test` to pass a test filter. Set
`CARGO_PROFILE_TEST_DEBUG=2` for full debug information.

CI runs the same targets on two runners per OS. Windows also runs both groups
with the minimum supported Rust version (MSRV). To reproduce that run, set
`RUSTUP_TOOLCHAIN` to the `rust-version` in `Cargo.toml` before running the commands
below. The scripts default to three concurrent build jobs. Set `CARGO_BUILD_JOBS`
to override this.

| Command | Tests |
| --- | --- |
| `CARGO_INCREMENTAL=1 bash scripts/test-regular.sh library` | Library unit tests |
| `bash scripts/test-regular.sh integration` | Binary, integration and documentation tests |
| `bash scripts/test-ignored.sh` | Extended CI tests, excluding four detection benchmarks |

The library job reuses incremental compiler state saved by a successful run on
`main`. A new compiler or a change to `Cargo.toml` or `Cargo.lock` starts a fresh cache.

| Task | Actions |
| --- | --- |
| `ruto docs` | `serve` to preview locally, `deps` to install hwaro on macOS |
| `ruto nix` | `check`, `build`, `update` |
| `ruto version` | `check` for consistency, `update` to bump the version |
| `ruto harness` | Run every gate or pass a gate name such as `docs-lint` |

When chaining tasks, supply optional arguments explicitly so the next task name is unambiguous.
For example, `ruto build -- release && ruto test` builds the release binary and runs the default tests.

See [scripts/README.md](../scripts/README.md) for the full list of gates, benchmarks and labs.

The hidden `dalfox man` subcommand renders a roff man page directly from the Clap command definition. To preview it locally:

```bash
ruto man                  # writes target/man/dalfox.1
man target/man/dalfox.1
```

The man page is **not** committed. Every packaging path (`.deb`/`.rpm`, AUR, Homebrew, Nix) renders it from the freshly built binary, so it can never drift from the CLI definition.

Before opening a PR, please run `ruto fix` (runs `cargo fmt` + `cargo clippy --fix`) and `ruto test`. To check formatting and lints without modifying files, run `ruto lint`.

### Reclaim local disk space

Run `ruto clean-debug` to preview the size of this checkout's `target/debug`.
After stopping local builds, use `ruto clean-debug -- apply` to remove that entire
directory, including test binaries, compiled dependencies, incremental state
and any files you placed there. The next debug build or test run will take longer.

The task always targets the local `target/debug`, even if Cargo normally writes
elsewhere. It leaves `target/release` and `target/man` intact, rejects symlinked
roots and requires a valid cache tag. Do not apply it to shared or mounted
directories. It never runs automatically.

## Reporting Issues

* Bugs and feature requests: [GitHub Issues](https://github.com/hahwul/dalfox/issues)
* Security issues: see [SECURITY.md](./SECURITY.md)

## Code of Conduct

Be respectful. Assume good intent. Keep discussions on-topic.
