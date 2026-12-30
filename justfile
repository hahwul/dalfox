set positional-arguments

alias b := build
alias f := fix
alias t := test

# List available tasks.
default:
    @just --list

# Build the release or debug binary.
[arg('profile', pattern='release|debug')]
[group('build')]
build profile="release":
    cargo build {{ if profile == "release" { "--release" } else { "" } }}

# Preview local debug and test cleanup. Pass 'apply' to remove target/debug.
[arg('action', pattern='preview|apply')]
[group('build')]
clean-debug action="preview":
    #!/usr/bin/env bash
    set -eu
    cd -- {{ quote(justfile_directory()) }}
    if [[ -L target || -L target/debug ]]; then
        echo "Refusing to clean through a symlink." >&2
        exit 1
    fi
    if [[ ! -d target/debug ]]; then
        echo "No local target/debug directory."
        exit 0
    fi
    if [[ ! -f target/CACHEDIR.TAG || -L target/CACHEDIR.TAG ]] || \
       [[ $(head -c 43 target/CACHEDIR.TAG) != 'Signature: 8a477f597d28d172789f06886806bc55' ]]; then
        echo "Refusing to clean a directory without a valid Cargo cache tag." >&2
        exit 1
    fi
    # Avoid updating .rustc_info.json during a preview.
    export CARGO_CACHE_RUSTC_INFO=0
    # Cargo can store intermediate files separately. Keep both roots local.
    cargo clean --frozen --profile dev --target-dir target \
        --config 'build.build-dir="target"' {{ if action == "apply" { "" } else { "--dry-run" } }}

# Render the roff man page into target/ for local preview.
[group('build')]
man:
    mkdir -p target/man
    cargo run --quiet -- man > target/man/dalfox.1
    @echo "wrote target/man/dalfox.1 — preview with: man target/man/dalfox.1"

# Check all flake outputs, build the package, or update the lockfile.
[arg('action', pattern='check|build|update')]
[group('build')]
nix action:
    #!/usr/bin/env bash
    set -eu
    case "$1" in
        check)  nix flake check --no-build --all-systems ;;
        build)  nix build .#default --print-build-logs
                ./result/bin/dalfox --version ;;
        update) nix flake update ;;
    esac

# Serve the docs locally (serve) or install hwaro on macOS (deps).
[arg('action', pattern='serve|deps')]
[group('documents')]
docs action:
    {{ if action == "serve" { 'hwaro serve -i docs --base-url="http://localhost:3000"' } else { "brew install hahwul/hwaro/hwaro" } }}

# Format code and apply clippy suggestions.
[group('build')]
fix:
    cargo fmt
    cargo clippy --fix --allow-dirty

# Check formatting and lints without modifying files (matches CI).
[group('build')]
lint:
    cargo fmt --all -- --check
    cargo clippy --all-targets --all-features -- -D warnings

# Check or update the version across all version-bearing files.
[arg('action', pattern='check|update')]
[group('release')]
version action:
    crystal run --single-module scripts/version_{{ action }}.cr

# Run tests. Use 'all' to include ignored tests.
[arg('scope', pattern='default|all')]
[group('test')]
test scope="default":
    {{ if scope == "all" { "cargo test -- --include-ignored" } else { "bash scripts/test-regular.sh" } }}

# Score XSSMaze or render the committed snapshot.
[arg('mode', pattern='score|render')]
[group('benchmark')]
xssmaze mode="score":
    #!/usr/bin/env bash
    set -eu
    case "$1" in
        score)  just build ;;
        render) export XSSMAZE_RENDER_ONLY=1 ;;
    esac
    crystal run scripts/xssmaze_score.cr

# Run all gates or one named gate (see scripts/README.md).
[arg('gate', pattern='all|docs-lint|surface-parity|output-conformance|replay-corpus|server-mcp-smoke|hostile-scan')]
[group('harness')]
harness gate="all":
    #!/usr/bin/env bash
    set -eu
    if [[ $1 == docs-lint ]]; then
        exec crystal run --single-module scripts/docs_lint.cr
    fi
    just build
    if [[ $1 != all ]]; then
        exec crystal run "scripts/${1//-/_}.cr"
    fi
    rc=0
    for h in docs_lint surface_parity output_conformance replay_corpus server_mcp_smoke hostile_scan; do
        echo "::: $h"
        crystal run "scripts/$h.cr" || rc=1
    done
    exit $rc

# Measure effectiveness, accept a new baseline, or report the saved snapshot.
[arg('mode', pattern='measure|accept|report')]
[group('benchmark')]
effectiveness mode="measure":
    #!/usr/bin/env bash
    set -eu
    if [[ $1 == report ]]; then
        export EFFECTIVENESS_RENDER_ONLY=1
    else
        just build
        if [[ $1 == accept ]]; then
            export EFFECTIVENESS_ACCEPT=1
        fi
    fi
    crystal run scripts/effectiveness_snapshot.cr

# Check request volume and wall-clock time or update the baseline.
[arg('mode', pattern='check|update')]
[group('benchmark')]
perf-budget mode="check": build
    {{ if mode == "update" { "PERF_UPDATE_BASELINE=1 " } else { "" } }}crystal run scripts/perf_budget.cr

# Diff findings between a baseline binary and the working build.
[group('benchmark')]
ab-diff old: build
    AB_OLD_BIN={{ quote(old) }} crystal run scripts/ab_diff.cr

# Serve a local lab (corpus, counting, hostile, replay).
[arg('name', pattern='corpus|counting|hostile|replay')]
[group('lab')]
lab name:
    crystal run scripts/labs/{{ name }}_server.cr
