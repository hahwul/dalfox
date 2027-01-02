#!/usr/bin/env bash
set -euo pipefail
task="${1:?Missing task}"
shift
case "$task" in
build) (
    [ "$#" -ge 0 ] && [ "$#" -le 1 ] || { echo "Usage: ruto build -- profile" >&2; exit 2; }
    profile="${1-release}"
    [[ "$profile" =~ ^(release|debug)$ ]] || { echo "Invalid profile" >&2; exit 2; }
    set -- "$profile"
    case "$profile" in release) cargo build --release ;; debug) cargo build ;; esac
) ;;
clean-debug) (
    [ "$#" -ge 0 ] && [ "$#" -le 1 ] || { echo "Usage: ruto clean-debug -- action" >&2; exit 2; }
    action="${1-preview}"
    [[ "$action" =~ ^(preview|apply)$ ]] || { echo "Invalid action" >&2; exit 2; }
    set -- "$action"
    preview_flag=; [ "$action" != preview ] || preview_flag=--dry-run
    set -eu
    cd -- "$PWD"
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
        --config 'build.build-dir="target"' ${preview_flag}
) ;;
man) (
    [ "$#" -ge 0 ] && [ "$#" -le 0 ] || { echo "Usage: ruto man -- " >&2; exit 2; }
    set --
    mkdir -p target/man
    cargo run --quiet -- man > target/man/dalfox.1
    echo "wrote target/man/dalfox.1 — preview with: man target/man/dalfox.1"
) ;;
nix) (
    [ "$#" -ge 1 ] && [ "$#" -le 1 ] || { echo "Usage: ruto nix -- action" >&2; exit 2; }
    action="${1}"
    [[ "$action" =~ ^(check|build|update)$ ]] || { echo "Invalid action" >&2; exit 2; }
    set -- "$action"
    set -eu
    case "$1" in
        check)  nix flake check --no-build --all-systems ;;
        build)  nix build .#default --print-build-logs
                ./result/bin/dalfox --version ;;
        update) nix flake update ;;
    esac
) ;;
docs) (
    [ "$#" -ge 1 ] && [ "$#" -le 1 ] || { echo "Usage: ruto docs -- action" >&2; exit 2; }
    action="${1}"
    [[ "$action" =~ ^(serve|deps)$ ]] || { echo "Invalid action" >&2; exit 2; }
    set -- "$action"
    case "$action" in serve) hwaro serve -i docs --base-url=http://localhost:3000 ;; deps) brew install hahwul/hwaro/hwaro ;; esac
) ;;
fix) (
    [ "$#" -ge 0 ] && [ "$#" -le 0 ] || { echo "Usage: ruto fix -- " >&2; exit 2; }
    set --
    cargo fmt
    cargo clippy --fix --allow-dirty
) ;;
lint) (
    [ "$#" -ge 0 ] && [ "$#" -le 0 ] || { echo "Usage: ruto lint -- " >&2; exit 2; }
    set --
    cargo fmt --all -- --check
    cargo clippy --all-targets --all-features -- -D warnings
) ;;
version) (
    [ "$#" -ge 1 ] && [ "$#" -le 1 ] || { echo "Usage: ruto version -- action" >&2; exit 2; }
    action="${1}"
    [[ "$action" =~ ^(check|update)$ ]] || { echo "Invalid action" >&2; exit 2; }
    set -- "$action"
    crystal run --single-module "scripts/version_${action}.cr"
) ;;
test) (
    [ "$#" -ge 0 ] && [ "$#" -le 1 ] || { echo "Usage: ruto test -- scope" >&2; exit 2; }
    scope="${1-default}"
    [[ "$scope" =~ ^(default|all)$ ]] || { echo "Invalid scope" >&2; exit 2; }
    set -- "$scope"
    case "$scope" in all) cargo test -- --include-ignored ;; default) bash scripts/test-regular.sh ;; esac
) ;;
xssmaze) (
    [ "$#" -ge 0 ] && [ "$#" -le 1 ] || { echo "Usage: ruto xssmaze -- mode" >&2; exit 2; }
    mode="${1-score}"
    [[ "$mode" =~ ^(score|render)$ ]] || { echo "Invalid mode" >&2; exit 2; }
    set -- "$mode"
    set -eu
    case "$1" in
        score)  ruto build ;;
        render) export XSSMAZE_RENDER_ONLY=1 ;;
    esac
    crystal run scripts/xssmaze_score.cr
) ;;
harness) (
    [ "$#" -ge 0 ] && [ "$#" -le 1 ] || { echo "Usage: ruto harness -- gate" >&2; exit 2; }
    gate="${1-all}"
    [[ "$gate" =~ ^(all|docs-lint|surface-parity|output-conformance|replay-corpus|server-mcp-smoke|hostile-scan)$ ]] || { echo "Invalid gate" >&2; exit 2; }
    set -- "$gate"
    set -eu
    if [[ $1 == docs-lint ]]; then
        exec crystal run --single-module scripts/docs_lint.cr
    fi
    ruto build
    if [[ $1 != all ]]; then
        exec crystal run "scripts/${1//-/_}.cr"
    fi
    rc=0
    for h in docs_lint surface_parity output_conformance replay_corpus server_mcp_smoke hostile_scan; do
        echo "::: $h"
        crystal run "scripts/$h.cr" || rc=1
    done
    exit $rc
) ;;
effectiveness) (
    [ "$#" -ge 0 ] && [ "$#" -le 1 ] || { echo "Usage: ruto effectiveness -- mode" >&2; exit 2; }
    mode="${1-measure}"
    [[ "$mode" =~ ^(measure|accept|report)$ ]] || { echo "Invalid mode" >&2; exit 2; }
    set -- "$mode"
    set -eu
    if [[ $1 == report ]]; then
        export EFFECTIVENESS_RENDER_ONLY=1
    else
        ruto build
        if [[ $1 == accept ]]; then
            export EFFECTIVENESS_ACCEPT=1
        fi
    fi
    crystal run scripts/effectiveness_snapshot.cr
) ;;
perf-budget) (
    [ "$#" -ge 0 ] && [ "$#" -le 1 ] || { echo "Usage: ruto perf-budget -- mode" >&2; exit 2; }
    mode="${1-check}"
    [[ "$mode" =~ ^(check|update)$ ]] || { echo "Invalid mode" >&2; exit 2; }
    set -- "$mode"
    ruto build
    if [ "$mode" = update ]; then export PERF_UPDATE_BASELINE=1; fi
    crystal run scripts/perf_budget.cr
) ;;
ab-diff) (
    [ "$#" -ge 1 ] && [ "$#" -le 1 ] || { echo "Usage: ruto ab-diff -- old" >&2; exit 2; }
    old="${1}"
    set -- "$old"
    ruto build
    AB_OLD_BIN="$old" crystal run scripts/ab_diff.cr
) ;;
lab) (
    [ "$#" -ge 1 ] && [ "$#" -le 1 ] || { echo "Usage: ruto lab -- name" >&2; exit 2; }
    name="${1}"
    [[ "$name" =~ ^(corpus|counting|hostile|replay)$ ]] || { echo "Invalid name" >&2; exit 2; }
    set -- "$name"
    crystal run "scripts/labs/${name}_server.cr"
) ;;
*) echo "Unknown task: $task" >&2; exit 2 ;;
esac
