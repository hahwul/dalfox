#!/usr/bin/env bash
set -euo pipefail
task="${1:?Missing task}"
shift
case "$task" in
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
