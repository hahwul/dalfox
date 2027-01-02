//! Result-rendering stages: the `--dry-run` and `--only-discovery` early-exit
//! reports, and the end-of-scan output path (dedupe → `--only-poc` filter →
//! `--limit` → per-target summary → format-specific render → file/stdout).

use super::ScanOutcome;
use super::ScanState;
use super::TargetRef;
use super::args::ScanArgs;
use super::baseline::Baseline;
use super::logging::{log_info, log_warn};
use super::poc::render_finding_block;
use super::postprocess::dedupe_ast_results;
use crate::scanning::RequestEstimate;
use crate::scanning::outcome::ParamOutcome;
use crate::scanning::result::{FindingType, Result};
use crate::target_parser::Target;
use crate::utils::term::{color_enabled, sanitize_display, strip_ansi};
use std::borrow::Cow;
use std::io::Write as _;

/// Every distinct input target was skipped (unreachable, content-type
/// mismatch, per-host cap, ...): nothing was or would be scanned. Shared by the
/// scan outcome and the `--dry-run` / `--only-discovery` previews so a dead host
/// or typo'd URL cannot read as a clean pass in any mode.
fn all_targets_skipped(
    all_targets: &[TargetRef],
    skipped: &std::collections::HashMap<String, &'static str>,
) -> bool {
    !all_targets.is_empty()
        && !skipped.is_empty()
        && all_targets.iter().all(|t| skipped.contains_key(&t.key))
}

fn has_worker_failure(skipped: &std::collections::HashMap<String, &'static str>) -> bool {
    skipped
        .values()
        .any(|&code| code == crate::cmd::error_codes::INTERNAL_ERROR)
}

/// Skipped targets with their error codes, sorted by target for stable output.
fn skipped_entries(
    all_targets: &[TargetRef],
    skipped: &std::collections::HashMap<String, &'static str>,
) -> Vec<serde_json::Value> {
    let mut entries: Vec<(&str, &str, &str)> = all_targets
        .iter()
        .filter_map(|t| {
            skipped
                .get(&t.key)
                .map(|code| (t.url.as_str(), t.method.as_str(), *code))
        })
        .collect();
    entries.sort();
    entries
        .into_iter()
        .map(|(target, method, code)| {
            serde_json::json!({ "target": target, "method": method, "error_code": code })
        })
        .collect()
}

/// Requests a scan of `target` is expected to send, as quoted by `--dry-run`.
pub(crate) fn estimate_target_requests(args: &ScanArgs, target: &Target) -> RequestEstimate {
    let cap = crate::scanning::effective_payload_cap(args.max_payloads_per_param, args.deep_scan);
    let engine_opts = crate::engine_options::EngineOptions::from(args);
    let mut total = RequestEstimate::default();
    for param in &target.reflection_params {
        total.add(crate::scanning::estimate_requests(
            param,
            &engine_opts,
            &args.encoders,
            cap,
        ));
    }
    total
}

pub(crate) async fn render_dry_run(
    args: &ScanArgs,
    host_groups: &std::collections::BTreeMap<String, Vec<Target>>,
    state: &ScanState,
    all_targets: &[TargetRef],
) -> ScanOutcome {
    let skipped_targets = &state.skipped_targets;
    let mut dry_run_targets = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    for group in host_groups.values() {
        for target in group {
            let param_count = target.reflection_params.len();
            let estimate = estimate_target_requests(args, target);

            let params: Vec<serde_json::Value> = target
                .reflection_params
                .iter()
                .map(|p| {
                    serde_json::json!({
                        "name": p.name,
                        "location": format!("{:?}", p.location),
                    })
                })
                .collect();

            // Surface -p specs that still could not be seeded (path/fragment,
            // unknown type). Agents use this to avoid treating "0 params" as a
            // clean no-op when the operator asked for an unsynthesizable target.
            if !args.param.is_empty() {
                let unresolved = crate::parameter_analysis::unresolved_explicit_param_specs(
                    &target.reflection_params,
                    &args.param,
                    target,
                );
                if !unresolved.is_empty() {
                    warnings.push(format!(
                        "EXPLICIT_PARAM_NOT_SEEDED target={} specs=[{}] (path/fragment and unknown types cannot be synthesized by name; use a name:location form such as q:query)",
                        target.url,
                        unresolved.join(", ")
                    ));
                } else if param_count == 0 {
                    warnings.push(format!(
                        "EXPLICIT_PARAM_EMPTY target={} param=[{}] produced zero scannable parameters",
                        target.url,
                        args.param.join(", ")
                    ));
                }
            }

            dry_run_targets.push(serde_json::json!({
                "target": target.url.as_str(),
                "method": target.method,
                "params_discovered": param_count,
                "estimated_requests": estimate.likely,
                "max_requests": estimate.most,
                "params": params,
            }));
        }
    }

    let sum_of =
        |key: &str| -> u64 { dry_run_targets.iter().filter_map(|t| t[key].as_u64()).sum() };
    let total_estimated = sum_of("estimated_requests");
    let total_max = sum_of("max_requests");
    let total_params = sum_of("params_discovered");
    let skipped = skipped_targets.lock().await;
    let total_input_targets = state.total_targets + state.dedup.collapsed + state.resumed_skipped;
    // The plan counts input occurrences, while the detailed skip list has
    // at most one row per target key.
    let interrupted = state.preview_interrupted_targets;
    let incomplete = interrupted > 0 || has_worker_failure(&skipped);
    let total_skipped = state
        .total_targets
        .saturating_sub(dry_run_targets.len() + interrupted);

    let report = if args.format == "json" || args.format == "jsonl" {
        let mut meta = serde_json::json!({
            "dalfox_version": env!("CARGO_PKG_VERSION"),
            "targets_input": total_input_targets,
            "targets_scannable": dry_run_targets.len(),
            "targets_skipped": total_skipped,
            "total_params_discovered": total_params,
            "total_estimated_requests": total_estimated,
            "total_max_requests": total_max,
            "dedup_mode": state.dedup.mode,
            "targets_deduplicated": state.dedup.collapsed,
        });
        if state.unparsable_lines > 0 {
            meta["targets_unparsable"] = serde_json::json!(state.unparsable_lines);
        }
        if incomplete {
            meta["incomplete"] = serde_json::json!(true);
        }
        if interrupted > 0 {
            meta["targets_interrupted"] = serde_json::json!(interrupted);
        }
        // The resume filter has already been applied to this plan, so the
        // counts above describe what is *left* to scan, not the input list.
        if let Some(sf) = &state.state_file {
            meta["resumed"] = serde_json::json!({
                "state_file": sf.path(),
                "targets_skipped_completed": state.resumed_skipped,
            });
        }
        if !skipped.is_empty() {
            meta["skipped"] = serde_json::json!(skipped_entries(all_targets, &skipped));
        }
        if !warnings.is_empty() {
            meta["warnings"] = serde_json::json!(warnings);
        }
        let output = serde_json::json!({
            "dry_run": true,
            "meta": meta,
            "targets": dry_run_targets,
        });
        if args.format == "json" {
            serde_json::to_string_pretty(&output).unwrap_or_default()
        } else {
            serde_json::to_string(&output).unwrap_or_default()
        }
    } else {
        use std::fmt::Write as _;
        let mut out = String::new();
        let _ = writeln!(out, "Dry-run summary:");
        let _ = writeln!(out, "  Targets (input):     {}", total_input_targets);
        let _ = writeln!(out, "  Targets (scannable): {}", dry_run_targets.len());
        let _ = writeln!(out, "  Targets (skipped):   {}", total_skipped);
        if interrupted > 0 {
            let _ = writeln!(out, "  Targets (interrupted): {interrupted}");
        }
        for e in skipped_entries(all_targets, &skipped) {
            let _ = writeln!(
                out,
                "    - {} {} ({})",
                sanitize_display(e["target"].as_str().unwrap_or("?")),
                sanitize_display(e["method"].as_str().unwrap_or("?")),
                e["error_code"].as_str().unwrap_or("?")
            );
        }
        if state.dedup.collapsed > 0 {
            let _ = writeln!(
                out,
                "  Targets (deduped):   {} ({} mode)",
                state.dedup.collapsed, state.dedup.mode
            );
        }
        if state.unparsable_lines > 0 {
            let _ = writeln!(
                out,
                "  Targets (unparsable): {} list line(s) skipped",
                state.unparsable_lines
            );
        }
        if state.resumed_skipped > 0 {
            let _ = writeln!(
                out,
                "  Targets (resumed):   {} already completed",
                state.resumed_skipped
            );
        }
        let _ = writeln!(out, "  Params discovered:   {}", total_params);
        let _ = writeln!(
            out,
            "  Estimated requests:  {total_estimated} ({total_max} for the whole payload list)"
        );
        if !warnings.is_empty() {
            let _ = writeln!(out, "  Warnings:");
            for w in &warnings {
                let _ = writeln!(out, "    - {}", sanitize_display(w));
            }
        }
        let _ = writeln!(out);
        for t in &dry_run_targets {
            let _ = writeln!(
                out,
                "  {} ({}):",
                sanitize_display(t["target"].as_str().unwrap_or("?")),
                sanitize_display(t["method"].as_str().unwrap_or("?"))
            );
            if let Some(params) = t["params"].as_array() {
                for p in params {
                    let _ = writeln!(
                        out,
                        "    - {} ({})",
                        sanitize_display(p["name"].as_str().unwrap_or("?")),
                        p["location"].as_str().unwrap_or("?")
                    );
                }
            }
            let _ = writeln!(out, "    estimated_requests: {}", t["estimated_requests"]);
        }
        // Trailing newline comes from the emitter, matching the JSON branches.
        out.pop();
        out
    };

    if write_output_or_stdout(args, &report).failed()
        || incomplete
        || all_targets_skipped(all_targets, &skipped)
    {
        return ScanOutcome::Error;
    }
    ScanOutcome::Clean
}

pub(crate) async fn render_only_discovery(
    args: &ScanArgs,
    host_groups: &std::collections::BTreeMap<String, Vec<Target>>,
    state: &ScanState,
    all_targets: &[TargetRef],
) -> ScanOutcome {
    let skipped = state.skipped_targets.lock().await;
    // Collect once so we can render both human-readable plain
    // output and the `{meta, params}` envelope shape that matches
    // every other JSON/JSONL output dalfox emits.
    let mut entries: Vec<serde_json::Value> = Vec::new();
    let analyzed_targets = host_groups.values().map(Vec::len).sum::<usize>();
    let interrupted = state.preview_interrupted_targets;
    let incomplete = interrupted > 0 || has_worker_failure(&skipped);
    let total_skipped = state
        .total_targets
        .saturating_sub(analyzed_targets + interrupted);
    for group in host_groups.values() {
        for target in group {
            for p in &target.reflection_params {
                entries.push(serde_json::json!({
                    "url": target.url.as_str(),
                    "method": target.method,
                    "param": p.name,
                    "location": format!("{:?}", p.location),
                }));
            }
        }
    }
    // Same disclosure rule as the scan and dry-run envelopes: the resume
    // filter has already removed the completed targets, so a consumer must be
    // able to tell this partial enumeration from a complete one.
    let resumed = state.state_file.as_ref().map(|sf| {
        serde_json::json!({
            "state_file": sf.path(),
            "targets_skipped_completed": state.resumed_skipped,
        })
    });
    use std::fmt::Write as _;
    let report = match args.format.as_str() {
        "json" | "jsonl" => {
            let mut meta = serde_json::json!({
                "dalfox_version": env!("CARGO_PKG_VERSION"),
                "mode": "only_discovery",
                "params_discovered": entries.len(),
                "dedup_mode": state.dedup.mode,
                "targets_deduplicated": state.dedup.collapsed,
            });
            if state.unparsable_lines > 0 {
                meta["targets_unparsable"] = serde_json::json!(state.unparsable_lines);
            }
            if incomplete {
                meta["incomplete"] = serde_json::json!(true);
            }
            if interrupted > 0 {
                meta["targets_interrupted"] = serde_json::json!(interrupted);
            }
            if let Some(resumed) = resumed {
                meta["resumed"] = resumed;
            }
            if total_skipped > 0 {
                meta["targets_skipped"] = serde_json::json!(total_skipped);
            }
            if !skipped.is_empty() {
                meta["skipped"] = serde_json::json!(skipped_entries(all_targets, &skipped));
            }
            if args.format == "json" {
                let envelope = serde_json::json!({ "meta": meta, "params": entries });
                serde_json::to_string_pretty(&envelope).unwrap_or_default()
            } else {
                // Metadata first, then one parameter per line.
                let mut out =
                    serde_json::to_string(&serde_json::json!({ "meta": meta })).unwrap_or_default();
                for e in &entries {
                    let _ = write!(out, "\n{}", serde_json::to_string(e).unwrap_or_default());
                }
                out
            }
        }
        _ => {
            if interrupted > 0 {
                crate::ceprintln!(
                    "Warning: parameter discovery was interrupted before analyzing {interrupted} target(s)"
                );
            }
            let mut out = String::new();
            for e in &entries {
                let _ = writeln!(
                    out,
                    "[{}] {} ({})",
                    sanitize_display(e["url"].as_str().unwrap_or("")),
                    sanitize_display(e["param"].as_str().unwrap_or("")),
                    e["location"].as_str().unwrap_or("")
                );
            }
            out.pop();
            out
        }
    };

    if write_output_or_stdout(args, &report).failed()
        || incomplete
        || all_targets_skipped(all_targets, &skipped)
    {
        return ScanOutcome::Error;
    }
    ScanOutcome::Clean
}

/// Callbacks bring their findings when the scans of the targets are over.
pub(super) fn mark_late_findings(
    outcomes: &mut std::collections::HashMap<String, Vec<ParamOutcome>>,
    results: &[Result],
) {
    let mut by_target = std::collections::HashMap::<_, Vec<_>>::new();
    for result in results {
        if let Some(target) = &result.origin_target {
            by_target.entry(target.as_str()).or_default().push(result);
        }
    }
    for (target, results) in by_target {
        if let Some(outcomes) = outcomes.get_mut(target) {
            crate::scanning::outcome::mark_results(outcomes, results);
        }
    }
}

/// For each target that was scanned without a finding, what became of its parameters. Of a long
/// list only the start: the other formats have all of it.
pub(super) fn why_nothing_was_found(
    summary: &[serde_json::Value],
    targets: &[TargetRef],
    outcomes: &std::collections::HashMap<String, Vec<ParamOutcome>>,
) -> Vec<String> {
    const MAX_LINES: usize = 20;
    const MAX_CHARS: usize = 60;
    let short = |text: &str| {
        let cut: String = text.chars().take(MAX_CHARS).collect();
        let dots = if cut.len() < text.len() { "…" } else { "" };
        format!("{}{dots}", sanitize_display(&cut))
    };
    let mut lines = Vec::new();
    let mut left_out = 0usize;
    for (entry, target) in summary.iter().zip(targets) {
        let Some(params) = outcomes.get(&target.key) else {
            continue;
        };
        if entry["findings_count"] != 0 {
            continue;
        }
        let of_target = match targets.len() {
            1 => String::new(),
            _ => format!("{} ", short(&target.url)),
        };
        if params.is_empty() {
            lines.push(format!(
                "{of_target}no response showed a value that was sent"
            ));
        }
        lines.extend(params.iter().map(|outcome| {
            let ParamOutcome {
                param, location, ..
            } = outcome;
            let why = outcome.describe();
            format!("{of_target}{} ({location}): {why}", short(param))
        }));
        left_out += lines.len().saturating_sub(MAX_LINES);
        lines.truncate(MAX_LINES);
    }
    if left_out > 0 {
        lines.push(format!("{left_out} more, see --format json"));
    }
    lines
}

/// Build the `plain` summary line printed above the POC blocks.
///
/// The headline count stays verified-only — scripts grep `XSS found N XSS`,
/// and `[V]` is the tier that means "dalfox saw the payload land". But a
/// verified-only count printed directly above a list of `[A]` findings read as
/// a contradiction: "XSS found 0 XSS" followed by three POCs (#1238). So the
/// other tiers about to be printed are appended, and the two now agree.
pub(super) fn plain_findings_summary(display_results: &[Result]) -> String {
    let count_of = |tier: FindingType| {
        display_results
            .iter()
            .filter(|r| r.result_type == tier)
            .count()
    };
    let others: Vec<String> = [
        (FindingType::AstDetected, "A"),
        (FindingType::Reflected, "R"),
        (FindingType::Informational, "I"),
    ]
    .into_iter()
    .filter_map(|(tier, label)| match count_of(tier) {
        0 => None,
        n => Some(format!("{} {}", n, label)),
    })
    .collect();

    let verified = count_of(FindingType::Verified);
    if others.is_empty() {
        format!("XSS found \x1b[33m{}\x1b[0m XSS", verified)
    } else {
        format!(
            "XSS found \x1b[33m{}\x1b[0m XSS (+{})",
            verified,
            others.join(", ")
        )
    }
}

/// Apply `--baseline` to the deduped findings and return the `meta.baseline`
/// block describing what it did.
///
/// Under `filter` (the default) known findings are dropped from `results`, so
/// everything downstream — counts, `--limit`, the per-target summary, the exit
/// code — describes only what is new. Under `annotate` nothing is dropped and
/// each finding is tagged `new: true|false` instead.
///
/// A baseline that failed to load reaches here with `warning: Some(..)`: it
/// changes nothing about the findings, but still reports itself in the envelope
/// so a pipeline can tell "nothing new" apart from "the diff never ran".
pub(super) fn apply_baseline(
    results: &mut Vec<Result>,
    baseline: Option<&Baseline>,
) -> Option<serde_json::Value> {
    let baseline = baseline?;
    let mut block = serde_json::json!({
        "path": baseline.path,
        "mode": baseline.mode,
    });

    if !baseline.is_active() {
        block["enabled"] = serde_json::json!(false);
        block["warning"] = serde_json::json!(baseline.warning.as_deref().unwrap_or_default());
        return Some(block);
    }

    // Compute membership once — `is_new` hashes the finding, and `annotate`
    // would otherwise recompute it during the retain pass.
    let is_new: Vec<bool> = results.iter().map(|r| baseline.is_new(r)).collect();
    let new_count = is_new.iter().filter(|n| **n).count();
    let known_count = is_new.len() - new_count;

    if baseline.annotates() {
        for (r, new) in results.iter_mut().zip(&is_new) {
            r.new_since_baseline = Some(*new);
        }
    } else {
        let mut keep = is_new.iter();
        results.retain(|_| *keep.next().unwrap_or(&true));
    }

    block["enabled"] = serde_json::json!(true);
    // Entries read from the report, not `keys.len()` — the deduplicated key
    // count is smaller whenever the baseline holds several findings sharing one
    // identity, and a pipeline comparing this against the baseline file's own
    // `findings_count` would see a mismatch it could not explain.
    block["baseline_findings"] = serde_json::json!(baseline.entries);
    block["new"] = serde_json::json!(new_count);
    block["known"] = serde_json::json!(known_count);
    Some(block)
}

/// How many outbound requests this run made, and how many of them never got a
/// response. Passed as one value rather than two adjacent `u64` parameters,
/// which are trivially transposable at a call site.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RequestTally {
    pub sent: u64,
    pub failed: u64,
}

impl RequestTally {
    /// Share of attempted requests that never produced a response, 0.0 when
    /// nothing was sent.
    fn failure_ratio(&self) -> f64 {
        if self.sent == 0 {
            return 0.0;
        }
        self.failed as f64 / self.sent as f64
    }

    /// Whether transport losses were heavy enough to call the run `incomplete`.
    ///
    /// The ratio alone is not enough: it is scale-free, and a scan of a single
    /// parameter sends fewer than a dozen requests, so *one* transient reset
    /// already clears 10% and flips a field that consumers read as a trust
    /// signal. Requiring a floor on the absolute count too keeps the flag
    /// meaningful on short runs while still catching a small run that lost
    /// nearly everything (5 sent, 5 failed is 5 failures, not noise).
    pub(crate) fn is_incomplete(&self) -> bool {
        self.failed >= INCOMPLETE_MIN_FAILURES && self.failure_ratio() >= INCOMPLETE_FAILURE_RATIO
    }
}

/// A run that lost at least this share of its requests is reported
/// `incomplete`. A scan never gets a perfect network, so a handful of resets on
/// a long run is noise and flipping the flag on a single failure would devalue
/// it. Losing a tenth of everything attempted is not noise: at that rate the
/// payloads that were never delivered outnumber most targets' whole payload
/// catalogue, and "no findings" stops meaning "nothing to find". The raw
/// `failed_requests` count is always reported regardless, so a consumer that
/// wants a stricter bar has the number.
const INCOMPLETE_FAILURE_RATIO: f64 = 0.10;

/// Absolute floor that pairs with [`INCOMPLETE_FAILURE_RATIO`]; see
/// [`RequestTally::is_incomplete`]. Two lost requests can be one flaky hop, so
/// the flag needs a third before it claims the run was not really scanned.
const INCOMPLETE_MIN_FAILURES: u64 = 3;

/// The per-finding blocks of the plain report.
///
/// `streamed` is the set the `--stream-findings` printer recorded when it ran.
/// The findings it emitted mid-scan are not rendered again — that produced the
/// duplicate POC headers users reported — but everything it never saw (the
/// initial AST pass, external JS, outdated libs, OOB callbacks, none of which
/// go through `run_scanning`) is rendered here. Skipping every block whenever
/// streaming was on counted those findings in the summary line and showed them
/// nowhere.
pub(crate) fn render_plain_finding_blocks(
    args: &ScanArgs,
    display_results: &[Result],
    streamed: Option<&std::collections::HashSet<String>>,
) -> String {
    let mut output = String::new();
    for result in display_results {
        if streamed.is_some_and(|s| s.contains(&stream_key(result))) {
            continue;
        }
        output.push_str(&render_finding_block(
            result,
            &args.poc_type,
            args.include_request,
            args.include_response,
        ));
    }
    output
}

/// Identity the `--stream-findings` printer dedups on and records, so the
/// end-of-scan renderer can tell which findings it already printed.
///
/// AST findings use the same fingerprint as [`super::postprocess::dedupe_ast_results`]
/// (plus the type): one page-level sink is re-found by every parameter's AST
/// pass with that parameter's name on it, and the final report folds those
/// into a single finding. Keying them by `param` printed one block per
/// parameter live and then the folded survivor a further time at the end. The
/// type stays in the key so a stronger survivor (an `A` upgraded to `V`) is
/// still shown at the end. The confidence grade deliberately does not: a
/// `high` duplicate of a streamed `low` block folds into it live, and the final
/// report (whose dedup prefers `high`) is the authoritative record.
/// Whether the `--stream-findings` printer emits `result` now, recording it
/// in `streamed` when it does.
///
/// Skipped when `--min-confidence` drops it — the same predicate the
/// end-of-scan report applies, so the live output never shows a finding the
/// summary and the exit code leave out — or when its [`stream_key`] was
/// already printed (the same finding emitted along two code paths, e.g. a
/// JS-context `V` upgrade and DOM verification). The set is shared with
/// end-of-scan rendering, which prints whatever never came through here.
pub(crate) fn admit_streamed(
    result: &Result,
    min_confidence: Option<&str>,
    streamed: &mut std::collections::HashSet<String>,
) -> bool {
    !result.below_min_confidence(min_confidence) && streamed.insert(stream_key(result))
}

pub(crate) fn stream_key(result: &Result) -> String {
    if let Some(ast_key) = super::postprocess::ast_dedup_key(result) {
        return format!("{}|ast|{}", result.result_type.short(), ast_key);
    }
    format!(
        "{}|{}|{}|{}",
        result.result_type.short(),
        result.data,
        result.param,
        result.payload,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReportDelivery {
    Written,
    ClosedPipe,
    Failed,
}

impl ReportDelivery {
    pub(super) fn failed(self) -> bool {
        self == Self::Failed
    }
}

/// Take ownership of findings after all producers have stopped and render the final report.
pub(crate) async fn render_results(
    args: &ScanArgs,
    state: &ScanState,
    all_targets: &[TargetRef],
    scan_elapsed: std::time::Duration,
    requests: RequestTally,
    stream_findings_enabled: bool,
    baseline: Option<&Baseline>,
) -> (Vec<Result>, ReportDelivery) {
    // Moving the findings also moves their captured requests and responses.
    let mut kept = std::mem::take(&mut *state.results.lock().await);
    let skipped_targets = state.skipped_targets.clone();
    let target_meta = state.target_meta.clone();
    let target_mutation_stats = state.target_mutation_stats.clone();
    let ast_skipped = state.ast_skipped.lock().await.clone();
    let mut param_outcomes = std::mem::take(&mut *state.param_outcomes.lock().await);
    mark_late_findings(&mut param_outcomes, &kept);
    // Before any filter: a finding `--only-poc` hides is still there.
    let retest = match &state.retest {
        Some(retest) => Some(retest.judge(&kept, state, all_targets, requests).await),
        None => None,
    };
    // `--min-confidence` runs first — before AST dedup, so dedup picks the
    // strongest *surviving* claim instead of picking a low-graded one that the
    // filter then drops along with the high-graded duplicate it beat; and
    // before `--baseline`, the per-target summary, and the returned vector, so
    // a dropped finding cannot surface in counts or decide the exit code. The
    // default (no flag) retains everything.
    let confidence_dropped = if args.min_confidence.is_some() {
        // Counted the way the report counts: AST copies of one sink fold into
        // one finding, so a dropped key counts once, and not at all when a
        // kept copy still reports it.
        let mut ast_keys: std::collections::HashSet<String> = kept
            .iter()
            .filter(|r| !args.below_min_confidence(r))
            .filter_map(super::postprocess::ast_dedup_key)
            .collect();
        let mut dropped = 0;
        kept.retain(|r| {
            if !args.below_min_confidence(r) {
                return true;
            }
            if super::postprocess::ast_dedup_key(r).is_none_or(|key| ast_keys.insert(key)) {
                dropped += 1;
            }
            false
        });
        dropped
    } else {
        0
    };
    for result in &mut kept {
        result.apply_tier_model(args.tier_model.as_deref());
    }
    let mut final_results = dedupe_ast_results(kept);

    final_results.retain(|r| args.matches_only_poc(r));

    // Apply the `--baseline` diff after `--only-poc` but before `--limit`.
    //
    // After `--only-poc`, so the reported `new` / `known` counts describe the
    // same set as `findings_count` — running `--only-poc v --baseline` would
    // otherwise report suppression of `R`s the operator already excluded.
    // Before `--limit`, the per-target summary, and the returned vector, so
    // under `filter` a known finding cannot consume a display slot, inflate a
    // target's count, or decide the exit code: the whole point is that the run
    // describes what is new.
    let baseline_meta = apply_baseline(&mut final_results, baseline);

    // Truncate the displayed findings to `--limit`. `--limit-result-type`
    // makes the scan-time stop condition count ONLY findings of that type
    // (see `count_matching_results` / `limit_reached`), so the display limit
    // must use the same rule: truncate at the prefix ending with the `limit`-th
    // matching finding, not the first `limit` findings of any type. Otherwise a
    // run like `--limit 2 --limit-result-type v` — which keeps scanning until 2
    // Verified findings accrue — could hide those very Verified findings behind
    // Reflected ones recorded earlier. With the default `all`, every finding
    // matches, so this collapses to the original first-`limit` slice.
    let display_results_len = match args.limit {
        None => final_results.len(),
        Some(0) => 0,
        Some(lim) if args.limit_result_type.eq_ignore_ascii_case("all") => {
            std::cmp::min(final_results.len(), lim)
        }
        Some(lim) => {
            // Truncate at the prefix ending with the `lim`-th finding whose
            // type matches `--limit-result-type`. `lim >= 1` here (the `Some(0)`
            // arm handled zero), and fewer than `lim` matches → keep everything
            // (the limit was never reached, so nothing should be dropped).
            let want = args.limit_result_type.to_uppercase();
            final_results
                .iter()
                .enumerate()
                .filter(|(_, r)| r.matches_type(&want, args.tier_model.as_deref()))
                .nth(lim - 1)
                .map_or(final_results.len(), |(i, _)| i + 1)
        }
    };
    let display_results = &final_results[..display_results_len];

    // Build per-target summary for structured output.
    //
    // Attribution uses `finding_belongs_to_target`, the same helper that
    // `collapse_redundant_reflected` uses for per-target dedup. The two
    // MUST agree — if they disagree, a finding can be dropped by dedup but
    // attributed to a different target than where it was actually produced.
    //
    // The heuristic's limitation — targets sharing a path-without-query or a
    // parent directory both match one finding — applies only to findings
    // without an `origin_target` (uncorrelated OOB callbacks, deserialized results).
    let target_summary: Vec<serde_json::Value> = {
        let skipped = skipped_targets.lock().await;
        let meta = target_meta.lock().await;
        let stats_map = target_mutation_stats.lock().await;
        let session_lost = state.session_lost.lock().await;
        let interrupted = state.interrupted_targets.lock().await;
        param_outcomes.retain(|key, outcomes| {
            let is_lost = session_lost.contains_key(key);
            if is_lost {
                crate::scanning::outcome::doubt(outcomes);
            }
            // That no response showed a value is for a scan to say that got to its end.
            let is_cut = is_lost || interrupted.contains_key(key) || skipped.contains_key(key);
            !(is_cut && outcomes.is_empty())
        });
        let mut summary = Vec::with_capacity(all_targets.len());
        // Counted over every finding, not the `--limit`-truncated display
        // slice (a target whose finding fell past the cut is not `clean`), so
        // under `--limit` the per-target counts can exceed `findings_count`.
        // Stamped findings count for their origin; unstamped ones go through
        // the indexed `finding_belongs_to_target` heuristic.
        let (stamped, unstamped): (Vec<_>, Vec<_>) = final_results
            .iter()
            .partition(|r| r.origin_target.is_some());
        let mut by_origin: std::collections::HashMap<&str, usize> =
            std::collections::HashMap::new();
        for r in stamped {
            *by_origin
                .entry(r.origin_target.as_deref().unwrap_or_default())
                .or_default() += 1;
        }
        let attribution =
            crate::utils::FindingAttributionIndex::new(unstamped.iter().map(|r| r.data.as_str()));
        for TargetRef {
            key, url, method, ..
        } in all_targets
        {
            let finding_count =
                by_origin.get(key.as_str()).copied().unwrap_or(0) + attribution.count_for(url);
            // Session loss outranks `findings` and `clean`: a target whose
            // session died was not fully tested, and reporting it as either
            // would recreate exactly the ambiguity issue #1273 is about.
            // It ranks below `skipped` only because a skipped target already
            // carries the more specific reason it never ran.
            let (status, error_code) = if let Some(code) = skipped.get(key) {
                ("skipped", Some(*code))
            } else if session_lost.contains_key(key) {
                ("incomplete", Some(crate::cmd::error_codes::SESSION_LOST))
            } else if finding_count > 0 {
                // A timed-out target keeps `findings` but still says it was
                // cut short, so a batch can tell which targets to re-run.
                ("findings", interrupted.get(key).copied().flatten())
            } else if let Some(code) = interrupted.get(key) {
                // Cut short by Ctrl-C / `--limit` / `--scan-timeout`, or never
                // dispatched: "nothing found" is not "clean".
                ("incomplete", *code)
            } else {
                ("clean", None)
            };
            let mut entry = serde_json::json!({
                "target": url,
                "method": method,
                "status": status,
                "findings_count": finding_count,
            });
            if let Some(code) = error_code {
                entry["error_code"] = serde_json::json!(code);
            }
            if let Some(skips) = ast_skipped.get(key) {
                entry["ast_skipped"] = skips.to_json();
            }
            // `[]` says something too: no response showed the value of any parameter.
            if let Some(params) = param_outcomes.get(key) {
                entry["params"] = serde_json::json!(params);
            }
            if let Some(redirect) = state.moves.redirect_of(key) {
                entry["redirect"] = redirect.to_json();
            }
            // Which signal fired, verbatim. Present for both the `incomplete`
            // case above and a `skipped` target aborted by the scan loop.
            if let Some(reason) = session_lost.get(key) {
                entry["error_message"] = serde_json::json!(reason);
            }
            // Attach preflight metadata (WAF + applied bypass) when present.
            // Omitted entirely for targets where no WAF was detected, to
            // keep the common-case output lean.
            if let Some(m) = meta.get(key) {
                let mut waf_entry = m.clone();
                // Fold per-target effectiveness telemetry into bypass{}.
                // Only present when bypass actually ran (target had stats).
                if let Some(stats) = stats_map.get(key) {
                    let snap = stats.snapshot();
                    let mut applied: Vec<serde_json::Value> = snap
                        .variants
                        .iter()
                        .map(|(m, n)| {
                            serde_json::json!({
                                "type": m.to_string(),
                                "variants_generated": n,
                            })
                        })
                        .collect();
                    // Stable order so re-runs diff cleanly in CI.
                    applied.sort_by(|a, b| {
                        a["type"]
                            .as_str()
                            .unwrap_or("")
                            .cmp(b["type"].as_str().unwrap_or(""))
                    });
                    if let Some(bypass) = waf_entry.get_mut("bypass")
                        && let Some(obj) = bypass.as_object_mut()
                    {
                        obj.insert(
                            "mutations_applied".to_string(),
                            serde_json::Value::Array(applied),
                        );
                        obj.insert(
                            "requests_sent".to_string(),
                            serde_json::json!(snap.bypass_requests),
                        );
                        obj.insert(
                            "requests_blocked".to_string(),
                            serde_json::json!(snap.bypass_blocks),
                        );
                        obj.insert(
                            "requests_skipped".to_string(),
                            serde_json::json!(snap.skipped),
                        );
                    }
                }
                entry["waf"] = waf_entry;
            }
            summary.push(entry);
        }
        summary
    };

    // Transport loss also matters when it is only visible in the request
    // tally, with no specific target error in the summary.
    let target_failed = target_summary.iter().any(|t| {
        matches!(
            t["error_code"].as_str(),
            Some(crate::cmd::error_codes::SESSION_LOST | crate::cmd::error_codes::INTERNAL_ERROR)
        )
    });
    let lost_too_many_requests = requests.is_incomplete();
    let stopped_early = !state.interrupted_targets.lock().await.is_empty();
    let scan_incomplete = target_failed || lost_too_many_requests || stopped_early;

    // One envelope, built once and rendered by every format. Previously the
    // `json` and `jsonl` arms each inlined their own copy of this object next
    // to three `ScanMetadata` literals, so every new meta field had to be added
    // in five places — and reached only the formats whose copy was remembered.
    let ast_skipped_total = ast_skipped.values().fold(
        crate::scanning::ast_integration::AstSkips::default(),
        |mut sum, skips| {
            sum.add(*skips);
            sum
        },
    );
    let scan_meta = crate::scanning::result::ScanMetadata {
        dalfox_version: env!("CARGO_PKG_VERSION").to_string(),
        // The targets as named (URLs, or the list/spec file path). A piped
        // list names nothing on the command line; name its source, `-`, the
        // way a list file is named by its path rather than its expanded URLs.
        targets: if let Some(retest) = &state.retest {
            vec![retest.path().to_string()]
        } else if args.targets.is_empty() {
            vec!["-".to_string()]
        } else {
            args.targets.clone()
        },
        scan_duration_ms: scan_elapsed.as_millis() as u64,
        total_requests: requests.sent,
        failed_requests: requests.failed,
        findings_count: display_results.len(),
        credentials: all_targets.iter().any(|t| t.credentials),
        custom_headers: all_targets
            .iter()
            .flat_map(|t| t.custom_headers.iter().cloned())
            .collect(),
        // Moved, not cloned: on a mass-URL run this vector holds one JSON
        // object per target, and nothing below needs a second copy.
        target_summary,
        dedup_mode: state.dedup.mode.to_string(),
        targets_deduplicated: state.dedup.collapsed,
        targets_unparsable: state.unparsable_lines,
        baseline: baseline_meta,
        retest: retest.map(super::retest::Verdict::to_json),
        resumed: state.state_file.as_ref().map(|sf| {
            serde_json::json!({
                "state_file": sf.path(),
                "targets_skipped_completed": state.resumed_skipped,
            })
        }),
        incomplete: scan_incomplete,
        min_confidence: args.min_confidence.as_ref().map(|level| {
            serde_json::json!({
                "level": level,
                "dropped": confidence_dropped,
            })
        }),
        fail_on: args.fail_on.as_ref().map(|level| {
            serde_json::json!({
                "level": level,
                "matched": final_results.iter().filter(|r| args.fails_run(r)).count(),
            })
        }),
        ast_skipped: (ast_skipped_total.total() > 0).then(|| ast_skipped_total.to_json()),
    };

    let output_content = if args.format == "json" {
        let findings_json: Vec<serde_json::Value> = display_results
            .iter()
            .map(|r| r.to_json_value(args.include_request, args.include_response))
            .collect();
        let wrapper = serde_json::json!({
            "meta": crate::scanning::result::Result::make_scan_meta_value(&scan_meta),
            "findings": findings_json
        });
        serde_json::to_string_pretty(&wrapper).unwrap_or_else(|_| "{}".to_string())
    } else if args.format == "jsonl" {
        // JSONL: first line is meta, then one finding per line
        let meta = serde_json::json!({
            "meta": crate::scanning::result::Result::make_scan_meta_value(&scan_meta),
        });
        let mut out = serde_json::to_string(&meta).unwrap_or_default();
        for r in display_results {
            let v = r.to_json_value(args.include_request, args.include_response);
            if let Ok(s) = serde_json::to_string(&v) {
                out.push('\n');
                out.push_str(&s);
            }
        }
        out
    } else if args.format == "markdown" {
        crate::scanning::result::Result::results_to_markdown_with_meta(
            display_results,
            args.include_request,
            args.include_response,
            Some(&scan_meta),
        )
    } else if args.format == "sarif" {
        crate::scanning::result::Result::results_to_sarif_with_meta(
            display_results,
            args.include_request,
            args.include_response,
            Some(&scan_meta),
        )
    } else if args.format == "toml" {
        crate::scanning::result::Result::results_to_toml_with_meta(
            display_results,
            args.include_request,
            args.include_response,
            Some(&scan_meta),
        )
    } else if args.format == "plain" {
        let mut output = String::new();

        // Plain logger: XSS summary before POC lines
        log_warn(args, &plain_findings_summary(display_results));

        for line in why_nothing_was_found(&scan_meta.target_summary, all_targets, &param_outcomes) {
            log_info(args, &line);
        }

        // A finding count printed after a session died is a half-truth — say
        // so on the same screen, next to the number the operator will quote.
        // The per-target detail already went to stderr as it happened.
        let lost = scan_meta
            .target_summary
            .iter()
            .filter(|t| t["error_code"] == crate::cmd::error_codes::SESSION_LOST)
            .count();
        if lost > 0 {
            log_warn(
                args,
                &format!(
                    "INCOMPLETE: \x1b[33m{}\x1b[0m target(s) had no usable session — those results are not a clean bill of health",
                    lost
                ),
            );
        }
        // The transport half. A target that resets or drops injection requests
        // answers the reachability probe fine, so every per-target status stays
        // `clean` and the finding count reads as a verdict. Say what actually
        // happened next to the number the operator will quote.
        if lost_too_many_requests {
            log_warn(
                args,
                &format!(
                    "INCOMPLETE: \x1b[33m{}\x1b[0m of {} requests never reached the target ({:.0}%) — payloads that were not delivered were not tested, so this is not a clean bill of health",
                    requests.failed,
                    requests.sent,
                    requests.failure_ratio() * 100.0
                ),
            );
        }

        if ast_skipped_total.total() > 0 {
            let reasons: Vec<String> = ast_skipped_total
                .reasons()
                .map(|(count, _, why)| format!("{count} {why}"))
                .collect();
            log_warn(
                args,
                &format!(
                    "AST: \x1b[33m{}\x1b[0m script(s) were not fully analyzed ({}) — DOM-XSS coverage of those pages is partial",
                    ast_skipped_total.total(),
                    reasons.join(", ")
                ),
            );
        }

        let streamed = state.streamed_findings.lock().await;
        output.push_str(&render_plain_finding_blocks(
            args,
            display_results,
            stream_findings_enabled.then_some(&*streamed),
        ));
        if let Some(retest) = retest {
            output.push_str(&retest.to_plain());
        }
        output
    } else {
        let mut output = String::new();
        for result in display_results {
            // The parameter name is target-derived (page forms, parameter
            // mining) and unfiltered — escape control bytes before it reaches
            // the terminal or a report file.
            output.push_str(&format!(
                "Found XSS: {} - {}\n",
                sanitize_display(&result.param),
                sanitize_display(&result.payload)
            ));
        }
        output
    };

    let delivery = write_output_or_stdout(args, &output_content);

    (final_results, delivery)
}

/// Create-or-truncate `path` and write `content`, `0600` on Unix.
///
/// A report is at least as sensitive as the server's `--log-file` (already
/// `0600`): under `--include-request` it embeds the raw request, which
/// carries every `-H` header and the whole cookie jar — the session that made
/// the target worth scanning. `std::fs::write` left it `0644`, readable by
/// every local account on the host. The mode only applies at creation, so an
/// existing file keeps whatever permissions the operator gave it, and the
/// overwrite-on-rerun behaviour is unchanged.
fn write_report_file(path: &str, content: &str) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // If the destination is a FIFO, a missing reader or full pipe must
        // surface as a write error instead of leaving the scan stuck.
        opts.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    opts.open(path)?.write_all(content.as_bytes())
}

/// Write a rendered report to `--output`, or to stdout when no file was asked
/// for. An early pipe close keeps the normal exit code but interrupts delivery.
///
/// Shared by the end-of-scan renderer and by the `--dry-run` /
/// `--only-discovery` previews. Those two return before `render_results`, which
/// used to be the only place that read `args.output`, so `-o plan.json` was
/// silently ignored and the command still exited 0 — a pipeline consuming that
/// file read a stale one, or failed on a missing one, with no indication that
/// dalfox had skipped the write.
fn write_output_or_stdout(args: &ScanArgs, output_content: &str) -> ReportDelivery {
    if let Some(output_path) = &args.output {
        // The scan may have created a new state file since startup validation.
        if super::startup::output_conflicts_with_state(args) {
            super::emit_error(
                &args.format,
                crate::cmd::error_codes::INVALID_INPUT_TYPE,
                super::startup::OUTPUT_STATE_CONFLICT,
            );
            return ReportDelivery::Failed;
        }
        let diagnostic_path = crate::utils::log::sanitize_log_message(output_path);
        // Surface `..` traversal so the operator notices before a
        // pipeline silently writes into a parent directory. We don't
        // refuse — there are legitimate uses (`-o ../results.json` from
        // a per-target subdir) — just emit a one-time stderr warning.
        if output_path
            .split(std::path::is_separator)
            .any(|seg| seg == "..")
        {
            let _ = writeln!(
                std::io::stderr().lock(),
                "Warning: --output path '{diagnostic_path}' contains parent-dir references — final path will be resolved by the OS"
            );
        }
        // Always strip ANSI before writing to a file. `output_content` carries
        // baked-in escapes from the plain builder (see `render_finding_block`).
        // File output stays free of those escapes regardless of terminal color.
        let mut file_content = strip_ansi(output_content);
        // JSON and JSONL render without a trailing newline.
        if !file_content.ends_with('\n') {
            file_content.push('\n');
        }
        match write_report_file(output_path, &file_content) {
            Ok(_) => {
                if !args.silence {
                    let _ = writeln!(
                        std::io::stderr().lock(),
                        "Results written to {diagnostic_path}"
                    );
                }
                ReportDelivery::Written
            }
            Err(e) => {
                // A failed `--output` write is a hard failure, not a log line:
                // the operator asked for the results in a file and won't get
                // them. Surface it even under `--silence` (it goes to stderr, so
                // machine stdout stays clean) and propagate so the exit code
                // becomes Error instead of a misleading success — otherwise a
                // CI step like `dalfox -o out.json -S && use out.json` proceeds
                // against a missing or stale file with zero indication.
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "Error writing to file {diagnostic_path}: {e}"
                );
                ReportDelivery::Failed
            }
        }
    } else {
        let content = if color_enabled() {
            Cow::Borrowed(output_content)
        } else {
            Cow::Owned(strip_ansi(output_content))
        };
        write_stdout_report(std::io::stdout().lock(), &content)
    }
}

fn write_stdout_report(mut stdout: impl std::io::Write, content: &str) -> ReportDelivery {
    match writeln!(stdout, "{content}").and_then(|()| stdout.flush()) {
        Ok(()) => ReportDelivery::Written,
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => ReportDelivery::ClosedPipe,
        Err(error) => {
            crate::ceprintln!("Error writing report to stdout: {error}");
            ReportDelivery::Failed
        }
    }
}

/// Decide the process exit code from what the scan actually produced.
///
/// Every branch here exists because a real script read the wrong thing from a
/// zero exit: `dalfox scan https://target && echo "no XSS found"` must not
/// print that when the host was down, when the session died, or when the
/// `--output` file could not be written. Only "we looked and found nothing"
/// is Clean.
pub(crate) async fn derive_outcome(
    args: &ScanArgs,
    all_targets: &[TargetRef],
    state: &ScanState,
    final_results: &[Result],
    requests: RequestTally,
    report_delivery: ReportDelivery,
) -> ScanOutcome {
    // `--fail-on high` narrows what counts as a finding for the exit code:
    // a run whose only findings are `R`s is "no finding" below, so it exits 0
    // when clean and 2 when it was also cut short, never 1. With the default
    // `any`, `failing` is simply "the report is non-empty".
    let failing = final_results.iter().any(|r| args.fails_run(r))
        || state.retest.as_ref().is_some_and(|r| r.is_failing(args));

    // A scan where every supplied target failed reachability checks
    // (DNS lookup failure, connection refused, content-type mismatch,
    // etc.) used to fall through to `ScanOutcome::Clean` here — same
    // exit code 0 as "scanned and found nothing." That silently masked
    // hard failures from scripts like
    //   `dalfox scan https://target && echo "no XSS found"`,
    // so the operator could read a downed server or typo'd host as a
    // clean pass. Treat the all-skipped case as an error instead; if
    // even one target produced any scan activity (even with zero
    // findings) the outcome falls through to Clean as before.
    let all_unreachable = all_targets_skipped(all_targets, &*state.skipped_targets.lock().await);
    if all_unreachable {
        return ScanOutcome::Error;
    }

    // An empty report after a dead session must not exit 0 — `dalfox scan ... &&
    // echo "no XSS found"` is exactly the script this issue is about. Under
    // `--on-session-loss continue` the operator has said the detection may be
    // misfiring on their target and asked to keep going, so the exit code is
    // left alone; the `incomplete` meta flag and the per-target SESSION_LOST
    // entries still record what happened either way.
    //
    // Gated on there being no findings: a run that confirmed a `V` and *then*
    // lost its session should exit 1 (vulnerabilities found), not 2 (hard
    // error). CI that separates those two — a distinction the output guide
    // documents — would otherwise read a successful detection as an
    // infrastructure failure. `meta.incomplete` carries the incompleteness for
    // both codes.
    if !failing
        && super::session::aborts_on_loss(args)
        && !state.session_lost.lock().await.is_empty()
    {
        return ScanOutcome::Error;
    }

    // A target whose per-parameter worker panicked was recorded
    // `INTERNAL_ERROR` in `skipped_targets` (scan_loop) — it was not fully
    // tested. On a single-target run `all_unreachable` above already caught
    // it, but with a healthy sibling that check is false, so an empty report
    // would fall through to Clean (exit 0): the "a panic reads as a clean
    // scan" class, unfixed for the *aggregate* code. Escalate here. Gated on
    // no findings for the same reason as the session-loss block: a run that
    // confirmed a `V` elsewhere should still exit 1, not 2 — `meta.incomplete`
    // and the per-target INTERNAL_ERROR entry carry the partial-ness either way.
    if !failing && has_worker_failure(&*state.skipped_targets.lock().await) {
        return ScanOutcome::Error;
    }

    // A requested `--output` file that couldn't be written is a hard failure,
    // same as an all-unreachable run: the operator asked for results on disk and
    // didn't get them. Report it via the exit code so scripts don't read it as a
    // clean/successful pass.
    if report_delivery.failed() {
        return ScanOutcome::Error;
    }

    // The result envelope already marks severe transport loss as incomplete.
    // Keep the CLI exit status consistent: with no finding, a run that failed
    // to deliver enough requests did not establish a clean result.
    if !failing && requests.is_incomplete() {
        return ScanOutcome::Error;
    }

    // The per-target parameter cap is a deliberate resource bound, and a form
    // that refuses every submission is the target's choice, but with either
    // dropping coverage a no-findings report cannot be called clean. Keep a
    // useful warning/summary for machine readers and return the error exit
    // code so automation will not treat the partial scan as a pass.
    if !failing
        && state
            .interrupted_targets
            .lock()
            .await
            .values()
            .flatten()
            .any(|code| {
                [
                    crate::cmd::error_codes::TRUNCATED_PARAM_CAP,
                    crate::cmd::error_codes::SUBMISSION_REJECTED,
                ]
                .contains(code)
            })
    {
        return ScanOutcome::Error;
    }

    // Only reachable under `--fail-on high` (with `any`, findings imply
    // `failing`): the run had findings, none gating, and Ctrl-C, `--limit` or
    // `--scan-timeout` stopped it. `--limit` counts every tier, so the first
    // `R` can end the scan before the tests that would have found a `V`; 0
    // would claim a clean result the run never established.
    if !failing && !final_results.is_empty() && !state.interrupted_targets.lock().await.is_empty() {
        return ScanOutcome::Error;
    }

    // A saved finding that was not tested is not a fixed one.
    if !failing && state.retest.as_ref().is_some_and(|r| r.is_incomplete()) {
        return ScanOutcome::Error;
    }

    if failing {
        ScanOutcome::Findings
    } else {
        ScanOutcome::Clean
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::scan::{commit_reported_targets, state_file::StateFile};

    #[test]
    fn closed_stdout_keeps_deferred_findings_retryable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resume");
        let filename = path.to_str().unwrap();
        let args = ScanArgs::default();
        let target = Target::for_url(url::Url::parse("https://fixture.invalid/").unwrap());
        let state = StateFile::open(filename, &args).unwrap();
        state.defer_completed(&target);

        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let interrupted = write_stdout_report(writer, "fixture report");
        assert_eq!(interrupted, ReportDelivery::ClosedPipe);
        assert!(!interrupted.failed());
        commit_reported_targets(Some(&state), interrupted, RequestTally::default());
        assert!(
            !StateFile::open_read_only(filename, &args)
                .unwrap()
                .is_completed(&target)
        );

        let delivered = write_stdout_report(std::io::sink(), "fixture report");
        assert_eq!(delivered, ReportDelivery::Written);
        commit_reported_targets(Some(&state), delivered, RequestTally::default());
        assert!(
            StateFile::open_read_only(filename, &args)
                .unwrap()
                .is_completed(&target)
        );
    }
}
