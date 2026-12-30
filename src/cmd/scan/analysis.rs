//! Preflight + parameter-analysis stage. For every target (bounded by
//! `--max-concurrent-targets`, one bound shared across all host groups) this
//! runs the content-type/CSP/WAF preflight, parameter discovery and mining,
//! and initial-response AST DOM analysis. Only targets that survive
//! preflight stay in their host group.

use super::ScanState;
use super::args::ScanArgs;
use super::logging::start_spinner;
use super::preflight::{PreflightOutcome, preflight_content_type};
use super::session::SessionBaseline;
use crate::engine_options::EngineOptions;
use crate::parameter_analysis::analyze_parameters;
use crate::target_parser::Target;
use crate::utils::is_xss_scannable_content_type;
use crate::utils::log::log_prefix;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use tokio::sync::Mutex;
use tokio::task::LocalSet;

/// File the authenticated-state baseline for `target`, and decide up front
/// whether it is usable at all.
///
/// An unusable baseline — stale credentials, or a `--session-check` marker that
/// never matched — is recorded as a real `SESSION_LOST`, not merely logged.
/// From such a baseline no later probe can ever detect a *change*, so without
/// this the run ends `"status": "clean"`, `"incomplete": false`, exit 0: the
/// exact silent false negative issue #1273 is about, just moved one step
/// earlier. Marking it here routes the case through the same reporting the
/// mid-scan probes use, and `SessionMonitor::check` then skips probing a target
/// already known to be lost.
///
/// The target is still scanned. At preflight we cannot tell "the credentials
/// expired" from "this page legitimately renders a login form", and a login
/// page can carry reflected XSS of its own — the exit code and `incomplete`
/// flag are what make the run honest, not refusing to look.
async fn record_session_baseline(
    args: &ScanArgs,
    target: &Target,
    baseline: SessionBaseline,
    session_baselines: &Arc<Mutex<HashMap<String, SessionBaseline>>>,
    session_lost: &Arc<Mutex<HashMap<String, String>>>,
) {
    if let Some(reason) = super::session::baseline_warning(&baseline) {
        if !args.silence {
            super::session::report_loss(target, &reason, super::session::aborts_on_loss(args));
        }
        session_lost.lock().await.insert(target.state_key(), reason);
    } else if let Some(note) = super::session::baseline_advisory(&baseline)
        && !args.silence
    {
        // Print-only: the baseline is ambiguous, not condemned. See
        // `session::baseline_advisory` for why this one does not become a
        // `SESSION_LOST` entry.
        super::session::report_baseline_advisory(target, &note);
    }
    session_baselines
        .lock()
        .await
        .insert(target.state_key(), baseline);
}

/// Limit targets per host. Targets above the cap aren't silently dropped —
/// record them in skipped_targets so target_summary surfaces the skip with
/// the TRUNCATED_PER_HOST_CAP error code instead of "clean". This is the
/// only place `--max-targets-per-host` applies; the scan stage inherits the
/// truncated groups. Idempotent: `run_scan` calls it before blind-XSS dispatch
/// (so capped-out targets never receive stored payloads) and the analysis
/// stage calls it again as a no-op.
pub(crate) async fn apply_per_host_cap(
    args: &ScanArgs,
    host_groups: &mut std::collections::BTreeMap<String, Vec<Target>>,
    skipped_targets: &Mutex<HashMap<String, &'static str>>,
) {
    for group in host_groups.values_mut() {
        if group.len() <= args.max_targets_per_host {
            continue;
        }
        let (retained, dropped) = group.split_at(args.max_targets_per_host);
        if !args.silence {
            crate::ceprintln!(
                "{} max-targets-per-host cap ({}) reached; {} target(s) skipped",
                log_prefix("33", "WARN"),
                args.max_targets_per_host,
                dropped.len()
            );
        }
        // The cap counts input occurrences, but the report has one row per
        // key. A dropped duplicate must not label its retained twin skipped.
        let retained: std::collections::HashSet<_> =
            retained.iter().map(Target::state_key).collect();
        let mut guard = skipped_targets.lock().await;
        for target in dropped {
            let key = target.state_key();
            if !retained.contains(&key) {
                guard.insert(key, crate::cmd::error_codes::TRUNCATED_PER_HOST_CAP);
            }
        }
        group.truncate(args.max_targets_per_host);
    }
}

/// `--inject-marker` targets whose marker is in no supported position (a query,
/// form or multipart body, a string in a JSON body, header or cookie value) have
/// nothing to inject into. Drop them before any request — and before
/// [`apply_per_host_cap`], so they cannot take the slots of targets that do
/// carry the marker — and record `INJECT_MARKER_NOT_FOUND`, so the run reads
/// `skipped` (exit 2 when nothing was scanned) instead of `clean`. One warning
/// line for the whole run.
async fn drop_targets_without_inject_marker(
    args: &ScanArgs,
    host_groups: &mut std::collections::BTreeMap<String, Vec<Target>>,
    skipped_targets: &Mutex<HashMap<String, &'static str>>,
) {
    let Some(marker) = args.inject_marker.as_deref() else {
        return;
    };
    let mut dropped: Vec<String> = Vec::new();
    for group in host_groups.values_mut() {
        group.retain(|target| {
            let keep = !inject_marker_params(target, marker).is_empty();
            if !keep {
                dropped.push(target.state_key());
            }
            keep
        });
    }
    if dropped.is_empty() {
        return;
    }
    if !args.silence {
        crate::ceprintln!(
            "{} {} target(s) skipped: --inject-marker {} is not in a supported position (query, form or multipart body, a string in a JSON body, header or cookie value)",
            log_prefix("33", "WARN"),
            dropped.len(),
            crate::utils::term::sanitize_display(marker)
        );
    }
    // `state_key` leaves out headers and cookies, so a scanned twin that
    // carries the marker in a header can share the key of a dropped one. The
    // skip record is per key: never let it relabel a target that is scanned.
    let kept: std::collections::HashSet<String> = host_groups
        .values()
        .flatten()
        .map(Target::state_key)
        .collect();
    let mut guard = skipped_targets.lock().await;
    for key in dropped {
        if !kept.contains(&key) {
            guard.insert(key, crate::cmd::error_codes::INJECT_MARKER_NOT_FOUND);
        }
    }
}

/// Analyze the target groups and return the number of undispatched preview targets.
pub(crate) async fn run_preflight_and_analysis(
    args: &ScanArgs,
    host_groups: &mut std::collections::BTreeMap<String, Vec<Target>>,
    state: &ScanState,
    cancel: &std::sync::atomic::AtomicBool,
) -> usize {
    let skipped_targets = state.skipped_targets.clone();

    drop_targets_without_inject_marker(args, host_groups, &skipped_targets).await;
    apply_per_host_cap(args, host_groups, &skipped_targets).await;

    // Share one limit across hosts so single-target groups can run in parallel.
    let sem = Arc::new(tokio::sync::Semaphore::new(
        crate::utils::semaphore_permits(args.max_concurrent_targets),
    ));

    // Move every target out, tagged with its group's position in the map, so
    // the survivors can be put back into the right group in original order.
    let group_count = host_groups.len();
    let mut drained: Vec<(usize, Target)> = Vec::new();
    for (gi, group) in host_groups.values_mut().enumerate() {
        drained.extend(group.drain(..).map(|t| (gi, t)));
    }

    let ctx_template = TargetTaskCtx {
        args_clone: args.clone(),
        preflight_idx_clone: state.preflight_idx.clone(),
        analyze_idx_clone: state.analyze_idx.clone(),
        total_targets_copy: state.total_targets,
        spinner_allowed: state.spinner_allowed,
        multi_pb_clone: state.multi_pb.clone(),
        results_clone: state.results.clone(),
        findings_count_clone: state.findings_count.clone(),
        skipped_targets_clone: skipped_targets.clone(),
        target_meta_clone: state.target_meta.clone(),
        target_mutation_stats_clone: state.target_mutation_stats.clone(),
        session_baselines_clone: state.session_baselines.clone(),
        session_lost_clone: state.session_lost.clone(),
        ast_skipped_clone: state.ast_skipped.clone(),
        moves: state.moves.clone(),
        retest: state.retest.clone(),
    };

    // A single LocalSet for every group: parameter analysis holds !Send
    // values (`scraper::Html`) across awaits, so these tasks are spawned with
    // `spawn_local` rather than `tokio::spawn`.
    let local = LocalSet::new();
    let preview = args.dry_run || args.only_discovery;
    let (processed, preview_interrupted) = local
        .run_until(async move {
            let mut handles = Vec::with_capacity(drained.len());
            let mut undispatched = Vec::new();
            let mut preview_interrupted = 0;

            let mut drained = drained.into_iter();
            while let Some((gi, target)) = drained.next() {
                // Acquire before spawning, so at most `max_concurrent_targets`
                // tasks are ever live — not one parked task per input target.
                // The permit moves into the task and is released when it ends
                // (unwinding included). Ctrl-C stops dispatch, also while
                // waiting for a permit.
                let permit = tokio::select! {
                    p = sem.clone().acquire_owned() => p.ok(),
                    _ = super::scan_loop::poll_cancel(cancel) => None,
                };
                let Some(permit) = permit.filter(|_| !cancel.load(Ordering::Relaxed)) else {
                    if preview {
                        preview_interrupted = 1 + drained.len();
                    } else {
                        // The scan loop reports these targets as incomplete.
                        undispatched.extend(std::iter::once((gi, target)).chain(drained));
                    }
                    break;
                };
                // Kept outside the task so a panicking task can still be reported
                // against its target instead of vanishing (see the collector).
                let panic_target = (
                    target.url.origin().ascii_serialization(),
                    target.state_key(),
                );
                let ctx = ctx_template.clone();
                handles.push((
                    gi,
                    panic_target,
                    tokio::task::spawn_local(async move {
                        let _permit = permit;
                        preflight_and_analyze_target(target, ctx).await
                    }),
                ));
            }

            // Collect processed targets (skipping those filtered by preflight),
            // in dispatch order — which is each group's original order.
            let mut processed: Vec<Vec<Target>> = vec![Vec::new(); group_count];
            for (gi, (target_origin, target_key), handle) in handles {
                match handle.await {
                    Ok(Some(t)) => processed[gi].push(t),
                    // Preflight deliberately dropped this target; it has
                    // already recorded its own `skipped_targets` entry.
                    Ok(None) => {}
                    // A panic in here used to be swallowed whole: the
                    // target silently disappeared from `processed`, never
                    // reached the injection stage, and the run finished
                    // `0 XSS` with exit 0 — a scanner reporting "clean" for
                    // a target it crashed on. Surface it and record the
                    // target as skipped so `target_summary` says
                    // INTERNAL_ERROR instead of clean. The injection
                    // stage in `scan_loop.rs` does the same.
                    Err(e) => {
                        // Sanitized: a `JoinError`'s Display carries the
                        // panic message, and panic messages quote the data
                        // that caused them — a slice-boundary panic embeds
                        // bytes straight from the scanned response. A raw
                        // CR/LF there would let a target forge log lines.
                        eprintln!(
                            "[scan] preflight/analysis task failed for {}: {}",
                            target_origin,
                            crate::utils::log::sanitize_log_message(&e.to_string())
                        );
                        skipped_targets
                            .lock()
                            .await
                            .insert(target_key, crate::cmd::error_codes::INTERNAL_ERROR);
                    }
                }
            }
            for (gi, target) in undispatched {
                processed[gi].push(target);
            }
            (processed, preview_interrupted)
        })
        .await;

    // Replace each group with its processed targets.
    for (group, survivors) in host_groups.values_mut().zip(processed) {
        *group = survivors;
    }
    preview_interrupted
}

/// Inputs and shared state for one target's preflight and analysis task.
#[derive(Clone)]
pub(crate) struct TargetTaskCtx {
    pub(crate) args_clone: ScanArgs,
    pub(crate) preflight_idx_clone: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) analyze_idx_clone: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) total_targets_copy: usize,
    pub(crate) spinner_allowed: bool,
    pub(crate) multi_pb_clone: Option<Arc<indicatif::MultiProgress>>,
    pub(crate) results_clone: Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    pub(crate) findings_count_clone: Arc<std::sync::atomic::AtomicUsize>,
    pub(crate) skipped_targets_clone: Arc<Mutex<HashMap<String, &'static str>>>,
    pub(crate) target_meta_clone: Arc<Mutex<HashMap<String, serde_json::Value>>>,
    pub(crate) target_mutation_stats_clone:
        Arc<Mutex<HashMap<String, Arc<crate::waf::bypass::MutationStats>>>>,
    pub(crate) session_baselines_clone: Arc<Mutex<HashMap<String, SessionBaseline>>>,
    pub(crate) session_lost_clone: Arc<Mutex<HashMap<String, String>>>,
    pub(crate) ast_skipped_clone:
        Arc<Mutex<HashMap<String, crate::scanning::ast_integration::AstSkips>>>,
    pub(crate) moves: Arc<super::Moves>,
    pub(crate) retest: Option<Arc<super::retest::Retest>>,
}

/// Preflight one target and analyze its parameters, returning it enriched — or
/// `None` when preflight dropped it (unreachable, content-type mismatch, …),
/// in which case the reason has been recorded in `skipped_targets`.
pub(crate) async fn preflight_and_analyze_target(
    mut target: Target,
    ctx: TargetTaskCtx,
) -> Option<Target> {
    let TargetTaskCtx {
        mut args_clone,
        preflight_idx_clone,
        analyze_idx_clone,
        total_targets_copy,
        spinner_allowed,
        multi_pb_clone,
        results_clone,
        findings_count_clone,
        skipped_targets_clone,
        target_meta_clone,
        target_mutation_stats_clone,
        session_baselines_clone,
        session_lost_clone,
        ast_skipped_clone,
        moves,
        retest,
    } = ctx;
    if let Some(retest) = &retest {
        retest.narrow(&target, &mut args_clone);
    }
    // Concurrency across targets is bounded by the caller, which holds a
    // `--max-concurrent-targets` permit for the lifetime of this task.
    let PreflightCapture {
        csp_present: __preflight_csp_present,
        csp_header: __preflight_csp_header,
        response_body: preflight_response_body,
        page_cut_short,
        response_content_type: preflight_response_content_type,
        passive_waf_observation,
    } = run_target_preflight(
        &mut target,
        &args_clone,
        &preflight_idx_clone,
        total_targets_copy,
        spinner_allowed,
        &skipped_targets_clone,
        &target_meta_clone,
        &target_mutation_stats_clone,
        &session_baselines_clone,
        &session_lost_clone,
        &moves,
    )
    .await?;

    // Pretty start log per target (plain only). Multi-target runs deliberately
    // render a single overall progress line instead of this per-target block,
    // so the whole block is gated on `total_targets_copy == 1`.
    if args_clone.format == "plain" && !args_clone.silence && total_targets_copy == 1 {
        let inf = log_prefix("36", "INF");
        if let Some(redirect) = moves.redirect_of(&target.state_key()) {
            let prefix = match redirect.is_followed {
                true => inf.clone(),
                false => log_prefix("33", "WRN"),
            };
            crate::cprintln!("{prefix} {}", redirect.note());
        }
        crate::cprintln!(
            "{} start scan to {}",
            inf,
            target.url.origin().ascii_serialization()
        );
        if __preflight_csp_present {
            crate::cprintln!("{} CSP: enabled", inf);
            if let Some((hn, hv)) = &__preflight_csp_header {
                crate::cprintln!(
                    "  \x1b[90m└──\x1b[0m \x1b[38;5;247m{}:\x1b[0m \x1b[38;5;247m{}\x1b[0m",
                    hn,
                    // A `<meta>` CSP is page text, not a header value, so
                    // nothing upstream rejected control bytes in it.
                    crate::utils::term::sanitize_display(hv)
                );
            }
        }
        // Log WAF detection
        if let Some(ref waf_info) = target.waf_info {
            for fp in &waf_info.detected {
                crate::cprintln!(
                    "{} {} detected (confidence: {:.0}%, evidence: {})",
                    log_prefix("33", "WAF"),
                    fp.waf_type,
                    fp.confidence * 100.0,
                    crate::utils::term::sanitize_display(&fp.evidence)
                );
            }
            if args_clone.waf_bypass != "off" {
                let waf_types: Vec<&crate::waf::WafType> = waf_info.waf_types();
                let strategy = crate::waf::bypass::merge_strategies(&waf_types);
                if !strategy.extra_encoders.is_empty() {
                    crate::cprintln!(
                        "  \x1b[90m└──\x1b[0m \x1b[38;5;247mbypass encoders: {}\x1b[0m",
                        strategy.extra_encoders.join(", ")
                    );
                }
                if !strategy.mutations.is_empty() {
                    crate::cprintln!(
                        "  \x1b[90m└──\x1b[0m \x1b[38;5;247mbypass mutations: {} types\x1b[0m",
                        strategy.mutations.len()
                    );
                }
            }
        }
        if let Some(observation) = passive_waf_observation {
            crate::cprintln!(
                "{} {} detected (confidence: {:.0}%, evidence: {})",
                log_prefix("33", "WAF"),
                observation.name,
                observation.confidence * 100.0,
                observation.evidence
            );
        }
        // Log detected technologies
        if let Some(ref tech_info) = target.tech_info {
            let tech_names: Vec<String> = tech_info
                .detected
                .iter()
                .map(|d| format!("{}", d.tech))
                .collect();
            if !tech_names.is_empty() {
                crate::cprintln!("{} tech: {}", inf, tech_names.join(", "));
            }
        }
    }

    // Before mining, as in the server/MCP runner: the external-JS pass records
    // the names its bundles reference on the target, and DOM mining reads them
    // instead of fetching each bundle a second time. Reads only preflight
    // state (url, method, CSP, the preflight body), none of what mining sets.
    if page_cut_short && !args_clone.skip_ast_analysis {
        let mut skipped = ast_skipped_clone.lock().await;
        skipped.entry(target.state_key()).or_default().page = 1;
    }
    run_initial_ast_pass(
        &mut target,
        &args_clone,
        preflight_response_body.as_ref(),
        &preflight_response_content_type,
        &results_clone,
        &findings_count_clone,
        &ast_skipped_clone,
    )
    .await;

    // Silence parameter analysis logs and progress; show spinner for single-target runs.
    // When multi_pb_clone is active, analyze_parameters renders its own indicatif
    // spinner via that MultiProgress — skip the stdout spinner so we don't double up.
    analyze_idx_clone.fetch_add(1, Ordering::Relaxed);
    // Single-target only: multi-target runs render the overall progress bar
    // instead, so there is no `[n/total]` variant of this label to build.
    let __analyze_spinner = if total_targets_copy == 1 && multi_pb_clone.is_none() {
        start_spinner(
            spinner_allowed,
            !args_clone.silence,
            format!("analyzing: {}", target.url.origin().ascii_serialization()),
        )
    } else {
        None
    };
    let mut __analysis_args = EngineOptions::from(&args_clone);
    __analysis_args.silence = true;
    if let Some(ref marker) = args_clone.inject_marker {
        // Custom injection marker mode: skip normal discovery/mining
        // and create params from marker positions in URL/headers/body
        target.reflection_params = inject_marker_params(&target, marker);
        crate::parameter_analysis::find_body_form(&target, &__analysis_args).await;
        let mut params = std::mem::take(&mut target.reflection_params);
        crate::parameter_analysis::separate_sessions(&target, &__analysis_args, &mut params);
        target.reflection_params = params;
    } else {
        analyze_parameters(&mut target, &__analysis_args, multi_pb_clone).await;
    }
    if let Some((tx, done_rx)) = __analyze_spinner {
        let _ = tx.send(());
        let _ = done_rx.await;
    }
    // Here rather than in the scan loop, which `--only-discovery` and
    // `--dry-run` never reach.
    let refused = target.session.refused_submissions();
    if !refused.is_empty() && !args_clone.silence {
        crate::ceprintln!(
            "{}: every submission was refused, so nothing was tested at: {}",
            log_prefix("33", "WARN"),
            crate::utils::term::sanitize_display(&refused.join(", "))
        );
    }

    detect_outdated_libs(
        &target,
        &args_clone,
        preflight_response_body.as_ref(),
        &results_clone,
        &findings_count_clone,
    )
    .await;

    // Pretty reflection summary (plain only)
    if args_clone.format == "plain" && !args_clone.silence && total_targets_copy == 1 {
        let n = target.reflection_params.len();
        crate::cprintln!(
            "{} found reflected \x1b[33m{}\x1b[0m params",
            log_prefix("36", "INF"),
            n
        );
        for (i, p) in target.reflection_params.iter().enumerate() {
            let bullet = if i + 1 == n { "└──" } else { "├──" };
            let valid = p
                .valid_specials
                .as_ref()
                .map_or_else(|| "-".to_string(), |v| v.iter().collect::<String>());
            let invalid = p
                .invalid_specials
                .as_ref()
                .map_or_else(|| "-".to_string(), |v| v.iter().collect::<String>());
            crate::cprintln!(
                "  \x1b[90m{}\x1b[0m \x1b[38;5;247m{}\x1b[0m \x1b[38;5;247mvalid_specials=\x1b[0m\"\x1b[38;5;247m{}\x1b[0m\" \x1b[38;5;247minvalid_specials=\x1b[0m\"\x1b[38;5;247m{}\x1b[0m\"",
                bullet,
                crate::utils::term::sanitize_display(&p.name),
                valid,
                invalid
            );
        }
        // Debug: estimate total test cases (requests) to be run during scanning
        if crate::DEBUG.load(Ordering::Relaxed)
            && args_clone.format == "plain"
            && !args_clone.silence
        {
            // Encoder expansion factor, taken from the encoder pipeline so it
            // can't drift from the expansion the scan actually performs.
            let engine_opts = EngineOptions::from(&args_clone);
            let enc_factor = crate::encoding::encoder_expansion_factor(&args_clone.encoders);
            // Match the scan-time effective cap so the preflight
            // request estimate reflects the built-in safety cap.
            let cap = crate::scanning::effective_payload_cap(
                args_clone.max_payloads_per_param,
                args_clone.deep_scan,
            );
            let apply_cap = |n: usize| -> usize { if cap == 0 { n } else { n.min(cap) } };
            let mut total: usize = 0;
            for p in &target.reflection_params {
                // Scan loop is additive (one reflection request + one DOM request
                // per payload), not cartesian, and each half is capped
                // separately — mirrored by the shared estimator, which the REST
                // `/preflight` endpoint and the MCP preflight tool also use so
                // the three can't quote different numbers for the same target.
                // WAF mutation/encoder expansion isn't reflected there yet, so
                // this remains a lower bound.
                total = total.saturating_add(crate::scanning::estimate_param_requests(
                    p,
                    &engine_opts,
                    enc_factor,
                    &apply_cap,
                ));
            }
            if args_clone.format == "plain" && !args_clone.silence {
                crate::dbg_log!("{} test cases (reqs) estimated", total);
            }
        }
    }

    Some(target)
}

/// The params `--inject-marker` names: every query, body, header and cookie
/// value carrying `marker`.
fn inject_marker_params(target: &Target, marker: &str) -> Vec<crate::parameter_analysis::Param> {
    use crate::parameter_analysis::{Location, Param};
    let mut marker_params = Vec::new();

    // Check URL query params
    for (k, v) in target.url.query_pairs() {
        if v.contains(marker) {
            marker_params.push(Param::new(k.to_string(), v.to_string(), Location::Query));
        }
    }

    // Check body params
    if let Some(ref data) = target.data {
        if let Ok(json_val) = serde_json::from_str::<serde_json::Value>(data) {
            let has_marker = |value: &serde_json::Value| {
                value.as_str().is_some_and(|value| value.contains(marker))
            };
            let (fields, left_out) = crate::utils::json::fields_with(&json_val, has_marker);
            target.session.note_fields_left_out(left_out);
            for (name, value) in fields {
                let value = value.as_str().unwrap_or_default().to_string();
                marker_params.push(Param::new(name, value, Location::JsonBody));
            }
        } else {
            // An imported multipart body keeps its wire format, so its fields
            // are the parts, not `&`/`=` pairs of the framing.
            let (pairs, location) = if target.multipart {
                let parts = crate::target_parser::raw_multipart_parts(data).unwrap_or_default();
                // A marker in an upload's filename names `<field>[filename]`.
                let filename_slots = parts.iter().filter_map(|p| {
                    let filename = p.filename.clone()?;
                    Some((
                        crate::scanning::url_inject::multipart_filename_slot(&p.name),
                        filename,
                    ))
                });
                let mut pairs: Vec<(String, String)> = filename_slots.collect();
                pairs.extend(parts.into_iter().map(|p| (p.name, p.value)));
                (pairs, Location::MultipartBody)
            } else {
                (
                    data.split('&')
                        .filter_map(|p| p.split_once('='))
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                    Location::Body,
                )
            };
            for (k, v) in pairs {
                if v.contains(marker) {
                    marker_params.push(Param::new(k, v, location.clone()));
                }
            }
        }
    }

    // Check headers
    for (k, v) in &target.headers {
        if v.contains(marker) {
            marker_params.push(
                Param::new(k.clone(), v.clone(), Location::Header).with_cookie_identity(false),
            );
        }
    }

    // Check cookies
    for (k, v) in &target.cookies {
        if v.contains(marker) {
            marker_params.push(
                Param::new(k.clone(), v.clone(), Location::Header).with_cookie_identity(true),
            );
        }
    }
    marker_params
}

/// What the preflight probe captured for one target, beyond the enrichment it
/// writes straight onto the `Target` (WAF, CSP, tech, mutation stats).
pub(crate) struct PreflightCapture {
    /// A CSP was present on the response (header or `<meta>`).
    pub(crate) csp_present: bool,
    /// The CSP the response carried, as `(header-name, value)` — *not*
    /// necessarily an enforcing one. `preflight` fills this from
    /// `content-security-policy-report-only` too, and synthesizes a name for a
    /// `<meta>`-sourced policy. The consumer re-checks the name for exactly
    /// that reason: treating a report-only `require-trusted-types-for` as
    /// enforcing would suppress Trusted Types findings that do fire.
    pub(crate) csp_header: Option<(String, String)>,
    /// The landing-page body, reused by the AST DOM pass so it is fetched once.
    pub(crate) response_body: Option<String>,
    /// See [`crate::utils::http::LandingPage::cut_short`].
    pub(crate) page_cut_short: bool,
    /// Content-Type paired with `response_body`, taken from the GET response.
    pub(crate) response_content_type: String,
    pub(crate) passive_waf_observation: Option<crate::waf::report::PassiveWafObservation>,
}

/// Fetch the landing page once and derive everything the later phases need from
/// it: content-type gating, CSP, WAF fingerprint, and technology detection.
///
/// `None` means this target is out — unreachable, or a content type the scan
/// does not apply to — and the reason has already been recorded in
/// `skipped_targets`. Runs for every scan, `--deep-scan` included.
#[allow(clippy::too_many_arguments)]
async fn run_target_preflight(
    target: &mut Target,
    args_clone: &ScanArgs,
    preflight_idx_clone: &Arc<std::sync::atomic::AtomicUsize>,
    total_targets_copy: usize,
    spinner_allowed: bool,
    skipped_targets_clone: &Arc<Mutex<HashMap<String, &'static str>>>,
    target_meta_clone: &Arc<Mutex<HashMap<String, serde_json::Value>>>,
    target_mutation_stats_clone: &Arc<
        Mutex<HashMap<String, Arc<crate::waf::bypass::MutationStats>>>,
    >,
    session_baselines_clone: &Arc<Mutex<HashMap<String, SessionBaseline>>>,
    session_lost_clone: &Arc<Mutex<HashMap<String, String>>>,
    moves: &super::Moves,
) -> Option<PreflightCapture> {
    let mut __preflight_csp_present = false;
    let mut __preflight_csp_header: Option<(String, String)> = None;
    let mut preflight_response_body: Option<String> = None;
    let mut page_cut_short = false;
    let mut preflight_response_content_type = String::new();
    // Preflight probe: fetch the landing page for content-type, CSP,
    // WAF, and tech detection, and capture the body (which feeds the
    // initial AST DOM-XSS pass and outdated-lib detection below).
    // This runs for EVERY scan, including `--deep-scan`. `--deep-scan`
    // only lifts the per-parameter payload cap and the content-type
    // *denylist skip* (gated below) — it must NOT skip the preflight
    // itself. Wrapping the whole probe in `if !deep_scan` silently
    // disabled WAF fingerprinting/bypass, CSP-bypass, tech detection,
    // and the initial-response AST DOM analysis under `--deep-scan`,
    // making the "more thorough" mode strictly weaker.
    let passive_waf_observation = {
        preflight_idx_clone.fetch_add(1, Ordering::Relaxed);
        // Print an ephemeral spinner and auto-clear when finished. Single-target
        // only, for the same reason as the analysis spinner above.
        let __preflight_spinner = if total_targets_copy == 1 {
            start_spinner(
                spinner_allowed,
                !args_clone.silence,
                format!("preflight: {}", target.url.origin().ascii_serialization()),
            )
        } else {
            None
        };

        let __preflight_info = preflight_content_type(target, args_clone, moves).await;
        let passive_waf_observation = __preflight_info.passive_waf_observation();
        if let Some((tx, done_rx)) = __preflight_spinner {
            let _ = tx.send(());
            let _ = done_rx.await;
        }

        let __preflight_info = match __preflight_info {
            PreflightOutcome::Unreachable(code) => {
                // Hard reachability failure (DNS, TCP refused,
                // TLS handshake timeout). preflight_content_type
                // already surfaced the UNREACHABLE diagnostic.
                // Mark the target as skipped with the *specific*
                // error_code we classified — DNS_RESOLUTION_FAILED
                // vs TLS_HANDSHAKE_FAILED vs REQUEST_TIMEOUT vs
                // CONNECTION_FAILED — so target_summary tells
                // ops *which* layer broke instead of lumping.
                skipped_targets_clone
                    .lock()
                    .await
                    .insert(target.state_key(), code);
                return None;
            }
            // Continue without Content-Type, as on a POST-only endpoint.
            // Carry the response body, session baseline, and report-only observation.
            PreflightOutcome::NoContentType {
                session_baseline: baseline,
                response_body,
                page_cut_short: cut_short,
                response_content_type,
                ..
            } => {
                preflight_response_body = response_body;
                page_cut_short = cut_short;
                preflight_response_content_type = response_content_type;
                if let Some(baseline) = baseline {
                    record_session_baseline(
                        args_clone,
                        target,
                        baseline,
                        session_baselines_clone,
                        session_lost_clone,
                    )
                    .await;
                }
                None
            }
            PreflightOutcome::WithContentType(r) => Some(r),
        };

        let mut detected_waf = Vec::new();
        let mut bypass_meta = None;
        let mut content_type_mismatch = false;
        if let Some(preflight) = __preflight_info {
            preflight_response_body = preflight.response_body;
            page_cut_short = preflight.page_cut_short;
            preflight_response_content_type = preflight.response_content_type;
            // Authenticated-state fingerprint for mid-scan
            // session-loss detection. Present only when the target
            // carries credentials (or the operator asked for a
            // check explicitly).
            if let Some(baseline) = preflight.session_baseline {
                record_session_baseline(
                    args_clone,
                    target,
                    baseline,
                    session_baselines_clone,
                    session_lost_clone,
                )
                .await;
            }
            if let Some((hn, hv)) = preflight.csp_header {
                __preflight_csp_present = true;
                // Analyze CSP and store on target for bypass payload
                // generation (report-only policies are neutralized there).
                let csp = crate::payload::xss_csp_bypass::analyze_csp_from(&hn, &hv);
                if crate::DEBUG.load(Ordering::Relaxed) {
                    let class = if csp.is_hardened() {
                        "hardened (nonce/hash-only)"
                    } else if csp.is_gadget_bypassable() {
                        "gadget-bypassable"
                    } else {
                        "no script-execution bypass surface"
                    };
                    crate::ceprintln!(
                        "[csp] {} classified {} (strict-dynamic={}, nonces={}, trusted-types-enforced={})",
                        hn,
                        class,
                        csp.has_strict_dynamic,
                        csp.nonce_values.len(),
                        csp.require_trusted_types_for
                    );
                }
                target.csp_analysis = Some(csp);
                __preflight_csp_header = Some((hn, hv));
            }
            // Store WAF detection result on target
            if !preflight.waf_result.is_empty() {
                target.waf_info = Some(preflight.waf_result);
                // Allocate per-target effectiveness counters when
                // bypass is going to run; the scanning loop and
                // check_reflection both update this Arc, and the
                // target_mutation_stats side-map keeps it alive
                // until target_summary is built.
                if args_clone.waf_bypass != "off" {
                    let stats = std::sync::Arc::new(crate::waf::bypass::MutationStats::default());
                    target.mutation_stats = Some(stats.clone());
                    target_mutation_stats_clone
                        .lock()
                        .await
                        .insert(target.state_key(), stats);
                }

                // Snapshot WAF + applied bypass for target_summary
                // (JSON/JSONL output). Plain mode logs the same
                // info to the console below; JSON consumers
                // would otherwise have no visibility.
                let mut detected_waf_extra_delay_ms = 0u64;
                if let Some(ref waf_info) = target.waf_info {
                    detected_waf = waf_info
                        .detected
                        .iter()
                        .map(|fp| {
                            serde_json::json!({
                                "type": fp.waf_type.to_string(),
                                "confidence": fp.confidence,
                                "evidence": fp.evidence,
                            })
                        })
                        .collect();
                    if args_clone.waf_bypass != "off" {
                        let waf_types: Vec<&crate::waf::WafType> = waf_info.waf_types();
                        let strategy = crate::waf::bypass::merge_strategies(&waf_types);
                        // Carry the per-WAF pacing hint onto the target so the
                        // injection paths actually slow down for rate-limiting
                        // WAFs — previously this only landed in JSON meta.
                        detected_waf_extra_delay_ms = strategy.extra_delay_hint_ms;
                        bypass_meta = Some(serde_json::json!({
                            "encoders": strategy.extra_encoders,
                            "mutation_count": strategy.mutations.len(),
                            "extra_delay_hint_ms": strategy.extra_delay_hint_ms,
                        }));
                    }
                }

                // Apply the WAF pacing hint so detected rate-limiting
                // WAFs slow the injection cadence even without
                // --waf-evasion (0 when no WAF / --waf-bypass off).
                target.waf_extra_delay_ms = detected_waf_extra_delay_ms;

                // Adaptive WAF evasion: randomized inter-request jitter
                // plus an escalating cooldown on block clusters, applied
                // in the injection paths via `args.waf_evasion` and
                // `target.waf_extra_delay_ms`. This replaces the old blunt
                // workers=1 / delay=3000 preset, which throttled far harder
                // than necessary and was trivially fingerprintable.
                // Plain + single-target only, like every other preflight
                // log line: `cprintln!` writes to stdout, so under
                // `-f json`/`jsonl`/`sarif`/`toml` this line landed ahead of
                // the document and broke every parser reading stdout, and a
                // multi-target run renders one progress line instead.
                if args_clone.waf_evasion
                    && !args_clone.silence
                    && args_clone.format == "plain"
                    && total_targets_copy == 1
                {
                    crate::cprintln!(
                        "{} evasion activated: adaptive jitter + cooldown",
                        log_prefix("33", "WAF")
                    );
                }
            }
            // Store technology detection result on target
            if !preflight.tech_result.is_empty() {
                target.tech_info = Some(preflight.tech_result);
            }
            // Content-type denylist skip stays gated on !deep_scan:
            // `--deep-scan` deliberately scans every content type,
            // whereas a normal scan drops denylisted types (images,
            // fonts, etc.) that can't carry reflected/DOM XSS.
            content_type_mismatch = !args_clone.deep_scan
                && !preflight.content_type_unknown
                && !is_xss_scannable_content_type(&preflight.content_type);
        }

        // Report-only observations have no entry in the target's WAF strategy,
        // pacing, or mutation-stat state.
        detected_waf
            .extend(passive_waf_observation.map(|observation| serde_json::json!(observation)));
        if !detected_waf.is_empty() {
            let mut meta_json = serde_json::json!({ "detected": detected_waf });
            if let Some(bypass_meta) = bypass_meta {
                meta_json["bypass"] = bypass_meta;
            }
            target_meta_clone
                .lock()
                .await
                .insert(target.state_key(), meta_json);
        }
        if content_type_mismatch {
            skipped_targets_clone.lock().await.insert(
                target.state_key(),
                crate::cmd::error_codes::CONTENT_TYPE_MISMATCH,
            );
            return None;
        }
        passive_waf_observation
    };

    Some(PreflightCapture {
        csp_present: __preflight_csp_present,
        csp_header: __preflight_csp_header,
        response_body: preflight_response_body,
        page_cut_short,
        response_content_type: preflight_response_content_type,
        passive_waf_observation,
    })
}

/// `--detect-outdated-libs` (opt-in): flag known-vulnerable JS libraries on the
/// landing page as informational (CWE-1104) findings. Shared with the server /
/// MCP job runner (`job::runner::execute_scan`).
pub(crate) async fn detect_outdated_libs(
    target: &Target,
    args_clone: &ScanArgs,
    preflight_response_body: Option<&String>,
    results_clone: &Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    findings_count_clone: &Arc<std::sync::atomic::AtomicUsize>,
) {
    // Outdated / known-vulnerable JS library detection (issue #1074).
    // OPT-IN (`--detect-outdated-libs`, default off): dalfox's default
    // output is verified XSS, so this informational (CWE-1104) add-on
    // is gated behind a flag. Emits once per target from the initial
    // response; borrows the body so the AST block below can still use it.
    if args_clone.detect_outdated_libs
        && let Some(body) = preflight_response_body
    {
        let mut lib_findings = crate::scanning::vuln_libs::library_findings(
            crate::scanning::vuln_libs::detect_vulnerable_libraries(body),
            target.url.as_str(),
            &target.method,
        );
        if !lib_findings.is_empty() {
            let engine_opts = EngineOptions::from(args_clone);
            crate::scanning::result::stamp_origin(&mut lib_findings, &target.state_key());
            crate::scanning::accumulate_findings(
                results_clone,
                findings_count_clone,
                lib_findings,
                &engine_opts,
            )
            .await;
        }
    }
}

/// Run the AST DOM-XSS pass over the landing page captured by preflight.
///
/// CLI-only. The analyzer it calls
/// (`scanning::ast_integration::run_initial_ast_dom_analysis_for_response`) is what the
/// `server` and MCP paths share, so all three surfaces report the same DOM-XSS
/// findings for the same page — but editing *this* wrapper moves the CLI alone.
/// Security posture comes from the `Target`, which preflight already enriched.
async fn run_initial_ast_pass(
    target: &mut Target,
    args_clone: &ScanArgs,
    preflight_response_body: Option<&String>,
    response_content_type: &str,
    results_clone: &Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    findings_count_clone: &Arc<std::sync::atomic::AtomicUsize>,
    ast_skipped: &Arc<Mutex<HashMap<String, crate::scanning::ast_integration::AstSkips>>>,
) {
    // Run AST-based DOM XSS analysis on the initial response
    // (enabled by default). The helper is shared with the
    // server (`dalfox server`) and MCP (`scan_with_dalfox`)
    // paths so all three surfaces produce the same DOM-XSS
    // findings for an identical target.
    if !args_clone.skip_ast_analysis
        && let Some(response_text) = preflight_response_body
    {
        let engine_opts = EngineOptions::from(args_clone);
        let (mut ast_batch, mut skips) =
            crate::scanning::ast_integration::run_initial_ast_dom_analysis_with_skips(
                response_text,
                response_content_type,
                target.url.as_str(),
                &target.method,
                crate::scanning::ast_integration::PageSecurityPosture::from_target(target),
            );
        crate::scanning::result::stamp_origin(&mut ast_batch, &target.state_key());
        crate::scanning::accumulate_findings(
            results_clone,
            findings_count_clone,
            ast_batch,
            &engine_opts,
        )
        .await;
        if args_clone.analyze_external_js
            && crate::utils::response_has_markup_document(response_content_type, response_text)
        {
            let ext_client = target.build_client_or_default();
            let (mut ext_batch, bundle_names, ext_skips) =
                crate::scanning::fetch_and_analyze_external_js(
                    &ext_client,
                    target,
                    response_text,
                    &engine_opts,
                )
                .await;
            target.bundle_param_names = bundle_names;
            skips.add(ext_skips);
            crate::scanning::result::stamp_origin(&mut ext_batch, &target.state_key());
            crate::scanning::accumulate_findings(
                results_clone,
                findings_count_clone,
                ext_batch,
                &engine_opts,
            )
            .await;
        }
        if skips.total() > 0 {
            ast_skipped
                .lock()
                .await
                .entry(target.state_key())
                .or_default()
                .add(skips);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn marker_less_twin_does_not_relabel_the_scanned_target() {
        // Same URL, method and body (so the same `state_key`), the marker only
        // in one twin's header: the scanned twin must not read `skipped`.
        let mut marked = crate::target_parser::parse_target("http://h/?q=1").unwrap();
        marked.headers.push(("X-A".to_string(), "FUZZ".to_string()));
        let bare = crate::target_parser::parse_target("http://h/?q=1").unwrap();
        let lone = crate::target_parser::parse_target("http://h/other?q=1").unwrap();
        assert_eq!(marked.state_key(), bare.state_key());
        let mut groups = std::collections::BTreeMap::new();
        groups.insert("h".to_string(), vec![bare, marked, lone.clone()]);
        let args = ScanArgs {
            inject_marker: Some("FUZZ".to_string()),
            silence: true,
            ..Default::default()
        };
        let skipped = Mutex::new(HashMap::new());
        drop_targets_without_inject_marker(&args, &mut groups, &skipped).await;

        assert_eq!(groups["h"].len(), 1, "only the marked twin survives");
        let skipped = skipped.into_inner();
        assert_eq!(
            skipped.get(&lone.state_key()).copied(),
            Some(crate::cmd::error_codes::INJECT_MARKER_NOT_FOUND)
        );
        assert!(
            !skipped.contains_key(&groups["h"][0].state_key()),
            "the scanned twin's key must stay unskipped: {skipped:?}"
        );
    }

    /// The marker may stand anywhere in a JSON body, not only at its top.
    #[test]
    fn inject_marker_params_reads_strings_within_a_json_body() {
        let mut target = crate::target_parser::parse_target("http://example.com/").unwrap();
        target.data = Some(r#"{"a":"FUZZ","o":{"b":"x FUZZ","c":"no"},"l":[1,"FUZZ"]}"#.into());
        let params = inject_marker_params(&target, "FUZZ");
        let found: Vec<_> = params.iter().map(|p| (&*p.name, &*p.value)).collect();
        assert_eq!(found, [("a", "FUZZ"), ("l.1", "FUZZ"), ("o.b", "x FUZZ")]);
        assert!(
            params
                .iter()
                .all(|p| p.location == crate::parameter_analysis::Location::JsonBody)
        );
    }

    #[test]
    fn inject_marker_names_the_multipart_part() {
        let mut target = crate::target_parser::parse_target("http://127.0.0.1:1/").unwrap();
        target.data = Some(
            "--X\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nFUZZ\r\n--X--\r\n"
                .to_string(),
        );
        target.multipart = true;
        let params = inject_marker_params(&target, "FUZZ");
        assert_eq!(params.len(), 1);
        assert_eq!(params[0].name, "q");
        assert_eq!(params[0].value, "FUZZ");
    }

    #[test]
    fn inject_marker_in_upload_filename_names_the_filename_slot() {
        let mut target = crate::target_parser::parse_target("http://127.0.0.1:1/").unwrap();
        // The marker sits in the file part's filename, not its content.
        target.data = Some(
            "--X\r\nContent-Disposition: form-data; name=\"up\"; filename=\"FUZZ.png\"\r\nContent-Type: image/png\r\n\r\nPNG\r\n--X--\r\n"
                .to_string(),
        );
        target.multipart = true;
        let params = inject_marker_params(&target, "FUZZ");
        assert!(
            params.iter().any(|p| p.name == "up[filename]"
                && p.value == "FUZZ.png"
                && p.location == crate::parameter_analysis::Location::MultipartBody),
            "filename-slot param must be named, got {:?}",
            params
                .iter()
                .map(|p| (&p.name, &p.value))
                .collect::<Vec<_>>()
        );
    }
}
