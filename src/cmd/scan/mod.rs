//! `dalfox scan` command.
//!
//! `run_scan` is the orchestrator; the surrounding concerns live in focused
//! submodules so this file stays a readable sequence of stages:
//! - [`args`] — `ScanArgs` CLI surface, default/cap constants, value parsers
//! - [`validation`] — numeric arg checks + input-shape heuristics
//! - [`input`] — target resolution (input-type, file/stdin/raw-HTTP, dedup, scope filters)
//! - [`preflight`] — content-type / CSP / WAF preflight + reqwest classification
//! - [`session`] — authenticated-state fingerprint + mid-scan session-loss detection
//! - [`analysis`] — per-target preflight + parameter-analysis loop
//! - [`scan_loop`] — per-host scanning loop + mid-scan finding streaming
//! - [`output`] — dry-run / only-discovery / end-of-scan result rendering
//! - [`poc`] — curl / httpie / plain POC + finding-block rendering
//! - [`postprocess`] — dedupe / priority / context extraction
//! - [`logging`] — plain-mode log lines + ephemeral progress spinner

use indicatif::MultiProgress;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::{
    OnceLock,
    atomic::{AtomicUsize, Ordering},
};
use std::time::Duration;
use tokio::sync::Mutex;

use crate::scanning::outcome::ParamOutcome;
use crate::scanning::result::Result;
use crate::target_parser::*;

mod analysis;
mod args;
mod baseline;
mod blind;
mod file_report;
mod input;
mod logging;
mod moved;
mod output;
mod poc;
mod postprocess;
mod preflight;
mod retest;
mod scan_loop;
pub(crate) mod session;
mod startup;
mod state_file;
mod validation;

pub(crate) use analysis::detect_outdated_libs;
pub use args::{
    BASELINE_MODE_VALUES, BlindOobArgs, CLI_MAX_BLIND_OOB_WAIT_SECS, CLI_MAX_DELAY_MS,
    CLI_MAX_RATE_LIMIT, CLI_MAX_RETRIES, CLI_MAX_RETRY_DELAY_MS, CLI_MAX_SXSS_RETRIES,
    CLI_MAX_TIMEOUT_SECS, CLI_MAX_WORKERS, CUSTOM_ALERT_TYPE_VALUES, DEDUP_URLS_VALUES,
    DEFAULT_DEDUP_URLS, DEFAULT_DELAY_MS, DEFAULT_ENCODERS, DEFAULT_MAX_CONCURRENT_TARGETS,
    DEFAULT_MAX_TARGETS_PER_HOST, DEFAULT_METHOD, DEFAULT_MINING_BUCKET_SIZE,
    DEFAULT_PAYLOAD_SAFETY_CAP, DEFAULT_RATE_LIMIT, DEFAULT_RETRIES, DEFAULT_RETRY_DELAY_MS,
    DEFAULT_SXSS_METHOD, DEFAULT_SXSS_RETRIES, DEFAULT_TIMEOUT_SECS, DEFAULT_WAF_BYPASS,
    DEFAULT_WAF_MIN_CONFIDENCE, DEFAULT_WORKERS, ENCODER_VALUES, ExplicitArgs, FAIL_ON_VALUES,
    FORMAT_VALUES, INPUT_TYPE_VALUES, LIMIT_RESULT_TYPE_VALUES, MAX_MINING_BUCKET_SIZE,
    MAX_PER_PARAM_CONCURRENCY, MAX_SXSS_BACKOFF_MS, MIN_CONFIDENCE_VALUES, MINING_BISECT_WAYS,
    ON_SESSION_LOSS_VALUES, ONLY_POC_VALUES, PARAM_TYPE_VALUES, POC_TYPE_VALUES,
    PREFLIGHT_DEFAULT_WORKERS, PreflightOptions, ScanArgs, TIER_MODEL_VALUES, WAF_BYPASS_VALUES,
    format_is_machine,
};
pub(crate) use args::{
    MIN_CONFIDENCE_HIGH, parse_base_url_arg, parse_force_waf_arg, parse_http_method_arg,
    url_in_scope,
};
pub(crate) use file_report::{FileReport, FileStatus, check_report_paths, report_files};
pub(crate) use input::file_read_error_code;
pub(crate) use logging::log_info;
pub(crate) use moved::Moves;
pub(crate) use postprocess::{ast_dedup_parts, dedupe_ast_results_for_model};
pub(crate) use preflight::{PREFLIGHT_BODY_BYTES, finish_waf_detection};
// Shared with `job::normalize_proxy` so REST/MCP refuse the same unroutable
// proxy values the CLI startup gate does. The CLI wrapper that also rejects
// empty lives in `validation::validate_proxy_url`.
pub(crate) use validation::{check_routable_proxy, validate_http_url};

static GLOBAL_ENCODERS: OnceLock<Vec<String>> = OnceLock::new();

/// Outcome of a scan run, used to determine CLI exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanOutcome {
    /// Scan completed successfully, no findings.
    Clean,
    /// Scan completed successfully, one or more findings.
    Findings,
    /// Scan failed due to input, configuration, or runtime error.
    Error,
}

impl ScanOutcome {
    /// CLI exit code.
    pub fn exit_code(self) -> i32 {
        match self {
            ScanOutcome::Clean => 0,
            ScanOutcome::Findings => 1,
            ScanOutcome::Error => 2,
        }
    }
}

/// One `target_summary` row: a target's [`Target::state_key`], which every
/// per-target side map is keyed by, plus the URL and method the report shows.
#[derive(Debug, Clone)]
pub(crate) struct TargetRef {
    pub(crate) key: String,
    pub(crate) url: String,
    pub(crate) method: String,
    /// It is sent with cookies or a credential header.
    pub(crate) credentials: bool,
    /// The names of its other headers that a browser would not send.
    pub(crate) custom_headers: Vec<String>,
}

/// Whether a request header changes nothing a browser's own request does not
/// already say. An imported capture is full of them.
fn is_browser_header(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "accept",
        "accept-encoding",
        "accept-language",
        "cache-control",
        "connection",
        "content-length",
        "content-type",
        "dnt",
        "host",
        "origin",
        "pragma",
        "priority",
        "referer",
        "te",
        "upgrade-insecure-requests",
        "user-agent",
    ];
    let name = name.trim().to_ascii_lowercase();
    NAMES.contains(&name.as_str()) || name.starts_with("sec-")
}

impl From<&Target> for TargetRef {
    fn from(t: &Target) -> Self {
        TargetRef {
            key: t.state_key(),
            url: t.url.to_string(),
            method: t.method.clone(),
            credentials: !t.cookies.is_empty()
                || t.headers
                    .iter()
                    .any(|(name, _)| state_file::is_credential_header(name)),
            custom_headers: t
                .headers
                .iter()
                .map(|(name, _)| name)
                .filter(|name| !is_browser_header(name) && !state_file::is_credential_header(name))
                .cloned()
                .collect(),
        }
    }
}

/// Shared state for [`analysis`], [`scan_loop`], and [`output`].
///
/// Every per-target map and set here is keyed by [`Target::state_key`], never
/// by URL alone: one URL can carry several targets (`GET` and `POST` from an
/// OpenAPI or HAR import), and each needs its own record (#1527).
pub(crate) struct ScanState {
    pub(crate) results: Arc<Mutex<Vec<Result>>>,
    pub(crate) findings_count: Arc<AtomicUsize>,
    pub(crate) skipped_targets: Arc<Mutex<HashMap<String, &'static str>>>,
    pub(crate) target_meta: Arc<Mutex<HashMap<String, serde_json::Value>>>,
    pub(crate) target_mutation_stats:
        Arc<Mutex<HashMap<String, Arc<crate::waf::bypass::MutationStats>>>>,
    /// Authenticated-state fingerprint per target, captured during
    /// preflight and re-probed by the scan loop. Absent for targets with no
    /// credentials (session monitoring is off there, and costs nothing).
    pub(crate) session_baselines: Arc<Mutex<HashMap<String, session::SessionBaseline>>>,
    /// Targets whose session was observed to die, mapped to the human-readable
    /// signal that fired. Drives the `incomplete` / `SESSION_LOST` status in
    /// the meta envelope and the non-zero exit code, so "0 findings" can be
    /// told apart from "0 findings because we were logged out".
    pub(crate) session_lost: Arc<Mutex<HashMap<String, String>>>,
    /// Targets whose injection stage was cut short — Ctrl-C, `--limit`,
    /// `--scan-timeout` — whose parameter set was truncated, or that were never
    /// dispatched because the run stopped first. Reported `incomplete` rather
    /// than `clean` when they found nothing. The value is the `error_code` to
    /// report when one exists (`SCAN_TIMEOUT`, `TRUNCATED_PARAM_CAP` or
    /// `SUBMISSION_REJECTED`).
    pub(crate) interrupted_targets: Arc<Mutex<HashMap<String, Option<&'static str>>>>,
    /// Scripts the landing-page AST pass could not read (size cap, nesting
    /// guard), per target. Reported as `ast_skipped` so a page whose real code
    /// went unread is not taken for a clean one.
    pub(crate) ast_skipped: Arc<Mutex<HashMap<String, crate::scanning::ast_integration::AstSkips>>>,
    /// How the scan of each parameter ended, per target that was scanned. Tells a page that
    /// escapes everything from one behind a WAF that lets nothing through.
    pub(crate) param_outcomes: Arc<Mutex<HashMap<String, Vec<ParamOutcome>>>>,
    /// Where targets that answer with a redirect send their visitors.
    pub(crate) moves: Arc<Moves>,
    pub(crate) multi_pb: Option<Arc<MultiProgress>>,
    pub(crate) preflight_idx: Arc<AtomicUsize>,
    pub(crate) analyze_idx: Arc<AtomicUsize>,
    pub(crate) scan_idx: Arc<AtomicUsize>,
    pub(crate) overall_done: Arc<AtomicUsize>,
    pub(crate) total_targets: usize,
    /// Preview input occurrences whose analysis never started due to Ctrl-C.
    pub(crate) preview_interrupted_targets: usize,
    pub(crate) spinner_allowed: bool,
    pub(crate) no_color: bool,
    /// What `--dedup-urls` collapsed during target resolution, reported in the
    /// scan-meta envelope so a run that dropped targets is never mistaken for
    /// full coverage of the input list.
    pub(crate) dedup: input::DedupStats,
    /// Target-list lines that did not parse and were skipped. Reported for the
    /// same reason as [`input::DedupStats::collapsed`].
    pub(crate) unparsable_lines: usize,
    /// `--state-file` handle, when resume is on. Written by the scanning loop
    /// as each target reaches a terminal state, and read at meta-envelope time
    /// for the resume block.
    pub(crate) state_file: Option<Arc<state_file::StateFile>>,
    /// Targets this run skipped because a previous run recorded them
    /// `completed`. Reported alongside the dedup counts for the same reason:
    /// a partial re-run must never read as full coverage of the input list.
    pub(crate) resumed_skipped: usize,
    /// Keys ([`output::stream_key`]) of the findings the `--stream-findings`
    /// printer already rendered. End-of-scan rendering prints the rest:
    /// findings that never pass through `run_scanning` — the initial AST pass,
    /// external JS, `--detect-outdated-libs`, OOB callbacks — have no stream
    /// sender, and used to be printed by neither path.
    pub(crate) streamed_findings: Arc<Mutex<std::collections::HashSet<String>>>,
    /// `--retest`: what to scan, and what became of each saved finding.
    pub(crate) retest: Option<Arc<retest::Retest>>,
}

impl ScanState {
    /// The state of a run that scans no target: the findings it has, and
    /// nothing else.
    pub(crate) fn with_results(results: Vec<Result>) -> Self {
        ScanState {
            results: Arc::new(Mutex::new(results)),
            findings_count: Default::default(),
            skipped_targets: Default::default(),
            target_meta: Default::default(),
            target_mutation_stats: Default::default(),
            session_baselines: Default::default(),
            session_lost: Default::default(),
            interrupted_targets: Default::default(),
            ast_skipped: Default::default(),
            param_outcomes: Default::default(),
            moves: Default::default(),
            multi_pb: None,
            preflight_idx: Default::default(),
            analyze_idx: Default::default(),
            scan_idx: Default::default(),
            overall_done: Default::default(),
            total_targets: 0,
            preview_interrupted_targets: 0,
            spinner_allowed: false,
            no_color: true,
            dedup: Default::default(),
            unparsable_lines: 0,
            state_file: None,
            resumed_skipped: 0,
            streamed_findings: Default::default(),
            retest: None,
        }
    }
}

/// Emit a structured error to stderr for JSON/JSONL, or a plain diagnostic.
/// A closed stderr must still allow the caller to return its error outcome.
pub(crate) fn emit_error(format: &str, code: &str, message: &str) {
    use std::io::Write as _;

    use crate::utils::diagnostics;
    if diagnostics::json_enabled() {
        diagnostics::write(diagnostics::Level::Error, code, message);
        return;
    }

    let mut stderr = std::io::stderr().lock();
    if format == "json" || format == "jsonl" {
        let err = serde_json::json!({
            "error": true,
            "code": code,
            "message": message
        });
        let diagnostic = if format == "json" {
            serde_json::to_string_pretty(&err)
        } else {
            serde_json::to_string(&err)
        };
        let _ = writeln!(stderr, "{}", diagnostic.unwrap_or_default());
    } else {
        let message = crate::utils::log::sanitize_log_message(message);
        let _ = writeln!(stderr, "Error: {message}");
    }
}

/// Cross-cutting preamble shared by every scan entry point (`scan`, the bare
/// no-subcommand path, and the `url`/`file`/`pipe` subcommands) so they behave
/// identically. Without one shared spot the convenience subcommands silently
/// diverged — they used to skip config overlay and `--include-all` entirely.
///
/// Order matters: fold the global `--no-color`/`--silence` (clap may land them
/// on either the root `Cli` or the subcommand's `ScanArgs`) *before* the config
/// overlay, so `apply_to_scan_args_if_default` sees them as already-set when
/// deciding precedence; expand `--include-all` *after*, so a config-supplied
/// `include_all` is honored too.
pub fn finalize_scan_args(
    mut args: ScanArgs,
    cli_no_color: bool,
    cli_silence: bool,
    config: Option<&crate::config::Config>,
) -> ScanArgs {
    args.no_color = args.no_color || cli_no_color;
    args.silence = args.silence || cli_silence;
    if let Some(cfg) = config {
        cfg.apply_to_scan_args_if_default(&mut args);
    }
    if args.include_all {
        args.include_request = true;
        args.include_response = true;
    }
    args
}

/// Whether findings stream out mid-scan: opt-in via `--stream-findings`, plain
/// format only, and disabled whenever another flag applies an end-of-scan
/// transform the streamer cannot replicate.
///
/// The streamer prints a finding the moment it is recorded, before any
/// end-of-scan stage runs. So every flag that *removes or re-counts* findings
/// afterwards has to switch it off, or the live output contradicts the summary
/// and the exit code. `--baseline` is in that set for the same reason as
/// `--only-poc`: the streamer has no way to know a finding is already in the
/// baseline, so it would print every triaged finding's full POC block mid-scan
/// while the summary reports only the new ones.
pub(crate) fn stream_findings_enabled(args: &ScanArgs) -> bool {
    args.stream_findings && stream_findings_blocker(args).is_none()
}

/// The flag that switches a requested `--stream-findings` off, if any — named
/// in the startup warning so the flag is not ignored without a word.
pub(crate) fn stream_findings_blocker(args: &ScanArgs) -> Option<&'static str> {
    if args.format != "plain" {
        Some("--format")
    } else if args.output.is_some() {
        Some("--output")
    } else if args.limit.is_some() {
        Some("--limit")
    } else if !args.only_poc.is_empty() {
        Some("--only-poc")
    } else if args.baseline.is_some() {
        Some("--baseline")
    } else {
        None
    }
}

/// Run a scan and return the outcome: `Clean` (no findings), `Findings`, or `Error`.
pub async fn run_scan(args: &ScanArgs) -> ScanOutcome {
    run_scan_with_config_path(args, None).await
}

/// CLI entry point with the configuration source path kept for file checks.
#[doc(hidden)]
pub async fn run_scan_with_config_path(
    args: &ScanArgs,
    config_path: Option<&std::path::Path>,
) -> ScanOutcome {
    if let Some(path) = config_path
        && let Err(outcome) = startup::validate_config_write_paths(args, path)
    {
        return outcome;
    }

    // Compute no-color locally (safe for concurrent server-mode scans)
    let nc = args.no_color || std::env::var_os("NO_COLOR").is_some();
    if nc {
        crate::utils::term::disable_colors();
    }

    // Show banner at the start when using plain format and not silenced
    if args.format == "plain" && !args.silence {
        crate::utils::print_banner_once(env!("CARGO_PKG_VERSION"), !nc);
    }
    let __dalfox_scan_start = std::time::Instant::now();
    crate::reset_request_tally();

    // SIGINT (Ctrl-C) handler: dogfood found that long scans ignored the
    // signal entirely, requiring SIGTERM/SIGKILL to stop. Plumb a shared
    // cancel flag from here all the way down to `run_scanning`, then
    // listen for SIGINT on a background task and flip it. The scanning
    // loop polls this flag at safe points and exits cleanly. A second
    // SIGINT exits immediately (escape hatch for hung tasks).
    let cancel_flag = Arc::new(std::sync::atomic::AtomicBool::new(false));
    // Dropping the set also stops the listener when a library caller returns
    // from this scan while its runtime is still active.
    let mut signal_tasks = tokio::task::JoinSet::new();
    {
        let cf = cancel_flag.clone();
        let silence = args.silence;
        signal_tasks.spawn(async move {
            // First Ctrl-C: graceful — set the flag and let the scan
            // loop drain in-flight requests at the next checkpoint.
            // Message goes to stderr so it never pollutes the JSON /
            // JSONL / SARIF / TOML payload on stdout. Honor --silence
            // explicitly.
            if tokio::signal::ctrl_c().await.is_err() {
                return;
            }
            cf.store(true, Ordering::Relaxed);
            if !silence {
                crate::ceprintln!(
                    "\n[!] Ctrl-C received — stopping in-flight tasks (press again to force exit)"
                );
            }
            // Second Ctrl-C: hard exit so a hung HTTP request can't
            // strand the user. Use process::exit so we skip any
            // outstanding awaits.
            if tokio::signal::ctrl_c().await.is_ok() {
                if !silence {
                    crate::ceprintln!("[!] Second Ctrl-C — exiting now");
                }
                std::process::exit(130); // 128 + SIGINT(2)
            }
        });
    }
    // Each stage may further restrict spinner display.
    let spinner_allowed = crate::utils::term::stdout_is_tty() && !args.silence;
    // Initialize global encoders once for downstream POC/path handling
    if GLOBAL_ENCODERS.get().is_none() {
        let _ = GLOBAL_ENCODERS.set(args.encoders.clone());
    }
    // Startup gate: numeric ranges, session-check inputs, the
    // --session-check-url / --sxss-url / --proxy URL shapes, the custom-payload
    // file, and the process-wide rate limiter. Each failure it catches would
    // otherwise surface mid-scan as a result rather than a mistake.
    if let Err(outcome) = startup::prepare_and_validate(args) {
        return outcome;
    }

    let baseline = baseline::load_from_args(args);
    let retest = match retest::Retest::load(args) {
        Ok(retest) => retest.map(Arc::new),
        Err(outcome) => return outcome,
    };

    startup::init_remote_providers(args).await;
    // Resolve targets: input-type detection, file/stdin/raw-HTTP parsing,
    // dedup, scope + out-of-scope filtering, and --cookie-from-raw. Emits the
    // structured error itself on failure and returns Err for us to propagate.
    let resolved = match &retest {
        Some(retest) => input::retest_targets(args, retest),
        None => input::resolve_targets(args).await,
    };
    let input::ResolvedTargets {
        targets: mut parsed_targets,
        target_files,
        dedup,
        unparsable_lines,
    } = match resolved {
        Ok(resolved) => resolved,
        Err(outcome) => return outcome,
    };

    // `--state-file`: drop targets a previous run already finished. Opened
    // before any attack traffic goes out — a path that cannot be written is
    // reported now rather than after a two-hour scan that recorded nothing.
    //
    // The preview modes open it read-only: they filter their plan through the
    // recorded completions, but they scan nothing, so they must not create the
    // file or set it aside on a configuration change. Pricing out a different
    // flag set with `--dry-run` is exactly when an operator would otherwise
    // lose a campaign's progress to a hash mismatch.
    let preview_only = args.dry_run || args.only_discovery;
    let state_file = match args.state_file.as_deref() {
        Some(path) => {
            let opened = if preview_only {
                state_file::StateFile::open_read_only(path, args)
            } else {
                state_file::StateFile::open_for_scan(path, args, &target_files, config_path)
            };
            match opened {
                Ok(sf) => Some(Arc::new(sf)),
                Err(e) => {
                    emit_error(&args.format, crate::cmd::error_codes::FILE_READ_ERROR, &e);
                    return ScanOutcome::Error;
                }
            }
        }
        None => None,
    };
    let mut resumed_skipped = 0usize;
    if let Some(sf) = &state_file {
        // Both of these go to stderr for every format: a reset silently
        // discards recorded progress, and unreadable lines are the difference
        // between "nothing was completed" and "we cannot tell what was".
        if let Some(reason) = &sf.reset_reason {
            if let Some(backup) = &sf.reset_backup {
                crate::ceprintln!(
                    "Warning: {} — starting fresh (previous state kept at '{}')",
                    reason,
                    backup
                );
            } else {
                // Read-only: the plan below ignores the recorded completions,
                // but the file itself is untouched and a real scan would be
                // the one to set it aside.
                crate::ceprintln!(
                    "Warning: {} — this preview ignores the recorded state (the file is left untouched)",
                    reason
                );
            }
        }
        if sf.corrupt_lines > 0 {
            crate::ceprintln!(
                "Warning: --state-file '{}': {} unreadable line(s) skipped (expected at most one after a hard kill)",
                sf.path(),
                sf.corrupt_lines
            );
        }
        let before = parsed_targets.len();
        parsed_targets.retain(|t| !sf.is_completed(t));
        resumed_skipped = before - parsed_targets.len();
        // Report both numbers when they differ: a file holding 5000
        // completions that matches 3 of this run's targets means the input
        // list changed, and the operator should hear that from the scanner
        // rather than infer it from a suspiciously short run.
        let recorded = sf.completed_count();
        let unmatched = if recorded > resumed_skipped {
            format!(
                " ({} recorded completion(s) are not in this run's input)",
                recorded - resumed_skipped
            )
        } else {
            String::new()
        };
        if resumed_skipped > 0 {
            log_info(
                args,
                &format!(
                    "resume: {} target(s) already completed per {}, {} left to scan{}",
                    resumed_skipped,
                    sf.path(),
                    parsed_targets.len(),
                    unmatched
                ),
            );
        } else if recorded > 0 {
            log_info(
                args,
                &format!(
                    "resume: none of this run's targets match the {} completion(s) recorded in {} — scanning all of them",
                    recorded,
                    sf.path()
                ),
            );
        }
        // Every target already done is a legitimate, successful end state, not
        // an empty input: the run below renders a normal (zero-finding) report
        // and exits clean rather than tripping the NO_TARGETS error path.
        if parsed_targets.is_empty() && resumed_skipped > 0 {
            log_info(args, "resume: nothing left to scan");
        }
    }

    let results = Arc::new(Mutex::new(Vec::<Result>::new()));
    let findings_count = Arc::new(AtomicUsize::new(0));

    // Per-target tracking for structured output (target_summary in JSON envelope)
    // Collect all targets that will be scanned, then track status per target.
    //
    // Distinct `state_key`s only. Every downstream side map (`skipped_targets`,
    // `target_meta`, finding attribution) is keyed by it, so a repeated target
    // — possible since `--dedup-urls off` — would emit one summary entry per
    // occurrence, each reporting that target's *full* finding count and sharing
    // one skip/WAF record. The per-target counts would then no longer sum to
    // `findings_count` (which they do, except under `--limit`).
    let all_targets: Vec<TargetRef> = {
        let mut seen = std::collections::HashSet::new();
        parsed_targets
            .iter()
            .map(TargetRef::from)
            .filter(|t| seen.insert(t.key.clone()))
            .collect()
    };
    // Insecure-mode diagnostic. By default dalfox builds its HTTP client with
    // `danger_accept_invalid_certs(true)` (the `--insecure` flag, on by
    // default) so self-signed / expired / hostname-mismatch certs are silently
    // trusted. That is intentional for a scanner and already documented on the
    // flag, so warning on every https scan was just noise — the default posture
    // isn't news. Operators triaging a MITM/TLS scenario can still surface it
    // with `--debug`, where it lands as a DBG line for any https target in
    // insecure mode. When validation is opted into (`--insecure=false`), nothing
    // is emitted. `dbg_log!` ignores `--silence` (it gates on `--debug` only) and
    // writes to stderr, so a deliberately-quiet or JSON scan still shows it under
    // debug without polluting structured stdout.
    if args.insecure.unwrap_or(true)
        && parsed_targets
            .iter()
            .any(|t| t.url.scheme().eq_ignore_ascii_case("https"))
    {
        crate::dbg_log!(
            "TLS validation disabled (--insecure default); use --insecure=false to enforce"
        );
    }
    // Track targets that were skipped during preflight (content-type mismatch etc.)
    // Map of skipped target key -> error code explaining why it was skipped.
    // Used by target_summary to surface skips (content-type mismatch, per-host
    // truncation, etc.) instead of silently marking them clean.
    let skipped_targets: Arc<Mutex<HashMap<String, &'static str>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // Per-target preflight metadata serialized once during preflight, read at
    // target_summary build time. Carries WAF detections, report-only
    // observations, and any applied strategy metadata for JSON/JSONL.
    let target_meta: Arc<Mutex<HashMap<String, serde_json::Value>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // Side map of WAF-bypass effectiveness counters, alive across the
    // scanning loop and read at target_summary build time. The Arc is
    // shared with `target.mutation_stats`; both increment the same
    // counters via the MutationStats methods.
    let target_mutation_stats: Arc<Mutex<HashMap<String, Arc<crate::waf::bypass::MutationStats>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // Session-loss detection state (issue #1273). Both maps stay empty for
    // unauthenticated scans — `session::monitoring_enabled` gates population.
    let session_baselines: Arc<Mutex<HashMap<String, session::SessionBaseline>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let session_lost: Arc<Mutex<HashMap<String, String>>> = Arc::new(Mutex::new(HashMap::new()));

    // Enable the indicatif progress UI (per-target bar + per-host overall bar)
    // when running interactive plain output. Indicatif writes to stderr, so
    // JSON/JSONL stdout stays clean; gating on stderr-tty avoids dumping
    // control codes into pipes/logfiles.
    let multi_pb: Option<Arc<MultiProgress>> = if args.format == "plain"
        && !args.silence
        && std::io::IsTerminal::is_terminal(&std::io::stderr())
    {
        Some(Arc::new(MultiProgress::new()))
    } else {
        None
    };

    // Group targets by host
    // A `BTreeMap`, not a `HashMap`: host order is user-visible in four places
    // — the preflight/analysis pass, `--dry-run`, `--only-discovery`, and the
    // scan loop's bounded dispatch (which decides what a `--limit` or Ctrl-C
    // run reaches, and what a `--state-file` run records as completed).
    // `HashMap` iterates under a per-process `RandomState` seed, so those all
    // varied run to run and `--only-discovery --format json` could not be
    // diffed against itself.
    let mut host_groups: std::collections::BTreeMap<String, Vec<Target>> =
        std::collections::BTreeMap::new();
    for target in parsed_targets {
        let host = target.url.host_str().unwrap_or("unknown").to_string();
        host_groups.entry(host).or_default().push(target);
    }

    let total_targets = host_groups.values().map(Vec::len).sum::<usize>();
    let preflight_idx = Arc::new(AtomicUsize::new(0));
    let analyze_idx = Arc::new(AtomicUsize::new(0));
    let scan_idx = Arc::new(AtomicUsize::new(0));
    let overall_done = Arc::new(AtomicUsize::new(0));

    let mut overall_ticker =
        logging::start_overall_ticker(args, total_targets, &findings_count, &overall_done);

    // Bundle the cross-task handles for the preflight/analysis loop, the
    // scanning loop, and result rendering. `host_groups`, `all_targets`,
    // `overall_ticker`, and `cancel_flag` stay as `run_scan` locals (passed
    // explicitly) because their lifetimes/ownership differ per stage.
    let mut state = ScanState {
        results,
        findings_count,
        skipped_targets,
        target_meta,
        target_mutation_stats,
        session_baselines,
        session_lost,
        interrupted_targets: Arc::new(Mutex::new(HashMap::new())),
        ast_skipped: Arc::new(Mutex::new(HashMap::new())),
        param_outcomes: Default::default(),
        moves: Arc::new(Moves::of(
            all_targets.iter().map(|target| target.key.clone()),
        )),
        multi_pb,
        preflight_idx,
        analyze_idx,
        scan_idx,
        overall_done,
        total_targets,
        preview_interrupted_targets: 0,
        spinner_allowed,
        no_color: nc,
        dedup,
        unparsable_lines,
        state_file,
        resumed_skipped,
        streamed_findings: Arc::new(Mutex::new(std::collections::HashSet::new())),
        retest,
    };

    // Targets entering preflight, so the ones it drops can be told apart from
    // the ones that go on to be scanned. Only materialized when `--state-file`
    // is on — on a 50k-URL list this is two strings per target.
    let pre_preflight_keys: Vec<state_file::TargetIdentity> = match &state.state_file {
        Some(sf) => host_groups
            .values()
            .flatten()
            .map(|t| sf.identity(t))
            .collect(),
        None => Vec::new(),
    };

    // Preflight + parameter analysis for every target (bounded concurrency);
    // replaces each host group with the targets that survived preflight.
    state.preview_interrupted_targets =
        analysis::run_preflight_and_analysis(args, &mut host_groups, &state, &cancel_flag).await;

    // Blind payloads are stored attack traffic: only the survivors get them,
    // not targets capped out by `--max-targets-per-host` or dropped by
    // preflight (unreachable, content-type mismatch) — none of which is scanned.
    let oob_session = blind::arm_and_dispatch(args, &host_groups, &cancel_flag).await;

    // Record the targets preflight dropped (unreachable, content-type
    // mismatch, per-host cap) as `error`. They are retried on the next run —
    // the point is that the state file accounts for every target it saw,
    // rather than leaving a silent gap between the input list and the
    // completions. Skipped in the preview modes below, which send no attack
    // traffic and so complete nothing.
    if let Some(sf) = &state.state_file
        && !args.dry_run
        && !args.only_discovery
    {
        let survived: std::collections::HashSet<state_file::TargetIdentity> = host_groups
            .values()
            .flatten()
            .map(|t| sf.identity(t))
            .collect();
        for identity in &pre_preflight_keys {
            if !survived.contains(identity) {
                sf.record_identity(identity.clone(), state_file::TargetOutcome::Error);
            }
        }
    }

    // The previews print their report right here; the ticker (which redraws
    // without a trailing newline) must be gone first or the report is glued to
    // its last frame and it keeps redrawing over the output.
    if args.dry_run || args.only_discovery {
        logging::stop_overall_ticker(overall_ticker.take()).await;
    }

    // --dry-run: report what would be scanned without sending attack payloads.
    if args.dry_run {
        return output::render_dry_run(args, &host_groups, &state, &all_targets).await;
    }

    // --only-discovery: print discovered params and exit early.
    if args.only_discovery {
        return output::render_only_discovery(args, &host_groups, &state, &all_targets).await;
    }

    // Computed once here so the scan loop and the end-of-scan renderer agree on
    // whether streaming ran.
    let stream_findings_enabled = stream_findings_enabled(args);
    // Only for the flag typed on the command line: a config-file
    // `stream_findings = true` would otherwise warn on every `-o` run.
    if args.explicit.contains("stream_findings")
        && !args.silence
        && let Some(flag) = stream_findings_blocker(args)
    {
        eprintln!(
            "Warning: --stream-findings has no effect with {flag}; findings are reported at the end of the scan"
        );
    }

    // Spawn the OOB poller now that we know whether streaming is on. It writes
    // correlated callbacks straight into the shared results vector and runs
    // until `finish()` drains the grace window (below).
    let oob_poller = oob_session.as_ref().map(|session| {
        crate::oob::spawn_poller(
            session.clone(),
            state.results.clone(),
            state.findings_count.clone(),
            args,
            cancel_flag.clone(),
            args.silence,
        )
    });

    // Per-host scanning loop: run_scanning for each target under the global
    // concurrency cap, with optional mid-scan finding streaming.
    scan_loop::run_scan_loop(
        args,
        host_groups,
        &state,
        cancel_flag.clone(),
        stream_findings_enabled,
    )
    .await;

    // Drain late OOB callbacks (they arrive seconds-to-minutes after delivery),
    // then deregister. A pending Ctrl-C shortens the wait. Findings land in
    // `state.results` before rendering below.
    if let Some(poller) = oob_poller {
        let wait = Duration::from_secs(args.blind_oob_wait());
        if wait.as_secs() > 0 {
            log_info(
                args,
                &format!("Waiting up to {}s for OOB callbacks...", wait.as_secs()),
            );
        }
        poller.finish(wait).await;
    }

    if args.format == "plain" && !args.silence && total_targets > 1 {
        logging::stop_overall_ticker(overall_ticker).await;
        crate::cprintln!("");
    }

    // Output results: dedupe, --only-poc filter, --limit, per-target summary,
    // and format-specific rendering to stdout or --output file.
    let scan_elapsed = __dalfox_scan_start.elapsed();
    let requests = output::RequestTally {
        sent: crate::REQUEST_COUNT.load(Ordering::Relaxed),
        failed: crate::REQUEST_FAILURE_COUNT.load(Ordering::Relaxed),
    };
    // `scan_loop` knows about explicit interruption, session loss, and worker
    // failures, but request-level transport failures are tallied globally.
    // When that tally makes the report incomplete, none of the targets can be
    // safely reused on resume; downgrade each `completed` record this run left
    // so the latest line is retryable. Targets already recorded `error` or
    // `cancelled` are retried anyway and are left alone.
    if requests.is_incomplete()
        && let Some(sf) = &state.state_file
    {
        for identity in &pre_preflight_keys {
            sf.downgrade_completed(identity.clone());
        }
    }
    let (final_results, report_delivery) = output::render_results(
        args,
        &state,
        &all_targets,
        scan_elapsed,
        requests,
        stream_findings_enabled,
        baseline.as_ref(),
    )
    .await;

    commit_reported_targets(state.state_file.as_deref(), report_delivery, requests);

    // Request/Response are displayed inline under each POC in plain mode.
    if args.format == "plain" && !args.silence {
        let __dalfox_elapsed = __dalfox_scan_start.elapsed().as_secs_f64();
        log_info(
            args,
            &format!("scan completed in {:.3} seconds", __dalfox_elapsed),
        );
        crate::dbg_log!(
            "{} test cases (reqs) sent",
            crate::REQUEST_COUNT.load(Ordering::Relaxed)
        );
    }

    output::derive_outcome(
        args,
        &all_targets,
        &state,
        &final_results,
        requests,
        report_delivery,
    )
    .await
}

/// Complete deferred entries once the report has been delivered in full.
fn commit_reported_targets(
    state_file: Option<&state_file::StateFile>,
    delivery: output::ReportDelivery,
    requests: output::RequestTally,
) {
    if delivery == output::ReportDelivery::Written
        && !requests.is_incomplete()
        && let Some(state_file) = state_file
    {
        state_file.commit_deferred();
    }
}

#[cfg(test)]
mod tests;
