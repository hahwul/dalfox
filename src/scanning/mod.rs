//! # Scanning (Stages 4–6)
//!
//! Drives payload generation, reflection checking, and DOM verification for
//! each probed parameter. [`run_scanning`] is the orchestrator: it builds the
//! per-parameter jobs (`generate_param_jobs`) and fans them out across
//! `ScanWorkerCtx::scan_param` workers.
//!
//! ## Stage 4: Payload Generation (`generate_param_jobs`)
//! Builds per-parameter payload sets based on `injection_context`, CSP bypass,
//! technology-specific payloads, and WAF bypass mutations/encoders.
//! Output: `ParamPayloadJob` tuples fed into the concurrent scan loop. Parameters
//! that would get the same lists share one copy (`PayloadLists`).
//!
//! ## Stage 5: Reflection Check (`ScanWorkerCtx::run_reflection_phase`, see
//! also the `check_reflection` module)
//! Each payload is injected and the response is checked for reflection.
//!
//! ## Stage 6: DOM Verification (`ScanWorkerCtx::run_dom_phase`, see also
//! the `check_dom_verification` module)
//! Reflected payloads are verified for actual DOM evidence to upgrade
//! findings from "R" (Reflected) to "V" (DOM-verified).
//!
//! ## Per-parameter request fan-out (issue #1156)
//! The total requests sent per parameter is, roughly:
//!
//! ```text
//!   probe (1–2)
//! + reflection phase: short-circuits on the first detected reflection, so ~1
//!     request on a reflecting param; up to `min(reflection_set, cap)` on a
//!     non-reflecting / safe-context one, less on one that escapes every
//!     payload or redirects every value (`ShapeProof`,
//!     `REDIRECT_STREAK_LIMIT`)
//! + DOM phase: 1 request per DOM payload until a payload verifies (`V`) OR the
//!     recall-preserving early exit fires (see `INERT_ECHO_BUDGET` /
//!     `BLOCKED_STREAK_LIMIT` / `REDIRECT_STREAK_LIMIT`) OR the per-param cap is
//!     hit
//! + HPP (only with `--hpp`, ≤ 5 payloads × 3 positions)
//! ```
//!
//! ## Concurrency model
//! Two budgets, both sized to `workers`:
//! * a **parameter** semaphore (`ScanWorkerCtx::semaphore`) — one permit per
//!   parameter, held for the parameter's whole lifetime — so at most `workers`
//!   parameters are scanned at once, and
//! * a **request** budget (`ScanWorkerCtx::req_budget`) — one permit per HTTP
//!   request — so the scan-wide number of *in-flight requests* never exceeds
//!   `workers`.
//!
//! The reflection and DOM phases grow their initial batches (1, 2, 4, ...)
//! within the existing full-window boundaries, up to `request_concurrency()`
//! in flight (bounded by `req_budget`). Responses are processed in payload
//! order. After an R finding or a DOM early-exit signal, the remaining fetched
//! responses can still supply a V; only future requests are skipped. This is
//! what makes a single-parameter target actually use `--workers`:
//! previously one permit was held for the whole parameter, so its entire payload
//! catalog went out one request at a time regardless of `--workers` (a scan of
//! one hard-filter parameter took `catalog × latency` wall-time). `--sxss`,
//! `--waf-evasion`, and `--delay` opt back out to a strictly serial cadence (see
//! `ScanWorkerCtx::request_concurrency`).
//!
//! The DOM/reflection payload-set size is `base × encoder_factor`, then a WAF
//! multiplier once a detected WAF blocks something, or from the start when that
//! cannot be told or with `--force-waf` (see `WafSwitch`):
//!
//! | axis              | factor                                              |
//! |-------------------|-----------------------------------------------------|
//! | `--encoders`      | `1 + count(active encoders)` (default `url,html` → 3)|
//! | WAF bypass        | `expand_waf_payloads`: structural mutations + encoder variants are added **orthogonally** (no `encode(mutate(p))` cross-product), so it is additive, not multiplicative — and is paid **only once a WAF blocks** |
//! | `--deep-scan`     | disables the per-param cap **and** the DOM early exit (exhaustive) |
//! | `--max-payloads-per-param N` | hard-caps each set at `N` (default `0` = unlimited) |
//!
//! Note: `--max-payloads-per-param` defaults to unlimited, so the DOM early exit
//! is the only *default-on* bound on the DOM phase. Net effect on a
//! self-/canonical-link echo (the issue's worst case): the DOM phase used to
//! send the entire set (measured ~thousands/param); the early exit now caps it
//! at roughly one diverse pass once the endpoint proves inert.

pub mod ast_dom_analysis;
pub mod ast_integration;
pub mod check_dom_verification;
pub mod check_reflection;
pub mod csti;
pub(crate) use check_reflection::decode_html_entities;
/// Shared test-only fixtures modelling server-side reflection transforms.
#[cfg(test)]
pub(crate) mod dom_evidence_fixtures;
pub mod js_context_verify;
pub mod light_verify;
pub mod markers;
pub mod result;
pub mod selectors;
pub mod tech_detect;
pub mod url_inject;
pub mod vuln_libs;
pub mod xss_blind;
pub mod xss_common;

// Scan-hub helper modules (extracted for parallel work / navigability).
mod ast_dom_phase;
mod block_learner;
mod composed;
mod confidence;
mod dead_end;
mod evidence_scan;
pub(crate) mod framework_code;
mod length_watch;
pub(crate) mod live_code;
mod lone_ways;
pub mod outcome;
pub(crate) mod page_files;
mod param_jobs;
mod payload_families;
mod progress;
mod repeats;
mod request_render;
mod rewrite;
mod shape_proof;
mod sheets;
pub mod stored_pages;
mod tag_probe;
mod waf_search;
mod waf_strategy;
pub(crate) mod written_string;

pub(crate) use ast_dom_phase::*;
pub(crate) use param_jobs::*;
pub(crate) use payload_families::*;
pub(crate) use progress::*;
pub(crate) use request_render::*;
pub(crate) use waf_strategy::*;

use crate::engine_options::EngineOptions;
use crate::parameter_analysis::Param;
use crate::scanning::check_dom_verification::check_dom_verification_with_evidence;
use crate::scanning::result::FindingType;
use crate::target_parser::Target;
use dead_end::DeadEnd;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
use length_watch::LengthWatch;
use outcome::{ParamOutcome, ParamResult, Tally};
use repeats::Repeats;
use shape_proof::{Seen, Settled, ShapeCache, ShapeProof};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, RwLock, Semaphore};

/// A per-parameter work unit for the scan loop: the parameter, its reflection
/// payloads (checked in Stage 5), and its DOM payloads (verified in Stage 6).
pub(crate) type ParamPayloadJob = (Param, PayloadList, PayloadList);

/// Count how many results in `results` match `filter` and survive
/// the confidence floor, --only-poc and --limit-result-type in the selected tier model.
///
/// This is the findings tally behind `--limit`'s early stop, the deep-scan
/// findings cap, the multi-target ticker, and the REST/MCP live
/// `findings_so_far`. A finding `--min-confidence` will drop must not count
/// here, or `--limit 1 --min-confidence high` stops on an `R` and then
/// reports nothing.
pub(crate) fn count_matching_results(
    results: &[crate::scanning::result::Result],
    args: &EngineOptions,
) -> usize {
    if args.tier_model.as_deref() == Some("confidence") {
        return crate::cmd::scan::dedupe_ast_results_for_model(
            results.iter().collect(),
            args.tier_model.as_deref(),
        )
        .into_iter()
        .filter(|r| args.counts_toward_limit(r))
        .count();
    }
    results
        .iter()
        .filter(|r| args.counts_toward_limit(r))
        .count()
}

/// [`count_matching_results`] for `batch` as it is appended to `existing`,
/// counting an AST finding only when the report will not fold it into one
/// already counted: `dedupe_ast_results` keeps one finding per
/// `ast_dedup_key`, and every parameter's probe re-finds the same page-level
/// sink.
// Legacy counting retains its historical any-matching-copy rule. Confidence
// counting follows the selected winner, including replacements across batches.
pub(crate) fn count_new_matching_results(
    existing: &[crate::scanning::result::Result],
    batch: &[crate::scanning::result::Result],
    args: &EngineOptions,
) -> isize {
    if args.tier_model.as_deref() == Some("confidence")
        && batch
            .iter()
            .any(|r| crate::cmd::scan::ast_dedup_parts(r).is_some())
    {
        let before = count_matching_results(existing, args);
        let combined = existing.iter().chain(batch).collect();
        let after =
            crate::cmd::scan::dedupe_ast_results_for_model(combined, args.tier_model.as_deref())
                .into_iter()
                .filter(|r| args.counts_toward_limit(r))
                .count();
        return after as isize - before as isize;
    }
    let matches = |r: &&crate::scanning::result::Result| args.counts_toward_limit(r);
    // Borrowed keys: this runs under the results lock on every flush, so the
    // walk over `existing` must not allocate per result.
    use crate::cmd::scan::ast_dedup_parts as ast_key;
    let mut seen: Option<HashSet<(&str, &str, &str)>> = None;
    let mut added = 0;
    for r in batch.iter().filter(matches) {
        let Some(key) = ast_key(r) else {
            added += 1;
            continue;
        };
        let seen = seen.get_or_insert_with(|| {
            existing
                .iter()
                .filter(matches)
                .filter_map(ast_key)
                .collect()
        });
        if seen.insert(key) {
            added += 1;
        }
    }
    added
}

/// Per-target "a finding already landed for this injection point" sets, keyed
/// by [`found_param_key`].
struct FoundParams {
    reflection: HashSet<String>,
    dom: HashSet<String>,
}

/// Identity of a parameter *slot* for the [`FoundParams`] sets.
///
/// Keyed on the wire location and the wire-level name, not just the display
/// name: the same name routinely names two independent injection points on one
/// request — `?q=` in the query string *and* `q` in the POST body, or a `q`
/// cookie — and a finding at one says nothing about the other. Keying on
/// `Param::name` alone let the first slot that produced a finding suppress
/// every sibling slot: the reflection/DOM phases short-circuited and the
/// dispatch loop skipped the sibling's worker outright, so a vulnerable body
/// parameter was silently never reported (false negative).
///
/// `wire_name` is part of the key so nested-field synthetic params
/// (`qs[move_url]`, whose wire name is the parent `qs`) stay distinct from one
/// another exactly as they were under the old name-only key.
fn found_param_key(param: &Param) -> String {
    // `\u{1}` separator: not producible by a URL/header parameter name, so
    // concatenation cannot alias two different slots onto one key.
    //
    // A form field is sent to its form's action, so the same name posted to two
    // different actions is two slots too (discovery keeps both, see
    // `dedupe_reflection_params`); a finding at one must not skip the other. The
    // same goes for two forms with one action and different fields.
    format!(
        "{:?}\u{1}{}\u{1}{}\u{1}{}\u{1}{}",
        param.location,
        param.name,
        param.effective_wire_name(),
        param.form_action_url.as_deref().unwrap_or(""),
        param.form_fields.as_deref().unwrap_or("")
    )
}

/// Collapse this target's R findings that are already proven by one of its
/// own V findings on the same `(param, location, inject_type)`, adjusting
/// `findings_count` for any dropped duplicates. Multiple per-param payload
/// variants typically surface the same logical issue twice — keep the
/// strongest evidence and drop weaker R duplicates. See
/// [`collapse_redundant_reflected`] for the target-scoping rationale.
async fn collapse_target_results(
    results: &Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    findings_count: &Arc<AtomicUsize>,
    args: &EngineOptions,
    target: &Target,
) {
    // Before the lock: the key hashes the request body, and every other
    // worker's flush waits on this mutex.
    let target_key = target.state_key();
    let mut guard = results.lock().await;
    let original = std::mem::take(&mut *guard);
    let target_url_str = target.url.to_string();
    // Decrement by the drop in *filter-matching* findings, mirroring the add
    // path (`count_matching_results` in `accumulate`/`record_results`). Using
    // the raw length delta (`before - after`) would over-decrement whenever the
    // collapsed entries — always `R` duplicates — don't match
    // `--limit-result-type` (e.g. `V`/`A`): `findings_count` never counted them,
    // so subtracting them underflows the unsigned counter to ~usize::MAX and
    // poisons `limit_reached()` for the rest of a multi-target run (a silent,
    // hard-to-diagnose scan truncation).
    let before_matching = count_matching_results(&original, args);
    let collapsed = collapse_redundant_reflected(original, &target_key, &target_url_str);
    let after_matching = count_matching_results(&collapsed, args);
    *guard = collapsed;
    if after_matching < before_matching {
        findings_count.fetch_sub(before_matching - after_matching, Ordering::Relaxed);
    }
}

/// Outcome of a per-parameter scan phase. `Abort` means a global `--limit` was
/// reached mid-phase, so the worker stops immediately without running the
/// remaining phases. A `break`-style early exit (cancellation) instead yields
/// `Continue`, so later phases run their own cancellation checks.
///
/// Either way the caller flushes whatever the worker already batched. The
/// pre-refactor `return` discarded that batch instead, on the reasoning that
/// "the limit is already hit, the scan is winding down" — but `--limit` is a
/// *stop condition*, not an instruction to destroy evidence already confirmed
/// against the target, and the worker that aborts is rarely the one that
/// reached the cap. The discard is observable whenever the surviving tally
/// falls back under the limit before rendering, which `collapse_target_results`
/// does routinely (it decrements `findings_count` for every `R` a `V` covers):
/// the report then has room for the findings the abort threw away. Under a
/// limit the phase loops also flush before every check
/// (`ScanWorkerCtx::limit_reached_in_phase`), so an abort holds at most what
/// the current chunk confirmed. The CLI truncates to `--limit` again at render
/// time (`cmd::scan::output`); server/MCP jobs keep that small overshoot.
enum PhaseFlow {
    Continue,
    Abort,
}

/// Issue #1156 — recall-preserving DOM-phase early-exit budgets.
///
/// `run_dom_phase` only short-circuits when a payload actually *verifies* (`V`).
/// On a self-/canonical-link echo endpoint — one that reflects every payload but
/// in an inert (non-executable) context — that means the *entire* DOM payload
/// set is sent (measured at tens of thousands of requests for a single
/// parameter; see the issue). These budgets curtail that fan-out once the
/// endpoint has produced overwhelming evidence it will never verify, without
/// trimming the high-signal shapes.
///
/// `INERT_ECHO_BUDGET` is the cumulative count of payloads that were reflected
/// but inert (`reflected && !verified`).
///
/// Recall safety rests on two properties:
///
/// 1. **The budget only accrues on endpoints that hand our exact bytes back.**
///    `DomVerifyOutcome::reflected` is true for a byte-exact reflection *or* for
///    a pure escaped echo of the same bytes
///    (`check_reflection::is_escaped_echo`: the server emitted `&amp;lt;svg …`
///    / `%3Csvg%20…` for the whole payload). Both are proof the endpoint took
///    our payload and rendered it inertly.
///
///    A *sanitizing* endpoint (DOMPurify, whitelisting templates, …) is
///    excluded, because it **removes** markup rather than escaping it: the
///    payload never surfaces whole in any decoded view, so `is_escaped_echo` is
///    false and `inert_echo_count` does not advance. That is what keeps a late
///    whitelisted verifier (sanitizer-level3's `<a href=javascript:>`) from
///    being cut. (Not on a page that shows the value a second time, escaped, as
///    a search box does. There [`tag_probe`] asks for the elements that pass
///    before the budget is spent.) The same gate abstains on truncated/partial echoes,
///    `+`→space-only form decoding, event-handler and URL-valued-attribute
///    contexts (where an escaped echo still executes), and on 4xx responses (a
///    WAF block page that echoes the payload is a block, not an inert echo —
///    see `BLOCKED_STREAK_LIMIT`).
///
///    Before escaped echoes were counted, a *uniformly escaping* endpoint — the
///    most common shape on the web — advanced this counter zero times, and the
///    phase ran its whole catalog against a body that can never verify
///    (measured: 5394 requests, 0 findings, on the `inert` perf-budget
///    scenario).
///
/// 2. **Every DOM-evidence kind is sampled before the budget can trip.** For the
///    unknown-context catalog the families are round-robin interleaved (see
///    `interleave_payload_families`), so any prefix — including the first
///    `INERT_ECHO_BUDGET` echoes — contains a representative of each evidence
///    kind: HTML-tag injection, event-handler/attribute breakout, mXSS,
///    DOM-clobbering, and `javascript:`/`data:` protocol-URL (the sole verifier
///    for URL-attribute sinks). Without the interleave the protocol/mXSS
///    families are appended last and would sit thousands of payloads past the
///    budget. Context-specific catalogs are already shape-diverse up front.
///
/// Given (1) and (2), 256 reflected-but-inert echoes with zero verifications is
/// overwhelming evidence of a uniformly-inert echo; the remaining payloads are
/// redundant sink-variations (`alert` vs `prompt`) and encoder-variants of
/// shapes that already failed, so cutting them is recall-neutral.
const INERT_ECHO_BUDGET: u32 = 256;

/// Cumulative count of *transformed-inert* echoes that ends the **reflection**
/// phase early.
///
/// The reflection phase mints an `R` on the first byte-exact reflection and its
/// `reflection_found_locally` short-circuit then stops the loop. But a
/// *uniformly-escaping* endpoint — the most common shape on the web — mints no
/// `R` at all: `classify_reflection` correctly demotes an escaped echo
/// (`&lt;svg …&gt;`, `%3Csvg…`) to `None`, so the short-circuit never trips and
/// the phase runs its **entire** catalog against a body that can never yield a
/// finding (measured: the reflection half of the `inert` perf-budget scenario).
///
/// This budget gives that case the same recall-preserving stop the DOM phase
/// already has. It accrues only on responses that are a *transformed-but-inert*
/// echo of our exact payload — `check_reflection::is_escaped_echo` returns true
/// — which by construction excludes sanitizer-stripped output (markup removed,
/// not escaped, so the payload never surfaces whole), truncated/partial echoes,
/// event-handler and URL-attribute landing sites (an escaped echo there
/// executes), and `+`→space-only form decoding.
///
/// A *verbatim* echo that is inert at every occurrence
/// (`check_reflection::reflection_inert_at_every_occurrence`) accrues too. The
/// DOM phase has always counted those: its counter takes any byte-exact
/// reflection that did not verify. Here they used to be reported as `R`, which
/// ended the phase on the first one; now that they are not findings, leaving
/// them out of the budget made a parameter that strips `<` and echoes the rest
/// cost the whole catalog (measured on xssmaze: ~450 requests before, ~2650
/// after). Callers additionally exclude
/// 4xx responses (a WAF block page that echoes the payload is a block, not an
/// inert echo — a later variant may bypass it) and non-renderable bodies (the
/// 3xx `Location:` stand-in).
///
/// Recall rests on the same diversity guarantee as `INERT_ECHO_BUDGET`: the
/// unknown-context reflection catalog is family-interleaved
/// (`get_fallback_reflection_payloads`), so a representative of every family —
/// including the `javascript:`/`data:` protocol payloads that are the sole
/// reflection-phase verifier for a URL-attribute sink — appears well within
/// this window. Disabled under `--deep-scan`. It only stops *launching* further
/// payloads; nothing about reporting classification changes.
const REFLECTION_INERT_ECHO_BUDGET: u32 = 256;

/// How many payloads like a reflected sample the DOM phase starts with.
const MAX_ALIKE_PAYLOADS: usize = 32;

/// Issue #1156 — *consecutive* dead-server responses that end the DOM phase,
/// when a harmless value gets one as well.
///
/// Scoped to **server errors (`status >= 500`) only**, deliberately *excluding*
/// 4xx WAF blocks (`403`/`406`/`429`): a payload *variant* can bypass a WAF
/// filter, so early-exiting on a 4xx block would risk cutting a working bypass
/// (those are handled by the reflection-path WAF backoff instead). A 5xx that
/// tells us nothing back is the server failing — no payload variant "bypasses"
/// it — so a long consecutive run is a safe, recall-neutral stop, unless it is
/// a filter that fails on attack payloads only (`harmless_status` tells). A single
/// response that does not qualify resets the streak, so a transient blip cannot
/// abandon a recoverable parameter.
///
/// A 5xx that **echoes the payload** is explicitly *not* counted. That
/// combination is a framework development error page (Kemal, Werkzeug, Rails,
/// Symfony …), which renders the request path, query string, or an exception
/// message built from user input — one of the most common reflected-XSS sinks
/// there is, and a 500 by construction. Counting it lost the entire class:
/// after 64 payloads dalfox abandoned DOM verification and could only ever
/// report `[R]` for a parameter that `--deep-scan` verifies as `[V]`. Fan-out
/// on such an endpoint stays bounded by [`INERT_ECHO_BUDGET`], which is the
/// budget designed for "reflects everything, verifies nothing".
const BLOCKED_STREAK_LIMIT: u32 = 64;

/// *Consecutive* 3xx-redirect responses that end the DOM phase, or the
/// reflection phase when none of their `Location:` headers echoed the payload.
/// Only when a harmless value is redirected as well: a filter may redirect what
/// it refuses.
///
/// A redirect can never produce a DOM verification: browsers do not render a
/// 3xx response body (only `Location:` drives navigation), and DOM verification
/// never treats a `javascript:` / `data:` / reflected-`next=` `Location:` as
/// evidence (modern browsers refuse to execute those from a redirect header). So a DOM payload
/// sent to a redirecting response is guaranteed non-verifying, and a long run of
/// them is pure waste — the reflection phase already recorded any `R` the
/// `Location:` echo warrants.
///
/// Scoped **consecutive** (any non-3xx resets it, like [`BLOCKED_STREAK_LIMIT`])
/// so a *conditionally* redirecting endpoint — one that redirects for most
/// payloads but renders a 200 for a specific shape that dodges the redirect
/// rule — is never abandoned: the first 200 clears the streak and the phase
/// continues. The diverse interleave (#1156) means that non-redirecting shape,
/// if it exists, appears well within this window. `--deep-scan` disables it.
///
/// In the reflection phase a `Location:` echo is a finding, so it resets the
/// streak too. Whether the rebuilt URL can echo a payload shows within the
/// first few of every catalog
/// (`redirect_streak_window_samples_every_location_echo`).
const REDIRECT_STREAK_LIMIT: u32 = 32;

/// The limit of both streaks once a harmless value showed that a filter answers
/// attack payloads that way. One that lets a payload through did so after 640 at
/// the latest in a trial of thirty; the catalog has some thousand more.
const FILTER_STREAK_LIMIT: u32 = 1024;

/// True for statuses that signal the endpoint will not yield a DOM verification
/// *and* that no payload variant could turn around: any 5xx server error. 4xx
/// WAF blocks are intentionally excluded (see [`BLOCKED_STREAK_LIMIT`]); `0`
/// (request error) is likewise not blocking — a transient network error should
/// not, on its own, end the phase.
///
/// Status alone is not the whole test: see [`next_blocked_streak`], which
/// additionally spares a 5xx that reflected the payload.
fn is_blocking_dom_status(status: u16) -> bool {
    status >= 500
}

/// Fold one DOM response's `reflected` flag into the cumulative inert-echo
/// count. Cumulative (never resets on a non-reflecting response) so an endpoint
/// that reflects most-but-not-all payloads still converges on the budget. Pure
/// for unit testing.
fn next_inert_echo_count(prev: u32, reflected: bool) -> u32 {
    if reflected { prev + 1 } else { prev }
}

/// Fold one DOM response's status into the consecutive blocked streak: increment
/// on a blocking status, reset to 0 otherwise. The reset is what makes the
/// streak *consecutive* (one good response clears it), preserving recall on
/// intermittently-failing endpoints.
///
/// `reflected` spares the responses a 5xx status alone would condemn: a server
/// error that hands our payload back is a rendered error page, not a dead
/// server, and error pages are a first-class XSS sink (see
/// [`BLOCKED_STREAK_LIMIT`]). Pure for unit testing.
fn next_blocked_streak(prev: u32, status: u16, reflected: bool) -> u32 {
    if is_blocking_dom_status(status) && !reflected {
        prev + 1
    } else {
        0
    }
}

/// True for a 3xx redirect status, which structurally cannot DOM-verify
/// (see [`REDIRECT_STREAK_LIMIT`]).
fn is_redirect_dom_status(status: u16) -> bool {
    (300..400).contains(&status)
}

/// Fold one DOM response's status into the consecutive redirect streak:
/// increment on a 3xx, reset to 0 on anything else. The reset keeps it
/// *consecutive*, so a conditionally-redirecting endpoint is never abandoned on
/// a transient redirect. Pure for unit testing.
fn next_redirect_streak(prev: u32, status: u16) -> u32 {
    if is_redirect_dom_status(status) {
        prev + 1
    } else {
        0
    }
}

/// Decide whether the DOM phase should stop early given the signals accumulated
/// so far. Pure so it can be unit-tested without a live server. Disabled under
/// `--deep-scan` (the exhaustive mode that opts out of all fan-out trimming).
fn dom_phase_should_early_exit(
    deep_scan: bool,
    inert_echo_count: u32,
    blocked_streak: u32,
    redirect_streak: u32,
    is_filter: bool,
) -> bool {
    let limit = |limit| {
        if is_filter {
            FILTER_STREAK_LIMIT
        } else {
            limit
        }
    };
    !deep_scan
        && (inert_echo_count >= INERT_ECHO_BUDGET
            || blocked_streak >= limit(BLOCKED_STREAK_LIMIT)
            || redirect_streak >= limit(REDIRECT_STREAK_LIMIT))
}

/// Bypass held back because the WAF is only known from passive evidence
/// ([`crate::waf::WafDetectionResult::passive_baseline`]). The scan runs as on an
/// unprotected target until a response looks blocked; from then on every
/// parameter sends what a scan with bypass on from the start would still have to
/// send (`ScanWorkerCtx::bypass_payloads`).
struct WafSwitch {
    engaged: std::sync::atomic::AtomicBool,
    /// The target with its pacing hint and effectiveness counters, which
    /// `ScanWorkerCtx::target` has cleared.
    target: Arc<Target>,
    strategy: crate::waf::bypass::BypassStrategy,
    shared_payloads: Vec<String>,
    /// The bypass lists, for all parameters that reach
    /// `ScanWorkerCtx::bypass_payloads`.
    lists: PayloadLists,
}

/// A finding of [`ScanWorkerCtx::run_framework_phase`] or [`ScanWorkerCtx::run_script_phase`].
struct CodeFinding {
    tier: FindingType,
    payload: String,
    /// What the kind of injection is told by, if that is not the payload.
    shape: Option<&'static str>,
    evidence: String,
    message: String,
    grade: (crate::scanning::result::Confidence, String),
}

/// Whether the probe of `param` got out of no place on the page.
fn is_shut_in(param: &Param) -> bool {
    param.sealed.copies > 0 || param.in_code_string
}

/// What a call of `param` is given to tell it from that of another one.
fn own_number(param: &Param) -> u32 {
    let id = crate::utils::make_scan_id(&format!("{}{:?}", param.name, param.location));
    let hash = id.bytes().fold(7, |sum: u32, byte| {
        sum.wrapping_mul(31).wrapping_add(byte.into())
    });
    match param.length_limit {
        // The server may take no character more.
        Some(_) => 2 + hash % 8,
        None => 100 + hash % 900,
    }
}

/// Mutable per-parameter state shared across a single worker's probe,
/// reflection, DOM, and HPP phases.
#[derive(Default)]
struct ParamScanState {
    /// How the payloads were answered, for the report.
    tally: Tally,
    /// See [`ScanWorkerCtx::run_framework_phase`].
    framework_asked: bool,
    /// A finding of low confidence, with its page. It counts if no payload does better.
    weak: Option<(CodeFinding, String)>,
    /// Findings batched locally, flushed to the shared vector once at the
    /// end of the worker (one lock acquisition instead of one per finding) —
    /// or per payload batch under a `--limit`, see `limit_reached_in_phase`.
    local_results: Vec<crate::scanning::result::Result>,
    /// AST findings already recorded for this param (dedup key set).
    ast_seen: HashSet<String>,
    /// AST DOM analysis runs at most once per param.
    ast_analysis_done: bool,
    /// It found that a script writes the string that holds the value as markup.
    string_is_written: bool,
    /// The filter does not let tags with a `>` behind them through, but a `<` alone.
    refuses_closed_tags: bool,
    /// The hashes of pages without any of a harmless value that got them.
    refusals: Vec<u64>,
    /// A page that is not known, by its hash, and what the payload has that got it.
    suspect: Option<(u64, String)>,
    /// Elements that a page left as they were in harmless markup.
    passing: Vec<String>,
    /// What gets out of another copy than the one that [`Param::injection_context`] is of: an
    /// end tag, and what has to come before it.
    other_end: Option<(String, String)>,
    /// Elements that it takes with nothing else in the tag only.
    plain_tags: Vec<String>,
    /// See [`ScanWorkerCtx::harmless_status`].
    harmless_status: Option<u16>,
    /// How [`ShapeProof`] ended in the reflection phase: the shapes shown to be
    /// harmless, or `None` when one was not or the proof was not tried.
    proven_shapes: Option<Option<Seen>>,
    /// The reflection phase ended on its budget of escaped echoes.
    only_escaped: bool,
    /// The reflection phase ended on redirects, which a harmless value gets as well.
    only_redirected: bool,
    /// [`sample_is_enough`], and no payload of the sample came back.
    nothing_passes: bool,
    /// This parameter's payload lists were rebuilt after [`WafSwitch`] engaged.
    bypass_applied: bool,
    /// Payloads for the elements a filter lets through (see [`tag_probe`]), which
    /// the reflection phase put in front of the rest, or those like a sample that
    /// it let through ([`shape_proof::ShapeCache::alike`]).
    for_allowed_tags: Vec<Payload>,
    asked_for_tags: bool,
    /// See [`rewrite`].
    rewritten: bool,
    /// The payload that came of it, and what the filter leaves of that.
    left_by_filter: Option<(Payload, String)>,
    /// What the filter answered then, if it lets none of them through.
    sealed: Option<crate::parameter_analysis::Sealed>,
    /// DOM list rebuilt while the reflection phase was running.
    bypass_dom: Option<Vec<Payload>>,
    /// What the reflection phase sent while bypass was held back.
    reflection_sent: Vec<Payload>,
    /// The rest of the bypass list, when the DOM phase is the first to see a
    /// block. Sent after that phase.
    late_reflection: Vec<Payload>,
    /// What this parameter's WAF refuses; see [`block_learner`].
    learner: block_learner::BlockLearner,
    /// The first payloads that left no trace; see [`waf_search`].
    refused: Vec<String>,
    /// A payload left no trace, or got no answer.
    lost_any: bool,
    /// What the server decodes, once it was asked: see [`rewrite`].
    decodes: Option<Option<rewrite::Decodes>>,
    /// Whether what it decodes gets out of the place of the value.
    encoded_gets_out: Option<bool>,
    /// What the phase has sent, to leave out payloads that only repeat it.
    repeats: Repeats,
    /// The tag that a reported payload got into and that ran nothing.
    dead_end: Option<DeadEnd>,
    length_watch: LengthWatch,
    /// Reflection already confirmed for this param locally — skip the
    /// remaining reflection payloads.
    reflection_found_locally: bool,
    /// DOM XSS already confirmed for this param locally — skip the
    /// remaining DOM payloads.
    dom_found_locally: bool,
    /// DOM verdicts the reflection phase already computed for a DOM payload it
    /// sent byte-for-byte (issue #1661). The DOM phase takes an entry instead of
    /// re-sending that request; the entry still feeds its early-exit budgets.
    /// Bounded by the DOM payload set, and a verified entry's body is trimmed
    /// to the evidence bound.
    dom_reuse: HashMap<Payload, crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome>,
}

/// What tells a page from others.
fn page_hash(page: &str) -> u64 {
    crate::parameter_analysis::Outside::hash_of(page)
}

impl ParamScanState {
    /// `harmless`, as [`ScanWorkerCtx::came_back_harmless`] has it, for a question between
    /// `bounds`. A page of another kind without either of them refuses the value, and others
    /// that get it.
    fn unless_refused(
        &mut self,
        harmless: Option<bool>,
        body: Option<&str>,
        bounds: [&str; 2],
    ) -> Option<bool> {
        let Some(body) = body.filter(|_| harmless == Some(false)) else {
            return harmless;
        };
        let page = body.to_ascii_lowercase();
        if bounds.iter().any(|bound| page.contains(bound)) {
            return harmless;
        }
        self.note_refusal(page_hash(body));
        None
    }

    fn note_refusal(&mut self, hash: u64) {
        if !self.refusals.contains(&hash) && self.refusals.len() < MAX_REFUSALS {
            self.refusals.push(hash);
        }
    }

    /// `harmless` for the answer to `payload`. A page that is the same for payloads that have
    /// nothing in common shows none of them: it refuses them. The first one has to wait for
    /// another.
    fn unless_same_for_others(
        &mut self,
        harmless: Option<bool>,
        payload: &str,
        body: Option<&str>,
    ) -> Option<bool> {
        let Some(body) = body.filter(|_| harmless == Some(false)) else {
            return harmless;
        };
        let decoded = shape_proof::decode(payload);
        let mut words = decoded.split(|c: char| !c.is_ascii_alphanumeric());
        let word = words.find(|word| word.len() > 1).unwrap_or_default();
        let hash = page_hash(body);
        match &self.suspect {
            None => self.suspect = Some((hash, word.to_ascii_lowercase())),
            Some((page, _)) if *page != hash => return harmless,
            Some((_, other)) if other.eq_ignore_ascii_case(word) => {}
            Some(_) => {
                self.suspect = None;
                self.note_refusal(hash);
            }
        }
        None
    }
}

/// So many payloads there are for [`Param::allowed_tag`].
const FOR_ALLOWED_TAG: usize = 3;

/// So many pages are kept that refuse a value.
const MAX_REFUSALS: usize = 8;

/// Grow speculative batches gradually: early catalog hits should not cost a
/// full worker window. Failed prefixes still ramp up to the existing ceiling.
/// Keep the old boundaries (1, 1 + concurrency, ...) so reaching a given hit
/// or early-exit budget never sends more requests than the full-window scheme.
fn payload_chunk_size(completed: usize, concurrency: usize) -> usize {
    if completed == 0 {
        return 1;
    }
    let concurrency = concurrency.max(1);
    let remaining_in_window = concurrency - (completed - 1) % concurrency;
    completed.saturating_add(1).min(remaining_in_window)
}

/// Shared, cheaply-clonable context handed to each spawned worker. Every
/// field is an `Arc`/handle, so `clone()` per worker is just a refcount
/// bump (plus a `ProgressBar` clone, itself an `Arc` internally).
#[derive(Clone)]
struct ScanWorkerCtx {
    args: Arc<EngineOptions>,
    target: Arc<Target>,
    client: Arc<reqwest::Client>,
    results: Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    found_params: Arc<RwLock<FoundParams>>,
    findings_count: Arc<AtomicUsize>,
    pb: Option<ProgressBar>,
    overall_pb: Option<Arc<indicatif::ProgressBar>>,
    cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    finding_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::scanning::result::Result>>,
    /// Per-parameter worker slot: one permit per param, held for the whole
    /// param, so at most `workers` parameters are scanned at once.
    semaphore: Arc<Semaphore>,
    /// Global per-*request* budget: every payload request acquires one permit
    /// for its duration, so the total number of concurrent HTTP requests across
    /// the whole scan is bounded by `workers` — while letting a single
    /// parameter fan its payloads out across the budget (within-parameter
    /// concurrency) instead of sending them strictly one at a time.
    req_budget: Arc<Semaphore>,
    /// Live per-parameter completion counter (see `run_scanning`'s
    /// `params_done`). Bumped once per finished parameter worker.
    params_done: Option<Arc<AtomicU32>>,
    /// Set while bypass is held back; see [`WafSwitch`].
    waf_switch: Option<Arc<WafSwitch>>,
    /// Tokens refused on some parameter of this target. Another parameter asks
    /// once more before it relies on one.
    refused_tokens: Arc<std::sync::Mutex<Vec<block_learner::RefusedToken>>>,
    shapes: Arc<ShapeCache>,
}

/// What a tag has to come behind where the value of `param` is in a comment.
fn comment_end(param: &Param) -> &'static str {
    use crate::parameter_analysis::{DelimiterType, InjectionContext};
    match &param.injection_context {
        Some(InjectionContext::Html(Some(DelimiterType::Comment))) => "-->",
        _ => "",
    }
}

impl ScanWorkerCtx {
    /// Bypass was held back and a block has been seen since.
    fn waf_engaged(&self) -> bool {
        self.waf_switch
            .as_ref()
            .is_some_and(|s| s.engaged.load(Ordering::Relaxed))
    }

    /// Bypass is held back and nothing has looked blocked so far.
    fn waf_dormant(&self) -> bool {
        self.waf_switch.is_some() && !self.waf_engaged()
    }

    /// A WAF was detected and is not merely passive.
    fn waf_active(&self) -> bool {
        self.target.waf_info.as_ref().is_some_and(|w| !w.is_empty()) && !self.waf_dormant()
    }

    /// The target to send requests with: paced and counted once bypass is on.
    fn request_target(&self) -> &Arc<Target> {
        match &self.waf_switch {
            Some(switch) if self.waf_engaged() => &switch.target,
            _ => &self.target,
        }
    }

    fn engage_waf(&self, param: &Param, why: &str) {
        if let Some(switch) = &self.waf_switch
            && !switch.engaged.swap(true, Ordering::Relaxed)
        {
            crate::dbg_log!("WAF bypass switched on (param={}): {}", param.name, why);
        }
    }

    /// While bypass is held back, switch it on if `status` says a payload was
    /// blocked. The usual block codes and a dropped connection count at once.
    /// Any other status outside 2xx counts when a harmless value in the same
    /// parameter gets a different one (a WAF that redirects, or answers 405).
    async fn watch_for_block(
        &self,
        param: &Param,
        status: u16,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) {
        if !self.waf_dormant() || (200..300).contains(&status) {
            return;
        }
        if matches!(status, 0 | 403 | 406 | 429 | 503)
            || self.harmless_status(param, state, waf_streak).await != status
        {
            self.engage_waf(param, &format!("payload answered with HTTP {status}"));
        }
    }

    /// The reflection and DOM lists `param` would have had with bypass on from
    /// the start, built by the same code.
    fn bypass_payloads(&self, param: &Param) -> (Vec<Payload>, Vec<Payload>) {
        let Some(switch) = &self.waf_switch else {
            return Default::default();
        };
        let (reflection, dom) = switch.lists.for_param(
            param,
            &self.args,
            Some(&switch.strategy),
            &switch.shared_payloads,
            switch.target.mutation_stats.as_deref(),
        );
        (reflection.into_vec(), dom.into_vec())
    }

    /// Replace `payloads[sent..]` with the payloads of `full` not sent yet. Those in
    /// `left_out` were not either.
    fn replace_unsent(
        &self,
        payloads: &mut Vec<Payload>,
        sent: usize,
        full: Vec<Payload>,
        left_out: &HashSet<Payload>,
    ) {
        let before = payloads.len();
        payloads.truncate(sent);
        let was_sent = payloads.iter().filter(|p| !left_out.contains(*p));
        let mut done: HashSet<Payload> = was_sent.cloned().collect();
        payloads.extend(full.into_iter().filter(|p| done.insert(p.clone())));
        self.resize_progress(before, payloads.len());
    }

    /// Account for a payload list that changed length after the bars were sized.
    fn resize_progress(&self, before: usize, after: usize) {
        self.inc_progress(before.saturating_sub(after) as u64);
        let added = after.saturating_sub(before) as u64;
        if let Some(ref pb) = self.pb {
            pb.inc_length(added);
        }
        if let Some(ref opb) = self.overall_pb {
            opb.inc_length(added);
        }
    }

    /// True when a cancellation flag was supplied and is now set.
    fn cancelled(&self) -> bool {
        self.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    /// True when a global `--limit` was supplied and the running findings
    /// tally has reached it.
    fn limit_reached(&self) -> bool {
        self.args
            .limit
            .is_some_and(|lim| self.findings_count.load(Ordering::Relaxed) >= lim)
    }

    /// [`Self::limit_reached`] for the per-payload phase loops. Under a
    /// `--limit`, first publish this parameter's batched findings: they only
    /// count once flushed, so `--deep-scan` (one finding per reflecting
    /// payload) could otherwise run a whole catalog — on every concurrent
    /// parameter — past the limit before any of it was seen. Without a limit
    /// the batching is left alone.
    async fn limit_reached_in_phase(&self, state: &mut ParamScanState) -> bool {
        if self.args.limit.is_some() {
            self.flush_results(&mut state.local_results).await;
        }
        self.limit_reached()
    }

    /// How many payload requests this parameter may keep in flight at once.
    ///
    /// Several modes stay strictly sequential (return 1) because concurrency
    /// would violate their contract:
    /// * `--sxss` — stored-write ordering, per-URL retrieval retries, and the
    ///   propagation backoff all assume one request at a time.
    /// * `--waf-evasion` — its whole point is a slow, jittered, *non-bursty*
    ///   cadence a WAF can't fingerprint; firing 50 requests at once is the
    ///   opposite of that.
    /// * `--delay > 0` — the documented meaning is a pause *between* requests, so
    ///   a serial cadence is what the operator asked for. (`--rate-limit` needs
    ///   no such guard: it is a scan-wide token bucket that bounds the aggregate
    ///   rate regardless of how many requests are in flight.)
    ///
    /// Otherwise a parameter fans out up to `workers` requests, capped by
    /// [`crate::cmd::scan::MAX_PER_PARAM_CONCURRENCY`] so one hard-filter
    /// parameter can't monopolise the whole budget. The global `req_budget`
    /// semaphore still bounds the scan-wide total, so this is only a per-param
    /// ceiling, never an addition to it.
    fn request_concurrency(&self) -> usize {
        if self.args.sxss || self.args.waf_evasion || self.target.delay > 0 {
            return 1;
        }
        self.target
            .workers
            .clamp(1, crate::cmd::scan::MAX_PER_PARAM_CONCURRENCY)
    }

    /// Run one payload's reflection request under the global per-request budget.
    /// Pure I/O — no shared mutable state — so a chunk of these can be awaited
    /// concurrently and their results processed serially afterwards.
    ///
    /// Returns the injection status alongside the classified reflection so the
    /// reflection phase's transformed-inert-echo budget can exclude 4xx block
    /// pages (see [`check_reflection::check_reflection_with_response`]).
    async fn fetch_reflection(
        &self,
        param: &Param,
        payload: &str,
        waf_streak: &std::sync::atomic::AtomicU32,
        want_dom: bool,
    ) -> (
        Option<check_reflection::ReflectionKind>,
        Option<check_reflection::ReflectionBody>,
        u16,
        bool,
        Option<crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome>,
        bool,
        Option<check_reflection::InertEcho>,
        Option<bool>,
    ) {
        let _permit = self.req_budget.acquire().await;
        let fetched = check_reflection::check_reflection_with_dom_outcome(
            self.client.as_ref(),
            self.request_target(),
            param,
            payload,
            &self.args,
            waf_streak,
            want_dom,
        )
        .await;
        if self.waf_dormant()
            && let Some(body) = &fetched.1
            && crate::waf::is_block_page(&body.text)
        {
            self.engage_waf(param, "response is a block page");
        }
        fetched
    }

    /// Run one payload's DOM-verification request under the global per-request
    /// budget. Pure I/O; see [`Self::fetch_reflection`].
    ///
    /// The DOM verdict does not carry the body, so while bypass is held back, or
    /// when the learner reads the body (`want_body`), the request goes through
    /// [`Self::fetch_reflection`], which computes the same verdict and also looks
    /// for a block page. It has no verdict for a body it drops (JSON, say):
    /// `body_dropped` then keeps this parameter on the plain path.
    async fn fetch_dom(
        &self,
        param: &Param,
        payload: &str,
        waf_streak: &std::sync::atomic::AtomicU32,
        body_dropped: &std::sync::atomic::AtomicBool,
        want_body: bool,
    ) -> (
        crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome,
        Option<check_reflection::ReflectionBody>,
        bool,
    ) {
        if (want_body || self.waf_dormant()) && !body_dropped.load(Ordering::Relaxed) {
            let (kind, body, status, xml, dom, .., all_there) = self
                .fetch_reflection(param, payload, waf_streak, true)
                .await;
            if let Some(mut dom) = dom {
                match &body {
                    Some(body) => dom = dom.with_all_there(&body.text, payload),
                    None => dom.all_there = all_there,
                }
                let body = body.filter(|_| want_body);
                let read_back = || {
                    !xml && (body.as_ref())
                        .is_some_and(|b| check_reflection::is_only_read_back(payload, b))
                };
                let is_shut_in = kind == Some(check_reflection::ReflectionKind::ScriptString);
                // A handler for a value without quotes, in one that has them.
                let in_place = || {
                    (body.as_ref()).is_some_and(|b| shape_proof::stays_in_place(&b.text, payload))
                };
                // What a function does with the string is the same for all that stay in it.
                let is_shut_in = is_shut_in
                    || param.in_code_string && !param_jobs::may_end_string(param, payload);
                let reported = kind.is_some() && !is_shut_in && !read_back() && !in_place();
                return (dom, body, reported);
            }
            if status == 0 {
                return Default::default();
            }
            body_dropped.store(true, Ordering::Relaxed);
        }
        let _permit = self.req_budget.acquire().await;
        let outcome = check_dom_verification_with_evidence(
            self.client.as_ref(),
            self.request_target(),
            param,
            payload,
            &self.args,
        )
        .await;
        (outcome, None, false)
    }

    /// Whether [`ShapeProof`] may be tried on `param`: the bulk probe showed that
    /// no character gets out of its place. Not where the escaped echo itself can
    /// fire (a framework's HTML sink, a string that a script evaluates) or is
    /// decoded once more.
    ///
    /// Under `--sxss` the pages that show the value decide, not the answer to the
    /// submission that `param` was analyzed with.
    fn shape_proof_applies(&self, param: &Param) -> bool {
        let changes_a_way_out = |param: &Param| {
            let filter = param.filter.as_ref();
            filter.is_some_and(|f| {
                let mut changed = f.encoded.iter().chain(&f.escaped).chain(&f.blocked);
                changed.any(|sign| ['<', '>', '"', '\''].contains(sign))
            })
        };
        use crate::parameter_analysis::InjectionContext;
        let escapes = || {
            matches!(
                param.injection_context,
                Some(InjectionContext::Html(None) | InjectionContext::Attribute(_))
            ) && param
                .filter
                .as_ref()
                .is_some_and(|f| ['<', '>', '"', '\''].iter().all(|c| f.encoded.contains(c)))
        };
        let is_candidate = match self.args.sxss {
            true => stored_pages::is_shown_as_text(param),
            false => {
                (param.sealed.copies > 0 || escapes())
                    && param.framework_sink.is_none()
                    && !param.in_js_exec_sink
            }
        };
        is_candidate
            && !self.args.deep_scan
            && !self.args.only_custom_payload
            // Where nothing was seen to be changed, there is only the WAF to get past.
            && (!self.waf_active() || self.waf_switch.is_some() || changes_a_way_out(param))
            && !sample_is_enough(param, &self.args)
            // Of no use before the end tag of the element that the value is in.
            && (param.allowed_tag.is_none() || param.inert_closer.is_some())
            && param.xml_namespace_candidate.is_none()
    }

    /// Whether `payload`, for which nothing was reported, is in the answer with
    /// only its special characters changed, as often as the active probe was.
    fn came_back_whole(param: &Param, payload: &str, body: Option<&str>) -> bool {
        body.is_some_and(|body| {
            shape_proof::whole_copies(body, payload) >= param.sealed.copies.max(1)
                && !shape_proof::got_further(body, payload, param.sealed)
        })
    }

    /// [`Self::came_back_whole`] for `markup` that is harmless wherever it stands: it has
    /// many tags between `bounds`, and each of them has to stay in its place.
    fn markup_came_back_whole(
        param: &Param,
        markup: &str,
        bounds: [&str; 2],
        body: Option<&str>,
    ) -> bool {
        let [before, behind] = bounds;
        let holds = |body| crate::parameter_analysis::Sealed::holds_between(body, before, behind);
        // The letters differ where a script has its `\u003c` for a `<`.
        let is_all_there = |body: &str| {
            let asked = markup.matches(before).count() * param.sealed.copies.max(1);
            body.to_ascii_lowercase().matches(before).count() >= asked
        };
        body.is_some_and(is_all_there) && body.and_then(holds) == Some(true)
    }

    /// Whether a character that the page of `param` changed in the active probe is in the
    /// answer to `payload` unchanged.
    fn sign_came_back(param: &Param, payload: &str, body: Option<&str>) -> bool {
        let Some(filter) = &param.filter else {
            return false;
        };
        // What one copy changes, another may leave as it is.
        if param.sealed.copies > 1 {
            return false;
        }
        let changed = [&filter.encoded, &filter.escaped].into_iter().flatten();
        let changed = changed.map(|&sign| (sign, false));
        let signs: Vec<(char, bool)> = changed
            .chain(filter.blocked.iter().map(|&sign| (sign, true)))
            .filter(|(sign, _)| matches!(sign, '<' | '>' | '"' | '\''))
            .collect();
        body.is_some_and(|body| {
            // If the copies are not known, one of them is not what the filter showed.
            shape_proof::sign_came_back(body, payload, &signs)
                && (param.sealed.copies == 0 || !shape_proof::stays_in_place(body, payload))
        })
    }

    /// Whether the page of `param` took `payload`, for which nothing was reported,
    /// and nothing of it got out of its place: it is `whole`
    /// ([`Self::came_back_whole`]), or the page has no more of the characters that
    /// lead out of it than before. An error page counts if a harmless value gets the
    /// same status. `None` for another one: the payload was refused, which says
    /// nothing about the page.
    async fn came_back_harmless(
        &self,
        param: &Param,
        whole: bool,
        (status, body): (u16, Option<&str>),
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> Option<bool> {
        let outside = param.sealed.outside;
        let is_page = (200..300).contains(&status)
            || status == self.harmless_status(param, state, waf_streak).await;
        let is_refusal = |page| {
            outside.is_some_and(|outside| outside.is_refusal(page))
                || !state.refusals.is_empty() && state.refusals.contains(&page_hash(page))
        };
        let refused = !is_page
            || body.is_some_and(is_refusal)
            || self.waf_engaged() && body.is_some_and(crate::waf::is_block_page);
        if refused && outside.is_some() {
            return None;
        }
        let nothing_out = || outside.zip(body).is_some_and(|(o, body)| o.is_all_of(body));
        Some(!refused && (whole || nothing_out()))
    }

    /// Whether the page runs a payload that another parameter left there, and not this one of
    /// `param`, which a filter leaves as `shown`. Costs a request, and only where a page shows
    /// what other requests sent.
    async fn is_of_another(&self, param: &Param, payload: &str, shown: &str) -> bool {
        use crate::scanning::check_dom_verification::classify_dom_evidence;
        let markers = [markers::class_marker(), markers::id_marker()];
        if !self.target.session.shows_others() || self.args.sxss {
            return false;
        }
        let id = crate::utils::make_scan_id(&format!("{}{:?}", param.name, param.location));
        let own = [0, 8].map(|from| {
            let letters = id.chars().skip(from).take(8);
            "dlx".chars().chain(letters).collect::<String>()
        });
        let sent = markers.iter().zip(&own);
        let mut sent = sent.fold(payload.to_string(), |sent, (marker, own)| {
            sent.replace(marker, own)
        });
        // What it calls tells it from others as well.
        let number = own_number(param);
        let with_number = |payload: &str| {
            let payload = payload.replace("(1)", &format!("({number})"));
            payload.replace("`1`", &format!("`{number}`"))
        };
        let numbered = with_number(&sent);
        let has_number = numbered != sent;
        sent = numbered;
        let shown = with_number(&rewrite::with_own_markers(shown));
        if sent == payload {
            return false;
        }
        let waf_streak = AtomicU32::new(0);
        let answer = self.fetch_reflection(param, &sent, &waf_streak, false);
        let (_, body, status, is_xml, ..) = answer.await;
        let Some(body) = body
            .filter(|body| !is_xml && !body.js_content_type)
            .filter(|_| !matches!(status, 0 | 429 | 500..))
        else {
            return false;
        };
        // Without the markers of the others, and with this one's as they are looked for. A payload
        // that nothing but its marker tells apart needs the tags of the others gone.
        let mut page = body.text;
        let lower = page.to_ascii_lowercase();
        for (at, _) in lower.match_indices("dlx") {
            let is_own = |(_, own): &(_, &String)| lower[at..].starts_with(own.as_str());
            match markers.iter().zip(&own).find(is_own) {
                Some((marker, own)) => page.replace_range(at..at + own.len(), marker),
                None if has_number => page.replace_range(at..=at, "_"),
                None => {
                    if let Some(tag) = lower[..at].rfind('<') {
                        let end = lower[at..].find('>').map_or(lower.len(), |end| at + end);
                        let has_own = own.iter().any(|own| lower[tag..end].contains(own.as_str()));
                        if !has_own && !lower[tag..at].contains('>') {
                            page.replace_range(tag..=tag, "_");
                        }
                    }
                }
            }
        }
        // The server may cut the value in front of its marker.
        let is_own = classify_dom_evidence(&shown, &page).is_some();
        if !is_own {
            crate::dbg_log!("param {}: runs what another one sent", param.name);
        }
        !is_own
    }

    /// Settle a proof that lacks answers after `sent` payloads: up to five requests
    /// with [`shape_proof::harmless_markup`], and one for each element that no
    /// payload got an answer for.
    async fn settle_proof(
        &self,
        param: &Param,
        proof: &mut ShapeProof,
        sent: usize,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> Settled {
        let mut settled = Settled::Stands;
        if proof.is_at_end(sent) && state.suspect.take().is_some() {
            // No other payload got that page, so it may be what this one does.
            proof.observe(Some(false));
            return settled;
        }
        if proof.is_refused(sent) {
            let marker = crate::scanning::markers::bracketed_marker();
            let (_, body, ..) = self
                .fetch_reflection(param, marker, waf_streak, false)
                .await;
            let taken = |body: &check_reflection::ReflectionBody| {
                crate::scanning::markers::probe_reflected(&body.text)
            };
            proof.note_control(body.as_ref().is_some_and(taken));
        } else if proof.needs_answers(sent) {
            settled = Box::pin(self.ask_for_markup(param, proof, state, waf_streak)).await;
            if settled == Settled::GotThrough {
                return settled;
            }
        }
        let elements = proof.unanswered_elements(sent);
        if !Box::pin(self.none_gets_through(param, elements, proof, state, waf_streak)).await {
            proof.holds = false;
            return Settled::GotThrough;
        }
        let mut questions: Vec<(String, [&str; 2])> = Vec::new();
        if let Some(limit) = param.length_limit
            && proof.asks_for_short_tags(sent, param.sealed.outside)
        {
            let (values, bounds) = shape_proof::short_markup(limit.chars);
            questions.extend(values.into_iter().map(|value| (value, bounds)));
        }
        for some in questions.chunks(self.request_concurrency()) {
            if !proof.holds || self.cancelled() {
                break;
            }
            let asked = some.iter().map(|(question, bounds)| async move {
                let answer = self.fetch_reflection(param, question, waf_streak, false);
                let (_, body, status, ..) = answer.await;
                (question, *bounds, body, status)
            });
            for (question, bounds, body, status) in futures::future::join_all(asked).await {
                let body = body.as_ref().map(|body| body.text.as_str());
                let whole = Self::markup_came_back_whole(param, question, bounds, body);
                let harmless = self
                    .came_back_harmless(param, whole, (status, body), state, waf_streak)
                    .await;
                if harmless == Some(false) {
                    proof.holds = false;
                    return Settled::GotThrough;
                }
            }
        }
        settled
    }

    /// Whether `param` leaves none of `elements` as it is. They are asked for many at a time,
    /// and with fewer others where such a value is refused.
    async fn none_gets_through(
        &self,
        param: &Param,
        elements: Vec<String>,
        proof: &mut ShapeProof,
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> bool {
        let mut elements = elements;
        elements.retain(|name| !state.plain_tags.contains(name));
        let bounds @ [open, _] = [markers::open_marker(), markers::close_marker()];
        let value = |names: &[String]| -> String {
            let tags = names.iter().map(|name| tag_probe::question(name));
            std::iter::once(comment_end(param).to_string())
                .chain(tags)
                .collect()
        };
        // Where all tags are refused, and where the answer does not show the value, more of
        // them at a time tell nothing.
        let is_shown = param.sealed.copies > 0 && !self.args.sxss;
        let at_once = match proof.refuses_tags() || !is_shown {
            true => 1,
            false => elements.len().max(1),
        };
        let mut left: std::collections::VecDeque<Vec<String>> =
            elements.chunks(at_once).map(<[String]>::to_vec).collect();
        proof.seen.elements.extend(elements);
        while !left.is_empty() && proof.holds && !self.cancelled() {
            let some: Vec<Vec<String>> = left
                .drain(..left.len().min(self.request_concurrency()))
                .collect();
            let asked = some.iter().map(|names| async move {
                let question = value(names);
                let answer = self.fetch_reflection(param, &question, waf_streak, false);
                let (_, body, status, ..) = answer.await;
                (names, question, body, status)
            });
            for (names, question, body, status) in futures::future::join_all(asked).await {
                let body = body.as_ref().map(|body| body.text.as_str());
                let whole = Self::markup_came_back_whole(param, &question, bounds, body);
                let harmless = self
                    .came_back_harmless(param, whole, (status, body), state, waf_streak)
                    .await;
                let harmless = state.unless_refused(harmless, body, bounds);
                if harmless == Some(false) {
                    let passing = tag_probe::passing_in(body.unwrap_or_default(), &question);
                    let rest = names.iter().filter(|name| !passing.contains(name));
                    let rest: Vec<String> = rest.cloned().collect();
                    let is_plain = self.takes_plain_tags_only(param, &passing, state, waf_streak);
                    if !Box::pin(is_plain).await {
                        state.passing = passing;
                        return false;
                    }
                    left.extend((!rest.is_empty()).then_some(rest));
                    continue;
                }
                // Nothing gets out of a page that redirects every value.
                if is_redirect_dom_status(status) {
                    let usual = self.harmless_status(param, state, waf_streak).await;
                    if is_redirect_dom_status(usual) {
                        return true;
                    }
                }
                let shown = body.map_or(0, |body| body.to_ascii_lowercase().matches(open).count());
                if names.len() > 1 && (harmless.is_none() || shown < names.len()) {
                    let (first, rest) = names.split_at(names.len() / 2);
                    left.extend([first.to_vec(), rest.to_vec()]);
                }
            }
        }
        true
    }

    async fn ask_for_markup(
        &self,
        param: &Param,
        proof: &mut ShapeProof,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> Settled {
        use crate::scanning::markers::{close_marker, open_marker};
        let was_removed = std::mem::take(&mut proof.removed);
        // Values that lost their tags one by one, those that did not, and those of which
        // nothing came back.
        let (mut stripped, mut kept, mut gone) = (0, 0, 0);
        let mut values: std::collections::VecDeque<(usize, String)> =
            shape_proof::harmless_markup()
                .into_iter()
                .enumerate()
                .collect();
        let mut takes_first = false;
        while let Some((at, markup)) = values.pop_front() {
            // The others have more in them that may be refused.
            if at > 0 && !takes_first {
                return Settled::Refused;
            }
            let markup = tag_probe::without_questions(&markup, &state.plain_tags);
            if markup.is_empty() {
                takes_first |= at == 0;
                continue;
            }
            let question = &format!("{}{markup}", comment_end(param));
            let (_, body, status, ..) = self
                .fetch_reflection(param, question, waf_streak, false)
                .await;
            let text = body.as_ref().map(|body| body.text.as_str());
            let bounds = [open_marker(), close_marker()];
            let whole = Self::markup_came_back_whole(param, question, bounds, text);
            let harmless = self
                .came_back_harmless(param, whole, (status, text), state, waf_streak)
                .await;
            // A half without a tag tells nothing where it takes one to get out.
            let tells = shape_proof::elements_in(&markup).next().is_some()
                || (param.sealed.outside).is_some_and(|outside| !outside.needs_elements());
            match state.unless_refused(harmless, text, bounds) {
                Some(true) if !tells => continue,
                Some(true) => proof.note_markup(true),
                Some(false) => {
                    let passing = tag_probe::passing_in(text.unwrap_or_default(), question);
                    let is_plain = self.takes_plain_tags_only(param, &passing, state, waf_streak);
                    if Box::pin(is_plain).await {
                        // Once more, without them.
                        values.push_front((at, markup));
                        continue;
                    }
                    proof.note_markup(false);
                    state.passing = passing;
                    return Settled::GotThrough;
                }
                None if at == 0 => {
                    // For one name in it, maybe.
                    if let Some((left, right)) = shape_proof::in_halves(&markup) {
                        values.push_front((at, right));
                        values.push_front((at, left));
                    }
                    continue;
                }
                None => continue,
            }
            takes_first = true;
            let page = text.unwrap_or_default().to_ascii_lowercase();
            if page.matches(open_marker()).count() >= markup.matches(open_marker()).count() {
                proof.note_elements(&markup, shape_proof::Answered::Alone);
            }
            if page.contains(&format!("{}{}", open_marker(), close_marker())) {
                stripped += 1;
            } else if page.contains(open_marker()) {
                kept += 1;
            } else {
                gone += 1;
            }
        }
        match was_removed && (gone > 0 || stripped > 0 && kept > 0) {
            true => Settled::Unclear,
            false => Settled::Stands,
        }
    }

    /// Whether every page with a stored value escapes it, by what became of
    /// `payload`: it came back `escaped`, or as it is (`raw`), or not at all. One
    /// without a character to escape is no exception. `None` for one that a page had
    /// before and has no more: a list of the latest entries drops one like it for
    /// each new one.
    fn stored_harmless(&self, payload: &str, escaped: bool, raw: bool) -> Option<bool> {
        if !payload.contains(['<', '>', '"', '\'']) {
            return Some(true);
        }
        let tells = escaped || raw || !check_reflection::sxss_shown_before()(payload);
        tells.then_some(escaped && !raw)
    }

    fn plan_proof(
        &self,
        param: &Param,
        payloads: &mut Vec<Payload>,
        seen: Seen,
        free: impl Fn(&Payload) -> bool,
        disproved: bool,
    ) -> ShapeProof {
        let shown_before = check_reflection::sxss_shown_before();
        // Looked for once: the pages may be large, and the payloads are many.
        let any_shown = shape_proof::DIALOGS.iter().any(|name| shown_before(name));
        let stale = |payload: &Payload| any_shown && shown_before(payload);
        let mut proof = ShapeProof::plan(payloads, seen, &self.shapes, (free, stale), disproved);
        // Under `--sxss` a page may show the start of a value only.
        match param.sealed.outside.filter(|_| !self.args.sxss) {
            Some(outside) if !outside.has_ways() => {}
            Some(_) if param.ways_out.is_some() => proof.ask_early(),
            Some(_) => proof.split(param, payloads),
            None => {}
        }
        proof
    }

    /// Judge many of the samples from `at` on with a few requests, if there is a way. They
    /// are moved to the front of the others then. How many there are.
    async fn prove_at_once(
        &self,
        param: &Param,
        payloads: &mut [Payload],
        at: usize,
        proof: &mut ShapeProof,
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> usize {
        let by_ways = self.prove_by_ways(param, payloads, at, proof, state, waf_streak);
        let mut proven = by_ways.await;
        if proven == 0 {
            let in_sheets = self.prove_in_sheets(param, payloads, at, proof, waf_streak);
            proven = in_sheets.await;
        }
        if proven == 0 {
            let by_markup = self.prove_by_markup(param, payloads, at, proof, state, waf_streak);
            proven = by_markup.await;
        }
        proven
    }

    /// The status `param` answers to a harmless value, asked at most once. `0`
    /// when that request failed.
    async fn harmless_status(
        &self,
        param: &Param,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> u16 {
        if let Some(status) = state.harmless_status {
            return status;
        }
        let marker = crate::scanning::markers::bracketed_marker();
        let (_, _, status, ..) = self
            .fetch_reflection(param, marker, waf_streak, false)
            .await;
        state.harmless_status = Some(status);
        status
    }

    /// Whether the lists have all payloads that there are for a parameter.
    fn sends_all(&self) -> bool {
        self.args.deep_scan
            && !self.args.only_custom_payload
            && self.args.max_payloads_per_param == 0
            // Whether one was refused is not known there.
            && !self.args.sxss
    }

    /// Note how `payload`, for which nothing is reported, was answered. `refused` is what the
    /// proof of the phase made of the answer.
    fn note_reply(
        &self,
        payload: &str,
        came_back: bool,
        (status, body): (u16, Option<&str>),
        refused: bool,
        state: &mut ParamScanState,
    ) {
        if self.args.sxss {
            // No status is known, and that a payload was not stored is no refusal.
            return state.tally.note(payload, came_back, 200, false);
        }
        // The evidence code knows only some of what comes back escaped as an echo.
        let came_back = came_back
            || !(300..400).contains(&status)
                && body.is_some_and(|body| shape_proof::is_all_there(body, payload));
        // Such a page may show the payload that it is the refusal of.
        let is_block_page = (200..300).contains(&status)
            && !state.tally.looks_blocked
            && self.waf_active()
            && body.is_some_and(crate::waf::is_block_page);
        let came_back = came_back && !is_block_page;
        let refused = is_block_page || refused && !came_back && (200..300).contains(&status);
        state.tally.note(payload, came_back, status, refused);
    }

    /// Advance both progress bars by `n` ticks in one call (used to reconcile
    /// the bar when a phase stops early without launching its remaining
    /// payloads).
    fn inc_progress(&self, n: u64) {
        if n == 0 {
            return;
        }
        if let Some(ref pb) = self.pb {
            pb.inc(n);
        }
        if let Some(ref opb) = self.overall_pb {
            opb.inc(n);
        }
    }

    /// Stream a new finding through the channel (if provided) before it is
    /// batched into the shared results — so the CLI can print the full
    /// finding block (POC + Issue + Payload + Line) while the scan is still
    /// running instead of waiting for the end-of-scan flush. The response
    /// body is forwarded so the CLI's `L13:` context line can be extracted
    /// from the actual response; it's dropped from the clone at the receiver
    /// after use. Channel is unbounded but the total payload is bounded by
    /// the (small) finding count.
    fn stream_finding(&self, r: &crate::scanning::result::Result) {
        if let Some(tx) = self.finding_tx.as_ref() {
            let _ = tx.send(r.clone());
        }
    }

    /// Flush locally-batched findings into the shared results vector with a
    /// single lock acquisition, bumping `findings_count` by the number that
    /// match `--limit-result-type`.
    async fn flush_results(&self, local_results: &mut Vec<crate::scanning::result::Result>) {
        if local_results.is_empty() {
            return;
        }
        let mut batch = std::mem::take(local_results);
        crate::scanning::result::stamp_origin(&mut batch, &self.target.state_key());
        accumulate_findings(&self.results, &self.findings_count, batch, &self.args).await;
    }

    /// Scan a single parameter end-to-end: acquire a worker permit, probe
    /// for reflection (running a one-shot AST analysis on the probe
    /// response), then run the reflection, DOM, and HPP phases before
    /// flushing the batched findings.
    async fn scan_param(
        &self,
        param: Param,
        reflection_payloads: impl Into<PayloadList>,
        dom_payloads: impl Into<PayloadList>,
    ) -> ParamOutcome {
        let mut outcome = ParamOutcome::untested(&param);
        // `acquire()` only errors if the semaphore has been closed. Nothing
        // closes this one today (it lives for the whole scan), so the error
        // path is currently unreachable — but `expect` would turn any future
        // cooperative-shutdown change into a panic across every waiting
        // worker, which is especially bad when dalfox runs embedded as a
        // library / server / MCP backend. A closed semaphore means there is
        // no work left to do, so wind the worker down cleanly (results are
        // batched into the shared vector, so there is nothing to return).
        let Ok(_permit) = self.semaphore.acquire().await else {
            return outcome;
        };

        let mut state = ParamScanState {
            learner: self.block_learner(&param),
            length_watch: self.length_watch(&param),
            ..Default::default()
        };
        let lists = (reflection_payloads.into(), dom_payloads.into());
        Box::pin(self.scan_param_with(param, lists, &mut state)).await;
        // Whatever was not sent by now will not be.
        if state.tally.reported || !self.cancelled() && !self.limit_reached() {
            state.tally.conclude(state.harmless_status, &mut outcome);
        }
        outcome
    }

    /// [`Self::scan_param`] with a permit.
    async fn scan_param_with(
        &self,
        mut param: Param,
        (mut reflection_payloads, mut dom_payloads): (PayloadList, PayloadList),
        state: &mut ParamScanState,
    ) {
        // Per-parameter consecutive-WAF-block streak driving the `--waf-evasion`
        // backoff escalation. Owned here (not on `ParamScanState`) so the
        // concurrent per-payload fetches in the reflection phase can share it by
        // `&` while the serial result processing keeps `&mut state`. One per
        // parameter keeps sibling parameters from resetting each other's streak.
        let waf_streak = std::sync::atomic::AtomicU32::new(0);

        // Every parameter's worker is spawned up front (the dispatch loop only
        // gates *spawning* on cancellation), so on a cancelled scan the workers
        // still queued behind this semaphore would each go on to fire the Stage-0
        // probe and the HPP phase — thousands of requests at a target the user
        // already asked us to stop hitting. Bail before the first request.
        if self.cancelled() {
            return;
        }

        // Stage 0: fast probe to avoid large payload blasts on non-reflective
        // params (also runs one-shot AST DOM analysis on the probe response).
        let probe_reflected = self.probe_param(&param, state, &waf_streak).await;

        state.tally.unseen = (!probe_reflected).then(|| match self.args.sxss {
            true => ParamResult::NotStored,
            false
                if (state.harmless_status)
                    .is_some_and(|status| self.args.ignore_return.contains(&status)) =>
            {
                ParamResult::Incomplete
            }
            false => match ParamResult::without_value(state.harmless_status.or(Some(200))) {
                // It is there, where nothing runs.
                ParamResult::NotReflected if state.tally.is_data => ParamResult::Inert,
                result => result,
            },
        });

        // If probe found no reflection and not in deep_scan, skip heavy
        // payload loops for this param.
        if !probe_reflected && !self.args.deep_scan && param.xml_namespace_candidate.is_none() {
            self.flush_results(&mut state.local_results).await;
            return;
        }

        // Under `--sxss`, snapshot this parameter's retrieval pages once, before
        // it injects anything, so the reflection/DOM phases can tell a payload
        // *this* parameter stored from one another parameter left there earlier
        // (see `check_reflection::SXSS_BASELINE`). Captured after the Stage-0
        // probe so that probe is not itself baseline-gated.
        let sxss_baseline = if self.args.sxss {
            Some(std::sync::Arc::new(
                crate::scanning::check_reflection::capture_sxss_baseline(
                    self.client.as_ref(),
                    &self.target,
                    &param,
                    &self.args,
                )
                .await,
            ))
        } else {
            None
        };

        if let Some((ways, page)) = self.ways_out_of_data(&param).await {
            param.ways_out = Some(ways);
            if param.sealed.copies > 0 {
                param.sealed = param.sealed.in_handlers(&page, ways);
            }
            let leads_out = |payload: &str| shape_proof::leads_out(payload, ways);
            let dropped = reflection_payloads.retain(leads_out) + dom_payloads.retain(leads_out);
            self.resize_progress(dropped, 0);
        }

        let phases = async {
            // Stored-XSS store-probe (baseline-gated). Stage 0 above is
            // deliberately *not* baseline-gated, so a sibling field that never
            // stores still passes it on the marker the storing field left on the
            // retrieval page during analysis — and then runs the whole payload
            // catalog, every payload correctly refused but each refusal paying
            // the full retrieval retry/backoff loop (measured at tens of
            // thousands of requests for one non-storing field). Re-probe the
            // marker now, inside the baseline scope: the credit gate returns a
            // hit only when *this* field's own injection raised the marker's
            // occurrence above the pre-injection baseline, i.e. this field
            // actually stores. If it does not, skip the catalog entirely.
            // `--deep-scan` keeps the catalog (it must not depend on this gate).
            // Non-`--sxss` scans keep the per-payload retries; `--sxss` decides
            // below from the store-probe (a synchronous sink skips them, a
            // write-behind sink keeps them).
            let mut sxss_skip_payload_retries = false;
            if self.args.sxss && !self.args.deep_scan {
                let outcome = check_reflection::sxss_store_probe(
                    self.client.as_ref(),
                    &self.target,
                    &param,
                    &self.args,
                )
                .await;
                if !outcome.stored {
                    crate::dbg_log!(
                        "sxss store-probe (param={}): injection did not raise the marker count above the baseline — field does not store here, skipping the payload catalog",
                        param.name
                    );
                    state.tally.unseen = Some(ParamResult::NotStored);
                    self.flush_results(&mut state.local_results).await;
                    return;
                }
                // Only skip the per-payload retrieval retries when the store was
                // visible on the first pass. A write-behind sink (store visible
                // only after a wait) keeps the full retries so a delayed payload
                // is not missed.
                sxss_skip_payload_retries = outcome.synchronous;
                if !sxss_skip_payload_retries {
                    crate::dbg_log!(
                        "sxss store-probe (param={}): store is write-behind — keeping per-payload retrieval retries",
                        param.name
                    );
                }
            }

            // Save a reference copy for the HPP phase (only 5 payloads)
            // before the reflection phase consumes `reflection_payloads`. Gate on
            // the same condition `run_hpp_phase` checks (Query location) so we don't
            // clone payloads for params whose HPP phase would immediately return.
            let hpp_payloads: Vec<String> =
                if self.args.hpp && param.location == crate::parameter_analysis::Location::Query {
                    pick_different_payloads(&reflection_payloads, 5)
                } else {
                    vec![]
                };

            let payload_phases = async {
                // The probe got out of no place on the page, so markup hardly will.
                Box::pin(self.run_script_phase(&param, state, &waf_streak, false)).await;
                if param.sealed.copies > 0 {
                    Box::pin(self.run_framework_phase(&param, state, &waf_streak)).await;
                }
                self.run_paired_phase(&param, state, &waf_streak).await;
                if let PhaseFlow::Abort = self
                    .run_reflection_phase(
                        &param,
                        reflection_payloads.into_vec(),
                        &dom_payloads,
                        state,
                        &waf_streak,
                    )
                    .await
                {
                    self.flush_results(&mut state.local_results).await;
                    return;
                }
                if state.nothing_passes {
                    self.inc_progress(dom_payloads.len() as u64);
                } else {
                    let is_proven = matches!(state.proven_shapes, Some(Some(_)));
                    if !is_proven
                        && !state.dom_found_locally
                        && !state.only_escaped
                        && !state.only_redirected
                        && !state.dom_reuse.values().any(|dom| dom.outcome.verified)
                    {
                        Box::pin(self.rewrite(&param, state, &waf_streak)).await;
                    }
                    Box::pin(self.run_framework_phase(&param, state, &waf_streak)).await;
                    // DOM verification reads the pages that show a stored value,
                    // never the answer to the submission.
                    let dom_payloads = if stored_pages::is_only_in_answer(&param) {
                        self.inc_progress(dom_payloads.len() as u64);
                        Vec::new()
                    } else {
                        dom_payloads.into_vec()
                    };
                    let mut param = std::borrow::Cow::Borrowed(&param);
                    if let Some(sealed) = state.sealed {
                        param.to_mut().sealed = sealed;
                    }
                    if let PhaseFlow::Abort = self
                        .run_dom_phase(&param, dom_payloads, state, &waf_streak)
                        .await
                    {
                        self.flush_results(&mut state.local_results).await;
                        return;
                    }
                }
                let late = std::mem::take(&mut state.late_reflection);
                if !late.is_empty() && !state.reflection_found_locally && !state.dom_found_locally {
                    self.resize_progress(0, late.len());
                    if let PhaseFlow::Abort = self
                        .run_reflection_phase(&param, late, &[], state, &waf_streak)
                        .await
                    {
                        self.flush_results(&mut state.local_results).await;
                        return;
                    }
                }
                Box::pin(self.run_script_phase(&param, state, &waf_streak, true)).await;
                self.run_hpp_phase(&param, hpp_payloads, state).await;

                self.flush_results(&mut state.local_results).await;
            };

            // Under `--sxss` with a *synchronous* sink, disable the per-payload
            // retrieval retries for the payload phases only (the store-probe
            // above kept them): the store-probe confirmed the sink stores on the
            // first pass, so a non-stored payload no longer pays the backoff
            // loop. A write-behind sink keeps the retries. See
            // `check_reflection::SXSS_SKIP_PAYLOAD_RETRIES`.
            if sxss_skip_payload_retries {
                crate::scanning::check_reflection::SXSS_SKIP_PAYLOAD_RETRIES
                    .scope(true, payload_phases)
                    .await;
            } else {
                payload_phases.await;
            }
            let has_better = state.reflection_found_locally || state.dom_found_locally;
            if let Some((finding, page)) = state.weak.take().filter(|_| !has_better) {
                self.report_code(&param, finding, page, state).await;
                self.flush_results(&mut state.local_results).await;
            }
        };

        // The baseline is a task-local, and task-locals do not cross
        // `tokio::spawn`. Everything that consults the credit gate
        // (`check_reflection::sxss_injection_credited`) must run inside this
        // scope on the same task: the gate fails *open* when the baseline is
        // missing, so a spawn inside the reflection/DOM phases would silently
        // bring back the wrong-field stored-XSS finding. Guarded by
        // `sxss_credit_gate_always_sees_a_baseline_during_the_phases`.
        match sxss_baseline {
            Some(baseline) => {
                crate::scanning::check_reflection::SXSS_BASELINE
                    .scope(baseline, phases)
                    .await
            }
            None => phases.await,
        }
    }

    /// Stage 0 fast probe: detect whether the param reflects at all before
    /// blasting the full payload set. Runs the sandwich marker probe, a
    /// one-shot AST DOM analysis on the probe response, and a numeric-only
    /// fallback probe (to catch letter-stripping filters). Returns whether
    /// any reflection was observed; AST findings are pushed into `state`.
    async fn probe_param(
        &self,
        param: &Param,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> bool {
        let client = self.client.as_ref();

        // Sandwich probe (OPEN+INNER+CLOSE) so the response check picks up
        // partial reflections (PrefixOnly / SuffixOnly / InnerOnly) where a
        // server-side filter strips a prefix or suffix off the input before
        // echoing — those cases would slip past a single-token contains().
        // The pre-scan active probe (`parameter_analysis::active_probe_param`)
        // sends `OPEN + specials + CLOSE` to this same parameter immediately
        // before the scan starts and reads the echo. When it saw the markers
        // come back, this request would ask the identical question with the
        // identical markers — so take its answer instead of paying for it
        // again. On a reflecting target that is one of the four requests a
        // parameter costs before its first payload.
        //
        // The AST pass below is what the probe response is otherwise good for;
        // skipping leaves `probe_response_text` empty and the reflection phase
        // runs the same analysis on its first renderable response
        // (`process_reflection_result`'s `!state.ast_analysis_done` arm), which
        // is a body from this same page.
        //
        // `--deep-scan` keeps the probe: exhaustive mode should not depend on
        // an earlier stage's verdict.
        if param.marker_echoed && !self.args.deep_scan {
            crate::dbg_log!(
                "stage-0 probe skipped (param={}): active probe already observed the marker echo",
                param.name,
            );
            return true;
        }

        let probe_payloads: [&str; 1] = [if param.length_limited {
            // The whole marker is longer than what the parameter takes.
            crate::scanning::markers::inner_marker()
        } else {
            crate::scanning::markers::bracketed_marker()
        }];
        let mut probe_reflected = false;
        let mut probe_response_text: Option<String> = None;
        let mut probe_response_is_javascript = false;
        let mut probe_response_is_xml = false;
        for pp in probe_payloads {
            if self.cancelled() {
                break;
            }
            let (kind, response_text, status, xml_content_type, .., all_there) =
                check_reflection::check_reflection_with_dom_outcome(
                    client,
                    self.request_target(),
                    param,
                    pp,
                    &self.args,
                    waf_streak,
                    false,
                )
                .await;
            state.harmless_status = Some(status);
            // What the operator ignores is not looked at, whatever it is.
            state.tally.is_data = all_there == Some(true)
                && (200..300).contains(&status)
                && !self.args.ignore_return.contains(&status);
            // Only a browser-rendered body may seed AST analysis / probe
            // classification; the 3xx `Location:` stand-in is not a document.
            let (response_text, is_javascript, is_xml) = match response_text {
                Some(body) if body.renderable => {
                    (Some(body.text), body.js_content_type, xml_content_type)
                }
                _ => (None, false, false),
            };
            if kind.is_some() {
                probe_reflected = true;
                probe_response_text = response_text;
                probe_response_is_javascript = is_javascript;
                probe_response_is_xml = is_xml;
                break;
            } else if let Some(ref text) = response_text {
                // Even if safe-context suppressed the reflection kind,
                // check if the probe marker actually appears in the response.
                // This ensures breakout payloads get a chance to be tried
                // for params reflected inside safe tags (title, textarea, etc.).
                if crate::scanning::markers::probe_reflected(text) {
                    probe_reflected = true;
                    probe_response_text = response_text;
                    probe_response_is_javascript = is_javascript;
                    probe_response_is_xml = is_xml;
                    break;
                }
                // Keep one response for AST analysis below.
                probe_response_text = response_text;
                probe_response_is_javascript = is_javascript;
                probe_response_is_xml = is_xml;
            }
        }

        state.tally.looks_blocked =
            (probe_response_text.as_deref()).is_some_and(crate::waf::is_block_page);

        // Run AST-based DOM XSS static analysis once using the probe response (if available)
        if !self.args.skip_ast_analysis
            && let Some(ref response_text) = probe_response_text
        {
            state.ast_analysis_done = true;
            if !probe_response_is_javascript {
                let ast_findings = run_ast_dom_analysis(
                    client,
                    self.request_target(),
                    param,
                    response_text,
                    crate::scanning::markers::bracketed_marker(),
                    probe_response_is_xml,
                    &mut state.ast_seen,
                    self.cancel.as_deref(),
                    &self.args,
                )
                .await;
                for f in &ast_findings {
                    self.stream_finding(f);
                }
                state.tally.reported |= ast_findings.iter().any(|f| f.param == param.name);
                state.local_results.extend(ast_findings);
            }
        }

        // If probe found no reflection, try a numeric-only probe to detect
        // letter-stripping filters (e.g., /[a-zA-Z]/ removal). Skipped once the
        // scan is cancelled — it is a second HTTP request per parameter.
        // Discovery got the digits back already if it says they are all it takes.
        if !probe_reflected && sample_is_enough(param, &self.args) {
            return true;
        }
        if !probe_reflected && !self.cancelled() {
            let numeric_probe = crate::scanning::check_reflection::NUMERIC_PROBE_MARKER;
            let (kind, ..) = check_reflection::check_reflection_with_response(
                client,
                self.request_target(),
                param,
                numeric_probe,
                &self.args,
                waf_streak,
            )
            .await;
            if kind.is_some() {
                probe_reflected = true;
            }
        }

        probe_reflected
    }

    /// === Stage 5: Reflection Check ===
    ///
    /// Inject each reflection payload, recording an R (Reflected) finding —
    /// or upgrading to a V (Verified) finding when the reflection response
    /// itself already carries browser-executable DOM evidence (the static V
    /// upgrade). Lazily runs AST analysis if the probe had no usable
    /// response. Returns `Abort` when the global limit was reached mid-loop.
    async fn run_reflection_phase(
        &self,
        mut param: &Param,
        mut reflection_payloads: Vec<Payload>,
        dom_payloads: &[Payload],
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> PhaseFlow {
        // Issue #1661: most DOM payloads are also reflection payloads, and the
        // two phases send them through the same request builder, so the DOM
        // phase used to re-send requests this phase had just sent. For those,
        // compute the DOM verdict from this phase's response and hand it over.
        // `--sxss` is excluded: its verdict comes from retrieval pages that
        // change as later payloads are stored. So is a target with an active
        // WAF: it may answer a burst with a 200 interstitial, and the DOM
        // phase's later send of the same request is a second chance past it.
        let dom_wanted: HashSet<&str> = if self.args.sxss || self.waf_active() {
            HashSet::new()
        } else {
            dom_payloads.iter().map(|p| p.as_str()).collect()
        };
        // Within-parameter concurrency: the reflection set is issued in chunks
        // of up to `request_concurrency()` requests in flight at once (each
        // bounded by the scan-wide `req_budget`), and the responses are
        // processed serially in payload order for deterministic dedup, the
        // static V upgrade, and the once-per-param AST pass. The very first
        // payload is sent alone, then batches grow 2, 4, 8, ... within the old
        // full-window boundaries. Early hits avoid a full window of speculation;
        // hard-filter parameters still reach the configured concurrency.
        let mut total = reflection_payloads.len();
        state.repeats = self.repeats();
        let concurrency = self.request_concurrency();
        // Transformed-inert-echo budget (see `REFLECTION_INERT_ECHO_BUDGET`).
        // Cumulative across the phase, in payload order, so the family-interleave
        // diversity guarantee holds exactly. Disabled under `--deep-scan`.
        let mut inert_echo_count: u32 = 0;
        // Consecutive 3xx whose `Location:` did not echo the payload.
        let mut redirect_streak: u32 = 0;
        let mut check_redirects = !self.args.deep_scan && !self.args.sxss;
        let mut proof = if self.shape_proof_applies(param) {
            self.plan_proof(
                param,
                &mut reflection_payloads,
                Seen::default(),
                |_| false,
                false,
            )
        } else {
            ShapeProof::default()
        };
        let mut nothing_passes = sample_is_enough(param, &self.args);
        let own_param = std::sync::OnceLock::new();
        // No payload has come back in any form.
        let mut traceless = !state.asked_for_tags && self.may_filter_tags(param);
        let mut redirected = false;
        // Where a lone `<` comes back raw, an escaped payload is a second copy
        // next to the filtered one, and says nothing about the filter.
        let other_copy = param
            .filter
            .as_ref()
            .is_none_or(|f| !f.encoded.contains(&'<'));
        // Where the payloads end that are to be sent before the learner asks.
        let mut learn_from = 0usize;
        // A payload that came back changed runs all the same.
        let mut verified = false;
        // When to make payloads of the parts that the filter takes, and with which tag.
        let mut compose = None;
        // The first sample out of its order that is reported.
        let mut got_through = None;
        // Whether the elements are to be asked for although the proof is complete.
        let mut last_question = false;
        let mut is_sorted = false;
        // The scan has nothing more to send.
        let mut sent_all = false;
        // The active probe found it, and the payloads for it come first.
        let is_filtered = !self.args.only_custom_payload && !self.args.sxss;
        let mut allowed_tag = param.allowed_tag.filter(|_| is_filtered);
        let mut i = 0usize;
        if param.changes_first_lt && Box::pin(self.rewrite(param, state, waf_streak)).await {
            self.inc_progress(total as u64);
            return PhaseFlow::Continue;
        }
        loop {
            // Before a block switches the WAF bypass on: what the application does
            // not take, no spelling gets past it.
            if nothing_passes && i >= PLAIN_VALUE_SAMPLE.min(total) {
                crate::dbg_log!(
                    "reflection phase early-exit (param={}): takes letters and digits only, and {} payloads left no trace — skipping remaining payloads",
                    param.name,
                    i,
                );
                self.inc_progress((total - i) as u64);
                state.nothing_passes = true;
                break;
            }
            // Also reached after the last batch, whose own blocks count. Not while the
            // page may be one that lets nothing out: no spelling helps there.
            if self.waf_engaged() && !state.bypass_applied && !proof.is_under_way(i) {
                let (mut reflection, dom) = self.bypass_payloads(param);
                // Known to get past the application's own filter, unlike these.
                reflection.splice(0..0, state.for_allowed_tags.iter().cloned());
                let left_out = state.repeats.end();
                self.replace_unsent(&mut reflection_payloads, i, reflection, &left_out);
                self.resize_progress(dom_payloads.len(), dom.len());
                total = reflection_payloads.len();
                state.bypass_applied = true;
                state.bypass_dom = Some(dom);
                state.dom_reuse.clear();
                // Full budgets for the variants: what the plain payloads used up
                // must not end the phase before them.
                inert_echo_count = 0;
                redirect_streak = 0;
                proof.abandon(i);
            }
            if i >= total && compose.is_none() && !last_question {
                sent_all = self.sends_all();
                break;
            }
            if self.cancelled() {
                // Reconcile the progress bar for the payloads we never launch.
                self.inc_progress((total - i) as u64);
                break;
            }
            if self.limit_reached_in_phase(state).await {
                self.inc_progress((total - i) as u64);
                return PhaseFlow::Abort;
            }
            // Stop launching once this parameter's reflection slot is confirmed
            // — locally, or by a sibling worker that shares the slot. deep_scan
            // never records into the shared set (it keeps every finding), so its
            // read would always miss; skip it there and run the whole catalog.
            if state.reflection_found_locally
                || (!self.args.deep_scan && self.shared_reflection_found(param).await)
            {
                state.reflection_found_locally = true;
                self.inc_progress((total - i) as u64);
                break;
            }
            if i >= rewrite::PAYLOADS_BEFORE
                && !nothing_passes
                && (!proof.is_under_way(i) || proof.lets_any_tag_out() || state.other_end.is_some())
                && !last_question
                && Box::pin(self.rewrite(param, state, waf_streak)).await
            {
                // The DOM phase starts with it.
                self.inc_progress((total - i) as u64);
                verified = true;
                break;
            }
            if state.repeats.is_strict() && !std::mem::replace(&mut is_sorted, true) {
                let (sent, unsent) = reflection_payloads.split_at_mut(i);
                state.repeats.sort(sent, unsent, &self.shapes);
            }
            // With nothing in the answer to it, the proof stands.
            let is_last = std::mem::take(&mut last_question);
            let mut known = match proof.is_under_way(i) {
                true => Vec::new(),
                false => std::mem::take(&mut state.passing),
            };
            if let Some(tag) = allowed_tag.take_if(|_| i >= FOR_ALLOWED_TAG) {
                known.push(tag.to_string());
            }
            let mut ask = is_last
                || !known.is_empty()
                || proof.has_list_of_elements()
                || traceless
                    && (i >= tag_probe::PAYLOADS_BEFORE_ASKING || state.repeats.is_strict())
                    && !proof.is_under_way(i);
            traceless &= !ask;
            // A proof that is under way needs nothing else.
            let mut may_be_cut = !proof.holds;
            if ask && redirected && known.is_empty() {
                // A page that redirects every value has no filter to ask.
                let harmless = self.harmless_status(param, state, waf_streak).await;
                ask = !is_redirect_dom_status(harmless);
            }
            if ask {
                state.asked_for_tags = true;
                let answer = Box::pin(self.ask_for_tags(param, &known, waf_streak)).await;
                let found = answer.payloads;
                if is_last && found.is_empty() && answer.allowed.is_none() {
                    self.inc_progress((total - i) as u64);
                    break;
                }
                self.resize_progress(0, found.len());
                learn_from = if answer.all_pass { i } else { i + found.len() };
                compose = answer.allowed.map(|allowed| (i + found.len(), allowed));
                if let Some(sealed) = answer.sealed {
                    // From here on the parameter is one that lets nothing out.
                    state.sealed = Some(sealed);
                    param = own_param.get_or_init(|| Param {
                        sealed,
                        ..param.clone()
                    });
                    if self.shape_proof_applies(param) {
                        let mut unsent = reflection_payloads.split_off(i);
                        proof =
                            self.plan_proof(param, &mut unsent, Seen::default(), |_| false, false);
                        proof.starts_at(i);
                        reflection_payloads.extend(unsent);
                    }
                } else {
                    proof.make_room(i, found.len());
                }
                state.for_allowed_tags.clone_from(&found);
                reflection_payloads.splice(i..i, found);
                total = reflection_payloads.len();
                if answer.is_cut {
                    state.length_watch.suspect();
                    may_be_cut = true;
                }
            }
            if may_be_cut && let Some(limit) = self.ask_for_length(param, state, waf_streak).await {
                let mut unsent = reflection_payloads.split_off(i);
                limit.retain(&mut unsent);
                if !proof.refuted && self.shape_proof_applies(param) {
                    proof = self.plan_proof(param, &mut unsent, Seen::default(), |_| false, false);
                    proof.starts_at(i);
                }
                reflection_payloads.extend(unsent);
                self.resize_progress(total, reflection_payloads.len());
                total = reflection_payloads.len();
                learn_from = learn_from.min(total);
                if i >= total {
                    continue;
                }
            }
            // A length limit may have left less of the list than that.
            if let Some((_, allowed)) = compose.take_if(|(at, _)| i >= total.min(*at))
                && !state.dom_found_locally
            {
                let made = Box::pin(self.compose(param, allowed, waf_streak)).await;
                self.resize_progress(0, made.len());
                learn_from = i + made.len();
                proof.make_room(i, made.len());
                state.for_allowed_tags.extend(made.iter().cloned());
                reflection_payloads.splice(i..i, made);
                total = reflection_payloads.len();
            }
            if i >= total {
                continue;
            }
            // The elements are asked for first, if at all: what none of them gets through needs
            // no words.
            let is_open = !nothing_passes && !traceless && !proof.is_under_way(i);
            if i >= learn_from && is_open && state.learner.due() {
                let (sent, unsent) = reflection_payloads.split_at(i);
                self.learn_refused_tokens(param, sent, unsent, state, waf_streak)
                    .await;
                proof.holds = false;
            }
            let chunk = payload_chunk_size(i, concurrency);
            let at_once = self.prove_at_once(
                param,
                &mut reflection_payloads,
                i,
                &mut proof,
                state,
                waf_streak,
            );
            let proven = Box::pin(at_once).await;
            if std::mem::take(&mut proof.element_passes) {
                // The payloads with it are refused for something else.
                traceless = !state.asked_for_tags && self.may_filter_tags(param);
            }
            // Behind it: what is asked for may change where the next ones end.
            let limit = match nothing_passes {
                true => PLAIN_VALUE_SAMPLE.min(total),
                // One answer past it may be enough not to ask.
                false if traceless && i < tag_probe::PAYLOADS_BEFORE_ASKING => {
                    tag_probe::PAYLOADS_BEFORE_ASKING.min(proof.batch_limit(i, total))
                }
                false => proof.batch_limit(i, total),
            };
            let batch = if proven > 0 {
                self.inc_progress(proven as u64);
                block_learner::Batch::done(i + proven)
            } else {
                self.next_batch(param, &reflection_payloads, (i, limit), chunk, true, state)
            };
            inert_echo_count += batch.inert;
            proof.note_left_out(i, batch.refused);
            let picked = batch.picked.iter().map(|&at| &reflection_payloads[at]);
            let dom_found = state.dom_found_locally;
            let fetched = futures::future::join_all(picked.clone().map(|p| {
                let want_dom = !dom_found
                    && !state.bypass_applied
                    && (dom_wanted.contains(p.as_str()) || state.for_allowed_tags.contains(p));
                self.fetch_reflection(param, p, waf_streak, want_dom)
            }))
            .await;
            for (
                (&at, reflection_payload),
                (
                    reflected_kind,
                    reflection_body,
                    status,
                    xml_content_type,
                    dom_outcome,
                    inline_blocked,
                    inert_echo,
                    all_there,
                ),
            ) in batch.picked.iter().zip(picked).zip(fetched)
            {
                self.inc_progress(1);
                self.watch_for_block(param, status, state, waf_streak).await;
                let read_back = !self.args.deep_scan
                    && reflected_kind.is_some()
                    && !xml_content_type
                    && reflection_body.as_ref().is_some_and(|body| {
                        check_reflection::is_only_read_back(reflection_payload, body)
                    });
                let body = reflection_body.as_ref().map(|body| body.text.as_str());
                // A script may write it as markup, but it did not get out of the string.
                let is_shut_in =
                    reflected_kind == Some(check_reflection::ReflectionKind::ScriptString);
                let is_harmless = reflected_kind.is_none() || read_back || is_shut_in;
                let judge = proof.holds && !self.args.sxss && is_harmless;
                let changed_once = judge && Self::sign_came_back(param, reflection_payload, body);
                let whole = judge
                    && !changed_once
                    && Self::came_back_whole(param, reflection_payload, body);
                let harmless = match judge {
                    true if !changed_once => {
                        let answer = (status, body);
                        let judged =
                            self.came_back_harmless(param, whole, answer, state, waf_streak);
                        let harmless = judged.await;
                        state.unless_same_for_others(harmless, reflection_payload, body)
                    }
                    _ => Some(false),
                };
                proof.note_answer(whole, harmless.is_some());
                if !whole {
                    state.length_watch.note(reflection_payload, status, body);
                }
                let proven = whole && harmless == Some(true);
                let refused = harmless.is_none();
                self.observe_answer(
                    param,
                    reflection_payload,
                    status,
                    body,
                    reflected_kind.is_some()
                        || inert_echo == Some(check_reflection::InertEcho::Escaped)
                        || proven,
                    state,
                );
                // Keep the verdict only for an application answer (2xx/3xx). A
                // 4xx/5xx may be a WAF or rate-limit hiccup that a later send of
                // the same request gets past, so the DOM phase re-sends those.
                if let Some(mut dom) = dom_outcome
                    && (200..400).contains(&status)
                {
                    dom.outcome.response_text = dom.outcome.response_text.take().map(|t| {
                        crate::scanning::result::bound_evidence_body(t, reflection_payload)
                    });
                    verified |= dom.outcome.verified;
                    state.dom_reuse.insert(reflection_payload.clone(), dom);
                }
                // A plain R must not hide a V in responses we already paid for.
                // Keep checking this chunk until execution is confirmed; the
                // result processor still deduplicates repeated R findings.
                if !self.args.deep_scan && state.dom_found_locally {
                    continue;
                }
                // Fold this response into the transformed-inert-echo budget
                // BEFORE `process_reflection_result` consumes the body. Only a
                // renderable, non-4xx body counts, and only when it is a
                // whole-payload escaped echo (`is_escaped_echo`) or a verbatim
                // echo that is inert wherever it landed
                // (`reflection_inert_at_every_occurrence`). Both are the
                // endpoint the reflection short-circuit can never see, because
                // it mints no `R`. `reflected_kind.is_some()` responses are handled
                // by that short-circuit and never reach the budget. The status
                // rides alongside the body (not on the public `ReflectionBody`)
                // via the crate-private status-aware fetch; `0` (a request
                // error) is treated as non-4xx.
                //
                // Under `--sxss` an escaped echo on one page says nothing about
                // the others, so there `inert_echo` is set only when every page
                // known to show the value has it escaped
                // (`stored_pages::is_escaped_everywhere`).
                let harmless = match self.args.sxss {
                    true => {
                        let escaped = inert_echo == Some(check_reflection::InertEcho::Escaped);
                        self.stored_harmless(reflection_payload, escaped, reflected_kind.is_some())
                    }
                    false => harmless,
                };
                let outside = param.sealed.outside;
                proof.removed |= harmless == Some(true)
                    && !whole
                    && !self.args.sxss
                    && outside.is_some_and(|outside| outside.takes_elements());
                proof.observe_payload(reflection_payload, harmless, outside);
                let came_back = reflected_kind.is_some()
                    || inert_echo.is_some()
                    || proven
                    || all_there.unwrap_or(state.tally.is_data);
                self.note_reply(
                    reflection_payload,
                    came_back,
                    (status, body),
                    refused,
                    state,
                );
                let inert = ((reflected_kind.is_none() && inert_echo.is_some()) || read_back)
                    && !(400..500).contains(&status);
                if inert && !self.args.deep_scan && !proof.is_extra(at) {
                    inert_echo_count += 1;
                }
                self.note_repeat(reflection_payload, status, inert, state);
                let is_gone = reflected_kind.is_none() && inert_echo.is_none();
                state.lost_any |= is_gone;
                // A request may fail for something else.
                if is_gone && status != 0 && state.refused.len() < waf_search::REMEMBERED {
                    state.refused.push(reflection_payload.to_string());
                }
                nothing_passes &=
                    reflected_kind.is_none() && inert_echo.is_none() && !state.dom_found_locally;
                // A sample out of its order may lack what the filter looks for.
                let extra = proof.is_extra(at);
                // Neither does an encoded one, which a filter for tags has no reason to touch.
                let asks = !extra && reflection_payload.contains('<');
                traceless &= reflected_kind.is_none()
                    && match inert_echo {
                        None => !asks || !proven,
                        Some(check_reflection::InertEcho::Escaped) => !asks || other_copy,
                        Some(check_reflection::InertEcho::Verbatim) => !asks,
                    };
                redirected |= is_redirect_dom_status(status);
                if extra && reflected_kind.is_some() && got_through.is_none() {
                    got_through = Some(reflection_payload.clone());
                }
                redirect_streak = if reflected_kind.is_some() {
                    0
                } else {
                    next_redirect_streak(redirect_streak, status)
                };
                self.process_reflection_result(
                    param,
                    reflection_payload,
                    reflected_kind,
                    reflection_body,
                    (status, xml_content_type, inline_blocked),
                    state,
                )
                .await;
            }
            i = batch.end;
            if self.restore_left_out(param, &mut reflection_payloads, i, true, state) {
                total = reflection_payloads.len();
                inert_echo_count = 0;
            }
            if verified && !self.args.deep_scan {
                // The DOM phase starts with it.
                self.inc_progress((total - i) as u64);
                break;
            }
            let may_ask = !state.asked_for_tags && self.may_filter_tags(param);
            if proof.holds && !proof.is_conditional {
                match Box::pin(self.settle_proof(param, &mut proof, i, state, waf_streak)).await {
                    // The payloads with it are refused for something else.
                    Settled::GotThrough => traceless = may_ask,
                    Settled::Unclear if may_ask => {
                        last_question = true;
                        continue;
                    }
                    _ => {}
                }
            }
            if proof.complete(i)
                && Box::pin(self.decodes_behind_filter(param, &mut proof, state, waf_streak)).await
            {
                proof.abandon(i);
            }
            if proof.complete(i) {
                if proof.lossy && Box::pin(self.rewrite(param, state, waf_streak)).await {
                    proof.holds = false;
                    self.inc_progress((total - i) as u64);
                    break;
                }
                crate::dbg_log!(
                    "reflection phase early-exit (param={}): one payload of every shape came back harmless ({} sent) — skipping remaining payloads",
                    param.name,
                    i,
                );
                self.inc_progress((total - i) as u64);
                break;
            }
            if state.repeats.is_used_up() {
                crate::dbg_log!(
                    "reflection phase early-exit (param={}): nothing left to ask the filter — skipping remaining payloads",
                    param.name,
                );
                self.inc_progress((total - i) as u64);
                break;
            }
            // Stop launching once the endpoint has shown overwhelming evidence it
            // will only ever escape our payloads. Checked after the whole chunk is
            // processed (like the DOM phase's early exit) so an in-flight batch is
            // never abandoned mid-way, and only counts toward the budget in
            // payload order. Reconcile the bar for the un-launched tail.
            if inert_echo_count >= REFLECTION_INERT_ECHO_BUDGET {
                crate::dbg_log!(
                    "reflection phase early-exit (param={}): {} transformed-inert echoes, no reflection recorded — skipping remaining payloads",
                    param.name,
                    inert_echo_count,
                );
                state.only_escaped = !self.waf_active();
                self.inc_progress((total - i) as u64);
                break;
            }
            if check_redirects && redirect_streak >= REDIRECT_STREAK_LIMIT {
                // A filter that redirects attack payloads only is not a
                // redirecting endpoint: a later payload may get past it.
                let harmless = self.harmless_status(param, state, waf_streak).await;
                if is_redirect_dom_status(harmless) {
                    crate::dbg_log!(
                        "reflection phase early-exit (param={}): {} consecutive redirects without an echo in Location — skipping remaining payloads",
                        param.name,
                        redirect_streak,
                    );
                    self.inc_progress((total - i) as u64);
                    state.only_redirected = true;
                    break;
                }
                check_redirects = false;
            }
        }
        if let Some(payload) = got_through.filter(|_| !verified) {
            // It may not run here, but one that the filter takes for the same may.
            let unsent = &reflection_payloads[i..];
            let alike = self.shapes.alike(&payload, unsent, MAX_ALIKE_PAYLOADS);
            state.for_allowed_tags.extend(alike);
        }
        state.tally.proven = proof.stands(i) || state.nothing_passes;
        state.tally.sent_all = sent_all;
        state.proven_shapes = Some(proof.holds.then(|| proof.into_seen(i)));
        state
            .repeats
            .remember(&reflection_payloads[..i.min(total)], &self.shapes);
        self.end_learning_phase(param, true, &mut state.learner);
        if self.waf_switch.is_some() && !state.bypass_applied {
            reflection_payloads.truncate(i);
            let left_out = state.repeats.end();
            reflection_payloads.retain(|p| !left_out.contains(p));
            state.reflection_sent = reflection_payloads;
        }
        PhaseFlow::Continue
    }

    /// True when this parameter's reflection slot has already been recorded in
    /// the shared cross-worker set (a sibling worker on the same slot found it).
    async fn shared_reflection_found(&self, param: &Param) -> bool {
        self.found_params
            .read()
            .await
            .reflection
            .contains(&found_param_key(param))
    }

    /// The one payload that needs another parameter changed with it
    /// ([`Param::paired_payload`]). The rest of the list goes without that.
    async fn run_paired_phase(
        &self,
        param: &Param,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) {
        let Some((query, payload)) = &param.paired_payload else {
            return;
        };
        if self.cancelled() || self.limit_reached() {
            return;
        }
        let param = &crate::parameter_analysis::observed::with_query(param, &self.target, query);
        let (kind, body, status, xml, _, inline_blocked, ..) = self
            .fetch_reflection(param, payload, waf_streak, false)
            .await;
        if kind.is_some() {
            let meta = (status, xml, inline_blocked);
            self.process_reflection_result(param, payload, kind, body, meta, state)
                .await;
        }
    }

    /// Stage 5b (#1520): code that a framework runs from the markup of the page.
    ///
    /// Runs only on a page with a sign of such a framework, and once per parameter. One
    /// request with `{{marker}}` tells where the value stands, and one more for each kind of
    /// place whether a call arrives there as code ([`framework_code`]). What an attribute or
    /// a text node holds is decoded before the framework reads it, so this finds what
    /// `classify_reflection` takes for the inert echo of a server that escapes HTML.
    ///
    /// Without a payload that arrives, braces that survive in a compiled region are still
    /// worth a hint with low confidence ([`csti`]).
    async fn run_framework_phase(
        &self,
        param: &Param,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) {
        // The probe is a dalfox-supplied payload; `--only-custom-payload` asks
        // for the user's payloads alone (same gate the shared tech payloads use
        // in `generate_param_jobs`).
        let may_run = self
            .target
            .tech_info
            .as_ref()
            .is_some_and(|tech| tech.runs_markup);
        if self.args.only_custom_payload || !may_run || state.framework_asked {
            return;
        }
        // An ordinary finding already covers this parameter.
        if state.reflection_found_locally
            || (!self.args.deep_scan && self.shared_reflection_found(param).await)
            || self.cancelled()
        {
            return;
        }
        state.framework_asked = true;

        let probe = framework_code::probe();
        // Its requests are not counted in the param's planned payload total nor ticked on
        // the progress bar — the same treatment the shared CSP/tech payloads get (see
        // `generate_param_jobs`), so the bar still reaches 100% from the planned set.
        let Some((page, _)) = self.page_with(param, probe, waf_streak).await else {
            return;
        };
        // A page with a history shows the calls of the other parameters as well.
        let number = match self.target.session.shows_others() && !self.args.sxss {
            true => own_number(param),
            false => 1,
        };
        for place in framework_code::places(&page) {
            if self.cancelled() {
                return;
            }
            let mut payloads = vec![place.payload(number)];
            payloads.extend(place.payload_of_references(number));
            let mut found = None;
            for payload in payloads {
                let page = self.page_with(param, &payload, waf_streak).await;
                if let Some((page, blocked)) = page
                    && framework_code::runs(&page, place, number)
                {
                    found = Some((payload, page, blocked));
                    break;
                }
            }
            let Some((payload, page, inline_blocked)) = found else {
                continue;
            };
            let name = place.framework.name();
            // All of them make a function of the text, which is `eval` for a policy.
            let is_blocked = match place.sink() {
                Some(_) => inline_blocked,
                None => self.policy_blocks_eval(),
            };
            let grade = if is_blocked {
                let reason = match place.sink() {
                    Some(_) => "CSP does not permit inline scripts",
                    None => "CSP does not permit to evaluate a string",
                };
                (crate::scanning::result::Confidence::Low, reason.to_string())
            } else if place.is_sure {
                let reason = match place.sink() {
                    Some(sink) => format!("payload arrived in a string that {name} {sink}"),
                    None => format!("payload arrived as code of an expression that {name} runs"),
                };
                (crate::scanning::result::Confidence::High, reason)
            } else {
                let reason = format!(
                    "payload arrived whole in markup that a bundled {name} may compile; the page does not show whether it does"
                );
                (crate::scanning::result::Confidence::Low, reason)
            };
            let finding = CodeFinding {
                shape: Some(framework_code::probe()),
                tier: if place.is_sure {
                    FindingType::Verified
                } else {
                    FindingType::Reflected
                },
                evidence: match place.sink() {
                    Some(sink) => {
                        format!(
                            "`{payload}` is in a string of the parsed response that {name} {sink}"
                        )
                    }
                    None => {
                        format!("`{payload}` is code of a {name} expression in the parsed response")
                    }
                },
                message: format!(
                    "[CSTI] Triggered XSS Payload ({name} expression): {}={payload}",
                    param.name
                ),
                grade,
                payload,
            };
            if finding.grade.0 == crate::scanning::result::Confidence::Low {
                state.weak.get_or_insert((finding, page));
                continue;
            }
            self.report_code(param, finding, page, state).await;
            return;
        }

        let Some(tech) = csti::server_template_framework(&self.target) else {
            return;
        };
        if !csti::probe_confirms_csti(&tech, &page) {
            return;
        }
        let exploit = csti::sandbox_escape_payload(&tech);
        let finding = CodeFinding {
            shape: Some(framework_code::probe()),
            tier: FindingType::Reflected,
            payload: probe.to_string(),
            evidence: format!(
                "`{probe}` interpolation survived with braces intact in the {tech} compiled region"
            ),
            message: format!(
                "[CSTI] {} client-side template injection in param {} — the framework evaluates the reflected `{{{{…}}}}` interpolation in the browser even though the server HTML-escaped the markup. Confirm execution with: {}={}",
                tech, param.name, param.name, exploit
            ),
            grade: (
                crate::scanning::result::Confidence::Low,
                "framework template interpolation reflected into the compiled DOM region; client-side execution not browser-confirmed (no headless engine)".to_string(),
            ),
        };
        self.report_code(param, finding, page, state).await;
    }

    /// The scripts of the page do something with the value that needs no way out of its
    /// place: `location.href = next`. Each way costs one request, and is only tried if the
    /// harmless value that the parameter was found with went it.
    async fn run_script_phase(
        &self,
        param: &Param,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
        is_late: bool,
    ) {
        use crate::scanning::result::Confidence;
        use written_string::UseKind;
        let is_found = state.reflection_found_locally
            || (!self.args.deep_scan && self.shared_reflection_found(param).await);
        let is_off = self.args.only_custom_payload || self.args.skip_ast_analysis;
        if is_off || is_found || self.cancelled() {
            return;
        }
        let of_files;
        let uses = match &param.plain_page {
            // A value that gets out of its place needs no script.
            Some(page) if is_late != is_shut_in(param) => {
                of_files = self.uses_in_files(param, page).await;
                &of_files
            }
            _ if is_late => return,
            _ => &param.script_uses,
        };
        // A page with a history shows the calls of the other parameters as well.
        let number = match self.target.session.shows_others() && !self.args.sxss {
            true => own_number(param),
            false => 1,
        };
        /// Requests for all of them.
        const MAX_SENT: usize = 4;
        let mut failed: Vec<(UseKind, String)> = Vec::new();
        for trial in uses {
            let kind = trial.kind;
            // The server or a filter changed one of the signs that this one needs as well.
            let has_failed =
                |(other, signs): &(UseKind, String)| *other == kind && trial.is_refused_with(signs);
            if failed.len() >= MAX_SENT || failed.iter().any(has_failed) {
                continue;
            }
            if self.cancelled() {
                return;
            }
            failed.push((kind, trial.signs()));
            let payload = trial.payload_for(param, number);
            let page = self.page_with(param, &payload, waf_streak).await;
            let Some((page, inline_blocked)) = page else {
                continue;
            };
            // A file may have more than is understood, a library of its own for example.
            let alone = trial.runs(&page, number);
            let found = match alone {
                Some(found) if !found.guarded => Some(found),
                alone => match self.with_files(param, &page) {
                    std::borrow::Cow::Owned(whole) => trial.runs(&whole, number).or(alone),
                    std::borrow::Cow::Borrowed(_) => alone,
                },
            };
            let Some(found) = found else {
                continue;
            };
            let sink = found.sink;
            let what = match kind {
                UseKind::Address => format!("a script goes to the value: {sink}"),
                UseKind::Code(_) => format!("a script runs the value as code: {sink}"),
                UseKind::Markup(_) => format!("a script writes the value as HTML: {sink}"),
                UseKind::Script => format!("the page loads a script from the value: {sink}"),
            };
            let is_eval_blocked = found.needs_eval() && self.policy_blocks_eval();
            let (is_blocked, reason) = match (is_eval_blocked, kind) {
                (true, _) => (true, "CSP does not permit to evaluate a string"),
                (_, UseKind::Code(_)) if found.needs_eval() => (false, ""),
                (_, UseKind::Script) => (
                    self.policy_blocks_data_scripts(),
                    "CSP does not permit a script from `data:`",
                ),
                _ => (inline_blocked, "CSP does not permit inline scripts"),
            };
            let grade = if is_blocked {
                (Confidence::Low, reason.to_string())
            } else if found.guarded {
                let reason = format!("{what}, on a condition that the page does not tell");
                (Confidence::Low, reason)
            } else {
                (Confidence::High, what.clone())
            };
            let finding = CodeFinding {
                tier: FindingType::Verified,
                shape: None,
                evidence: format!("{what} gets `{payload}` in the parsed response"),
                message: format!("Triggered XSS Payload ({sink}): {}={payload}", param.name),
                grade,
                payload,
            };
            if finding.grade.0 == Confidence::Low {
                state.weak.get_or_insert((finding, page));
                continue;
            }
            self.report_code(param, finding, page, state).await;
            return;
        }
    }

    /// What the scripts of `page` do with the value of `param` that it has, those in files
    /// among them.
    async fn uses_in_files(
        &self,
        param: &Param,
        page: &crate::parameter_analysis::PlainPage,
    ) -> Vec<written_string::Trial> {
        match self.read_files(param, &page.text()).await {
            std::borrow::Cow::Owned(whole) => written_string::trials_of_use(&whole, &page.marker),
            // There is none that is of use.
            std::borrow::Cow::Borrowed(_) => Vec::new(),
        }
    }

    /// [`Self::with_files`], with those of `page` that nobody has read yet.
    async fn read_files<'p>(&self, param: &Param, page: &'p str) -> std::borrow::Cow<'p, str> {
        let base = url_inject::effective_query_base(&self.target.url, param);
        let files = self.target.session.files(&self.target);
        let (client, from) = (self.client.as_ref(), (&*self.target, &base));
        Box::pin(files.read(client, from, page, &self.args, &self.req_budget)).await;
        files.inline(page, &base)
    }

    /// What leads out of the value of `param`, if that is in strings that handlers give to
    /// functions which do nothing with them, and the page that shows it so.
    async fn ways_out_of_data(
        &self,
        param: &Param,
    ) -> Option<(crate::parameter_analysis::WaysOut, String)> {
        let page = param.plain_page.as_ref()?;
        let is_judged = param.in_code_string
            && param.ways_out.is_none()
            && !self.args.sxss
            && !self.args.deep_scan
            && !self.args.skip_ast_analysis
            && !self.args.only_custom_payload
            && self.args.custom_payload.is_none();
        if !is_judged {
            return None;
        }
        let (text, marker) = (page.text(), &page.marker);
        let ways = crate::parameter_analysis::copies::ways_out_of_handlers(&text, marker)?;
        let is_proven = written_string::is_data(&text, marker) || {
            let whole = self.read_files(param, &text).await;
            written_string::is_data(&whole, marker)
        };
        is_proven.then_some((ways, text))
    }

    /// `page`, which answered a request for `param`, with the script files that are known.
    fn with_files<'p>(&self, param: &Param, page: &'p str) -> std::borrow::Cow<'p, str> {
        let Some(files) = self.target.session.known_files() else {
            return page.into();
        };
        let base = url_inject::effective_query_base(&self.target.url, param);
        files.inline(page, &base)
    }

    /// Whether the policy of the target keeps a script from running a string as code.
    fn policy_blocks_eval(&self) -> bool {
        let csp = self.target.csp_analysis.as_ref();
        csp.is_some_and(|csp| !csp.report_only && !csp.missing_script_src && !csp.has_unsafe_eval)
    }

    /// Whether the policy of the target keeps a page from loading a script from `data:`.
    fn policy_blocks_data_scripts(&self) -> bool {
        let csp = self.target.csp_analysis.as_ref();
        csp.is_some_and(|csp| {
            // With that one, the origin of a script that a script loads does not count.
            let is_allowed = csp.allows_data_scheme || csp.has_strict_dynamic;
            !csp.report_only && !csp.missing_script_src && !is_allowed
        })
    }

    /// The page that shows `value` as a browser renders it, and whether its policy blocks
    /// inline script. A 4xx/5xx body is a WAF block or an error page, not the one that the
    /// framework compiles.
    async fn page_with(
        &self,
        param: &Param,
        value: &str,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> Option<(String, bool)> {
        let (_, body, status, _, _, inline_blocked, ..) =
            self.fetch_reflection(param, value, waf_streak, false).await;
        let body = body.filter(|body| status < 400 && body.renderable && !body.js_content_type)?;
        Some((body.text, inline_blocked))
    }

    async fn report_code(
        &self,
        param: &Param,
        finding: CodeFinding,
        page: String,
        state: &mut ParamScanState,
    ) {
        let is_verified = finding.tier == FindingType::Verified;
        // First-hit-wins: lock the parameter's reflection slot so a sibling
        // worker on the same slot does not double-report (deep_scan keeps all).
        let should_add = if self.args.deep_scan {
            true
        } else {
            let mut found = self.found_params.write().await;
            let new = found.reflection.insert(found_param_key(param));
            state.reflection_found_locally = true;
            if is_verified {
                found.dom.insert(found_param_key(param));
                state.dom_found_locally = true;
            }
            new
        };
        if !should_add {
            return;
        }

        let CodeFinding {
            tier,
            payload,
            shape,
            evidence,
            message,
            grade,
        } = finding;
        let base = crate::scanning::url_inject::effective_query_base(&self.target.url, param);
        let poc_payload = crate::encoding::pre_encoding::apply_param_encoding(&payload, param);
        let result_url =
            crate::scanning::url_inject::build_injected_url(&base, param, &poc_payload);
        let (confidence, confidence_reason) =
            confidence::reflection_grade(grade, &self.target, param, self.args.sxss);
        let mut result = crate::scanning::result::Result::builder(tier)
            .inject_type(inject_type_for_payload_with_sink(
                self.args.sxss,
                shape.unwrap_or(&payload),
                param.framework_sink.as_deref(),
            ))
            .method(crate::scanning::url_inject::effective_method(
                &self.target.method,
                param,
            ))
            .detection_method(crate::scanning::result::FindingMethod::Reflection)
            .confidence(confidence, confidence_reason)
            .data(result_url)
            .param(param.name.clone())
            .payload(payload.clone())
            .evidence(evidence)
            .cwe("CWE-79")
            .severity(if is_verified { "High" } else { "Low" })
            .message_id(606)
            .message_str(message)
            .build();
        result.set_injection_point(&self.target, param);
        result.filter = param.filter.clone();
        result.stored_on = stored_pages::shown_on(param);
        result.request = Some(evidence_request_text(
            &self.target,
            param,
            &payload,
            &self.args,
        ));
        result.wire_payload = kept_wire_payload(poc_payload, &payload, &self.args);
        result.response = Some(crate::scanning::result::bound_evidence_body(page, &payload));

        self.stream_finding(&result);
        state.tally.reported = true;
        state.local_results.push(result);
    }

    /// Process one reflection response: run the once-per-param AST pass, then —
    /// if the payload reflected — apply the static V upgrade and record the
    /// R/V finding under the shared first-hit-wins dedup. Extracted from
    /// [`Self::run_reflection_phase`] so its (concurrently fetched) results can
    /// be handled serially in payload order.
    async fn process_reflection_result(
        &self,
        param: &Param,
        reflection_payload: &str,
        reflected_kind: Option<check_reflection::ReflectionKind>,
        reflection_body: Option<check_reflection::ReflectionBody>,
        response_meta: (u16, bool, bool),
        state: &mut ParamScanState,
    ) {
        let (status, xml_content_type, inline_blocked) = response_meta;
        {
            // Everything downstream of here infers execution from the body
            // (AST sinks, the static V upgrade), so it may only ever see a
            // body a browser would actually render. The 3xx `Location:`
            // stand-in is withheld: it contains the payload for R
            // classification but was never a document. Borrowed rather than
            // cloned — a response body runs up to 16 MiB and this is the
            // per-payload hot loop.
            let renderable_text: Option<&str> =
                reflection_body.as_ref().and_then(|b| b.renderable_text());
            // A body served as executable JavaScript (JSONP) is run as script,
            // never HTML-parsed, so HTML-parse-derived DOM evidence found in it
            // is inert — an `<svg onload=…>` echo is a JS syntax error, not a
            // rendered element. Only JS-context evidence upgrades R→V there.
            let body_is_javascript = reflection_body.as_ref().is_some_and(|b| b.js_content_type);

            // AST-based DOM XSS analysis (enabled by default unless skipped).
            //
            // This is the once-per-parameter seed, and Stage 0 now hands it
            // over whenever the pre-scan active probe already answered the
            // reflection question (`param.marker_echoed`) — so the document it
            // latches onto is the response to an *attack* payload, not to a
            // benign marker. A 4xx/5xx interstitial is renderable HTML and
            // passes every other gate (`injection_response_suppressed` filters
            // content-types and `--ignore-return`, not block statuses), so on a
            // WAF'd endpoint the first 403 block page would consume the seed
            // and the application's own document would never be analysed for
            // that parameter. Only seed from a status that could be the
            // application answering: 2xx/3xx, or `0` (request error / `--sxss`
            // retrieval, which is the real page).
            let status_can_seed_ast = status < 400;
            if !self.args.skip_ast_analysis
                && !state.ast_analysis_done
                && status_can_seed_ast
                && let Some(response_text) = renderable_text
            {
                state.ast_analysis_done = true;
                if !body_is_javascript {
                    let ast_findings = run_ast_dom_analysis(
                        self.client.as_ref(),
                        self.request_target(),
                        param,
                        response_text,
                        reflection_payload,
                        xml_content_type,
                        &mut state.ast_seen,
                        self.cancel.as_deref(),
                        &self.args,
                    )
                    .await;
                    for f in &ast_findings {
                        self.stream_finding(f);
                    }
                    state.string_is_written |= ast_findings.iter().any(is_written_string);
                    state.tally.reported |= ast_findings.iter().any(|f| f.param == param.name);
                    state.local_results.extend(ast_findings);
                }
            }

            if let Some(kind) = reflected_kind {
                // Static V upgrade: reuse the reflection response body to look
                // for browser-executable DOM evidence (marker, executable URL in
                // a dangerous attribute, HTML element with a sink handler,
                // JS-context sink call). Computed *before* the reflection lock so
                // an inert JS-body echo can be handled without emitting a bogus
                // finding.
                //
                // On a body served as executable JavaScript (JSONP), drop
                // HTML-parse-derived evidence: the browser runs the body as
                // script and never HTML-parses it, so a `<svg onload=…>` echo is
                // a JS syntax error, not a rendered element. Only JS-context
                // evidence (the payload runs as JavaScript) confirms XSS there;
                // the dedicated DOM phase supplies JSONP-callable payloads that
                // can prove that genuine V.
                let dom_evidence_kind = renderable_text
                    .and_then(|body| {
                        crate::scanning::check_dom_verification::classify_dom_evidence_for_reflection_body(
                            reflection_payload,
                            &check_reflection::in_sent_case(body, reflection_payload),
                            body_is_javascript,
                            xml_content_type,
                        )
                    });

                if dom_evidence_kind.is_some()
                    && Box::pin(self.is_of_another(param, reflection_payload, reflection_payload))
                        .await
                {
                    return;
                }

                // Its handlers are no handlers in this page.
                if dom_evidence_kind.is_none()
                    && renderable_text.is_some_and(|body| {
                        block_learner::is_dead_spelling(reflection_payload, body)
                    })
                {
                    return;
                }

                // An inert HTML echo into a JS body is not a finding. Lock the
                // param's reflection slot (so the reflection phase stops here
                // instead of hammering an endpoint that echoes every payload)
                // but emit nothing, and leave `found.dom` unset so the DOM phase
                // still runs — a JSONP-callable payload there can prove V.
                if body_is_javascript && dom_evidence_kind.is_none() {
                    if !self.args.deep_scan {
                        let mut found = self.found_params.write().await;
                        found.reflection.insert(found_param_key(param));
                        state.reflection_found_locally = true;
                    }
                    return;
                }

                // The analyzer has followed the same string to the sink.
                let is_known = state.string_is_written
                    && kind == check_reflection::ReflectionKind::ScriptString
                    && dom_evidence_kind.is_none();
                let should_add = if self.args.deep_scan {
                    true
                } else {
                    let mut found = self.found_params.write().await;
                    let key = found_param_key(param);
                    let new_reflection = found.reflection.insert(key.clone());
                    state.reflection_found_locally = true;
                    let new_verification = dom_evidence_kind.is_some() && found.dom.insert(key);
                    !is_known && (new_reflection || new_verification)
                };

                // Under `--sxss` another page may show the value as well.
                if dom_evidence_kind.is_none()
                    && !xml_content_type
                    && !self.args.sxss
                    && self.may_skip_payloads()
                {
                    state.dead_end = renderable_text
                        .and_then(|body| DeadEnd::of(reflection_payload, body, status));
                }

                if should_add {
                    // Build result URL with the reflected payload (via helper).
                    // Use the form action URL when the param came from form
                    // discovery, so the PoC URL points at the actual sink.
                    let base =
                        crate::scanning::url_inject::effective_query_base(&self.target.url, param);
                    // Build the PoC URL from the *as-sent* payload (pre-encoding
                    // applied — base64 / multi-URL / WAF window-pad) so the
                    // reported URL actually reproduces the finding.
                    // `build_injected_url` preserves existing %-encoding, matching
                    // the dedicated reflection-check PoC path. No-op for the common
                    // case (no pre-encoding → payload unchanged).
                    let poc_payload = crate::encoding::pre_encoding::apply_param_encoding(
                        reflection_payload,
                        param,
                    );
                    let result_url =
                        crate::scanning::url_inject::build_injected_url(&base, param, &poc_payload);

                    let reflection_note = reflection_kind_note(kind);

                    // Static V upgrade: re-use the reflection response body
                    // to look for browser-executable DOM evidence. Saves one
                    // HTTP request relative to running a separate
                    // `check_dom_verification` request. The four evidence
                    // kinds (marker, executable URL in dangerous attribute,
                    // HTML element with sink handler, JS-context sink call)
                    // are the same set DOM verification ultimately uses, so
                    // the static path is consistent with the dedicated path.
                    //
                    // Without this broader check, multi-site reflections where
                    // the reflection-phase payload already contains the
                    // structurally exploitable bytes (e.g. xssmaze
                    // /realworld/level1 reflecting `<svg onload=alert(1)>`
                    // raw into <h2>, and xssmaze /hpp/level1 where the
                    // first-value reflection renders the unfiltered payload)
                    // surfaced as R-only despite being trivially V — the
                    // adaptive DOM payload generator drops HTML-tag payloads
                    // when angles are reported "invalid" at one of the
                    // reflection sites, and the prior `has_js_context_evidence`
                    // check only covered the `<script>`-block case.
                    // (`dom_evidence_kind` is computed above, before the lock,
                    // so a JS-body echo can be filtered without emitting an R.)

                    // Both arms come from the reflection phase, so the tier-derived
                    // default (`dom-verification` for V) would misattribute the
                    // upgrade — it reuses the reflection response rather than
                    // issuing the dedicated verification request.
                    let (finding_type, severity, summary, poc_msg) =
                        if let Some(kind) = dom_evidence_kind {
                            // Mark dom_found so we skip redundant DOM verification
                            {
                                let mut found = self.found_params.write().await;
                                found.dom.insert(found_param_key(param));
                            }
                            state.dom_found_locally = true;
                            let evidence_label = kind.label();
                            (
                                FindingType::Verified,
                                "High".to_string(),
                                format!(
                                    "DOM verification successful for param {} ({})",
                                    param.name, evidence_label
                                ),
                                format!(
                                    "Triggered XSS Payload ({}): {}={}",
                                    evidence_label, param.name, reflection_payload
                                ),
                            )
                        } else {
                            (
                                FindingType::Reflected,
                                "Info".to_string(),
                                format!(
                                    "Reflected XSS detected for param {} ({})",
                                    param.name, reflection_note
                                ),
                                format!(
                                    "[R] Triggered XSS Payload ({}): {}={}",
                                    reflection_note, param.name, reflection_payload
                                ),
                            )
                        };

                    // Record reflected/verified XSS finding (fallback path).
                    // In SXSS mode, prefix inject_type so downstream output
                    // (JSON, markdown, plain) makes the stored route visible.
                    // Template-shaped payloads (`{{…}}`) further refine the
                    // label to `*-CSTI` so users can tell client-side
                    // template injection apart from generic HTML reflection.
                    let (confidence, confidence_reason) = if dom_evidence_kind.is_some() {
                        confidence::verified_grade(
                            inline_blocked,
                            dom_evidence_kind,
                            "payload reached an executable position in the parsed response",
                        )
                    } else {
                        (
                            crate::scanning::result::Confidence::Low,
                            "payload echoed in the response; no executable position confirmed"
                                .to_string(),
                        )
                    };
                    let (confidence, confidence_reason) = confidence::reflection_grade(
                        (confidence, confidence_reason),
                        &self.target,
                        param,
                        self.args.sxss,
                    );
                    let mut result = crate::scanning::result::Result::builder(finding_type)
                        .inject_type(inject_type_for_payload_with_sink(
                            self.args.sxss,
                            reflection_payload,
                            param.framework_sink.as_deref(),
                        ))
                        .method(crate::scanning::url_inject::effective_method(
                            &self.target.method,
                            param,
                        ))
                        .detection_method(crate::scanning::result::FindingMethod::Reflection)
                        .confidence(confidence, confidence_reason)
                        .data(result_url)
                        .param(param.name.clone())
                        .payload(reflection_payload.to_string())
                        .evidence(summary)
                        .cwe("CWE-79")
                        .severity(severity)
                        .message_id(606)
                        .message_str(poc_msg)
                        .build();
                    result.set_injection_point(&self.target, param);
                    result.filter = param.filter.clone();
                    result.stored_on = stored_pages::shown_on(param);
                    result.wire_payload =
                        kept_wire_payload(poc_payload, reflection_payload, &self.args);
                    result.request = Some(evidence_request_text(
                        &self.target,
                        param,
                        reflection_payload,
                        &self.args,
                    ));
                    // Report the observed text even when it isn't renderable:
                    // the redirect stand-in is an honest `HTTP 302 Location: …`
                    // line, which is the real evidence for that vector. Only
                    // execution-inferring consumers above are gated on
                    // `renderable`.
                    result.response = reflection_body.map(|b| {
                        crate::scanning::result::bound_evidence_body(b.text, reflection_payload)
                    });

                    self.stream_finding(&result);
                    // Defer pushing to shared results (batched)
                    state.tally.reported = true;
                    state.local_results.push(result);
                }
            }
        }
    }

    /// === Stage 6: DOM Verification ===
    ///
    /// Inject each DOM payload and verify actual DOM evidence, recording a V
    /// (Verified) finding on the first hit (one per param). Returns `Abort`
    /// when the global limit was reached mid-loop.
    async fn run_dom_phase(
        &self,
        param: &Param,
        mut dom_payloads: Vec<Payload>,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> PhaseFlow {
        // Issue #1156 — recall-preserving early-exit signals. `inert_echo_count`
        // is cumulative (an echo endpoint reflects consistently, so the count
        // accrues across the whole phase); `blocked_streak` is consecutive (a
        // single response that gets through resets it, preserving WAF-bypass
        // recall). Both are disabled under `--deep-scan`.
        //
        // Within-parameter concurrency (see `run_reflection_phase`): payloads
        // are issued in chunks of up to `request_concurrency()` in-flight
        // requests but the responses are folded into the early-exit budgets
        // **in payload order**, so the #1156 diversity-sampling guarantee (every
        // DOM-evidence family is represented within the first `INERT_ECHO_BUDGET`
        // echoes) is preserved exactly. The first payload is sent alone so a
        // parameter that verifies on payload 0 still costs one request.
        let mut inert_echo_count: u32 = 0;
        let mut blocked_streak: u32 = 0;
        // Consecutive 3xx redirects — a redirecting response can never
        // DOM-verify (see `REDIRECT_STREAK_LIMIT`).
        let mut redirect_streak: u32 = 0;
        // A harmless value showed that a streak is a filter's doing.
        let mut is_filter = false;
        if let Some(rebuilt) = state.bypass_dom.take() {
            dom_payloads = rebuilt;
        }
        // One of these came back: the verdicts are known, and the rest of the list
        // is refused.
        let mut for_allowed_tags = std::mem::take(&mut state.for_allowed_tags);
        let verified = |p: &Payload| {
            let known = state.dom_reuse.get(p);
            known.is_some_and(|dom| dom.outcome.verified)
        };
        if !state.reflection_found_locally {
            // A verified one may have come back written another way.
            for_allowed_tags.retain(verified);
        }
        let unsent = dom_payloads.len();
        dom_payloads.retain(|p| !for_allowed_tags.contains(p));
        self.resize_progress(unsent - dom_payloads.len(), for_allowed_tags.len());
        dom_payloads.splice(0..0, for_allowed_tags.iter().cloned());
        // Known to run, so it goes first and costs nothing.
        let known = dom_payloads.iter().position(verified);
        if let Some(at) = known {
            dom_payloads[..=at].rotate_right(1);
        }
        if let Some(limit) = state.length_watch.limit {
            let before = dom_payloads.len();
            limit.retain(&mut dom_payloads);
            self.resize_progress(before, dom_payloads.len());
        }
        let mut proof = ShapeProof::default();
        if state.only_redirected {
            // What the first phase saw will do.
            dom_payloads.sort_by_key(|p| !state.dom_reuse.contains_key(p));
        } else if known.is_none()
            && !state.bypass_applied
            && (state.only_escaped || self.shape_proof_applies(param))
        {
            let proven = state.proven_shapes.take();
            // In the phase before, a payload got further than the probe, or the
            // probe got further than every payload. Then the filter looks at more
            // than characters, and the samples find what it lets through first.
            let disproved = matches!(proven, Some(None));
            let seen = proven.flatten().unwrap_or_default();
            let free = |p: &Payload| state.dom_reuse.contains_key(p);
            proof = self.plan_proof(param, &mut dom_payloads, seen, free, disproved);
        }
        let body_dropped = std::sync::atomic::AtomicBool::new(false);
        let mut total = dom_payloads.len();
        let nothing_found = !state.reflection_found_locally;
        state.repeats =
            std::mem::take(&mut state.repeats).next_phase(self.repeats(), nothing_found);
        if state.repeats.is_strict() && known.is_none() && !proof.holds {
            // Some of them may have been too long.
            let own = for_allowed_tags.len().min(dom_payloads.len());
            let (own, unsent) = dom_payloads.split_at_mut(own);
            state.repeats.sort(own, unsent, &self.shapes);
        }
        let concurrency = self.request_concurrency();
        // How many payloads have been folded into the progress bar / budgets so
        // far; used to reconcile the bar for the un-launched tail on any early
        // exit so the overall bar still reaches 100%.
        let mut done = 0usize;
        let mut i = 0usize;
        let mut sent_all = false;
        'outer: loop {
            if self.waf_engaged()
                && !state.bypass_applied
                && (known.is_none() || i > 0)
                && !proof.is_under_way(i)
            {
                let (reflection, mut dom) = self.bypass_payloads(param);
                dom.splice(0..0, std::mem::take(&mut for_allowed_tags));
                let left_out = state.repeats.end();
                self.replace_unsent(&mut dom_payloads, i, dom, &left_out);
                total = dom_payloads.len();
                let sent: HashSet<Payload> = std::mem::take(&mut state.reflection_sent)
                    .into_iter()
                    .collect();
                state.late_reflection = reflection
                    .into_iter()
                    .filter(|p| !sent.contains(p))
                    .collect();
                state.bypass_applied = true;
                state.dom_reuse.clear();
                inert_echo_count = 0;
                blocked_streak = 0;
                redirect_streak = 0;
                proof.abandon(i);
            }
            if i >= total {
                sent_all = self.sends_all();
                break;
            }
            if self.cancelled() {
                self.inc_progress((total - done) as u64);
                break;
            }
            if self.limit_reached_in_phase(state).await {
                self.inc_progress((total - done) as u64);
                return PhaseFlow::Abort;
            }
            // Stop launching once this parameter's DOM slot is confirmed —
            // locally or by a sibling worker that shares the slot.
            let already_dom_found = state.dom_found_locally || {
                let is_found = self
                    .found_params
                    .read()
                    .await
                    .dom
                    .contains(&found_param_key(param));
                if is_found {
                    state.dom_found_locally = true;
                }
                is_found
            };
            if already_dom_found {
                self.inc_progress((total - done) as u64);
                break;
            }
            if state.learner.due() && !proof.is_under_way(i) {
                let (sent, unsent) = dom_payloads.split_at(i);
                self.learn_refused_tokens(param, sent, unsent, state, waf_streak)
                    .await;
                proof.holds = false;
            }
            let chunk = payload_chunk_size(i, concurrency);
            let at_once =
                self.prove_at_once(param, &mut dom_payloads, i, &mut proof, state, waf_streak);
            let proven = Box::pin(at_once).await;
            let limit = proof.batch_limit(i, total);
            let batch = if proven > 0 {
                done += proven;
                self.inc_progress(proven as u64);
                block_learner::Batch::done(i + proven)
            } else {
                self.next_batch(param, &dom_payloads, (i, limit), chunk, false, state)
            };
            done += batch.skipped;
            inert_echo_count += batch.inert;
            proof.note_left_out(i, batch.refused);
            let picked = batch.picked.iter().map(|&at| &dom_payloads[at]);
            // Under `--sxss` the pages that show the value are judged, not a body.
            let want_body = state.learner.engaged()
                || state.dead_end.is_some()
                || (proof.holds && !self.args.sxss);
            let fetched = futures::future::join_all(picked.clone().map(|p| {
                // A verdict the reflection phase already computed for this
                // exact request (#1661) replaces the fetch; it is folded into
                // the budgets below exactly like a fresh response.
                let reused = state.dom_reuse.remove(p);
                let body_dropped = &body_dropped;
                async move {
                    match reused {
                        Some(outcome) => (outcome, None, None),
                        None => {
                            let (outcome, body, reflected) = self
                                .fetch_dom(param, p, waf_streak, body_dropped, want_body)
                                .await;
                            (outcome, body, Some(reflected))
                        }
                    }
                }
            }))
            .await;
            let mut early_exit = None;
            for ((&at, dom_payload), (outcome, body, reported)) in
                batch.picked.iter().zip(picked).zip(fetched)
            {
                done += 1;
                self.inc_progress(1);
                self.watch_for_block(param, outcome.outcome.status, state, waf_streak)
                    .await;
                self.observe_answer(
                    param,
                    dom_payload,
                    outcome.outcome.status,
                    body.as_ref().map(|body| body.text.as_str()),
                    outcome.outcome.reflected,
                    state,
                );
                // A hit earlier in this same chunk already recorded the V; the
                // rest were speculatively fetched (bounded overshoot).
                if state.dom_found_locally {
                    continue;
                }
                let crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome {
                    outcome,
                    evidence_kind,
                    inline_blocked,
                    all_there,
                } = outcome;
                let crate::scanning::check_dom_verification::DomVerifyOutcome {
                    verified: dom_verified,
                    response_text,
                    reflected,
                    live_reflection,
                    status,
                } = outcome;
                let left = state.left_by_filter.as_ref();
                let left = left.filter(|(sent, _)| sent == dom_payload);
                let shown = left.map_or(dom_payload.as_str(), |(_, left)| left);
                if dom_verified && !Box::pin(self.is_of_another(param, dom_payload, shown)).await {
                    let should_add = if self.args.deep_scan {
                        true
                    } else {
                        let mut found = self.found_params.write().await;
                        let key = found_param_key(param);
                        if !found.dom.contains(&key) {
                            found.dom.insert(key);
                            state.dom_found_locally = true;
                            true
                        } else {
                            false
                        }
                    };

                    if should_add {
                        // Create result (via helper). Use the form action URL
                        // when the param came from form discovery.
                        let base = crate::scanning::url_inject::effective_query_base(
                            &self.target.url,
                            param,
                        );
                        // PoC URL from the as-sent payload (see reflection path
                        // above) so window-pad / base64 / multi-URL findings
                        // reproduce.
                        let poc_payload =
                            crate::encoding::pre_encoding::apply_param_encoding(dom_payload, param);
                        let result_url = crate::scanning::url_inject::build_injected_url(
                            &base,
                            param,
                            &poc_payload,
                        );

                        // Determine which evidence path proved exploitability
                        // so the V finding's message reflects the route.
                        let evidence_label =
                            evidence_kind.map_or("DOM evidence", |kind| kind.label());

                        let (confidence, confidence_reason) = confidence::verified_grade(
                            inline_blocked,
                            evidence_kind,
                            format!(
                                "DOM verification confirmed an executable position ({})",
                                evidence_label
                            ),
                        );
                        // DOM-verified => Vulnerability (the legacy tier is unchanged).
                        let (confidence, confidence_reason) = confidence::reflection_grade(
                            (confidence, confidence_reason),
                            &self.target,
                            param,
                            self.args.sxss,
                        );
                        let mut result =
                            crate::scanning::result::Result::builder(FindingType::Verified)
                                .confidence(confidence, confidence_reason)
                                .inject_type(inject_type_for_payload_with_sink(
                                    self.args.sxss,
                                    dom_payload,
                                    param.framework_sink.as_deref(),
                                ))
                                .method(crate::scanning::url_inject::effective_method(
                                    &self.target.method,
                                    param,
                                ))
                                .data(result_url)
                                .param(param.name.clone())
                                .payload(dom_payload.to_string())
                                .evidence(format!(
                                    "DOM verification successful for param {} ({})",
                                    param.name, evidence_label
                                ))
                                .cwe("CWE-79")
                                .severity("High")
                                .message_id(606)
                                .message_str(format!(
                                    "Triggered XSS Payload ({}): {}={}",
                                    evidence_label, param.name, dom_payload
                                ))
                                .build();
                        result.set_injection_point(&self.target, param);
                        result.filter = param.filter.clone();
                        result.stored_on = stored_pages::shown_on(param);
                        result.wire_payload =
                            kept_wire_payload(poc_payload, dom_payload, &self.args);
                        result.request = Some(evidence_request_text(
                            &self.target,
                            param,
                            dom_payload,
                            &self.args,
                        ));
                        let left = state.left_by_filter.as_ref();
                        result.shown_payload = left
                            .filter(|(sent, left)| {
                                sent == dom_payload && left != dom_payload.as_str()
                            })
                            .map(|(_, left)| left.clone());
                        let shown = result.shown_payload.as_deref().unwrap_or(dom_payload);
                        result.response = response_text
                            .map(|t| crate::scanning::result::bound_evidence_body(t, shown));

                        self.stream_finding(&result);
                        // Defer pushing to shared results (batched)
                        state.tally.reported = true;
                        state.local_results.push(result);
                        // V found: stop launching further chunks; reconcile the
                        // bar for the un-processed remainder (this chunk's tail
                        // plus every un-launched chunk).
                        self.inc_progress((total - done) as u64);
                        break 'outer;
                    }
                }

                // Issue #1156 — accumulate the recall-preserving early-exit
                // signals for this response, then stop the phase once the
                // endpoint has shown overwhelming evidence it will never verify.
                // Only non-verifying responses feed the signals: a `dom_verified`
                // response that did not record above (another worker got there
                // first, `should_add == false`) must not be miscounted.
                let mut refused = false;
                if proof.holds {
                    let body = body.as_ref().map(|body| body.text.as_str());
                    let is_raw = live_reflection || dom_verified;
                    let harmless = match reported {
                        _ if self.args.sxss => self.stored_harmless(dom_payload, reflected, is_raw),
                        _ if dom_verified => Some(false),
                        // The reflection phase has judged what it hands over.
                        None => Some(true),
                        Some(true) => Some(false),
                        Some(false) => {
                            let whole = Self::came_back_whole(param, dom_payload, body);
                            let answer = (status, body);
                            let judged =
                                self.came_back_harmless(param, whole, answer, state, waf_streak);
                            let harmless = judged.await;
                            let harmless =
                                state.unless_same_for_others(harmless, dom_payload, body);
                            proof.note_answer(whole, harmless.is_some());
                            refused = harmless.is_none();
                            harmless
                        }
                    };
                    proof.observe_payload(dom_payload, harmless, param.sealed.outside);
                }
                if reported.is_some() {
                    let all_there = all_there.unwrap_or(state.tally.is_data);
                    let came_back = reflected || live_reflection || all_there;
                    let body = body.as_ref().map(|body| body.text.as_str());
                    self.note_reply(dom_payload, came_back, (status, body), refused, state);
                }
                self.note_repeat(dom_payload, status, reflected && !dom_verified, state);
                if !reflected && !live_reflection && reported.is_some() {
                    let body = body.as_ref().map(|body| body.text.as_str());
                    state.length_watch.note(dom_payload, status, body);
                }
                // The reflection phase had nothing to report of those that it hands over.
                if let Some(end) = state.dead_end.as_mut().filter(|_| reported.is_some()) {
                    let body = body.as_ref().map(|body| body.text.as_str());
                    end.observe(dom_payload, status, body);
                }
                if !dom_verified {
                    inert_echo_count =
                        next_inert_echo_count(inert_echo_count, reflected && !proof.is_extra(at));
                    // The strict, byte-exact signal — not the widened
                    // `reflected` that also counts escaped echoes. See
                    // `DomVerifyOutcome::live_reflection`.
                    blocked_streak = next_blocked_streak(blocked_streak, status, live_reflection);
                    redirect_streak = next_redirect_streak(redirect_streak, status);
                }
                if early_exit.is_none()
                    && dom_phase_should_early_exit(
                        self.args.deep_scan,
                        inert_echo_count,
                        blocked_streak,
                        redirect_streak,
                        is_filter,
                    )
                {
                    // Stop future requests, but inspect the rest of this
                    // already-fetched chunk for a V before abandoning it.
                    early_exit = Some((inert_echo_count, blocked_streak, redirect_streak));
                }
            }
            i = batch.end;
            if self.restore_left_out(param, &mut dom_payloads, i, false, state) {
                total = dom_payloads.len();
                inert_echo_count = 0;
                early_exit = None;
            }
            if !proof.holds
                && let Some(limit) = self.ask_for_length(param, state, waf_streak).await
            {
                let mut unsent = dom_payloads.split_off(i);
                limit.retain(&mut unsent);
                dom_payloads.extend(unsent);
                self.resize_progress(total, dom_payloads.len());
                total = dom_payloads.len();
                proof.abandon(i);
            }
            if proof.holds && !proof.is_conditional {
                Box::pin(self.settle_proof(param, &mut proof, i, state, waf_streak)).await;
            }
            if proof.complete(i)
                && Box::pin(self.decodes_behind_filter(param, &mut proof, state, waf_streak)).await
            {
                proof.abandon(i);
            }
            if proof.complete(i) {
                crate::dbg_log!(
                    "dom phase early-exit (param={}): one payload of every shape came back harmless — skipping remaining payloads",
                    param.name,
                );
                self.inc_progress((total - done) as u64);
                break;
            }
            if state.repeats.is_used_up() {
                crate::dbg_log!(
                    "dom phase early-exit (param={}): nothing left to ask the filter — skipping remaining payloads",
                    param.name,
                );
                self.inc_progress((total - done) as u64);
                break;
            }
            if self.waf_engaged() && !state.bypass_applied {
                // The first block may be what tripped the exit. The variants
                // are still owed, on fresh budgets: back to the top for them.
                continue;
            }
            if let Some((inert, blocked, redirects)) = early_exit {
                if inert < INERT_ECHO_BUDGET && !is_filter {
                    // A filter that answers attack payloads only this way is not a
                    // dead or redirecting endpoint: a later payload may get past it.
                    let harmless = self.harmless_status(param, state, waf_streak).await;
                    let same = if blocked >= BLOCKED_STREAK_LIMIT {
                        is_blocking_dom_status(harmless)
                    } else {
                        is_redirect_dom_status(harmless)
                    };
                    if !same {
                        is_filter = true;
                        continue;
                    }
                }
                crate::dbg_log!(
                    "dom phase early-exit (param={}): inert_echo={}, blocked_streak={}, redirect_streak={} — no verification in fetched responses, skipping remaining payloads",
                    param.name,
                    inert,
                    blocked,
                    redirects,
                );
                self.inc_progress((total - done) as u64);
                break;
            }
        }
        if total > 0 {
            state.tally.proven = proof.stands(i);
            state.tally.sent_all = sent_all;
        }
        self.end_learning_phase(param, false, &mut state.learner);
        PhaseFlow::Continue
    }

    /// HPP (HTTP Parameter Pollution) phase: re-test the param with
    /// duplicate-parameter URLs. Only runs for query params under `--hpp`,
    /// uses a small subset of reflection payloads to avoid request
    /// explosion, and records at most one finding per param.
    async fn run_hpp_phase(
        &self,
        param: &Param,
        hpp_payloads: Vec<String>,
        state: &mut ParamScanState,
    ) {
        if !(self.args.hpp && param.location == crate::parameter_analysis::Location::Query) {
            return;
        }
        use crate::scanning::url_inject::{HppPosition, build_hpp_url};

        // `hpp_payloads` is already the small reflection-payload subset capped
        // by the caller (see `scan_param`), which bounds the request fan-out.
        let hpp_positions = [HppPosition::Last, HppPosition::First, HppPosition::Both];
        // Same base the reflection/DOM phases inject at: a query param found in
        // a `<form action=…>` lives at the action URL, not at the page that
        // hosts the form. Polluting `target.url` sent every HPP request to the
        // form page, where the parameter is never read.
        let hpp_base = crate::scanning::url_inject::effective_query_base(&self.target.url, param);

        'hpp_outer: for hpp_payload in &hpp_payloads {
            // Send the as-encoded value like every other phase does (base64,
            // multi-URL, …), but classify the reflection against the raw
            // payload, which is what the server renders after decoding. The
            // raw payload on the wire decoded to garbage on a pre-encoded param,
            // so the HPP phase could never find anything there.
            let wire_payload =
                crate::encoding::pre_encoding::apply_param_encoding(hpp_payload, param);
            // Cancellation is checked here *and* in the inner position loop:
            // this phase runs after the reflection/DOM phases have already
            // broken out on cancel, and without its own check a cancelled
            // `--hpp` scan kept firing up to `payloads x positions` requests
            // per parameter after the user stopped it.
            if self.limit_reached() || self.cancelled() {
                break;
            }
            for &position in &hpp_positions {
                if self.cancelled() {
                    break 'hpp_outer;
                }
                if let Some(hpp_url) = build_hpp_url(&hpp_base, param, &wire_payload, position) {
                    let (kind, response_text) =
                        crate::scanning::check_reflection::check_reflection_with_hpp_url(
                            self.client.as_ref(),
                            self.request_target(),
                            param,
                            hpp_payload,
                            &hpp_url,
                            &self.args,
                        )
                        .await;

                    if let Some(kind) = kind {
                        let pos_label = match position {
                            HppPosition::Last => "last",
                            HppPosition::First => "first",
                            HppPosition::Both => "both",
                        };
                        let reflection_note = reflection_kind_note(kind);

                        let (confidence, confidence_reason) = confidence::reflection_grade(
                            (
                                crate::scanning::result::Confidence::Low,
                                "duplicated-parameter echo; no executable position confirmed"
                                    .to_string(),
                            ),
                            &self.target,
                            param,
                            self.args.sxss,
                        );
                        let mut result =
                            crate::scanning::result::Result::builder(FindingType::Reflected)
                                .confidence(confidence, confidence_reason)
                                .inject_type("inHTML-HPP")
                                .method(self.target.method.clone())
                                .data(hpp_url.clone())
                                .param(param.name.clone())
                                .payload(hpp_payload.clone())
                                .evidence(format!(
                                    "HPP bypass: reflected XSS for param {} (position={}, {})",
                                    param.name, pos_label, reflection_note
                                ))
                                .cwe("CWE-79")
                                // Same severity as any other `R`: the
                                // duplicate-parameter echo proves the payload
                                // survives HPP handling, not that it reached an
                                // executable position. Emitting `Medium` here
                                // while a plain reflection emits `Info` made the
                                // severity of a tier depend on which phase found
                                // it (#1238).
                                .severity("Info")
                                .message_id(606)
                                .message_str(format!(
                                    "[R] HPP Bypass ({}): {}={} (position={})",
                                    reflection_note, param.name, hpp_payload, pos_label
                                ))
                                .build();
                        result.set_injection_point(&self.target, param);
                        result.wire_payload =
                            (wire_payload != *hpp_payload).then(|| wire_payload.clone());
                        result.response = response_text
                            .map(|t| crate::scanning::result::bound_evidence_body(t, hpp_payload));
                        self.stream_finding(&result);
                        state.tally.reported = true;
                        state.local_results.push(result);
                        break 'hpp_outer; // One HPP finding per param is enough
                    }
                }
            }
        }
    }
}

/// A parameter with this name makes its scan worker panic, so the callers'
/// handling of [`ScanRunReport::worker_panics`] can be driven end to end.
#[cfg(test)]
pub(crate) const TEST_WORKER_PANIC_PARAM: &str = "__dalfox_test_worker_panic__";

/// Outcome of a `run_scanning` call. The REST server and MCP runners inspect
/// `worker_panics` so a scan that lost workers to a panic can be surfaced as a
/// partial/failed result instead of being silently reported `done` — a worker
/// panic means the param's findings are incomplete, indistinguishable from
/// "scanned, found nothing" otherwise. The CLI marks such a target failed
/// (`INTERNAL_ERROR`, state-file `error`) and additionally uses
/// `limit_stopped` to decide a target's `--state-file` terminal state.
#[derive(Debug, Default, Clone)]
pub struct ScanRunReport {
    pub worker_panics: usize,
    /// How the scan of each parameter ended. Empty if the target has none, or none that a
    /// response shows.
    pub outcomes: Vec<ParamOutcome>,
    /// `--limit` was reached — in the dispatch loop or inside a parameter's
    /// phase loop — so some of this target's catalog was never tested. Distinguishing this
    /// from a clean finish matters for `--state-file`: a target recorded
    /// `completed` is skipped on every later run of the same command, which
    /// would make those parameters permanently unscanned.
    pub limit_stopped: bool,
}

/// The shared handles a [`run_scanning`] call needs beyond its target and args.
///
/// Grouped into a struct because the positional form took nine parameters, and
/// the interchangeable ones sat next to each other: two `Option<Arc<..>>`
/// progress bars in a row, then two *different* atomic counters
/// (`findings_count`, a running findings tally, and `params_done`, a
/// per-parameter completion counter) separated only by more `Option`s.
/// Transposing any of them compiled fine and failed silently at runtime —
/// which already happened once, when a caller stored the findings tally into
/// `params_tested` (see the note in `server/job_runner.rs`).
///
/// Deliberately **not** `Default`. The two shared handles below are required,
/// and defaulting them would be its own silent failure: a defaulted `results`
/// is a private `Vec` nobody reads (every finding discarded), and a defaulted
/// `findings_count` is a private counter nobody else writes (so `--limit`
/// never fires). Trading "transpose two arguments" for "forget a field" would
/// not have been an improvement — construct via [`ScanRunHandles::new`] and
/// add the optional front-end handles with the `with_*` methods.
#[derive(Clone)]
pub struct ScanRunHandles {
    /// Accumulates findings across every target in the run.
    pub results: Arc<Mutex<Vec<crate::scanning::result::Result>>>,
    /// Running findings tally, shared run-wide so `--limit` can stop the scan.
    pub findings_count: Arc<AtomicUsize>,
    /// CLI progress container; `None` for the REST/MCP front-ends.
    pub multi_pb: Option<Arc<MultiProgress>>,
    /// The run-wide bar this target ticks; `None` when no bar is drawn.
    pub overall_pb: Option<Arc<indicatif::ProgressBar>>,
    /// Cooperative cancellation, checked at per-parameter checkpoints.
    pub cancel: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// Mid-scan finding stream; `None` disables streaming output.
    pub finding_tx: Option<tokio::sync::mpsc::UnboundedSender<crate::scanning::result::Result>>,
    /// Live "parameters finished" counter for async front-ends (REST server,
    /// MCP). Each per-parameter worker bumps it on completion so pollers see
    /// `params_tested` climb during the scan instead of staying pinned at 0
    /// until the very end. `None` for the CLI, which renders its own
    /// indicatif progress bar from `total_tasks` instead.
    pub params_done: Option<Arc<AtomicU32>>,
}

impl ScanRunHandles {
    /// The two run-wide handles every caller must share; all optional
    /// front-end handles start disabled.
    pub fn new(
        results: Arc<Mutex<Vec<crate::scanning::result::Result>>>,
        findings_count: Arc<AtomicUsize>,
    ) -> Self {
        Self {
            results,
            findings_count,
            multi_pb: None,
            overall_pb: None,
            cancel: None,
            finding_tx: None,
            params_done: None,
        }
    }

    /// Attach the CLI's indicatif bars.
    pub fn with_progress(
        mut self,
        multi_pb: Option<Arc<MultiProgress>>,
        overall_pb: Option<Arc<indicatif::ProgressBar>>,
    ) -> Self {
        self.multi_pb = multi_pb;
        self.overall_pb = overall_pb;
        self
    }

    /// Attach the cooperative cancellation flag.
    pub fn with_cancel(mut self, cancel: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    /// Stream findings as they are confirmed instead of only at end-of-scan.
    pub fn with_finding_tx(
        mut self,
        tx: Option<tokio::sync::mpsc::UnboundedSender<crate::scanning::result::Result>>,
    ) -> Self {
        self.finding_tx = tx;
        self
    }

    /// Feed an async front-end's live `params_tested` counter.
    pub fn with_params_done(mut self, params_done: Arc<AtomicU32>) -> Self {
        self.params_done = Some(params_done);
        self
    }
}

pub async fn run_scanning(
    target: &Target,
    args: Arc<EngineOptions>,
    handles: ScanRunHandles,
) -> ScanRunReport {
    let ScanRunHandles {
        results,
        multi_pb,
        overall_pb,
        findings_count,
        cancel,
        finding_tx,
        params_done,
    } = handles;
    // Short-circuit scanning when skip_xss_scanning is enabled (e.g., in unit tests)
    if args.skip_xss_scanning {
        return ScanRunReport::default();
    }
    if let Some(cancel) = &cancel {
        target.session.stop_on(cancel.clone());
    }
    let located;
    let target = if args.sxss {
        located = Box::pin(stored_pages::locate(target, &args)).await;
        &located
    } else {
        target
    };
    let arc_target = Arc::new(target.clone());
    let shared_client = Arc::new(arc_target.build_client_or_default());
    let effective_workers = if args.sxss { 1 } else { target.workers };
    // Two budgets share the same `workers` size but govern different things:
    //   * `semaphore` — one permit per *parameter*, held for the whole param, so
    //     at most `workers` parameters are scanned at once (bounds parked
    //     request futures and probe/HPP concurrency, unchanged from before).
    //   * `req_budget` — one permit per *request*, so the total number of
    //     concurrent HTTP requests across the scan stays bounded by `workers`
    //     even though each parameter now fans its payloads out (within-parameter
    //     concurrency). Before this, a permit was held for the whole param, so a
    //     single-parameter target issued its entire payload catalog strictly one
    //     request at a time regardless of `--workers`.
    let semaphore = Arc::new(Semaphore::new(crate::utils::semaphore_permits(
        effective_workers,
    )));
    let req_budget = Arc::new(Semaphore::new(crate::utils::semaphore_permits(
        effective_workers,
    )));

    // Reset WAF block counters for this scan
    crate::WAF_BLOCK_COUNT.store(0, Ordering::Relaxed);
    crate::WAF_CONSECUTIVE_BLOCKS.store(0, Ordering::Relaxed);

    // Compute WAF bypass strategy + pre-merge the payloads shared across all
    // parameters (CSP bypass + tech-specific).
    let mut waf_strategy = compute_waf_strategy(target, &args);
    let shared_payloads = build_shared_payloads(target);

    // A WAF known only from passive evidence: hold bypass back (`WafSwitch`).
    // Not under `--deep-scan` or `--waf-evasion`, which ask for it, nor under
    // `--sxss`, whose requests report no status to notice a block by.
    let passive_waf = target
        .waf_info
        .as_ref()
        .is_some_and(|w| w.passive_baseline.is_some())
        && !args.deep_scan
        && !args.waf_evasion
        && !args.sxss;
    let mut waf_switch = None;
    let mut scan_target = arc_target.clone();
    if passive_waf && let Some(strategy) = waf_strategy.take() {
        let quiet = Arc::make_mut(&mut scan_target);
        quiet.waf_extra_delay_ms = 0;
        quiet.mutation_stats = None;
        waf_switch = Some(Arc::new(WafSwitch {
            engaged: std::sync::atomic::AtomicBool::new(false),
            target: arc_target.clone(),
            strategy,
            shared_payloads: shared_payloads.clone(),
            lists: PayloadLists::default(),
        }));
    }

    // === Stage 4: Payload Generation — build per-parameter payload sets ===
    let (param_jobs, total_tasks) =
        generate_param_jobs(target, &args, waf_strategy.as_ref(), &shared_payloads);

    let pb = build_scan_progress_bar(&multi_pb, total_tasks, target);
    // The CLI's per-host-group overall bar is created empty and sized here, by
    // the same count that sizes this target's own bar: both are ticked
    // together by `inc_progress`, so they cannot disagree.
    if let Some(ref opb) = overall_pb {
        opb.inc_length(total_tasks);
    }

    let found_params = Arc::new(RwLock::new(FoundParams {
        reflection: HashSet::new(),
        dom: HashSet::new(),
    }));

    let ctx = ScanWorkerCtx {
        args: args.clone(),
        target: scan_target,
        client: shared_client.clone(),
        results: results.clone(),
        found_params: found_params.clone(),
        findings_count: findings_count.clone(),
        pb: pb.clone(),
        overall_pb: overall_pb.clone(),
        cancel: cancel.clone(),
        finding_tx: finding_tx.clone(),
        semaphore: semaphore.clone(),
        req_budget: req_budget.clone(),
        params_done: params_done.clone(),
        waf_switch,
        shapes: Arc::default(),
        refused_tokens: Default::default(),
    };

    // === Stage 5 & 6: spawn one worker per parameter (Reflection + DOM) ===
    // A `JoinSet` (not a bare `Vec<JoinHandle>`) so that if this scan future is
    // dropped mid-flight — which happens when an async front-end's `scan_timeout`
    // budget expires and `run_within_scan_budget` drops the wrapped future — the
    // in-flight workers are ABORTED on drop rather than detached. A dropped
    // `JoinHandle` does not abort its task, so the old `Vec` left timed-out
    // workers parked on the runtime; on MCP's cached current_thread runtime they
    // would resume during a later, unrelated scan and fire residual probes at
    // the stale target. The normal-completion path below still drains every
    // worker to completion, so partial/complete results and the panic tally are
    // unchanged.
    let mut handles = tokio::task::JoinSet::new();
    // What is not replaced below was not scanned, or not to its end.
    let mut outcomes: Vec<(String, ParamOutcome)> = (param_jobs.iter())
        .map(|(param, ..)| (found_param_key(param), ParamOutcome::untested(param)))
        .collect();
    // Set when the `--limit` cap cuts the dispatch loop short, so the caller
    // can tell "finished this target" from "stopped part-way through it".
    let mut limit_stopped = false;
    // Capture the per-job task-local scopes (request counter, WAF backoff, rate
    // limiter) bound by the REST/MCP runners. `tokio::spawn` does NOT inherit
    // task-locals, so each worker re-enters them via `with_job_scopes`;
    // otherwise the injection-phase requests (the bulk of the scan) would bump
    // only the process-wide globals — under-counting per-job `requests_sent`
    // and leaking one scan's WAF backoff into unrelated concurrent scans. No-op
    // on the CLI, which binds no per-job scope.
    let job_scopes = crate::JobScopes::capture();
    for (at, (param_clone, reflection_payloads, dom_payloads)) in param_jobs.into_iter().enumerate()
    {
        // Check cancellation before spawning next param task
        if ctx.cancelled() {
            if let Some(ref pb) = pb {
                finish_scan_bar(
                    pb,
                    console::style("⚠").yellow().to_string(),
                    format!(
                        "Cancelled scanning {}",
                        target.url.origin().ascii_serialization()
                    ),
                );
            }
            break;
        }
        let already_found = {
            let key = found_param_key(&param_clone);
            let fp = found_params.read().await;
            fp.reflection.contains(&key) || fp.dom.contains(&key)
        };
        if already_found && !args.deep_scan {
            // Skip further testing for this param if reflection or DOM XSS
            // already found and not deep scanning. This param *was* exercised
            // (the finding came from its probe/AST pass), so count it toward
            // the live progress counter — otherwise `params_tested` would
            // permanently under-report it on a cancelled scan.
            if let Some(done) = &ctx.params_done {
                done.fetch_add(1, Ordering::Relaxed);
            }
            continue;
        }
        // Early stop if global limit reached. Use `break` (not an early
        // `return`) so the join-drain loop below awaits the already-spawned
        // workers instead of detaching them: a dropped JoinHandle does NOT
        // abort its task, so an early return left workers hitting the target
        // past the stop point, skipped `collapse_target_results` and the
        // worker-panic tally, and let late findings race the server's result
        // snapshot. The tail finishes the progress bar with "Completed scanning".
        if ctx.limit_reached() {
            limit_stopped = true;
            break;
        }

        let ctx = ctx.clone();
        // Re-enter the per-job scopes inside the spawned worker so the requests
        // it sends are tallied and rate-limited against THIS job, not the
        // process-wide globals (see `JobScopes`). Cheap no-op on the CLI.
        handles.spawn(crate::with_job_scopes(job_scopes.clone(), async move {
            #[cfg(test)]
            if param_clone.name == TEST_WORKER_PANIC_PARAM {
                panic!("test-injected scan worker panic");
            }
            let outcome = ctx
                .scan_param(param_clone, reflection_payloads, dom_payloads)
                .await;
            // Bump the live completion counter after this parameter is fully
            // processed (covers every `scan_param` exit path, including the
            // non-reflective early return), so async front-ends observe
            // `params_tested` advancing as each worker finishes. Not once the
            // scan is cancelled: every queued worker returns early then, and
            // counting them would read a cancelled scan as 100% tested (the
            // runner deliberately skips pinning `params_tested` for that).
            if !ctx.cancelled()
                && let Some(done) = &ctx.params_done
            {
                done.fetch_add(1, Ordering::Relaxed);
            }
            (at, outcome)
        }));
    }

    let mut worker_panics = 0usize;
    while let Some(res) = handles.join_next().await {
        let e = match res {
            Ok((at, outcome)) => {
                outcomes[at].1 = outcome;
                continue;
            }
            Err(e) => e,
        };
        {
            // A JoinError from a worker is almost always a panic inside
            // scan_param (a scanning-pipeline bug). Count it so the caller can
            // mark the scan as partial/failed instead of reporting a clean
            // `done`; the param's findings are incomplete either way. (Aborts
            // are not counted: they only occur when the whole scan future is
            // being dropped on scan_timeout, which the caller already records.)
            if e.is_panic() {
                worker_panics += 1;
            }
            // Sanitized for the same reason as the sibling sites: the panic
            // message can embed response bytes.
            crate::ceprintln!(
                "[!] scanning task failed: {}",
                crate::utils::log::sanitize_log_message(&e.to_string())
            );
        }
    }

    log_waf_block_stats(target);

    // A phase loop that hit `--limit` aborts its own parameter mid-catalog
    // without passing through the dispatch check above, so read the tally
    // here too — before the collapse below lowers it again.
    limit_stopped |= args
        .limit
        .is_some_and(|lim| findings_count.load(Ordering::Relaxed) >= lim);

    // Collapse this target's R findings that are already proven by one of
    // its own V findings on the same (param, location, inject_type), scoped
    // to the current target so other targets' findings are never affected.
    collapse_target_results(&results, &findings_count, &args, target).await;

    if let Some(pb) = pb {
        finish_scan_bar(
            &pb,
            console::style("✓").green().to_string(),
            format!(
                "Completed scanning {}",
                target.url.origin().ascii_serialization()
            ),
        );
    }

    let outcomes = {
        let results = results.lock().await;
        let key = target.state_key();
        let own = (results.iter())
            .filter(|result| belongs_to_target(result, &key, target.url.as_str()))
            .map(|result| (result.param.as_str(), result.location.as_str()));
        outcome::settle(target, outcomes, own.collect(), args.sxss)
    };

    ScanRunReport {
        worker_panics,
        outcomes,
        limit_stopped,
    }
}

/// By the recorded origin (a `state_key`) when set, else the `data`-URL heuristic.
fn belongs_to_target(
    result: &crate::scanning::result::Result,
    target_key: &str,
    target_url: &str,
) -> bool {
    match &result.origin_target {
        Some(origin) => origin == target_key,
        None => crate::utils::finding_belongs_to_target(target_url, &result.data),
    }
}

/// Drop Reflected findings on the *current target* that are already covered
/// by a Verified finding on the same `(param, location, inject_type)` for
/// that same target. Verified and AST findings are preserved.
///
/// Scope is critical: this runs at the end of each target's scan against
/// the shared cross-target results vector. Without scoping, a V finding on
/// one target would silently drop every later R finding on different
/// targets that share the same reflection shape (param + inject_type) —
/// which on benchmarks like xssmaze is the common case.
///
/// `location` is part of the key for the same reason it is part of
/// [`found_param_key`]: a `q` in the query string and a `q` in the request
/// body are different injection points, so proving one exploitable says
/// nothing about the other and must not delete the other's evidence.
fn collapse_redundant_reflected(
    results: Vec<crate::scanning::result::Result>,
    target_key: &str,
    target_url: &str,
) -> Vec<crate::scanning::result::Result> {
    use std::collections::HashSet;
    let belongs =
        |r: &crate::scanning::result::Result| belongs_to_target(r, target_key, target_url);
    let key = |r: &crate::scanning::result::Result| {
        (r.param.clone(), r.location.clone(), r.inject_type.clone())
    };
    let verified_keys: HashSet<(String, String, String)> = results
        .iter()
        .filter(|r| r.result_type == FindingType::Verified && belongs(r))
        .map(key)
        .collect();
    if verified_keys.is_empty() {
        return results;
    }
    results
        .into_iter()
        .filter(|r| {
            !(r.result_type == FindingType::Reflected
                && belongs(r)
                && verified_keys.contains(&key(r)))
        })
        .collect()
}

pub(crate) use xss_blind::{CallbackSource, blind_scan_forms_with, blind_scanning_with};

#[cfg(test)]
mod tests;
