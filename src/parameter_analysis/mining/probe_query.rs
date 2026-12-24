//! Shared bucketed query-parameter miner.
//!
//! A one-request-per-wordlist-entry miner spends almost all of its time on
//! round trips. This module borrows the useful part of Param Miner/Gori's
//! approach: put many candidates in one request, identify reflected canaries
//! in one response pass, and only split a bucket when its response differs
//! from a calibrated control. The public behaviour remains the same — a
//! candidate becomes a `Param` — but the request shape changes from O(N) to
//! O(N/B + H log_B B) for a wordlist with bucket width B and H hits.

use super::{
    MiningSampleStats, SENTINEL_PROBE_COUNT, collapse_mined_params, pre_collapse_query_probe,
    unique_query_candidates,
};
use crate::cmd::scan::{DEFAULT_MINING_BUCKET_SIZE, MINING_BISECT_WAYS};
use crate::engine_options::EngineOptions;
use crate::parameter_analysis::{InjectionContext, Location, Param, ReflectionAnalysis};
use crate::target_parser::Target;
use crate::utils::http::{build_request, read_body_counted};
use crate::utils::shimmer::ShimmerSpinner;
use reqwest::Client;
use std::collections::{HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Duration, sleep};
use url::Url;

/// Keep the initial request line below the size accepted by the common proxy
/// and origin defaults. Existing URLs can already consume most of this budget,
/// so `initial_buckets` also cuts a bucket early on long candidate names.
const MAX_QUERY_PROBE_URL_BYTES: usize = 8 * 1024;
/// Buckets refused in a row before a harmless request checks whether the names
/// are the reason at all.
const REFUSED_BUCKET_STREAK: u32 = 8;
/// Pauses before that check is repeated, for a limit that lifts by itself.
#[cfg(not(test))]
const REFUSED_RECHECK_MS: [u64; 3] = [1000, 2000, 4000];
#[cfg(test)]
const REFUSED_RECHECK_MS: [u64; 3] = [50, 100, 200];
/// Limits waited out in one run before names are taken as they come.
const MAX_RECOVERIES: u32 = 3;
const CANARY_ID_LEN: usize = 17; // `m` + 16 lower-case hex characters

static NEXT_MINING_CANARY: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) struct QueryFingerprint {
    status: u16,
    body_len: usize,
    words: usize,
    lines: usize,
    location_len: usize,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct QueryBaseline {
    fingerprint: QueryFingerprint,
    /// Two identical clean requests produced the same fingerprint. Only then
    /// can a response difference be attributed to a candidate name, so
    /// metric-only discovery (a name that changes the page without echoing
    /// its canary) runs on stable pages only. A page with a random widget, an
    /// A/B slot or a render-time footer differs on every request: with exact
    /// comparison every bucket read as positive, bisected down to single
    /// names, and each of them was accepted — most of the wordlist as false
    /// parameters, at roughly three requests per name.
    stable: bool,
}

impl QueryBaseline {
    /// Seed a baseline from a response another mining stage already had to
    /// fetch (the DOM miner's HTML request). The comparison starts exact and
    /// still uses a same-width control before accepting metric-only findings;
    /// [`calibrate_baseline`] takes the second sample that decides `stable`.
    pub(super) fn from_response(status: u16, body: &str, location: Option<&str>) -> Self {
        Self {
            fingerprint: fingerprint(status, body, location),
            stable: false,
        }
    }
}

#[derive(Debug)]
struct QueryResponse {
    fingerprint: QueryFingerprint,
    body: String,
    location: Option<String>,
}

#[derive(Debug)]
struct MiningCanary {
    id: String,
    marker: String,
}

#[derive(Debug)]
struct BucketProbe {
    /// Number of candidate names whose final bucket outcome is known. Names
    /// in a positive metric-only bucket are deliberately excluded until their
    /// child bucket resolves them, so progress and EWMA do not double-count
    /// bisection retries.
    resolved_names: usize,
    response_received: bool,
    reflected_names: usize,
    non_reflected_names: usize,
    discovered: Vec<Param>,
    children: Vec<Vec<String>>,
    /// The request was refused or failed, and the names given up for it.
    refused: bool,
    dropped: Vec<String>,
}

impl BucketProbe {
    fn failed(names: Vec<String>) -> Self {
        Self {
            resolved_names: names.len(),
            response_received: false,
            reflected_names: 0,
            non_reflected_names: 0,
            discovered: Vec::new(),
            children: Vec::new(),
            refused: true,
            dropped: names,
        }
    }

    /// The bucket's request failed but a clean request did not, so the failure
    /// belongs to something in the bucket — one name the application chokes
    /// on (`int(request.GET['page'])` → 500), or the batch as a whole. Retry
    /// the names in smaller groups instead of discarding every one of them;
    /// a single name that still fails is dropped, exactly as the old
    /// one-request-per-name miner lost only that name.
    fn retry_split(names: Vec<String>) -> Self {
        Self {
            resolved_names: 0,
            response_received: false,
            reflected_names: 0,
            non_reflected_names: 0,
            discovered: Vec::new(),
            children: split_bucket(names, MINING_BISECT_WAYS),
            refused: true,
            dropped: Vec::new(),
        }
    }
}

pub(super) struct QueryMiningContext<'a> {
    pub(super) target: &'a Target,
    pub(super) args: &'a EngineOptions,
    pub(super) reflection_params: Arc<Mutex<Vec<Param>>>,
    pub(super) semaphore: Arc<Semaphore>,
    pub(super) pb: Option<ShimmerSpinner>,
    pub(super) client: Client,
}

/// The names one mining stage tries.
pub(super) struct QueryCandidates {
    pub(super) names: Vec<String>,
    /// Names with little to say for them. On a page that shows every parameter
    /// each would pass for one, so there they are left out.
    pub(super) guessed: Vec<String>,
}

impl From<Vec<String>> for QueryCandidates {
    fn from(names: Vec<String>) -> Self {
        Self {
            names,
            guessed: Vec::new(),
        }
    }
}

/// Mine a raw set of query candidates. `baseline_seed` is used by the DOM
/// miner because it already fetched the untouched HTML response; dictionary
/// mining passes `None` and pays for one clean baseline sample here. Same-width
/// controls handle response changes caused by the candidate names themselves.
pub(super) async fn probe_query_candidates(
    ctx: &QueryMiningContext<'_>,
    candidates: QueryCandidates,
    preexisting: std::collections::HashSet<String>,
    stage_label: &'static str,
    baseline_seed: Option<QueryBaseline>,
) {
    let QueryCandidates {
        names: mut raw_candidates,
        guessed,
    } = candidates;
    if raw_candidates.is_empty() && guessed.is_empty() {
        return;
    }

    let silence = ctx.args.silence;
    // Measure eligibility before deduplication. If the wordlist is large but
    // all of its names were already found by Stage 1, the arbitrary-name
    // sentinel still provides the only evidence needed to create `any`.
    //
    // A Query `any` from an earlier stage is evidence too: on a page that
    // echoes every name, a short DOM list (inputs, script query keys) is too
    // small for the sentinel or the EWMA collapse, so each name would become
    // its own fully scanned param. Re-probing costs at most
    // `SENTINEL_PROBE_COUNT` requests and still tells a real param literally
    // named `any` apart (the sentinel then fails and mining runs as usual).
    let query_any_present = ctx
        .reflection_params
        .lock()
        .await
        .iter()
        .any(|p| p.location == Location::Query && p.name == "any");
    let sentinel_eligible = raw_candidates.len() > SENTINEL_PROBE_COUNT * 5 || query_any_present;
    let client_for_sentinel = ctx.client.clone();
    let mut arbitrary_names_disproved = false;
    if sentinel_eligible || !guessed.is_empty() {
        let shows_any = pre_collapse_query_probe(&client_for_sentinel, ctx.target).await;
        arbitrary_names_disproved = shows_any.is_none();
        if arbitrary_names_disproved {
            raw_candidates.extend(guessed);
        } else if raw_candidates.is_empty() {
            return;
        }
        if let Some(text) = shows_any.filter(|_| sentinel_eligible) {
            if !silence {
                crate::ceprintln!(
                    "[mining-collapse] sentinel pre-probe collapsed {stage_label} mining: \
                     every random param name reflected; adding single 'any' param"
                );
            }
            collapse_mined_params(
                &ctx.reflection_params,
                &preexisting,
                Location::Query,
                Some(&text),
            )
            .await;
            if let Some(ref pb) = ctx.pb {
                pb.finish_and_clear();
            }
            return;
        }
    }

    let candidates =
        unique_query_candidates(raw_candidates, &ctx.reflection_params, &ctx.target.url).await;
    // The spinner is shared by every analysis stage after this one, so it is
    // only cleared on the collapse early-return above (as before bucketing).
    // Clearing it here and at the end hid the progress of DOM mining and
    // Stage 3 for the rest of the analysis.
    if candidates.is_empty() {
        return;
    }

    if let Some(ref pb) = ctx.pb {
        pb.set_length(candidates.len() as u64);
        pb.set_message(format!("Mining {stage_label} parameters"));
    }

    let target = Arc::new(ctx.target.clone());
    let method = target.parse_method();
    let delay = target.delay;
    let baseline = calibrate_baseline(
        &target,
        &ctx.client,
        &ctx.semaphore,
        method.clone(),
        delay,
        baseline_seed,
    )
    .await;

    let bucket_size = initial_bucket_size(&target, &candidates);
    let mut pending: VecDeque<Vec<String>> = initial_buckets(&target, candidates, bucket_size);
    let mut stats = MiningSampleStats::new();
    let parallel = ctx.args.workers.clamp(1, 64);
    let mut active = JoinSet::new();
    // Buckets refused or failed since the last one that was answered, and the
    // names given up for that.
    let mut refused_streak = 0;
    let mut dropped: Vec<String> = Vec::new();
    let mut recoveries = 0;
    // Set once the target refuses harmless requests as well: names not tested.
    let mut untested: Option<usize> = None;

    // A single queue is shared by initial buckets and bisection children. This
    // keeps independent buckets from waiting for a whole level to finish and
    // bounds live tasks by the configured worker count.
    loop {
        while active.len() < parallel && !pending.is_empty() {
            let Some(names) = pending.pop_front() else {
                break;
            };
            let target_clone = target.clone();
            let client_clone = ctx.client.clone();
            let semaphore_clone = ctx.semaphore.clone();
            let baseline_clone = baseline;
            let method_clone = method.clone();
            active.spawn(crate::with_job_scopes(
                crate::JobScopes::capture(),
                async move {
                    probe_bucket(
                        &target_clone,
                        &client_clone,
                        &semaphore_clone,
                        method_clone,
                        delay,
                        names,
                        baseline_clone,
                    )
                    .await
                },
            ));
        }

        let Some(joined) = active.join_next().await else {
            break;
        };
        let Ok(result) = joined else {
            continue;
        };
        if let Some(ref pb) = ctx.pb {
            pb.inc(result.resolved_names as u64);
        }

        if result.response_received {
            for _ in 0..result.reflected_names {
                stats.record_attempt();
                stats.record_reflection();
            }
            for _ in 0..result.non_reflected_names {
                stats.record_attempt();
                stats.record_non_reflection();
            }
        }

        if !result.discovered.is_empty() {
            let mut guard = ctx.reflection_params.lock().await;
            guard.extend(result.discovered);
        }

        if let Some(untested) = &mut untested {
            *untested += result.dropped.len() + result.children.iter().map(Vec::len).sum::<usize>();
            continue;
        }
        pending.extend(result.children);

        if !result.refused {
            refused_streak = 0;
            dropped.clear();
            continue;
        }
        refused_streak += 1;
        dropped.extend(result.dropped);
        // Without a baseline the target never answered: nothing to wait for.
        if refused_streak < REFUSED_BUCKET_STREAK
            || recoveries >= MAX_RECOVERIES
            || baseline.is_none()
        {
            continue;
        }
        // Names are bisected because one of them may be what is refused. When a
        // request without any is refused too, that finds nothing out.
        refused_streak = 0;
        let mut dropped = std::mem::take(&mut dropped);
        match harmless_request_passes(
            &target,
            &ctx.client,
            &ctx.semaphore,
            &method,
            delay,
            baseline,
        )
        .await
        {
            Some(false) => {}
            // These names were never judged: once more for them.
            Some(true) => {
                recoveries += 1;
                pending.extend(dropped.drain(..).map(|name| vec![name]));
            }
            None => {
                untested = Some(dropped.len() + pending.drain(..).map(|b| b.len()).sum::<usize>());
            }
        }
    }
    if let Some(untested) = untested.filter(|&n| n > 0 && !silence) {
        crate::ceprintln!(
            "[mining] the target refuses harmless requests too: stopped \
             {stage_label} mining with {untested} names untested"
        );
    }

    let collapsed = stats.should_collapse();
    if collapsed && !silence {
        crate::ceprintln!(
            "[mining-collapse] high reflection EWMA {:.2} after {} attempts ({} reflections)",
            stats.ewma_ratio,
            stats.attempts,
            stats.reflections
        );
    }
    if collapsed {
        // The EWMA identifies pages that reflect most candidates. It is not
        // enough evidence to replace selective reflected names with `any`;
        // only the sentinel path can prove arbitrary-name reflection.
        let confirmed = if arbitrary_names_disproved {
            None
        } else {
            pre_collapse_query_probe(&ctx.client, &target).await
        };
        if let Some(text) = confirmed {
            collapse_mined_params(
                &ctx.reflection_params,
                &preexisting,
                Location::Query,
                Some(&text),
            )
            .await;
        } else if !silence {
            crate::ceprintln!(
                "[mining-collapse] high reflection EWMA, but the sentinels did not \
                 reflect: keeping the mined params instead of folding them into 'any'"
            );
        }
    }
}

/// Fingerprint the untouched request, twice. The first sample is the
/// baseline (or `seed`, a response the caller already fetched); the second
/// decides [`QueryBaseline::stable`]. A failed first sample means clean
/// requests are failing too, so nothing can be attributed to candidates.
async fn calibrate_baseline(
    target: &Arc<Target>,
    client: &Client,
    semaphore: &Arc<Semaphore>,
    method: reqwest::Method,
    delay: u64,
    seed: Option<QueryBaseline>,
) -> Option<QueryBaseline> {
    let first = match seed {
        Some(seed) => seed.fingerprint,
        None => {
            send_query_request(
                target,
                client,
                semaphore,
                method.clone(),
                delay,
                target.url.clone(),
            )
            .await?
            .fingerprint
        }
    };
    // Only a *successful* second sample that differs proves the page is
    // unstable. A failed second sample (transient timeout / 5xx) is not
    // evidence of instability, so it must not flip `stable` off — doing so
    // downgraded the whole wordlist to status-only comparison and lost every
    // body-length-only parameter for the run over one flaky request. Absence
    // of contrary evidence → assume stable (the full-fingerprint comparison).
    let stable = match send_query_request(
        target,
        client,
        semaphore,
        method,
        delay,
        target.url.clone(),
    )
    .await
    {
        Some(second) => first == second.fingerprint,
        None => true,
    };
    Some(QueryBaseline {
        fingerprint: first,
        stable,
    })
}

async fn probe_bucket(
    target: &Arc<Target>,
    client: &Client,
    semaphore: &Arc<Semaphore>,
    method: reqwest::Method,
    delay: u64,
    names: Vec<String>,
    baseline: Option<QueryBaseline>,
) -> BucketProbe {
    if names.is_empty() {
        return BucketProbe::failed(names);
    }

    let canaries: Vec<MiningCanary> = names.iter().map(|_| fresh_canary()).collect();
    let name_lengths: Vec<usize> = names.iter().map(String::len).collect();
    let pairs: Vec<(String, String)> = names
        .iter()
        .zip(canaries.iter())
        .map(|(name, canary)| (name.clone(), canary.marker.clone()))
        .collect();
    let url = append_query_pairs(target, &pairs);
    let Some(response) = send_query_request(
        target,
        client,
        semaphore,
        method.clone(),
        delay,
        url.clone(),
    )
    .await
    else {
        return if names.len() > 1 && baseline.is_some() {
            BucketProbe::retry_split(names)
        } else {
            BucketProbe::failed(names)
        };
    };

    let expected_ids: HashSet<String> = canaries.iter().map(|canary| canary.id.clone()).collect();
    let body_ids = reflected_ids(&response.body, &expected_ids);
    let location_ids = response
        .location
        .as_deref()
        .map(|location| reflected_ids(location, &expected_ids))
        .unwrap_or_default();
    // A redirect echoes one parameter's value. Several of this bucket's
    // canaries in one `Location` mean the redirect carried the query along
    // (`lang` redirecting to the same URL minus `lang`, a login wall with
    // `return_to=<full URL>`), which one name triggered and the others merely
    // rode — crediting all of them marked every name in the bucket as a
    // redirect sink. Those names are confirmed in smaller groups instead.
    let location_attributable = location_ids.len() == 1;
    let mut reflected_count = 0usize;
    let mut refused = false;
    let mut discovered = Vec::new();
    let mut ambiguous = Vec::new();
    let mut remaining = Vec::new();
    for (name, canary) in names.into_iter().zip(canaries.iter()) {
        let in_location = location_ids.contains(&canary.id);
        let param = if in_location && location_attributable {
            Param {
                injection_context: Some(InjectionContext::AttributeUrl(None)),
                ..Param::new(
                    name,
                    crate::scanning::markers::bracketed_marker().to_string(),
                    Location::Query,
                )
            }
        } else if body_ids.contains(&canary.id) {
            let analysis = ReflectionAnalysis::of_with_marker(&response.body, &canary.id);
            Param::new(
                name,
                crate::scanning::markers::bracketed_marker().to_string(),
                Location::Query,
            )
            .with_analysis(&analysis)
        } else if in_location {
            ambiguous.push(name);
            continue;
        } else {
            remaining.push(name);
            continue;
        };
        reflected_count += 1;
        discovered.push(param);
    }

    let mut children = Vec::new();
    let mut dropped = Vec::new();
    let mut non_reflected_names = 0usize;
    if !ambiguous.is_empty() {
        children.extend(split_bucket(ambiguous, MINING_BISECT_WAYS));
    }

    if remaining.is_empty() {
        // Nothing left to decide.
    } else if reflected_count > 0 || !children.is_empty() {
        // Something in this bucket echoed a canary, so the response differs
        // from any control for that reason alone and the comparison says
        // nothing about the rest. Re-probe the rest together, without the
        // echoing names. Accepting them here instead reported a name that did
        // nothing whenever it shared a bucket with one that reflected.
        children.push(remaining);
    } else {
        // No canary reflected in this bucket; decide the rest by response
        // shape. `stable` gates whether a body-length change is trusted — on
        // an unstable page (a random widget varies the body between identical
        // requests, never the status) only a status change counts. With no
        // baseline at all (the first calibration request failed transiently)
        // assume stable and still run a same-width control, rather than
        // silently disabling metric-only discovery for the whole run, which is
        // what dropping the control fallback here used to do.
        let stable = baseline.is_none_or(|b| b.stable);
        let same = |a: QueryFingerprint, b: QueryFingerprint| {
            if stable { a == b } else { a.status == b.status }
        };
        // A WAF or rate limiter answered instead of the page: a refusal is no
        // evidence of what a name does there. Counting it kept every name a
        // rule matches (`script`, or `config` for its `on…=`) as a parameter,
        // each then scanned with payloads that were all blocked too.
        let status = response.fingerprint.status;
        let blocked =
            is_block_status(status) && baseline.is_none_or(|b| b.fingerprint.status != status);
        if baseline.is_some_and(|base| same(base.fingerprint, response.fingerprint)) {
            // The candidate response matches the clean page: nothing moved it.
            non_reflected_names = remaining.len();
        } else if blocked && baseline.is_some() {
            // No control can turn this into evidence. The other names in the
            // bucket were not heard yet: split down to the blocked ones and
            // drop only those.
            refused = true;
            if remaining.len() > 1 {
                children.extend(split_bucket(remaining, MINING_BISECT_WAYS));
            } else {
                non_reflected_names = 1;
                dropped = remaining;
            }
        } else {
            // The control carries the SAME width as the candidate request,
            // name lengths included, so a response that reacts to parameter
            // count or query length does not look positive at every bucket.
            let mut occupied_control_names: HashSet<String> = remaining.iter().cloned().collect();
            let control_pairs: Vec<(String, String)> = name_lengths
                .iter()
                .enumerate()
                .map(|(index, name_len)| {
                    let name = control_name(*name_len, index, &occupied_control_names);
                    occupied_control_names.insert(name.clone());
                    (name, fresh_canary().marker)
                })
                .collect();
            let control_url = append_query_pairs(target, &control_pairs);
            let control = send_query_request(
                target,
                client,
                semaphore,
                method.clone(),
                delay,
                control_url,
            )
            .await
            .map(|c| c.fingerprint);
            let metric_positive = control.is_some_and(|c| !same(response.fingerprint, c));
            // Candidate and control refused alike (both 400 / 414 / an IIS
            // 404.15 for a query past `maxQueryString`, a WAF 403 on size):
            // the batch was rejected, not the names judged. Split, so a
            // server with a 2 KB query limit still gets every name tested.
            // Needs a baseline status to know the refusal is not the clean
            // page's own status.
            let rejected_alike = control.zip(baseline).is_some_and(|(c, base)| {
                c.status == response.fingerprint.status
                    && response.fingerprint.status != base.fingerprint.status
            });
            if metric_positive && remaining.len() == 1 && !blocked {
                // A single name whose response differs from both the clean
                // page and a same-width control. Send it once more: a real
                // parameter produces the same response again.
                let confirmed = send_query_request(target, client, semaphore, method, delay, url)
                    .await
                    .is_some_and(|r| same(r.fingerprint, response.fingerprint));
                if confirmed && let Some(name) = remaining.pop() {
                    discovered.push(Param::new(
                        name,
                        crate::scanning::markers::bracketed_marker().to_string(),
                        Location::Query,
                    ));
                }
                non_reflected_names = 1;
            } else if (metric_positive || rejected_alike) && remaining.len() > 1 {
                children.extend(split_bucket(remaining, MINING_BISECT_WAYS));
            } else {
                non_reflected_names = remaining.len();
            }
        }
    }

    BucketProbe {
        resolved_names: reflected_count + non_reflected_names,
        response_received: true,
        reflected_names: reflected_count,
        non_reflected_names,
        discovered,
        children,
        refused,
        dropped,
    }
}

/// Ask with the untouched request whether the target still answers anyone,
/// giving a limit that lifts by itself a few seconds to do so. `None` when it
/// does not; otherwise whether that time was needed.
async fn harmless_request_passes(
    target: &Arc<Target>,
    client: &Client,
    semaphore: &Arc<Semaphore>,
    method: &reqwest::Method,
    delay: u64,
    baseline: Option<QueryBaseline>,
) -> Option<bool> {
    let mut pauses = REFUSED_RECHECK_MS.iter();
    let mut paused = false;
    loop {
        let url = target.url.clone();
        let answer = send_query_request(target, client, semaphore, method.clone(), delay, url);
        if let Some(status) = answer.await.map(|r| r.fingerprint.status)
            && (!is_block_status(status)
                || baseline.is_some_and(|b| b.fingerprint.status == status))
        {
            return Some(paused);
        }
        sleep(Duration::from_millis(*pauses.next()?)).await;
        paused = true;
    }
}

fn fresh_canary() -> MiningCanary {
    let sequence = NEXT_MINING_CANARY.fetch_add(1, Ordering::Relaxed);
    let id = format!("m{sequence:016x}");
    let marker = format!(
        "{}{}{}",
        crate::scanning::markers::open_marker(),
        id,
        crate::scanning::markers::close_marker()
    );
    MiningCanary { id, marker }
}

/// Statuses a WAF or rate limiter answers in place of the application. The
/// scan phase counts 503 too; here [`send_query_request`] already turns every
/// 5xx into a failed request, which is no evidence either.
fn is_block_status(status: u16) -> bool {
    matches!(status, 403 | 406 | 429)
}

/// Find known canary cores in one linear scan of a response rather than
/// running `body.contains()` once for every candidate in the bucket.
fn reflected_ids(text: &str, expected: &HashSet<String>) -> HashSet<String> {
    let mut found = HashSet::new();
    for (offset, _) in text.match_indices('m') {
        let Some(end) = offset.checked_add(CANARY_ID_LEN) else {
            continue;
        };
        let Some(core) = text.get(offset..end) else {
            continue;
        };
        if expected.contains(core) {
            found.insert(core.to_string());
        }
    }
    found
}

fn fingerprint(status: u16, body: &str, location: Option<&str>) -> QueryFingerprint {
    let (words, lines) = count_words_lines(body);
    QueryFingerprint {
        status,
        body_len: body.len(),
        words,
        lines,
        location_len: location.map_or(0, str::len),
    }
}

fn count_words_lines(body: &str) -> (usize, usize) {
    let mut words = 0;
    let mut lines = 0;
    let mut in_word = false;
    for byte in body.bytes() {
        if matches!(byte, b' ' | b'\t' | b'\n' | b'\r') {
            in_word = false;
            if byte == b'\n' {
                lines += 1;
            }
        } else if !in_word {
            in_word = true;
            words += 1;
        }
    }
    (words, lines)
}

async fn send_query_request(
    target: &Arc<Target>,
    client: &Client,
    semaphore: &Arc<Semaphore>,
    method: reqwest::Method,
    delay: u64,
    url: Url,
) -> Option<QueryResponse> {
    let Ok(permit) = semaphore.acquire().await else {
        return None;
    };
    let build = || {
        build_request(
            client,
            target,
            method.clone(),
            url.clone(),
            target.request_body(),
        )
    };
    let response = crate::parameter_analysis::send_with_body(target, build).await;
    let result = match response {
        Ok(response) => {
            let status = response.status();
            let location = response
                .headers()
                .get("location")
                .and_then(|value| value.to_str().ok())
                .map(ToString::to_string);
            let body = read_body_counted(response).await.ok();
            body.map(|body| QueryResponse {
                fingerprint: fingerprint(status.as_u16(), &body, location.as_deref()),
                body,
                location,
            })
            .filter(|_| !status.is_server_error())
        }
        Err(_) => None,
    };
    if delay > 0 {
        sleep(Duration::from_millis(delay)).await;
    }
    drop(permit);
    result
}

fn append_query_pairs(target: &Target, pairs: &[(String, String)]) -> Url {
    let mut url = target.url.clone();
    url.query_pairs_mut().extend_pairs(pairs);
    url
}

fn initial_bucket_size(target: &Target, candidates: &[String]) -> usize {
    let configured = DEFAULT_MINING_BUCKET_SIZE.clamp(1, crate::cmd::scan::MAX_MINING_BUCKET_SIZE);
    if candidates.is_empty() {
        return configured;
    }
    // A long captured URL should leave room for at least one candidate. The
    // actual bucket builder still enforces the byte budget for every name.
    let remaining = MAX_QUERY_PROBE_URL_BYTES.saturating_sub(target.url.as_str().len());
    if remaining < 512 {
        1
    } else if remaining < 2048 {
        configured.min(16)
    } else if remaining < 4096 {
        configured.min(32)
    } else {
        configured
    }
}

fn initial_buckets(
    target: &Target,
    candidates: Vec<String>,
    bucket_size: usize,
) -> VecDeque<Vec<String>> {
    let mut buckets = VecDeque::new();
    let mut current = Vec::with_capacity(bucket_size);
    let mut estimated = target.url.as_str().len();
    let marker_bytes = crate::scanning::markers::open_marker().len()
        + crate::scanning::markers::close_marker().len()
        + CANARY_ID_LEN
        + 2; // `=` + `&`

    for name in candidates {
        let pair_bytes = encoded_query_len(&name) + marker_bytes;
        let would_overflow = !current.is_empty()
            && (current.len() >= bucket_size
                || estimated.saturating_add(pair_bytes) > MAX_QUERY_PROBE_URL_BYTES);
        if would_overflow {
            buckets.push_back(std::mem::take(&mut current));
            estimated = target.url.as_str().len();
        }
        estimated = estimated.saturating_add(pair_bytes);
        current.push(name);
    }
    if !current.is_empty() {
        buckets.push_back(current);
    }
    buckets
}

fn encoded_query_len(value: &str) -> usize {
    value.bytes().fold(0, |size, byte| {
        size + if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            1
        } else {
            3
        }
    })
}

fn split_bucket(names: Vec<String>, ways: usize) -> Vec<Vec<String>> {
    let parts = names.len().min(ways.max(2));
    let base = names.len() / parts;
    let extra = names.len() % parts;
    let mut iter = names.into_iter();
    let mut result = Vec::with_capacity(parts);
    for index in 0..parts {
        let size = base + usize::from(index < extra);
        result.push(iter.by_ref().take(size).collect());
    }
    result
}

fn control_name(original_len: usize, index: usize, occupied_names: &HashSet<String>) -> String {
    let length = original_len.max(1);
    let mut fallback = String::new();
    // Keep the width identical to the candidate name so response differences
    // caused only by query-name length do not make a control look positive.
    // The suffix varies even for very short names, and occupied names are
    // skipped when a custom wordlist contains a generated-looking control.
    for salt in 0..256usize {
        let seed = format!("dlfxctrl{index:016x}{salt:04x}");
        let candidate = if seed.len() >= length {
            seed[seed.len() - length..].to_string()
        } else {
            format!("{}{}", seed, "x".repeat(length - seed.len()))
        };
        fallback = candidate.clone();
        if !occupied_names.contains(&candidate) {
            return candidate;
        }
    }
    fallback
}
