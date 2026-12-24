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
use std::collections::{HashMap, HashSet, VecDeque};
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
/// `m` and digits of [`CANARY_DIGITS`]. Short, because it is most of what a name
/// costs in the URL; long enough that a page does not have one by chance.
const CANARY_ID_LEN: usize = 9;
const CANARY_DIGITS: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";
/// Made-up names at both ends of a bucket on a page that shows any name.
const CONTROLS: usize = 2;
/// Long enough for [`control_name`] to start with a word no page has.
const CONTROL_NAME_LEN: usize = 28;
/// Names of one bucket that may stand out by the place of their value alone, or a
/// quarter of them. With more, the page writes every name a little differently.
const MAX_BY_PLACE: usize = 8;
/// Copies of a made-up name above which places are not compared.
const MAX_USUAL_COPIES: usize = 64;
/// Buckets in a row that may come back without the made-up names, after the first
/// round, before the rest is left. That whole round is too much for a server that
/// takes 2 KB of query, and the smaller buckets that follow are not.
const MAX_CONTROLS_MISSING: usize = 32;
/// How far back the text before a value is read.
const PLACE_WINDOW: usize = 256;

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

/// What a name has to show to count as a parameter.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Evidence {
    /// Its value, or a change of the page.
    Reflection,
    /// The page shows the value of any name, in the body or only in a redirect:
    /// a parameter it knows has its value somewhere a made-up name has not.
    OwnPlace { in_body: bool },
}

#[derive(Debug, Clone, Copy)]
struct Judge {
    baseline: Option<QueryBaseline>,
    evidence: Evidence,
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
    /// The made-up names were sent along and did not come back.
    controls_missing: bool,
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
            controls_missing: true,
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
            controls_missing: true,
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
    /// each would pass for one, so there they need a place of their own.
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
    let mut judged_apart = Vec::new();
    if sentinel_eligible || !guessed.is_empty() {
        let shown = pre_collapse_query_probe(&client_for_sentinel, ctx.target).await;
        arbitrary_names_disproved = shown.is_none();
        match shown {
            None => raw_candidates.extend(guessed),
            Some(text) if sentinel_eligible => {
                if !silence {
                    crate::ceprintln!(
                        "[mining-collapse] sentinel pre-probe collapsed {stage_label} mining: \
                         every random param name reflected; adding single 'any' param"
                    );
                }
                raw_candidates.extend(guessed);
                fold_mined(
                    ctx,
                    &preexisting,
                    stage_label,
                    raw_candidates,
                    &text,
                    baseline_seed,
                )
                .await;
                return;
            }
            Some(text) => {
                let evidence = Evidence::own_place(&text);
                judged_apart = guessed.clone();
                run_buckets(ctx, stage_label, guessed, evidence, baseline_seed).await;
            }
        }
    }

    let (stats, baseline) = run_buckets(
        ctx,
        stage_label,
        raw_candidates.clone(),
        Evidence::Reflection,
        baseline_seed,
    )
    .await;

    if !stats.should_collapse() {
        return;
    }
    if !silence {
        crate::ceprintln!(
            "[mining-collapse] high reflection EWMA {:.2} after {} attempts ({} reflections)",
            stats.ewma_ratio,
            stats.attempts,
            stats.reflections
        );
    }
    // The EWMA identifies pages that reflect most candidates. It is not
    // enough evidence to replace selective reflected names with `any`;
    // only the sentinel path can prove arbitrary-name reflection.
    let confirmed = if arbitrary_names_disproved {
        None
    } else {
        pre_collapse_query_probe(&ctx.client, ctx.target).await
    };
    if let Some(text) = confirmed {
        // The fold takes those that were kept of these names as well.
        raw_candidates.extend(judged_apart);
        fold_mined(
            ctx,
            &preexisting,
            stage_label,
            raw_candidates,
            &text,
            baseline,
        )
        .await;
    } else if !silence {
        crate::ceprintln!(
            "[mining-collapse] high reflection EWMA, but the sentinels did not \
             reflect: keeping the mined params instead of folding them into 'any'"
        );
    }
}

/// Put `any` in place of the names this stage found, and look among them for the
/// ones the page knows. A canonical link with the whole query in it shows every
/// name, and says nothing about the `<input name=kw>` whose value is also shown
/// unescaped: folding that one too lost the finding.
async fn fold_mined(
    ctx: &QueryMiningContext<'_>,
    preexisting: &HashSet<String>,
    stage_label: &'static str,
    names: Vec<String>,
    shown: &str,
    seed: Option<QueryBaseline>,
) {
    collapse_mined_params(
        &ctx.reflection_params,
        preexisting,
        Location::Query,
        Some(shown),
    )
    .await;
    run_buckets(ctx, stage_label, names, Evidence::own_place(shown), seed).await;
}

impl Evidence {
    /// For a page that answered a made-up name with `shown`.
    fn own_place(shown: &str) -> Self {
        Self::OwnPlace {
            in_body: shown.contains(crate::scanning::markers::bracketed_marker()),
        }
    }
}

/// Send `names` in buckets and record the ones that give `evidence`. Returns the
/// clean page too, for whoever goes on.
async fn run_buckets(
    ctx: &QueryMiningContext<'_>,
    stage_label: &'static str,
    names: Vec<String>,
    evidence: Evidence,
    baseline_seed: Option<QueryBaseline>,
) -> (MiningSampleStats, Option<QueryBaseline>) {
    let silence = ctx.args.silence;
    let mut stats = MiningSampleStats::new();
    let candidates = unique_query_candidates(names, &ctx.reflection_params, &ctx.target.url).await;
    // The spinner is shared by every analysis stage after this one, so it is
    // not cleared here: that hid the progress of DOM mining and Stage 3 for the
    // rest of the analysis.
    if candidates.is_empty() {
        return (stats, baseline_seed);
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
        evidence,
    )
    .await;
    let judge = Judge { baseline, evidence };

    let bucket_size = initial_bucket_size(&target, &candidates);
    let reserved = match evidence {
        Evidence::Reflection => 0,
        Evidence::OwnPlace { .. } => CONTROLS * (CONTROL_NAME_LEN + marker_pair_bytes()),
    };
    let mut pending: VecDeque<Vec<String>> =
        initial_buckets(&target, candidates, bucket_size, reserved);
    let parallel = ctx.args.workers.clamp(1, 64);
    let mut active = JoinSet::new();
    // Buckets refused or failed since the last one that was answered, and the
    // names given up for that.
    let mut refused_streak = 0;
    let mut dropped: Vec<String> = Vec::new();
    let mut recoveries = 0;
    // Set once the target refuses harmless requests as well: names not tested.
    let mut untested: Option<usize> = None;
    let mut controls_missing = 0;
    let may_miss = pending.len() + MAX_CONTROLS_MISSING;
    let mut left_to_any = 0;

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
                        judge,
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

        if evidence != Evidence::Reflection {
            controls_missing = if result.controls_missing {
                controls_missing + 1
            } else {
                0
            };
            if left_to_any > 0 || controls_missing >= may_miss {
                // `any` stands for these names; no more requests for them.
                left_to_any += pending.drain(..).map(|bucket| bucket.len()).sum::<usize>();
                continue;
            }
        }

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
    if left_to_any > 0 && !silence {
        crate::ceprintln!(
            "[mining] the page does not show names sent together: left {left_to_any} \
             {stage_label} names to 'any'"
        );
    }
    if let Some(untested) = untested.filter(|&n| n > 0 && !silence) {
        crate::ceprintln!(
            "[mining] the target refuses harmless requests too: stopped \
             {stage_label} mining with {untested} names untested"
        );
    }

    (stats, baseline)
}

/// Fingerprint the untouched request, twice. The first sample is the
/// baseline (or `seed`, a response the caller already fetched); the second
/// decides [`QueryBaseline::stable`]. A failed first sample means clean
/// requests are failing too, so nothing can be attributed to candidates.
/// A page that shows any name is not judged by its fingerprint: one is enough.
async fn calibrate_baseline(
    target: &Arc<Target>,
    client: &Client,
    semaphore: &Arc<Semaphore>,
    method: reqwest::Method,
    delay: u64,
    seed: Option<QueryBaseline>,
    evidence: Evidence,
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
    if evidence != Evidence::Reflection {
        return Some(QueryBaseline {
            fingerprint: first,
            stable: false,
        });
    }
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
    judge: Judge,
) -> BucketProbe {
    let Judge { baseline, evidence } = judge;
    if names.is_empty() {
        return BucketProbe::failed(names);
    }

    let canaries: Vec<MiningCanary> = names.iter().map(|_| fresh_canary()).collect();
    let name_lengths: Vec<usize> = names.iter().map(String::len).collect();
    let mut pairs: Vec<(String, String)> = names
        .iter()
        .zip(canaries.iter())
        .map(|(name, canary)| (name.clone(), canary.marker.clone()))
        .collect();
    let controls = match evidence {
        Evidence::Reflection => Vec::new(),
        Evidence::OwnPlace { .. } => control_pairs_around(&mut pairs),
    };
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

    let named: Vec<(&str, &str)> = names
        .iter()
        .map(String::as_str)
        .zip(canaries.iter().map(|canary| canary.id.as_str()))
        .collect();
    let location = response.location.as_deref().unwrap_or_default();
    let (body_ids, location_ids, controls_missing) = match evidence {
        Evidence::Reflection => (
            reflected_ids(&response.body, &named),
            reflected_ids(location, &named),
            false,
        ),
        Evidence::OwnPlace { in_body } => {
            let (body_ids, in_page) = ids_with_own_place(&response.body, &named, &controls);
            let (location_ids, in_redirect) = ids_with_own_place(location, &named, &controls);
            let shown = if in_body { in_page } else { in_redirect };
            (body_ids, location_ids, !shown)
        }
    };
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

    let status = response.fingerprint.status;
    // A WAF or rate limiter answered instead of the page: a refusal is no
    // evidence of what a name does there. Counting it kept every name a
    // rule matches (`script`, or `config` for its `on…=`) as a parameter,
    // each then scanned with payloads that were all blocked too.
    let blocked =
        is_block_status(status) && baseline.is_none_or(|b| b.fingerprint.status != status);
    let own_place = evidence != Evidence::Reflection;
    if remaining.is_empty() {
        // Nothing left to decide.
    } else if own_place && !controls_missing {
        // Shown like the made-up names, or not at all.
        non_reflected_names = remaining.len();
    } else if reflected_count > 0 || !children.is_empty() {
        // Something in this bucket echoed a canary, so the response differs
        // from any control for that reason alone and the comparison says
        // nothing about the rest. Re-probe the rest together, without the
        // echoing names. Accepting them here instead reported a name that did
        // nothing whenever it shared a bucket with one that reflected.
        children.push(remaining);
    } else if own_place {
        // Another page answered (a redirect one of the names asks for, a query
        // that is too long): find the names that do that, and hear the others.
        refused = blocked;
        if remaining.len() > 1 {
            children.extend(split_bucket(remaining, MINING_BISECT_WAYS));
        } else {
            non_reflected_names = 1;
            if blocked {
                dropped = remaining;
            }
        }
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
        controls_missing,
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

/// The id of the canary number `sequence`, different for the first 36^8. The
/// numbers are spread out: `m00000016` could be the end of a page's own
/// `item00000016`.
fn canary_id(sequence: u64) -> String {
    let space = (CANARY_DIGITS.len() as u64).pow(CANARY_ID_LEN as u32 - 1);
    // Any factor without a divisor in common with 36 gives each number its own id.
    let mut rest = (u128::from(sequence) * 1_832_780_623_139 % u128::from(space)) as usize;
    let mut id = String::with_capacity(CANARY_ID_LEN);
    id.push('m');
    for _ in 1..CANARY_ID_LEN {
        id.push(CANARY_DIGITS[rest % CANARY_DIGITS.len()] as char);
        rest /= CANARY_DIGITS.len();
    }
    id
}

fn fresh_canary() -> MiningCanary {
    let sequence = NEXT_MINING_CANARY.fetch_add(1, Ordering::Relaxed);
    let id = canary_id(sequence);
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

/// Where each known canary core is in a response, in one linear scan rather
/// than one `body.find()` for every candidate in the bucket.
fn canary_positions<'a>(
    text: &str,
    ids: impl Iterator<Item = &'a str>,
) -> HashMap<&'a str, Vec<usize>> {
    let mut found: HashMap<&str, Vec<usize>> = ids.map(|id| (id, Vec::new())).collect();
    for (offset, _) in text.match_indices('m') {
        if let Some(core) = text.get(offset..offset + CANARY_ID_LEN)
            && let Some(positions) = found.get_mut(core)
        {
            positions.push(offset);
        }
    }
    found
}

/// The canaries of `named` (name, canary) that are in `text`.
fn reflected_ids(text: &str, named: &[(&str, &str)]) -> HashSet<String> {
    canary_positions(text, named.iter().map(|(_, id)| *id))
        .into_iter()
        .filter(|(_, positions)| !positions.is_empty())
        .map(|(id, _)| id.to_string())
        .collect()
}

/// Send a made-up name before and one after the names of a bucket. Two, because
/// a page may show only the first or the last part of a query.
fn control_pairs_around(pairs: &mut Vec<(String, String)>) -> Vec<(String, String)> {
    let occupied: HashSet<String> = pairs.iter().map(|(name, _)| name.clone()).collect();
    let controls: Vec<(String, String)> = (0..CONTROLS)
        .map(|index| {
            let canary = fresh_canary();
            let name = control_name(CONTROL_NAME_LEN, index, &occupied);
            pairs.insert(
                if index == 0 { 0 } else { pairs.len() },
                (name.clone(), canary.marker),
            );
            (name, canary.id)
        })
        .collect();
    controls
}

/// The canaries whose value `text` shows in more places than that of a made-up
/// name, or in a field of its own; and whether it shows the made-up names at all.
/// A place without the name in it says nothing: the first value of a list has
/// other text before it than the rest.
fn ids_with_own_place(
    text: &str,
    named: &[(&str, &str)],
    controls: &[(String, String)],
) -> (HashSet<String>, bool) {
    let ids = named.iter().map(|(_, id)| *id);
    let positions = canary_positions(text, ids.chain(controls.iter().map(|(_, id)| id.as_str())));
    let usual = controls
        .iter()
        .map(|(_, id)| positions[id.as_str()].len())
        .max()
        .unwrap_or(0);
    let usual_places: HashSet<String> = controls
        .iter()
        .flat_map(|(name, id)| {
            let name = plain(name);
            positions[id.as_str()]
                .iter()
                .filter_map(|&at| place_before(text, at))
                .map(move |place| place.replace(&name, NAME_SLOT))
        })
        .collect();

    let mut own = HashSet::new();
    let mut by_place = Vec::new();
    for (name, id) in named {
        let at = &positions[id];
        if at.len() > usual {
            own.insert((*id).to_string());
        } else if !at.is_empty() && usual <= MAX_USUAL_COPIES && is_plain_name(name) {
            let name = plain(name);
            let expected: HashSet<String> = usual_places
                .iter()
                .map(|place| place.replace(NAME_SLOT, &name))
                .collect();
            if at
                .iter()
                .filter_map(|&at| place_before(text, at))
                .any(|place| has_word(&place, &name) && !expected.contains(&place))
            {
                by_place.push((*id).to_string());
            }
        }
    }
    let few = MAX_BY_PLACE.max(named.len() / 4);
    // A page that lists the first dozen names, whichever they are.
    if usual == 0 && own.len() > few {
        own.clear();
    }
    if by_place.len() <= few {
        own.extend(by_place);
    }
    (own, usual > 0)
}

/// Stands for the name in the text before a value.
const NAME_SLOT: &str = "\0";

/// Whether `word` is in `text` and not a part of a longer word.
fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        [before, after]
            .into_iter()
            .flatten()
            .all(|c| !c.is_alphanumeric())
    })
}

/// A name that a page writes as it is.
fn is_plain_name(name: &str) -> bool {
    !plain(name).is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Text without what differs from one name to the next for no reason: case,
/// numbers (`id="f12"`) and the separators of `snake_case` and `kebab-case`.
fn plain(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_ascii_digit() && !matches!(c, '_' | '-'))
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// The text that leads to the value at `at`: `input type="hidden" name="q" value="`
/// or `q=`. It starts after whatever separates one value from the one before, so
/// the first value of a query is no different from the others. `None` when that
/// is too far back.
fn place_before(text: &str, at: usize) -> Option<String> {
    let before = &text[..at];
    let before = before
        .strip_suffix(crate::scanning::markers::open_marker())
        .unwrap_or(before);
    let mut from = before.len().saturating_sub(PLACE_WINDOW);
    while !before.is_char_boundary(from) {
        from += 1;
    }
    let near = &before[from..];
    let separator = near
        .rfind(|c: char| c.is_control() || "<>&?;,{[|%\\".contains(c))
        .and_then(|i| {
            let c = near[i..].chars().next()?;
            // `%26`, `\x26` and `\u0026` are an `&` too.
            let rest = &near[i + c.len_utf8()..];
            let digits = match (c, rest.as_bytes().first()) {
                ('%', _) => 2,
                ('\\', Some(b'x')) => 3,
                ('\\', Some(b'u')) => 5,
                _ => 0,
            };
            Some(i + c.len_utf8() + rest.get(..digits).map_or(0, str::len))
        });
    let close = crate::scanning::markers::close_marker();
    let value = near.rfind(close).map(|i| i + close.len());
    let start = separator.max(value).or((from == 0).then_some(0))?;
    Some(plain(near[start..].trim()))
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

/// What a name costs in the URL on top of its own length.
fn marker_pair_bytes() -> usize {
    crate::scanning::markers::open_marker().len()
        + crate::scanning::markers::close_marker().len()
        + CANARY_ID_LEN
        + 2 // `=` + `&`
}

fn initial_buckets(
    target: &Target,
    candidates: Vec<String>,
    bucket_size: usize,
    reserved: usize,
) -> VecDeque<Vec<String>> {
    let mut buckets = VecDeque::new();
    let mut current = Vec::with_capacity(bucket_size);
    let fixed = target.url.as_str().len() + reserved;
    let mut estimated = fixed;
    let marker_bytes = marker_pair_bytes();

    for name in candidates {
        let pair_bytes = encoded_query_len(&name) + marker_bytes;
        let would_overflow = !current.is_empty()
            && (current.len() >= bucket_size
                || estimated.saturating_add(pair_bytes) > MAX_QUERY_PROBE_URL_BYTES);
        if would_overflow {
            buckets.push_back(std::mem::take(&mut current));
            estimated = fixed;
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
