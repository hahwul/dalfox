//! Bypass held back for a WAF known only from passive evidence, and switched on
//! by the first block.
//!
//! The property that matters: against a WAF that does block, the scan sends
//! every request it would have sent with bypass on from the start.

use super::*;
use crate::cmd::scan::DEFAULT_WORKERS;
use crate::waf::{WafDetectionResult, WafFingerprint, WafType};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::{Router, extract::Query, response::Html, routing::get};
use std::collections::{BTreeMap, HashMap};

type Block = fn() -> Response;
/// Parameter -> value -> times sent.
pub(super) type Sent = BTreeMap<String, BTreeMap<String, usize>>;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Waf {
    None,
    /// Bypass on from the first request.
    Active,
    /// Known from a header; the probe got the ordinary page back.
    Passive,
}

pub(super) struct Run {
    pub(super) found: Vec<crate::scanning::result::Result>,
    pub(super) sent: Sent,
    pub(super) stats: Arc<crate::waf::bypass::MutationStats>,
}

impl Run {
    /// Bypass variants were generated and requests were sent with bypass on
    /// (paced, and counted for the `bypass` report block). Never one alone.
    fn bypass_ran(&self) -> bool {
        let stats = self.stats.snapshot();
        assert_eq!(!stats.variants.is_empty(), stats.bypass_requests > 0);
        stats.bypass_requests > 0
    }
}

pub(super) fn args() -> crate::engine_options::EngineOptions {
    crate::engine_options::EngineOptions {
        waf_bypass: crate::cmd::scan::DEFAULT_WAF_BYPASS.to_string(),
        encoders: crate::engine_options::EngineOptions::default().encoders,
        max_payloads_per_param: 60,
        ..integration_scan_args(false)
    }
}

/// Scan `params` of a server that answers `answer(name, value)`.
pub(super) async fn scan(
    waf: Waf,
    args: crate::engine_options::EngineOptions,
    params: &[&str],
    answer: impl Fn(&str, &str) -> Response + Clone + Send + Sync + 'static,
) -> Run {
    scan_with(DEFAULT_WORKERS, waf, args, params, answer).await
}

pub(super) async fn scan_with(
    workers: usize,
    waf: Waf,
    args: crate::engine_options::EngineOptions,
    params: &[&str],
    answer: impl Fn(&str, &str) -> Response + Clone + Send + Sync + 'static,
) -> Run {
    run_fixture(workers, waf, args, params, Arc::new(answer)).await
}

// Keep the router and its task independent of each test's closure type.
type Answer = dyn Fn(&str, &str) -> Response + Send + Sync;

async fn run_fixture(
    workers: usize,
    waf: Waf,
    args: crate::engine_options::EngineOptions,
    params: &[&str],
    answer: Arc<Answer>,
) -> Run {
    let sent = Arc::new(std::sync::Mutex::new(Sent::new()));
    let log = sent.clone();
    let app = Router::new().route(
        "/",
        get(move |Query(query): Query<HashMap<String, String>>| {
            // The injected parameter is the one whose value is not the default.
            let (name, value) = query
                .into_iter()
                .find(|(_, v)| v != "seed")
                .unwrap_or_default();
            let response = answer(&name, &value);
            *log.lock()
                .unwrap()
                .entry(name)
                .or_default()
                .entry(value)
                .or_default() += 1;
            async move { response }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = crate::spawn_test_server(listener, app);

    let query: Vec<String> = params.iter().map(|p| format!("{p}=seed")).collect();
    let mut target = parse_target(&format!("http://{addr}/?{}", query.join("&"))).unwrap();
    target.workers = workers;
    target.reflection_params = params
        .iter()
        .map(|p| Param {
            injection_context: Some(InjectionContext::Html(None)),
            marker_echoed: true,
            // Reorders the list: payloads without angle brackets come first.
            invalid_specials: (*p == "strips").then(|| vec!['<', '>']),
            ..Param::new(p.to_string(), "seed", Location::Query)
        })
        .collect();
    let stats = Arc::new(crate::waf::bypass::MutationStats::default());
    if waf != Waf::None {
        target.waf_info = Some(WafDetectionResult {
            detected: vec![WafFingerprint {
                waf_type: WafType::Cloudflare,
                confidence: 0.9,
                evidence: "header".into(),
            }],
            passive_baseline: (waf == Waf::Passive).then_some(200),
            ..Default::default()
        });
        target.waf_extra_delay_ms = 1;
        target.mutation_stats = Some(stats.clone());
    }
    let results = Arc::new(Mutex::new(Vec::new()));
    run_scanning(
        &target,
        Arc::new(args),
        ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0))),
    )
    .await;
    server.abort();
    let found = results.lock().await.clone();
    let sent = sent.lock().unwrap().clone();
    Run { found, sent, stats }
}

/// A page that removes markup: nothing fires, no echo budget trips.
fn stripped(value: &str) -> Response {
    let text: String = value.chars().filter(|c| c.is_alphanumeric()).collect();
    Html(format!("<html><body><p>{text}</p></body></html>")).into_response()
}

pub(super) fn missing(always: &Sent, switched: &Sent) -> Vec<(String, String)> {
    always
        .iter()
        .flat_map(|(name, values)| values.keys().map(move |v| (name, v)))
        .filter(|(name, v)| !switched.get(*name).is_some_and(|s| s.contains_key(*v)))
        .map(|(name, v)| (name.clone(), v.clone()))
        .collect()
}

#[tokio::test]
async fn a_waf_that_never_blocks_costs_what_no_waf_costs() {
    let answer = |_: &str, v: &str| stripped(v);
    let plain = scan(Waf::None, args(), &["q", "r"], answer).await;
    let passive = scan(Waf::Passive, args(), &["q", "r"], answer).await;
    let active = scan(Waf::Active, args(), &["q", "r"], answer).await;
    assert_eq!(passive.sent, plain.sent);
    assert!(active.sent["q"].len() > 2 * plain.sent["q"].len());
    assert!(!passive.bypass_ran() && active.bypass_ran());
}

/// Every way a WAF says no, seen first on one payload in the middle of the list.
#[tokio::test]
async fn the_first_block_restores_every_bypass_request() {
    let blocks: [(&str, Block); 5] = [
        ("403", || StatusCode::FORBIDDEN.into_response()),
        ("503", || StatusCode::SERVICE_UNAVAILABLE.into_response()),
        ("405", || StatusCode::METHOD_NOT_ALLOWED.into_response()),
        ("redirect", || {
            (StatusCode::FOUND, [("location", "/blocked")]).into_response()
        }),
        ("200 interstitial", || {
            Html("<title>Attention Required! | Cloudflare</title>").into_response()
        }),
    ];
    for (name, block) in blocks {
        let answer = move |_: &str, v: &str| {
            if v.to_ascii_lowercase().contains("<iframe") {
                block()
            } else {
                stripped(v)
            }
        };
        let always = scan(Waf::Active, args(), &["q", "r"], answer).await;
        let switched = scan(Waf::Passive, args(), &["q", "r"], answer).await;
        let lost = missing(&always.sent, &switched.sent);
        assert!(lost.is_empty(), "{name}: {} lost, {lost:?}", lost.len());
        assert!(switched.bypass_ran());
    }
}

/// Only the last payload of a phase's list is blocked. In the DOM phase that is
/// after the whole reflection list went out unblocked, so its variants are owed too.
#[tokio::test]
async fn a_block_in_the_last_batch_of_either_phase_still_switches() {
    let mut target = parse_target("http://127.0.0.1/?q=a").unwrap();
    target.reflection_params = vec![Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("q", "a", Location::Query)
    }];
    let (jobs, _) = generate_param_jobs(&target, &args(), None, &[]);
    let (reflection, dom) = (&jobs[0].1, &jobs[0].2);
    let dom_only = |p: &&String| !reflection.contains(p);
    let lasts = [
        reflection.last().unwrap().clone(),
        dom.iter().rfind(dom_only).unwrap().clone(),
    ];
    let blocks: [Block; 2] = [
        || StatusCode::FORBIDDEN.into_response(),
        || Html("<p>Cloudflare Ray ID: 8c1f0a2b3c4d5e6f</p>").into_response(),
    ];
    for last in lasts {
        for block in blocks {
            let last = last.clone();
            let answer = move |_: &str, v: &str| {
                if v == last { block() } else { stripped(v) }
            };
            let always = scan(Waf::Active, args(), &["q"], answer.clone()).await;
            let switched = scan(Waf::Passive, args(), &["q"], answer).await;
            assert!(switched.bypass_ran());
            let lost = missing(&always.sent, &switched.sent);
            assert!(lost.is_empty(), "{} lost, {lost:?}", lost.len());
            // Nor does any payload go out more often than it would have.
            let often = |(v, n): &(&String, &usize)| **n > always.sent["q"][*v];
            let again: Vec<_> = switched.sent["q"].iter().filter(often).collect();
            assert!(again.is_empty(), "{again:?}");
        }
    }
}

/// The early exits count from the switch on. Payloads escaped before it must not
/// use up the budget of the variants, in either phase, nor may a phase that had
/// already ended on its budget keep them from being sent.
///
/// One worker: a budget is checked after a whole batch, so with more, both runs
/// also send a few payloads past it, and not the same ones.
#[tokio::test]
async fn budgets_spent_before_the_switch_do_not_cost_variants() {
    let args = || crate::engine_options::EngineOptions {
        max_payloads_per_param: 0,
        ..args()
    };
    // Angle brackets are removed and quotes escaped, so encoded payloads are
    // echoed inert. Without a mutated list the scan sends those earlier.
    let answer = |_: &str, v: &str| {
        let v = v
            .replace(['<', '>'], "")
            .replace('&', "&amp;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;");
        Html(format!("<html><body><p>{v}</p></body></html>")).into_response()
    };
    let run = |waf, answer| scan_with(1, waf, args(), &["strips"], answer);
    let always = run(Waf::Active, answer).await;
    // The block arrives when the reflection budget is nearly spent, and after
    // everything was sent.
    let plain = run(Waf::None, answer).await.sent["strips"].len();
    for after in [plain * 9 / 20, plain] {
        let seen = Arc::new(AtomicUsize::new(0));
        let switched = scan_with(
            1,
            Waf::Passive,
            args(),
            &["strips"],
            move |name: &str, v: &str| {
                if seen.fetch_add(1, Ordering::Relaxed) + 1 == after {
                    StatusCode::FORBIDDEN.into_response()
                } else {
                    answer(name, v)
                }
            },
        )
        .await;
        assert!(switched.bypass_ran(), "after {after}");
        let mut lost = missing(&always.sent, &switched.sent);
        // Without one of these it is all in an encoding that the page leaves as it is.
        lost.retain(|(_, p)| p.contains(['<', '>', '"', '\'']));
        assert!(
            lost.is_empty(),
            "after {after}: {} lost, {lost:?}",
            lost.len()
        );
    }
}

/// The batch that shows the first block can also be the one that ends the DOM
/// phase: here a whole window is redirected. The variants are still owed.
#[tokio::test]
async fn a_first_block_that_also_trips_an_early_exit_still_switches() {
    let args = || crate::engine_options::EngineOptions {
        max_payloads_per_param: 150,
        ..args()
    };
    // 404 for everything: not a block, and no verdict the DOM phase can reuse.
    let missing_page = |_: &str, v: &str| (StatusCode::NOT_FOUND, stripped(v)).into_response();
    let always = scan(Waf::Active, args(), &["q"], missing_page).await;

    let mut target = parse_target("http://127.0.0.1/?q=a").unwrap();
    target.reflection_params = vec![Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("q", "a", Location::Query)
    }];
    let (jobs, _) = generate_param_jobs(&target, &args(), None, &[]);
    let (reflection, dom) = (jobs[0].1.len(), jobs[0].2.len());
    assert!(dom > 2 * DEFAULT_WORKERS, "{dom} DOM payloads");
    // The first payload goes alone, then a window ramps up; the one after it
    // is a single batch (`payload_chunk_size`).
    let from = reflection + 1 + DEFAULT_WORKERS;
    let seen = Arc::new(AtomicUsize::new(0));
    let switched = scan(Waf::Passive, args(), &["q"], move |name: &str, v: &str| {
        // Nor what asks for the elements that come back.
        let harmless = v.starts_with(crate::scanning::markers::open_marker());
        if !harmless
            && (from..from + DEFAULT_WORKERS).contains(&seen.fetch_add(1, Ordering::Relaxed))
        {
            (StatusCode::FOUND, [("location", "/blocked")]).into_response()
        } else {
            missing_page(name, v)
        }
    })
    .await;
    assert!(switched.bypass_ran());
    let lost = missing(&always.sent, &switched.sent);
    assert!(lost.is_empty(), "{} lost, {lost:?}", lost.len());
}

fn hold_bypass_back(ctx: &mut ScanWorkerCtx) -> Arc<WafSwitch> {
    let switch = Arc::new(WafSwitch {
        engaged: std::sync::atomic::AtomicBool::new(false),
        target: ctx.target.clone(),
        strategy: crate::waf::bypass::merge_strategies(&[&WafType::Cloudflare]),
        shared_payloads: vec![],
        lists: Default::default(),
    });
    ctx.waf_switch = Some(switch.clone());
    switch
}

/// Another parameter sees the first block while this one gets the answers that end
/// its reflection phase. What went out counts as sent all the same.
#[tokio::test]
async fn a_switch_in_the_batch_that_ends_the_phase_does_not_repeat_it() {
    use super::request_efficiency::{redirect_the_marker, worker};
    let (mut ctx, mut param, requests, server) = worker(true).await;
    redirect_the_marker(&mut ctx, &mut param, "miss");
    let switch = hold_bypass_back(&mut ctx);
    let other = tokio::spawn(async move {
        // The harmless value and 51 payloads, the last 20 of them at once.
        while requests.load(Ordering::Relaxed) < 40 {
            tokio::task::yield_now().await;
        }
        switch.engaged.store(true, Ordering::Relaxed);
    });
    let payloads: Vec<Payload> = (0..150).map(|i| Payload::new(format!("miss{i}"))).collect();
    let mut state = ParamScanState::default();
    let streak = std::sync::atomic::AtomicU32::new(0);
    ctx.run_reflection_phase(&param, payloads.clone(), &[], &mut state, &streak)
        .await;
    other.await.unwrap();
    server.abort();
    assert!(ctx.waf_engaged() && !state.bypass_applied);
    assert_eq!(state.reflection_sent, payloads[..51]);
}

/// The switch replaces the DOM list, but not a payload already known to run.
#[tokio::test]
async fn a_switch_between_the_phases_keeps_a_verified_payload() {
    use super::request_efficiency::{changed_payload, worker};
    let (mut ctx, param, requests, server) = worker(false).await;
    let switch = hold_bypass_back(&mut ctx);
    let payloads = vec![Payload::new(changed_payload())];
    let mut state = ParamScanState::default();
    let streak = std::sync::atomic::AtomicU32::new(0);
    ctx.run_reflection_phase(&param, payloads.clone(), &payloads, &mut state, &streak)
        .await;
    switch.engaged.store(true, Ordering::Relaxed);
    ctx.run_dom_phase(&param, payloads, &mut state, &streak)
        .await;
    server.abort();
    assert_eq!(state.local_results.len(), 1);
    assert_eq!(state.local_results[0].result_type, FindingType::Verified);
    assert_eq!(requests.load(Ordering::Relaxed), 1);
}

/// A filter that only a mutated payload gets past: found after the switch, not
/// without bypass.
#[tokio::test]
async fn a_bypass_variant_is_found_after_the_switch() {
    let answer = |_: &str, v: &str| {
        // An entity-encoded call is what the keyword rule misses.
        if v.chars().all(char::is_alphanumeric) || v.contains("&#97;lert(1)") {
            Html(format!("<html><body><p>{v}</p></body></html>")).into_response()
        } else {
            StatusCode::FORBIDDEN.into_response()
        }
    };
    let verified = |run: &Run| {
        run.found
            .iter()
            .filter(|r| r.result_type == FindingType::Verified)
            .map(|r| r.payload.clone())
            .collect::<Vec<_>>()
    };
    let plain = scan(Waf::None, args(), &["q"], answer).await;
    assert!(plain.found.is_empty(), "{:?}", plain.found);
    let always = verified(&scan(Waf::Active, args(), &["q"], answer).await);
    let switched = verified(&scan(Waf::Passive, args(), &["q"], answer).await);
    assert_eq!(always.len(), 1);
    assert_eq!(switched, always);
}

/// Statuses a harmless value gets as well are the application's, not a block.
#[tokio::test]
async fn a_status_the_parameter_always_returns_is_not_a_block() {
    let answer = |_: &str, v: &str| (StatusCode::NOT_FOUND, stripped(v)).into_response();
    let passive = scan(Waf::Passive, args(), &["q"], answer).await;
    assert!(!passive.bypass_ran());
}

/// Modes that ask for the full effort, or cannot see a block, never hold back.
#[tokio::test]
async fn deep_scan_and_evasion_do_not_hold_bypass_back() {
    type Set = fn(&mut crate::engine_options::EngineOptions);
    let modes: [Set; 2] = [|a| a.deep_scan = true, |a| a.waf_evasion = true];
    for set in modes {
        let mut args = args();
        args.max_payloads_per_param = 5;
        set(&mut args);
        let run = scan(Waf::Passive, args, &["q"], |_: &str, v: &str| stripped(v)).await;
        assert!(run.bypass_ran());
    }
}

/// `--waf-bypass off` stays off, block or not.
#[tokio::test]
async fn bypass_off_never_switches_on() {
    let off = || crate::engine_options::EngineOptions {
        waf_bypass: "off".to_string(),
        ..args()
    };
    let answer = |_: &str, v: &str| {
        if v.contains("<svg") {
            StatusCode::FORBIDDEN.into_response()
        } else {
            stripped(v)
        }
    };
    let plain = scan(Waf::None, off(), &["q"], answer).await;
    let passive = scan(Waf::Passive, off(), &["q"], answer).await;
    assert!(passive.stats.snapshot().variants.is_empty());
    // The values, not the counts: a detected WAF still turns DOM reuse off.
    assert!(passive.sent["q"].keys().eq(plain.sent["q"].keys()));
}

/// The payloads for the elements the application lets through are what the scan
/// knows best. The block that brings the bypass list must not take them away.
#[tokio::test]
async fn a_block_keeps_the_payloads_for_allowed_elements() {
    let answer = |_: &str, v: &str| {
        if v.starts_with("<body on") && !v.contains("onresize") {
            return StatusCode::FORBIDDEN.into_response();
        }
        let tags = v.matches('<').count();
        let allowed = tags == v.matches("<body").count() && (tags > 0 || !v.contains(['(', '&']));
        let shown = if allowed { v } else { "Not allowed" };
        Html(format!("<html><h1>{shown}</h1></html>")).into_response()
    };
    let run = scan_with(1, Waf::Passive, args(), &["q"], answer).await;
    assert!(run.bypass_ran());
    let found: Vec<&str> = run.found.iter().map(|f| &*f.payload).collect();
    assert_eq!(found, ["<body onresize=alert(1)>"]);
    let sent: usize = run.sent["q"].values().sum();
    assert!(sent < 90, "{sent}");
}
