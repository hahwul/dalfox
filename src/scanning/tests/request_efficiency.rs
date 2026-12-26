use super::*;
use axum::{Router, extract::Query, response::Html, routing::get};
use std::collections::HashMap;
use std::sync::atomic::AtomicUsize;

const VERIFIED: &str = "<svg onload=alert(1)>";
/// Removed by the test server from the payload it is in front of.
const CHANGED: &str = "x\"";
/// Echoed raw in `Location:` by the redirecting test server.
const LOCATION_ECHO: &str = "<svg onload=alert(2)>";

// Exercise the actual HTTP/verification pipeline with a fixed catalog so
// payload-generator changes cannot silently weaken the request-count checks.
pub(super) async fn worker(
    redirects: bool,
) -> (
    ScanWorkerCtx,
    Param,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let app = Router::new().route(
        "/",
        get(move |Query(params): Query<HashMap<String, String>>| {
            let count = count.clone();
            async move {
                count.fetch_add(1, Ordering::Relaxed);
                let q = params.get("q").map(String::as_str).unwrap_or_default();
                let q = match params.get("always") {
                    Some(miss) if q == markers::bracketed_marker() => miss.as_str(),
                    _ => q,
                };
                if redirects && q.starts_with("fail") {
                    return (
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        [(axum::http::header::LOCATION, String::new())],
                        Html(String::new()),
                    );
                }
                if redirects && (q.starts_with("miss") || q == LOCATION_ECHO) {
                    let next = if q == LOCATION_ECHO { q } else { "home" };
                    return (
                        axum::http::StatusCode::FOUND,
                        [(axum::http::header::LOCATION, format!("/n?next={next}"))],
                        Html(String::new()),
                    );
                }
                let changed = q.strip_prefix(CHANGED);
                let q = changed.unwrap_or(q);
                let body = if changed.is_some()
                    || q == VERIFIED
                    || q == "echo"
                    || q == markers::bracketed_marker()
                {
                    format!("<html><body>{q}</body></html>")
                } else {
                    "<html><body>filtered</body></html>".to_owned()
                };
                (
                    axum::http::StatusCode::OK,
                    [(axum::http::header::LOCATION, String::new())],
                    Html(body),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut target = parse_target(&format!("http://{addr}/?q=a")).unwrap();
    target.workers = crate::cmd::scan::DEFAULT_WORKERS;
    let param = Param::new("q".to_owned(), "a".to_owned(), Location::Query);
    let ctx = ScanWorkerCtx {
        args: Arc::new(integration_scan_args(false)),
        client: Arc::new(target.build_client_or_default()),
        target: Arc::new(target),
        results: Arc::new(Mutex::new(Vec::new())),
        found_params: Arc::new(RwLock::new(FoundParams {
            reflection: HashSet::new(),
            dom: HashSet::new(),
        })),
        findings_count: Arc::new(AtomicUsize::new(0)),
        pb: None,
        overall_pb: None,
        cancel: None,
        finding_tx: None,
        semaphore: Arc::new(Semaphore::new(1)),
        req_budget: Arc::new(Semaphore::new(crate::utils::semaphore_permits(
            crate::cmd::scan::DEFAULT_WORKERS,
        ))),
        params_done: None,
        waf_switch: None,
        shapes: Arc::default(),
        refused_tokens: Default::default(),
    };
    (ctx, param, requests, server)
}

/// Runs in the page, which does not show it as it was sent.
pub(super) fn changed_payload() -> String {
    let class = markers::class_marker();
    format!("{CHANGED}<svg onload=alert(1) class={class}>")
}

fn catalog() -> Vec<String> {
    catalog_of("miss")
}

/// The name of another handler for each `i`: payloads that are all alike would not all
/// be sent.
pub(super) fn handler(i: usize) -> String {
    let letter = |at: usize| char::from(b'a' + (at % 26) as u8);
    format!("onzz{}{}", letter(i / 26), letter(i))
}

/// Payloads the redirecting server redirects (`miss`) or fails on (`fail`).
fn catalog_of(miss: &str) -> Vec<String> {
    (0..150)
        .map(|i| format!("{miss}{i} {}=", handler(i)))
        .collect()
}

#[tokio::test]
async fn early_reflection_hit_uses_four_requests_including_probe() {
    let (ctx, param, requests, server) = worker(false).await;
    let mut payloads = catalog();
    payloads[1] = VERIFIED.to_owned();
    ctx.scan_param(param, payloads, vec![]).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert!(
        results
            .iter()
            .any(|r| r.result_type == FindingType::Verified)
    );
    assert_eq!(requests.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn early_dom_hit_uses_four_requests_including_probe() {
    let (ctx, param, requests, server) = worker(false).await;
    let mut payloads = catalog();
    payloads[1] = VERIFIED.to_owned();
    ctx.scan_param(param, vec![], payloads).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert!(
        results
            .iter()
            .any(|r| r.result_type == FindingType::Verified)
    );
    assert_eq!(requests.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn prefetched_verification_survives_an_earlier_reflection() {
    let (ctx, param, requests, server) = worker(false).await;
    let mut payloads = catalog();
    payloads[1] = "echo".to_owned();
    payloads[2] = VERIFIED.to_owned();
    // No DOM catalog: the V must come from the already-fetched reflection
    // response. Retrying that payload in a later phase cannot rescue it.
    ctx.scan_param(param, payloads, vec![]).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert!(
        results
            .iter()
            .any(|r| r.result_type == FindingType::Verified)
    );
    assert_eq!(requests.load(Ordering::Relaxed), 4);
    assert_eq!(
        results
            .iter()
            .filter(|r| r.result_type == FindingType::Verified)
            .count(),
        1
    );
}

#[tokio::test]
async fn prefetched_reflections_still_deduplicate() {
    let (ctx, param, requests, server) = worker(false).await;
    let mut payloads = catalog();
    payloads[1] = "echo".to_owned();
    payloads[2] = "echo".to_owned();
    ctx.scan_param(param, payloads, vec![]).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].result_type, FindingType::Reflected);
    assert_eq!(requests.load(Ordering::Relaxed), 4);
}

/// The page changes the payload, so it counts as no reflection, but it runs. The
/// DOM phase has that verdict already and must not go through its list first.
#[tokio::test]
async fn a_payload_verified_by_the_reflection_phase_ends_both() {
    let (ctx, param, requests, server) = worker(false).await;
    let changed = changed_payload();
    let mut payloads = catalog();
    payloads[1] = changed.clone();
    let mut dom = catalog();
    dom.reverse();
    dom.push(changed);
    ctx.scan_param(param, payloads, dom).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].result_type, FindingType::Verified);
    assert_eq!(requests.load(Ordering::Relaxed), 4);
}

#[tokio::test]
async fn dom_budget_preserves_prefetched_verification() {
    let (ctx, param, requests, server) = worker(true).await;
    let mut payloads = catalog();
    payloads[REDIRECT_STREAK_LIMIT as usize] = VERIFIED.to_owned();
    ctx.scan_param(param, vec![], payloads).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert!(
        results
            .iter()
            .any(|r| r.result_type == FindingType::Verified)
    );
    // 1 probe + batches of 1, 2, 4, 8, 16, 20; no further batch is needed.
    assert_eq!(requests.load(Ordering::Relaxed), 52);
}

#[tokio::test]
async fn dom_budget_still_stops_when_prefetched_responses_do_not_verify() {
    // The harmless value is redirected, or fails, like every other.
    for (miss, sent) in [("miss", 52), ("fail", 102)] {
        let (mut ctx, mut param, requests, server) = worker(true).await;
        redirect_the_marker(&mut ctx, &mut param, miss);
        ctx.scan_param(param, vec![], catalog_of(miss)).await;
        server.abort();
        assert!(ctx.results.lock().await.is_empty());
        // Batches of 1, 2, 4, 8, 16, 20 (and 1, 2, 4, 8, 16, 19 after a streak
        // of 64 at most) + 1 harmless value.
        assert_eq!(requests.load(Ordering::Relaxed), sent, "{miss}");
    }
}

/// A filter that answers attack payloads with a redirect or a server error, but
/// not harmless values, is no dead endpoint: a late payload may get past it.
#[tokio::test]
async fn a_filter_that_redirects_or_fails_payloads_keeps_the_dom_catalog() {
    for miss in ["miss", "fail"] {
        let (ctx, param, requests, server) = worker(true).await;
        let mut payloads = catalog_of(miss);
        payloads[140] = VERIFIED.to_owned();
        ctx.scan_param(param, vec![], payloads).await;
        server.abort();
        let results = ctx.results.lock().await;
        assert_eq!(results.len(), 1, "{miss}");
        assert_eq!(results[0].result_type, FindingType::Verified);
        // The probe already told what a harmless value gets.
        assert_eq!(requests.load(Ordering::Relaxed), 151, "{miss}");
    }
}

#[tokio::test]
async fn deep_scan_keeps_the_full_unsuccessful_catalog() {
    let (mut ctx, param, requests, server) = worker(true).await;
    Arc::make_mut(&mut ctx.args).deep_scan = true;
    ctx.scan_param(param, vec![], catalog()).await;
    server.abort();
    assert!(ctx.results.lock().await.is_empty());
    assert_eq!(requests.load(Ordering::Relaxed), 151);
}

/// Make the test server answer the harmless marker like a `miss` payload.
pub(super) fn redirect_the_marker(ctx: &mut ScanWorkerCtx, param: &mut Param, miss: &str) {
    let target = Arc::make_mut(&mut ctx.target);
    target.url.query_pairs_mut().append_pair("always", miss);
    param.marker_echoed = true;
}

#[tokio::test]
async fn reflection_phase_stops_on_a_redirect_streak() {
    let (mut ctx, mut param, requests, server) = worker(true).await;
    redirect_the_marker(&mut ctx, &mut param, "miss");
    ctx.scan_param(param, catalog(), vec![]).await;
    server.abort();
    assert!(ctx.results.lock().await.is_empty());
    // Batches of 1, 2, 4, 8, 16, 20 + 1 harmless value.
    assert_eq!(requests.load(Ordering::Relaxed), 52);
}

/// A filter that redirects attack payloads but not harmless values is not a
/// redirecting endpoint: a late payload may get past it.
#[tokio::test]
async fn a_filter_that_redirects_payloads_keeps_the_reflection_catalog() {
    let (ctx, param, requests, server) = worker(true).await;
    let mut payloads = catalog();
    payloads[140] = VERIFIED.to_owned();
    ctx.scan_param(param, payloads, vec![]).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert!(
        results
            .iter()
            .any(|r| r.result_type == FindingType::Verified)
    );
    // Probe + whole catalog + 1 and 27 to ask which elements pass, and 1 for the page
    // without any; the probe already told what a harmless value gets.
    assert_eq!(requests.load(Ordering::Relaxed), 180);
}

#[tokio::test]
async fn a_rendered_response_resets_the_reflection_redirect_streak() {
    let (mut ctx, mut param, requests, server) = worker(true).await;
    redirect_the_marker(&mut ctx, &mut param, "miss");
    let mut payloads = catalog();
    payloads[40] = "rendered".to_owned();
    payloads[60] = VERIFIED.to_owned();
    ctx.scan_param(param, payloads, vec![]).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert!(
        results
            .iter()
            .any(|r| r.result_type == FindingType::Verified)
    );
    // Batches up to 101 + 1 harmless value, before any element is asked for.
    assert_eq!(requests.load(Ordering::Relaxed), 102);
}

#[tokio::test]
async fn a_location_echo_inside_the_redirect_streak_is_still_reported() {
    let (mut ctx, param, _, server) = worker(true).await;
    // Small batches, so the limit itself (not batch rounding) covers the echo.
    Arc::make_mut(&mut ctx.target).workers = 1;
    let mut payloads = catalog();
    payloads[REDIRECT_STREAK_LIMIT as usize - 1] = LOCATION_ECHO.to_owned();
    ctx.scan_param(param, payloads, vec![]).await;
    server.abort();
    let results = ctx.results.lock().await;
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].result_type, FindingType::Reflected);
}

#[tokio::test]
async fn deep_scan_keeps_the_full_reflection_catalog_on_redirects() {
    let (mut ctx, mut param, requests, server) = worker(true).await;
    redirect_the_marker(&mut ctx, &mut param, "miss");
    Arc::make_mut(&mut ctx.args).deep_scan = true;
    ctx.scan_param(param, catalog(), vec![]).await;
    server.abort();
    // The marker probe, the numeric probe, then every payload.
    assert_eq!(requests.load(Ordering::Relaxed), 152);
}

/// The limit may only cut payloads whose `Location:` echo an earlier payload
/// already covers: for each redirect-side escaper, if any payload of a context
/// survives it byte-exact, one inside the limit must too.
#[test]
fn redirect_streak_window_samples_every_location_echo() {
    fn escape(p: &str, keep: &str) -> String {
        p.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || keep.contains(c) {
                    c.to_string()
                } else {
                    urlencoding::encode(&c.to_string()).into_owned()
                }
            })
            .collect()
    }
    // JS encodeURI; WHATWG query set; HTML-ish `<>"'` only.
    let escapers = [
        ";,/?:@&=+$-_.!~*'()#",
        ";,/?:@&=+$-_.!~*()[]{}|\\^`",
        " ;,/?:@&=+$-_.!~*()[]{}|\\^`#%",
    ];
    let args = crate::engine_options::EngineOptions::default();
    for location in [Location::Query, Location::Body] {
        for context in [
            None,
            Some(InjectionContext::Html(None)),
            Some(InjectionContext::AttributeUrl(None)),
            Some(InjectionContext::Attribute(None)),
            Some(InjectionContext::Attribute(Some(
                crate::parameter_analysis::DelimiterType::DoubleQuote,
            ))),
            Some(InjectionContext::Javascript(None)),
        ] {
            let mut target = parse_target("http://127.0.0.1/?q=a").unwrap();
            target.reflection_params.push(Param {
                injection_context: context.clone(),
                ..Param::new("q".to_owned(), "a".to_owned(), location.clone())
            });
            let (jobs, _) = generate_param_jobs(&target, &args, None, &[]);
            for keep in escapers {
                let first = jobs[0].1.iter().position(|p| {
                    let header = format!("HTTP 302 Location: /n?next={}", escape(p, keep));
                    header.contains(p.as_str())
                        && check_reflection::classify_reflection(&header, p).is_some()
                });
                assert!(
                    first.is_none_or(|i| i < REDIRECT_STREAK_LIMIT as usize),
                    "{location:?} {context:?} {keep:?}: first echo at {first:?}"
                );
            }
        }
    }
}

#[test]
fn growing_batches_never_exceed_previous_request_cost_at_any_stop_position() {
    for concurrency in 1..=crate::cmd::scan::MAX_PER_PARAM_CONCURRENCY {
        let mut completed = 0;
        for stop_after in 1usize..=512 {
            if completed < stop_after {
                let chunk = payload_chunk_size(completed, concurrency);
                assert!((1..=concurrency).contains(&chunk));
                completed += chunk;
            }
            let previous_cost = 1 + (stop_after - 1).div_ceil(concurrency) * concurrency;
            assert!(completed <= previous_cost);
        }
    }
}
