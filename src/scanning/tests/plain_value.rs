//! A parameter that takes letters and digits only gets a sample of the catalog.

use super::*;
use axum::{Router, extract::Query, response::Html, routing::get};
use std::collections::HashMap;

/// Scan `q`, which the active probe found to be plain, on a page that shows
/// `check(q)`. Returns the findings and the number of values sent.
async fn scan(
    check: fn(&str) -> String,
    set: fn(&mut crate::engine_options::EngineOptions),
) -> (Vec<crate::scanning::result::Result>, usize) {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let app = Router::new().route(
        "/",
        get(move |Query(params): Query<HashMap<String, String>>| {
            count.fetch_add(1, Ordering::Relaxed);
            let shown = check(params.get("q").map_or("", String::as_str));
            async move {
                Html(format!(
                    "<!doctype html><html><body><h1>{shown}</h1></body></html>"
                ))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut target = parse_target(&format!("http://{addr}/?q=7")).unwrap();
    target.reflection_params = vec![Param {
        injection_context: Some(InjectionContext::Html(None)),
        plain_only: true,
        ..Param::new("q", "7", Location::Query)
    }];
    let mut args = integration_scan_args(false);
    set(&mut args);
    let results = Arc::new(Mutex::new(Vec::new()));
    run_scanning(
        &target,
        Arc::new(args),
        ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0))),
    )
    .await;
    server.abort();
    let found = results.lock().await.clone();
    (found, hits.load(Ordering::Relaxed))
}

/// `^\w+$`, or an error page.
fn word(q: &str) -> String {
    match q.chars().all(|c| c.is_alphanumeric()) {
        true => q.to_string(),
        false => "invalid".to_string(),
    }
}

#[tokio::test]
async fn a_sample_without_a_trace_is_all_that_is_sent() {
    let (found, sent) = scan(word, |_| {}).await;
    assert!(found.is_empty());
    assert!(sent <= PLAIN_VALUE_SAMPLE + 5, "sent {sent}");
}

#[tokio::test]
async fn a_payload_that_comes_back_brings_the_catalog_with_it() {
    fn escapes_img(q: &str) -> String {
        match q.starts_with("<img") {
            true => q.replace('<', "&lt;").replace('>', "&gt;"),
            false => word(q),
        }
    }
    let (_, sent) = scan(escapes_img, |_| {}).await;
    assert!(sent > 200, "sent {sent}");
}

#[tokio::test]
async fn the_whole_catalog_is_sent_when_it_was_asked_for() {
    let (_, sent) = scan(word, |a| a.deep_scan = true).await;
    assert!(sent > 200, "sent {sent}");
}
