//! The small budget for parameters proven to escape everything, attacked with
//! endpoints that encode `<>"'` in the bulk probe and are exploitable anyway.

use super::*;
use crate::cmd::scan::DEFAULT_WORKERS;
use axum::{Router, extract::Query, response::Html, routing::get};
use std::collections::HashMap;

fn escape(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// Serve `page` with `@` replaced by `render(q)`, probe `q` the way a scan
/// does, scan it, and return the findings and every value `q` was sent.
async fn scan(
    page: &'static str,
    workers: usize,
    render: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
) -> (Vec<crate::scanning::result::Result>, Vec<String>) {
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    let app = Router::new().route(
        "/",
        get(move |Query(params): Query<HashMap<String, String>>| {
            let q = params.get("q").cloned().unwrap_or_default();
            log.lock().unwrap().push(q.clone());
            let body = page.replace('@', &render(&q));
            async move { Html(format!("<!doctype html><html><body>{body}</body></html>")) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut target = parse_target(&format!("http://{addr}/?q=a")).unwrap();
    target.workers = workers;
    let marked = page.replace('@', markers::bracketed_marker());
    let param = crate::parameter_analysis::active_probe_param(
        &target,
        Param::new("q", "a", Location::Query)
            .with_reflection_analysis(&marked)
            .with_framework_sink(&marked),
        Arc::new(Semaphore::new(4)),
    )
    .await;
    let filter = param.filter.clone().expect("a bulk-probe verdict");
    for c in ['<', '>', '"', '\''] {
        assert!(filter.encoded.contains(&c), "{c} in {filter:?}");
    }
    target.reflection_params = vec![param];
    seen.lock().unwrap().clear();

    let results = Arc::new(Mutex::new(Vec::new()));
    let args = crate::engine_options::EngineOptions {
        // The default encoders: their variants push late shapes further back.
        encoders: crate::engine_options::EngineOptions::default().encoders,
        ..integration_scan_args(false)
    };
    run_scanning(
        &target,
        Arc::new(args),
        ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0))),
    )
    .await;
    server.abort();
    let sent = seen.lock().unwrap().clone();
    let found = results.lock().await.clone();
    (found, sent)
}

fn verified(found: &[crate::scanning::result::Result]) -> bool {
    found.iter().any(|r| r.result_type == FindingType::Verified)
}

#[tokio::test]
async fn a_full_escaper_is_retired_on_the_small_budget() {
    for page in ["<h1>Results for @</h1>", "<title>@</title><p>@</p>"] {
        let (found, sent) = scan(page, DEFAULT_WORKERS, escape).await;
        assert!(found.is_empty());
        // The normal budget cannot stop before 256.
        assert!(sent.len() < 200, "{page}: sent {}", sent.len());
        for tag in ["<math", "<dialog", "<x-a", "</title", "<animate", "<iframe"] {
            assert!(
                sent.iter().any(|p| p.to_ascii_lowercase().contains(tag)),
                "{tag} never tried"
            );
        }
    }
}

/// An allow-list escaper (Bleach-style): a lone `<>` is encoded, one tag is not.
/// Each of these tags first shows up after the small budget is spent.
#[tokio::test]
async fn a_tag_the_escaper_lets_through_is_still_found() {
    // Small batches too: a full window of 50 rounds the budget up.
    for workers in [DEFAULT_WORKERS, 4] {
        for tag in ["<math>", "<dialog ", "<x-a "] {
            let (found, sent) = scan("<h1>@</h1>", workers, move |q| {
                if q.starts_with(tag) {
                    q.to_string()
                } else {
                    escape(q)
                }
            })
            .await;
            assert!(verified(&found), "{tag}: {} sent, {found:?}", sent.len());
        }
    }
}

/// `replace('<', '&lt;')` without a global flag: the bulk probe carries each
/// character once and reads fully encoded, a second `<` stays raw.
#[tokio::test]
async fn an_escaper_that_stops_after_the_first_match_is_still_found() {
    fn escape_first(v: &str) -> String {
        v.replacen('<', "&lt;", 1)
            .replacen('>', "&gt;", 1)
            .replacen('"', "&quot;", 1)
            .replacen('\'', "&#39;", 1)
    }
    let (found, sent) = scan("<h1>@</h1>", DEFAULT_WORKERS, escape_first).await;
    assert!(verified(&found), "{} sent, {found:?}", sent.len());
}

/// Sinks where the escaped echo itself fires.
#[tokio::test]
async fn an_escaped_echo_in_a_decoding_sink_is_still_found() {
    for page in [
        r#"<iframe srcdoc="@"></iframe>"#,
        r#"<h1>@</h1><a href="@">next</a>"#,
        r#"<h1>@</h1><div v-html="@"></div>"#,
        r#"<div v-html="'@'"></div>"#,
        r#"<div x-html="'@'"></div>"#,
        r#"<div ng-bind-html="'@'"></div>"#,
        r#"<p>x</p><div data-bind="html: '@'"></div>"#,
        r#"<h1>@</h1><button onclick="go('@')">go</button>"#,
    ] {
        let (found, sent) = scan(page, DEFAULT_WORKERS, escape).await;
        assert!(!found.is_empty(), "{page}: {} sent", sent.len());
        if page.contains("html") {
            // What is reported has to be what runs there.
            assert!(found[0].payload.starts_with("<img "), "{page}: {found:?}");
        }
    }
    let text = r#"<h1>@</h1><div data-bind="text: 'html: @'"></div>"#;
    assert!(scan(text, DEFAULT_WORKERS, escape).await.0.is_empty());
}

#[tokio::test]
async fn a_full_escaper_in_an_attribute_costs_less_than_the_normal_budget() {
    let page = r#"<input name="q" value="@">"#;
    let (found, sent) = scan(page, DEFAULT_WORKERS, escape).await;
    assert!(found.is_empty());
    // 484 on the normal budget; `javascript:` payloads count toward neither.
    assert!(sent.len() < 350, "sent {}", sent.len());
}

/// Everything the proof is not tried on keeps the normal budget.
#[tokio::test]
async fn only_plain_fully_encoded_params_are_candidates() {
    use crate::parameter_analysis::{DelimiterType, FilterFingerprint};
    let (mut ctx, param, _, server) = super::request_efficiency::worker(false).await;
    server.abort();
    let filter = |encoded: &str, allowed: &str| {
        Some(FilterFingerprint {
            allowed: allowed.chars().collect(),
            encoded: encoded.chars().collect(),
            blocked: vec![],
            escaped: vec![],
        })
    };
    let plain = Param {
        injection_context: Some(InjectionContext::Html(None)),
        filter: filter("<>\"'", "()"),
        ..param
    };
    assert!(ctx.escaper_candidate(&plain));
    assert!(ctx.escaper_candidate(&Param {
        injection_context: Some(InjectionContext::Attribute(Some(
            DelimiterType::DoubleQuote
        ))),
        ..plain.clone()
    }));

    let refused = [
        Param {
            filter: None,
            ..plain.clone()
        },
        Param {
            filter: filter("<>\"", "'"),
            ..plain.clone()
        },
        Param {
            injection_context: None,
            ..plain.clone()
        },
        Param {
            injection_context: Some(InjectionContext::Html(Some(DelimiterType::Comment))),
            ..plain.clone()
        },
        Param {
            injection_context: Some(InjectionContext::Javascript(None)),
            ..plain.clone()
        },
        Param {
            injection_context: Some(InjectionContext::AttributeUrl(None)),
            ..plain.clone()
        },
        Param {
            framework_sink: Some("v-html".into()),
            ..plain.clone()
        },
        Param {
            in_js_exec_sink: true,
            ..plain.clone()
        },
        Param {
            pre_encoding: Some("2url".into()),
            ..plain.clone()
        },
        Param {
            xml_namespace_candidate: Some("root".into()),
            ..plain.clone()
        },
    ];
    for p in &refused {
        assert!(!ctx.escaper_candidate(p), "{p:?}");
    }

    type Set = fn(&mut crate::engine_options::EngineOptions);
    let modes: [Set; 3] = [
        |a| a.deep_scan = true,
        |a| a.sxss = true,
        |a| a.only_custom_payload = true,
    ];
    let args = ctx.args.clone();
    for set in modes {
        ctx.args = args.clone();
        set(Arc::make_mut(&mut ctx.args));
        assert!(!ctx.escaper_candidate(&plain));
    }
}

/// A sanitizer that drops some tags and escapes the rest is not a full escaper,
/// so a payload deep in the normal window keeps its chance, seen tag or not.
#[tokio::test]
async fn one_dropped_tag_restores_the_normal_budget() {
    let (_, all) = scan("<h1>@</h1>", DEFAULT_WORKERS, |q| {
        escape(&q.replace("<img", ""))
    })
    .await;
    assert!(all.len() > 250, "sent {}", all.len());
    let late = all[200..250]
        .iter()
        .find(|p| p.to_ascii_lowercase().starts_with("<svg"))
        .expect("an <svg> payload late in the window")
        .clone();
    let (found, _) = scan("<h1>@</h1>", DEFAULT_WORKERS, move |q| {
        if q == late {
            q.to_string()
        } else {
            escape(&q.replace("<img", ""))
        }
    })
    .await;
    assert!(verified(&found));
}
