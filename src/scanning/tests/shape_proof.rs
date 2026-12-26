//! The proof that a parameter changes every character a payload needs, attacked
//! with endpoints that do so in the bulk probe and are exploitable anyway.

use super::*;
use crate::cmd::scan::DEFAULT_WORKERS;
use axum::{Router, extract::Query, http::StatusCode, response::Html, routing::get};
use base64::Engine;
use std::collections::HashMap;

pub(in crate::scanning) fn escape(v: &str) -> String {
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
    scan_with(page, workers, render, |_| 200).await
}

/// [`scan`] with the status that `status(q)` gives.
async fn scan_with(
    page: &'static str,
    workers: usize,
    render: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
    status: impl Fn(&str) -> u16 + Clone + Send + Sync + 'static,
) -> (Vec<crate::scanning::result::Result>, Vec<String>) {
    let (param, found, sent) = scan_any(page, workers, render, status, |_| ()).await;
    let filter = param.filter.as_ref().expect("a bulk-probe verdict");
    assert!(
        param.sealed.copies > 0 || !filter.allowed.contains(&'<'),
        "{filter:?}"
    );
    (found, sent)
}

/// [`scan_with`], whatever the probe says of the parameter, after `change`.
pub(in crate::scanning) async fn scan_any(
    page: &'static str,
    workers: usize,
    render: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
    status: impl Fn(&str) -> u16 + Clone + Send + Sync + 'static,
    change: impl Fn(&mut Param),
) -> (Param, Vec<crate::scanning::result::Result>, Vec<String>) {
    let param = Param::new("q", "a", Location::Query);
    scan_param(&param, page, workers, render, status, change).await
}

fn scan_args() -> crate::engine_options::EngineOptions {
    crate::engine_options::EngineOptions {
        // The default encoders: their variants push late shapes further back.
        encoders: crate::engine_options::EngineOptions::default().encoders,
        ..integration_scan_args(false)
    }
}

/// [`scan_any`] for a parameter that is `param` before the probe.
async fn scan_param(
    param: &Param,
    page: &'static str,
    workers: usize,
    render: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
    status: impl Fn(&str) -> u16 + Clone + Send + Sync + 'static,
    change: impl Fn(&mut Param),
) -> (Param, Vec<crate::scanning::result::Result>, Vec<String>) {
    let args = scan_args();
    scan_param_with(param, page, workers, render, status, change, args).await
}

async fn scan_param_with(
    param: &Param,
    page: &'static str,
    workers: usize,
    render: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
    status: impl Fn(&str) -> u16 + Clone + Send + Sync + 'static,
    change: impl Fn(&mut Param),
    args: crate::engine_options::EngineOptions,
) -> (Param, Vec<crate::scanning::result::Result>, Vec<String>) {
    // Compile the router and the full async fixture once for all callbacks.
    run_fixture(
        param,
        page,
        workers,
        Arc::new(render),
        Arc::new(status),
        &change,
        args,
    )
    .await
}

async fn run_fixture(
    param: &Param,
    page: &'static str,
    workers: usize,
    render: Arc<dyn Fn(&str) -> String + Send + Sync>,
    status: Arc<dyn Fn(&str) -> u16 + Send + Sync>,
    change: &dyn Fn(&mut Param),
    args: crate::engine_options::EngineOptions,
) -> (Param, Vec<crate::scanning::result::Result>, Vec<String>) {
    let marker = markers::bracketed_marker();
    let marked = page.replace(
        '@',
        &render(&crate::encoding::pre_encoding::apply_pre_encoding(
            marker,
            &param.pre_encoding,
        )),
    );
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = seen.clone();
    let app = Router::new().route(
        "/",
        get(move |Query(params): Query<HashMap<String, String>>| {
            let q = params.get("q").cloned().unwrap_or_default();
            log.lock().unwrap().push(q.clone());
            let body = page.replace('@', &render(&q));
            let status = StatusCode::from_u16(status(&q)).unwrap();
            async move {
                let page = format!("<!doctype html><html><body>{body}</body></html>");
                let next = format!("/next?q={}", urlencoding::encode(&q));
                let headers = status.is_redirection().then_some([("location", next)]);
                (
                    status,
                    headers.map(axum::response::AppendHeaders),
                    Html(page),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = crate::spawn_test_server(listener, app);

    let mut target = parse_target(&format!("http://{addr}/?q=a")).unwrap();
    target.workers = workers;
    let mut param = crate::parameter_analysis::active_probe_param(
        &target,
        (param.clone())
            .with_reflection_analysis(&marked)
            .with_framework_sink(&marked),
        Arc::new(Semaphore::new(4)),
    )
    .await;
    change(&mut param);
    target.reflection_params = vec![param.clone()];
    seen.lock().unwrap().clear();

    let results = Arc::new(Mutex::new(Vec::new()));
    run_scanning(
        &target,
        Arc::new(args),
        ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0))),
    )
    .await;
    server.abort();
    let sent = seen.lock().unwrap().clone();
    let found = results.lock().await.clone();
    (param, found, sent)
}

pub(super) fn verified(found: &[crate::scanning::result::Result]) -> bool {
    found.iter().any(|r| r.result_type == FindingType::Verified)
}

#[tokio::test]
async fn a_full_escaper_is_retired_on_the_small_budget() {
    for page in ["<h1>Results for @</h1>", "<title>@</title><p>@</p>"] {
        let (found, sent) = scan(page, DEFAULT_WORKERS, escape).await;
        assert!(found.is_empty());
        assert!(sent.len() < 110, "{page}: sent {}", sent.len());
        for tag in ["<math", "<dialog", "<x-a", "</title", "<animate", "<iframe"] {
            assert!(
                sent.iter().any(|p| p.to_ascii_lowercase().contains(tag)),
                "{tag} never tried"
            );
        }
    }
}

/// Each payload in the address of a frame is worth a report, but not a request of
/// its own.
#[tokio::test]
async fn an_address_that_a_frame_can_read_is_reported_without_the_catalog() {
    for page in [
        "<iframe src=\"/frame?u=@\"></iframe>",
        "<h1>@</h1><script src=\"/track.js?q=@\"></script>",
    ] {
        let percent = |q: &str| urlencoding::encode(q).into_owned();
        let (found, sent) = scan(page, DEFAULT_WORKERS, percent).await;
        assert!(!found.is_empty() && !verified(&found), "{page}: {found:?}");
        assert!(sent.len() < 120, "{page}: sent {}", sent.len());
    }
    // The way out of the address is still found.
    let (found, _) = scan("<embed src=\"/frame?u=@\">", DEFAULT_WORKERS, |q| {
        if q.contains("<math") || q.contains("<svg") {
            q.to_string()
        } else {
            escape(q)
        }
    })
    .await;
    assert!(verified(&found), "{found:?}");
}

/// An allow-list escaper (Bleach-style): a lone `<>` is encoded, one tag is not.
#[tokio::test]
async fn a_tag_the_escaper_lets_through_is_still_found() {
    // Small batches too: a full window of 50 rounds the budget up.
    for workers in [DEFAULT_WORKERS, 4] {
        for tag in ["math|mi", "dialog|form|button", "x-a"] {
            let one_tag = move |q: &str| {
                let allowed = regex::Regex::new(&format!("</?(?:{tag})\\b[^<>]*>?")).unwrap();
                let mut shown = String::new();
                let mut rest = 0;
                for tag in allowed.find_iter(q) {
                    shown += &(escape(&q[rest..tag.start()]) + tag.as_str());
                    rest = tag.end();
                }
                shown + &escape(&q[rest..])
            };
            let (found, sent) = scan("<h1>@</h1>", workers, one_tag).await;
            assert!(verified(&found), "{tag}: {} sent, {found:?}", sent.len());
        }
    }
}

/// A filter that looks for words: it escapes the whole value if one is in it, and
/// a `<` without a tag. The bulk probe comes back escaped in every copy.
#[tokio::test]
async fn a_filter_that_knows_some_words_only_is_still_found() {
    let filter = |refused: &'static str| {
        let refused = regex::Regex::new(&format!("(?i){refused}|<[^a-z/!]")).unwrap();
        move |q: &str| match refused.is_match(q) {
            true => escape(q),
            false => q.to_string(),
        }
    };
    // Every tag payload for an attribute that is in the first ones calls `alert(`.
    for refused in [
        r"alert\(",
        r"\w\(",
        "alert|confirm",
        "onload|onerror|onclick|onmouse|onfocus|onblur|onkey|script",
        r"<(script|img|svg|iframe)|alert\(",
        r"\s|script",
        "onload|onerror|onclick|onmouse|onfocus|onblur|onkey|script|alert|confirm",
    ] {
        for page in [
            r#"<input value="@">"#,
            "<h1>@</h1>",
            r#"<h1>@</h1><input value="@">"#,
        ] {
            let (found, sent) = scan(page, DEFAULT_WORKERS, filter(refused)).await;
            assert!(
                !found.is_empty(),
                "{refused} in {page}: {} sent",
                sent.len()
            );
        }
    }
}

/// Samples that came back harmless where they are, but not as the bulk probe did.
#[tokio::test]
async fn a_sample_that_gets_further_than_the_probe_calls_for_the_catalog() {
    // Only `</textarea><script>…` gets out: the sample with `<script>` stays in.
    const EVENTS: &str = r"on(abort|blur|change|click|dblclick|error|focus|key\w+|load|mouse\w+|reset|resize|select|submit|unload)\b";
    let events = regex::Regex::new(&format!(r"(?i)[;|{{}}\\]|{EVENTS}|<[^a-z/!]")).unwrap();
    let words = move |q: &str| match events.is_match(q) {
        true => escape(q),
        false => q.to_string(),
    };
    for page in ["<textarea>@</textarea>", "<title>@</title>"] {
        let (found, sent) = scan(page, DEFAULT_WORKERS, words.clone()).await;
        assert!(verified(&found), "{page}: {} sent", sent.len());
    }
    // A `<script>` takes the attribute, but runs only some handlers.
    let first_quote = |q: &str| q.replace('<', "&lt;").replacen('"', "&quot;", 1);
    let page = r#"<script src="/x.js?q=@"></script>"#;
    let (found, sent) = scan(page, DEFAULT_WORKERS, first_quote).await;
    assert!(verified(&found), "{sent:#?}");
    // Without the usual names, and without the syntax that hides them.
    let calls = regex::Regex::new(r"[;|{}\\]|alert|prompt|confirm|<[^a-z/!]").unwrap();
    let words = move |q: &str| match calls.is_match(q) {
        true => escape(q),
        false => q.to_string(),
    };
    let page = r#"<script type="application/json">{"q":"@"}</script>"#;
    let (found, sent) = scan(page, DEFAULT_WORKERS, words).await;
    assert!(verified(&found), "{} sent, {found:?}", sent.len());
}

/// A slug of the value always has all of its letters. The copy that lost a word is
/// the one to look at.
#[tokio::test]
async fn a_harmless_copy_does_not_speak_for_the_others() {
    let words = regex::Regex::new("(?i)onload|onerror|onclick|onmouse\\w*|onfocus|script").unwrap();
    let no_tag = regex::Regex::new("<([^a-z/!])").unwrap();
    let render = move |q: &str| {
        let slug: String = q.chars().filter(|c| c.is_alphanumeric()).collect();
        let kept = no_tag.replace_all(q, "&lt;$1");
        let kept = words.replace_all(&kept, "");
        format!("{kept}<i class=\"q-{slug}\"></i>")
    };
    let (found, sent) = scan("<h1>@</h1>", DEFAULT_WORKERS, render).await;
    assert!(!found.is_empty(), "{} sent", sent.len());

    // Nothing gets through: no matter which word is gone.
    let escapes = |q: &str| {
        let slug: String = q.chars().filter(|c| c.is_alphanumeric()).collect();
        let kept = escape(&q.replace("onload", ""));
        format!("{kept}<i class=\"q-{slug}\"></i>")
    };
    let (found, sent) = scan("<h1>@</h1>", DEFAULT_WORKERS, escapes).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 110, "{} sent", sent.len());
}

/// The probe is longer than most payloads: a limit may have been all it met.
#[tokio::test]
async fn a_length_limit_that_escapes_is_still_found() {
    for (limit, page) in [(21, "<h1>@</h1>"), (28, r#"<input value="@">"#)] {
        let render = move |q: &str| match q.len() <= limit {
            true => q.to_string(),
            false => escape(q),
        };
        let (found, sent) = scan(page, DEFAULT_WORKERS, render).await;
        assert!(verified(&found), "{limit}: {} sent", sent.len());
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
    assert!(sent.len() < 110, "sent {}", sent.len());
    for shape in ["&#x", "</script", "\" on"] {
        assert!(
            sent.iter().any(|p| p.contains(shape)),
            "{shape} never tried"
        );
    }
    // Of no use in a value that is no address.
    assert!(!sent.iter().any(|p| p.starts_with("javascript:")));
}

/// Strings in a script, as `json_encode` and as `addslashes` write them.
#[tokio::test]
async fn a_value_without_quotes_that_nothing_ends_is_retired() {
    let encode = |q: &str| urlencoding::encode(q).into_owned();
    let (found, sent) = scan("<form><input name=s value=@></form>", 4, encode).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 160, "{} payloads", sent.len());
    // Nor where the server drops the white space and escapes the rest.
    let escape_all = |q: &str| escape(&q.split_ascii_whitespace().collect::<String>());
    let page = "<input name=s value=@><p>Results</p>";
    let (found, sent) = scan(page, 4, escape_all).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 160, "{} payloads", sent.len());
}

#[tokio::test]
async fn white_space_that_a_filter_forgets_ends_a_value_without_quotes() {
    let page = "<form><input name=s value=@></form>";
    for forgotten in ["\t\n\x0c", "\n\x0c", "\x0c"] {
        let render = move |q: &str| {
            let is_kept = |c: &char| !c.is_ascii_whitespace() || forgotten.contains(*c);
            escape(&q.chars().filter(is_kept).collect::<String>())
        };
        let (found, sent) = scan(page, 4, render).await;
        assert!(verified(&found), "{forgotten:?}: {} payloads", sent.len());
        assert!(sent.len() < 80, "{forgotten:?}: {} payloads", sent.len());
    }
}

#[tokio::test]
async fn a_sealed_js_string_costs_less_than_the_normal_budget() {
    fn json(v: &str) -> String {
        v.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('<', "\\u003c")
            .replace('\'', "\\u0027")
    }
    let page = r#"<script>var q = "@";</script>"#;
    let (found, sent) = scan(page, DEFAULT_WORKERS, json).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 110, "sent {}", sent.len());

    // PHP: `<` stays, and so does it in an attribute.
    let php = |v: &str| {
        v.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('/', "\\/")
    };
    let (found, sent) = scan(page, DEFAULT_WORKERS, php).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 110, "sent {}", sent.len());

    let stripped = |v: &str| json(v).replace("\\u003c", "").replace('>', "");
    let (found, sent) = scan(page, DEFAULT_WORKERS, stripped).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 110, "sent {}", sent.len());
}

/// A filter that escapes all ways out of the string but one.
#[tokio::test]
async fn a_way_out_of_a_js_string_that_is_not_escaped_is_still_found() {
    let page = r#"<script>f([{q: "@"}]);</script>"#;
    let (found, sent) = scan(page, DEFAULT_WORKERS, |v| match v.starts_with("\"}") {
        true => v.to_string(),
        false => v
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('<', "\\u003c"),
    })
    .await;
    assert!(!found.is_empty(), "{} sent", sent.len());
}

/// An error page that shows the value is the page of the parameter, not a block:
/// a harmless value gets it too.
#[tokio::test]
async fn an_escaping_error_page_is_retired_as_well() {
    let page = "<h1>No results for @</h1>";
    let (found, sent) = scan_with(page, DEFAULT_WORKERS, escape, |_| 404).await;
    assert!(found.is_empty());
    assert!(sent.len() < 110, "sent {}", sent.len());
    // A block page that shows the value says nothing about the next payload, but the
    // page behind it answers most of them.
    let blocks = |q: &str| if q.contains("<svg") { 403 } else { 200 };
    let (_, sent) = scan_with(page, DEFAULT_WORKERS, escape, blocks).await;
    assert!(sent.len() < 120, "sent {}", sent.len());
    let behind = |q: &str| match q.contains("<img") {
        true => q.to_string(),
        false => escape(q),
    };
    let (found, _) = scan_with(page, DEFAULT_WORKERS, behind, blocks).await;
    assert!(verified(&found), "{found:?}");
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
    assert!(ctx.shape_proof_applies(&plain));
    assert!(ctx.shape_proof_applies(&Param {
        injection_context: Some(InjectionContext::Attribute(Some(
            DelimiterType::DoubleQuote
        ))),
        ..plain.clone()
    }));
    // The probe asked in the encoding that the payloads go out in.
    assert!(ctx.shape_proof_applies(&Param {
        pre_encoding: Some("1base64".into()),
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
            xml_namespace_candidate: Some("root".into()),
            ..plain.clone()
        },
    ];
    for p in &refused {
        assert!(!ctx.shape_proof_applies(p), "{p:?}");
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
        assert!(!ctx.shape_proof_applies(&plain));
    }
}

/// A sanitizer that drops some tags and escapes the rest is a full escaper, unless
/// one of the shapes gets out.
#[tokio::test]
async fn a_dropped_tag_does_not_hide_one_that_passes() {
    for passes in ["", "<details", "<video"] {
        let render = move |q: &str| match !passes.is_empty() && q.contains(passes) {
            true => q.to_string(),
            false => escape(&q.replace("<img", "")),
        };
        let (found, sent) = scan("<h1>@</h1>", DEFAULT_WORKERS, render).await;
        assert_eq!(verified(&found), !passes.is_empty(), "{passes}: {found:?}");
        assert!(sent.len() < 110, "{passes}: sent {}", sent.len());
    }
}

/// What the samples leave of the budget reaches as far into the catalog as it did
/// without them.
#[tokio::test]
async fn samples_do_not_use_up_the_budget_when_the_proof_fails() {
    // `.sub('"', "&quot;")`: a sample gets an attribute into the tag.
    let render = |q: &str| q.replacen('"', "&quot;", 1);
    for workers in [20, DEFAULT_WORKERS] {
        let page = r#"<input type="text" value="@">"#;
        let (found, sent) = scan(page, workers, render).await;
        assert!(!found.is_empty(), "{workers} workers: {} sent", sent.len());
    }
}

/// The samples come on top of the budget: after a proof that fails, the scan covers
/// as much of the catalog as it does without one.
#[tokio::test]
async fn samples_are_not_counted_when_the_proof_fails() {
    // The marker gets into a tag that does nothing.
    let render = |q: &str| match q.contains("<math") {
        true => format!("<i class={}>{}", markers::class_marker(), escape(q)),
        false => escape(q),
    };
    let scan = |forget: bool| {
        scan_any(
            "<h1>@</h1>",
            1,
            render,
            |_| 200,
            move |param| {
                if forget {
                    param.filter = None;
                    param.sealed = Default::default();
                }
                // What it makes of a payload is asked elsewhere, and ends the catalog.
                param.valid_specials = None;
            },
        )
    };
    let (_, _, without) = scan(true).await;
    let (_, found, sent) = scan(false).await;
    assert!(found.is_empty(), "{found:?}");
    // Without a proof, the scan asks which elements get through, and then sends many
    // payloads in one value.
    let of_catalog =
        |p: &&String| !p.contains(markers::open_marker()) && p.matches("> <").count() < 2;
    let missing = without[..256]
        .iter()
        .filter(of_catalog)
        .filter(|p| !sent.contains(p));
    let missing: Vec<_> = missing.collect();
    // One of them is there only because the elements were asked for.
    assert!(missing.len() < 2, "{} missing: {missing:?}", missing.len());

    // Nor in a streak of refused payloads.
    let status = |q: &str| if q.contains("on") { 500 } else { 200 };
    let forget = |param: &mut Param| {
        param.filter = None;
        param.sealed = Default::default();
        param.valid_specials = None;
    };
    let (_, _, without) = scan_any("<h1>@</h1>", 6, render, status, forget).await;
    let unasked = |param: &mut Param| param.valid_specials = None;
    let (_, _, sent) = scan_any("<h1>@</h1>", 6, render, status, unasked).await;
    // Those with a handler are left out once it is known that all of them are refused.
    let taken = |p: &&String| of_catalog(p) && !p.contains("on");
    let missing = without.iter().filter(taken).filter(|p| !sent.contains(p));
    let missing: Vec<_> = missing.collect();
    assert!(missing.is_empty(), "{missing:?}");
}

/// The probe gets through, so there is no proof to try, and most of the catalog has
/// what this filter looks for. The samples have something else early.
#[tokio::test]
async fn a_filter_for_words_gets_the_samples_when_the_budget_is_spent() {
    let words = regex::Regex::new(r"(?i)\bon\w+=|<script").unwrap();
    let render = move |q: &str| match words.is_match(q) {
        true => escape(q),
        false => q.to_string(),
    };
    let page = r#"<input value="@">"#;
    let (param, found, sent) = scan_any(page, DEFAULT_WORKERS, render, |_| 200, |_| ()).await;
    assert!(param.filter.unwrap().allowed.contains(&'<'));
    assert!(verified(&found), "{found:?}");
    // 429 in the order of the catalog.
    assert!(sent.len() < 380, "sent {}", sent.len());
}

/// A sample that verifies in the reflection phase, although its echo counts as
/// escaped, is reported at once and not when the DOM phase gets to it.
#[tokio::test]
async fn a_verified_sample_ends_the_scan_of_the_parameter() {
    // The first of each is escaped, so a payload has to bring a second one.
    let render = |q: &str| {
        q.replacen('<', "&lt;", 1)
            .replacen('>', "&gt;", 1)
            .replacen('"', "&quot;", 1)
            .replacen('\'', "&#39;", 1)
    };
    for page in [
        r#"<div style="color:@">t</div>"#,
        r#"<input value="@">"#,
        "<a href='/s?q=@'>t</a>",
    ] {
        let (found, sent) = scan(page, DEFAULT_WORKERS, render).await;
        assert!(verified(&found), "{page}: {} sent, {found:?}", sent.len());
        assert!(sent.len() < 120, "{page}: sent {}", sent.len());
    }
}

/// A sample is sent out of its order: the answers to the samples in a row are no
/// sign that the page refuses all of the catalog.
#[tokio::test]
async fn samples_are_no_streak_of_redirects_or_errors() {
    fn escape_first(v: &str) -> String {
        v.replacen('"', "&quot;", 1).replacen('<', "&lt;", 1)
    }
    for refused in [302, 500] {
        let status = move |q: &str| if q.contains('(') { refused } else { 200 };
        let page = "<input value=\"@\">";
        let (_, found, _) = scan_any(page, 6, escape_first, status, |_| ()).await;
        assert!(verified(&found), "{refused}: {found:?}");
    }
}

/// Whether every `<` in `q` starts one of the `allowed` elements.
fn only_elements(q: &str, allowed: &str) -> bool {
    let tags = regex::Regex::new(r"(?i)<[/!?]?([a-z][\w:-]*)").unwrap();
    let allowed: Vec<&str> = allowed.split(' ').collect();
    let is_allowed = |tag: &regex::Captures| allowed.contains(&&*tag[1].to_ascii_lowercase());
    tags.captures_iter(q).filter(is_allowed).count() == q.matches('<').count()
}

/// The first payloads are refused, all for their handlers. A sample without one is
/// escaped, for its element, and that is no reason not to ask which ones pass.
#[tokio::test]
async fn a_sample_does_not_keep_the_scan_from_asking_for_elements() {
    static USUAL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)on(load|error|click|focus|toggle|mouse\w+)\s*=").unwrap()
    });
    let render = |q: &str| match only_elements(q, "p") {
        _ if USUAL.is_match(q) => String::new(),
        true => q.to_string(),
        false => escape(q),
    };
    let status = |q: &str| if USUAL.is_match(q) { 403 } else { 200 };
    let (found, sent) = scan_with("<h1>@</h1>", 6, render, status).await;
    assert!(verified(&found), "{} sent, {found:?}", sent.len());
}

/// `oncopy` gets through and never comes to a frame. `onwheel`, which looks the same
/// to the filter, does.
#[tokio::test]
async fn payloads_like_a_reflected_sample_come_next() {
    let render = |q: &str| match q.len() <= 35 && !q.contains('.') && only_elements(q, "div p") {
        true => q.to_string(),
        false => escape(q),
    };
    let page = "<iframe src=\"/f?u=@\"></iframe>";
    let (found, sent) = scan(page, 6, render).await;
    assert!(verified(&found), "{} sent, {found:?}", sent.len());
    assert!(sent.len() < 200, "{} sent", sent.len());
}

/// The second phase needs no request on a page that redirects every value: it has
/// the verdicts of the first.
#[tokio::test]
async fn a_page_that_redirects_all_gets_no_second_round_of_samples() {
    let (_, found, sent) = scan_any("moved", 6, escape, |_| 302, |_| ()).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 60, "sent {}", sent.len());
}

#[tokio::test]
async fn a_filter_for_whole_tags_is_still_found() {
    static TAG: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new("<[^>]*>").unwrap());
    let whole_tags = |q: &str| {
        let escaped = TAG.replace_all(q, |tag: &regex::Captures| escape(&tag[0]));
        escaped.into_owned()
    };
    for workers in [6, DEFAULT_WORKERS] {
        let (found, _) = scan("<h1>@</h1>", workers, whole_tags).await;
        assert!(verified(&found), "{found:?}");
    }
}

#[tokio::test]
async fn a_way_out_of_a_script_is_found_past_a_filter_for_one_element() {
    // The quotes are escaped, so only a new element gets out. The samples with one
    // in a string of their own say nothing about it.
    static ESCAPED: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new("(?i)svg|<[^a-z/!]").unwrap());
    let render = |q: &str| match ESCAPED.is_match(q) {
        true => serde_json::to_string(q).unwrap()[1..]
            .trim_end_matches('"')
            .replace('<', "\\u003c"),
        false => q.replace('"', "&quot;").replace('\'', "&#39;"),
    };
    let page = "<script>var q=\"@\";</script>";
    let (found, _) = scan(page, 6, render).await;
    assert!(verified(&found), "{found:?}");
}

/// The question which elements pass comes while nothing got through. A batch must
/// not reach past it.
#[tokio::test]
async fn a_list_of_allowed_elements_is_found_with_any_number_of_workers() {
    static ELEMENT: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new("(?i)<[\\s/]*([a-z][\\w-]*)").unwrap());
    let only_p = |q: &str| {
        let refused = |tag: regex::Captures| !tag[1].eq_ignore_ascii_case("p");
        match ELEMENT.captures_iter(q).any(refused) {
            true => String::new(),
            false => q.to_string(),
        }
    };
    for workers in [4, 6, 10, 12] {
        let (_, found, sent) = scan_any("<h1>@</h1>", workers, only_p, |_| 200, |_| ()).await;
        assert!(verified(&found), "{workers} workers: {found:?}");
        assert!(sent.len() < 65, "{workers} workers: sent {}", sent.len());
    }
}

/// Scan a hidden input whose quote comes back, with `lt` for each `<`.
async fn scan_hidden(
    lt: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
) -> (Vec<crate::scanning::result::Result>, Vec<String>) {
    let page = "<form><input type=hidden name=s value=\"@\"></form>";
    // The style that makes a hidden element fire is on the block list.
    let render = move |q: &str| match q.contains("style") {
        true => String::new(),
        false => lt(q),
    };
    let (_, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
    (found, sent)
}

#[tokio::test]
async fn an_element_that_gets_no_event_is_not_sent_every_handler() {
    let (found, sent) = scan_hidden(|q| q.replace('<', "&lt;")).await;
    let types: Vec<_> = found.iter().map(|r| r.result_type.clone()).collect();
    assert_eq!(types, [FindingType::Reflected]);
    assert!(sent.len() < 130, "{} payloads", sent.len());
}

#[tokio::test]
async fn a_tag_that_gets_through_behind_a_dead_end_is_still_found() {
    // One element is left as it is, and that late in the catalog.
    let (found, sent) = scan_hidden(|q| match only_elements(q, "marquee") {
        true => q.to_string(),
        false => q.replace('<', "&lt;"),
    })
    .await;
    assert!(verified(&found), "{} payloads", sent.len());
}

/// Keep the first `chars` characters of a value, then remove the tags. One that has no end
/// goes with all that follows.
fn cut_and_strip(q: &str, chars: usize, allowed: &str) -> String {
    let tags = regex::Regex::new(r"<[^>]*>?").unwrap();
    let kept: String = q.chars().take(chars).collect();
    let keep = |tag: &regex::Captures| {
        let tag = &tag[0];
        let is_allowed = !allowed.is_empty() && only_elements(tag, allowed) && tag.ends_with('>');
        if is_allowed {
            tag.to_string()
        } else {
            String::new()
        }
    };
    tags.replace_all(&kept, keep).into_owned()
}

#[tokio::test]
async fn a_limit_longer_than_the_probe_does_not_call_for_the_catalog() {
    // The question about the elements is cut as well.
    let render = |q: &str| cut_and_strip(q, 80, "");
    let (_, found, sent) = scan_any("<p>@</p>", 4, render, |_| 200, |_| ()).await;
    assert!(found.is_empty());
    assert!(sent.len() < 200, "{} payloads", sent.len());
}

#[tokio::test]
async fn an_element_that_a_cut_question_does_not_reach_is_still_found() {
    // The last one of the question.
    let render = |q: &str| cut_and_strip(q, 80, "textarea");
    let (_, found, sent) = scan_any("<p>@</p>", 4, render, |_| 200, |_| ()).await;
    assert!(verified(&found), "{} payloads", sent.len());
}

#[tokio::test]
async fn a_word_that_is_taken_out_at_the_end_is_no_limit() {
    // Looks like a cut, and the ruler comes back whole.
    let render = |q: &str| {
        let q = regex::Regex::new(r"(?i)class=\w+>?$")
            .unwrap()
            .replace(q, "");
        q.replace("svg", "").replace("img", "").replace('"', "")
    };
    let (_, found, sent) = scan_any("<p>@</p>", 4, render, |_| 200, |_| ()).await;
    assert!(verified(&found), "{} payloads", sent.len());
}

#[tokio::test]
async fn a_filter_that_empties_a_value_with_a_tag_is_retired() {
    // No copy of the value is left to read the page by.
    let tag = regex::Regex::new(r"(?i)<[a-z/!]").unwrap();
    let render = move |q: &str| match tag.is_match(q) {
        true => String::new(),
        false => q.to_string(),
    };
    let (_, found, sent) = scan_any("<p>@</p>", 4, render, |_| 200, |_| ()).await;
    assert!(found.is_empty());
    assert!(sent.len() < 200, "{} payloads", sent.len());
}

/// What a filter with a list of tags and handlers refuses.
fn known_words(q: &str) -> bool {
    let rule = r"(?i)<(script|svg|img|iframe|body|video|audio|object|input|button|form)|<[a-z][^>]*\son\w+\s*=|javascript:|alert\s*\(|</script\s*><script";
    regex::Regex::new(rule).unwrap().is_match(q)
}

#[tokio::test]
async fn a_payload_is_made_of_the_parts_that_a_filter_does_not_know() {
    // Each rule has a way around it that the catalog combines with another one's word.
    let render = |q: &str| match known_words(q) {
        true => String::new(),
        false => q.to_string(),
    };
    for page in [
        "<p>@</p>",
        "<title>@</title>",
        "<!-- @ -->",
        "<style>p { color: @ }</style>",
        "<script type=\"application/ld+json\">{\"q\": \"@\"}</script>",
    ] {
        let (_, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
        assert!(verified(&found), "{page}: {} payloads", sent.len());
        assert!(sent.len() < 150, "{page}: {} payloads", sent.len());
    }
}

#[tokio::test]
async fn a_script_with_data_is_left_by_its_end_tag() {
    let page = "<script type=\"application/ld+json\">{\"q\": \"@\"}</script>";
    let on = regex::Regex::new(r"(?i)on\w+\s*=").unwrap();
    let render = move |q: &str| on.replace_all(q, "").into_owned();
    let (param, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
    assert_eq!(param.inert_closer.as_deref(), Some("</script>"));
    assert!(verified(&found), "{} payloads", sent.len());
    assert!(sent.len() < 60, "{} payloads", sent.len());
}

#[tokio::test]
async fn a_payload_is_made_although_a_length_limit_leaves_no_other() {
    for limit in [36, 48, 64] {
        let render = move |q: &str| match known_words(q) {
            true => String::new(),
            false => q.chars().take(limit).collect(),
        };
        let (_, found, sent) = scan_any("<p>@</p>", 4, render, |_| 200, |_| ()).await;
        assert!(verified(&found), "{limit}: {} payloads", sent.len());
    }
}

/// An error page shows the value in a place of its own.
#[tokio::test]
async fn an_error_page_that_shows_the_value_does_not_speak_for_the_page() {
    fn render(value: &str) -> String {
        match value.contains(['<', '>']) {
            true => format!("<p>Invalid input: {}</p>", escape(value)),
            false => format!("<input value=\"{value}\">"),
        }
    }
    for refusal in [200, 400] {
        let status = move |q: &str| if q.contains(['<', '>']) { refusal } else { 200 };
        let (_, found, sent) = scan_any("@", DEFAULT_WORKERS, render, status, |_| {}).await;
        assert!(verified(&found), "{refusal}: sent {}", sent.len());
    }
}

/// `urljoin()` and a `/` in front leave an address with a scheme alone.
#[tokio::test]
async fn an_address_that_the_server_completes_still_takes_a_scheme() {
    fn render(value: &str) -> String {
        let has_scheme = regex::Regex::new("^[a-z]+:").unwrap().is_match(value);
        let lead = if has_scheme { "" } else { "/list/" };
        format!("<a href=\"{lead}{}\">x</a>", escape(value))
    }
    let (_, found, _) = scan_any("@", DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
    assert!(verified(&found));
}

/// No name of a dialog comes through in one piece, but its parts do.
#[tokio::test]
async fn a_call_made_of_parts_is_seen_as_one() {
    fn render(value: &str) -> String {
        regex::Regex::new("(?i)script|alert|confirm|prompt|onerror|onload")
            .unwrap()
            .replace_all(value, "")
            .into_owned()
    }
    for page in ["<script>\n// @\n</script>", "<b onclick=\"f(@)\">x</b>"] {
        let (_, found, _) = scan_any(page, DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
        assert!(verified(&found), "{page}");
    }
}

/// Two markers fit into 22 characters, but not with one more between them.
#[tokio::test]
async fn a_limit_of_two_markers_refuses_no_character() {
    let status = |q: &str| if q.len() <= 22 { 200 } else { 400 };
    let render = |value: &str| match value.len() <= 22 {
        true => format!("<p>{value}</p>"),
        false => "Too long.".to_string(),
    };
    let (param, found, _) = scan_any("@", DEFAULT_WORKERS, render, status, |_| {}).await;
    assert!(param.invalid_specials.unwrap().is_empty());
    assert!(verified(&found));
}

/// What a sanitizer makes of `value` that keeps the elements for which `keeps` holds, and
/// escapes a `<` that is part of none.
fn sanitize(value: &str, keeps: impl Fn(&str) -> bool) -> String {
    let tag = regex::Regex::new(r"</?([a-zA-Z][\w:-]*)[^<>]*>").unwrap();
    let mut out = String::new();
    let mut at = 0;
    for found in tag.captures_iter(value) {
        let whole = found.get(0).unwrap();
        out.push_str(&escape(&value[at..whole.start()]));
        if keeps(&found[1].to_ascii_lowercase()) {
            out.push_str(whole.as_str());
        }
        at = whole.end();
    }
    out + &escape(&value[at..])
}

/// A list of words empties the value before the sanitizer sees it. So the answers to the
/// samples say nothing of the element that it keeps.
#[tokio::test]
async fn a_word_that_empties_the_value_does_not_speak_for_its_element() {
    const CALLS: &str = r"(?i)(alert|confirm|prompt)\s*\(";
    const HANDLERS: &str = r"(?i)on(load|error|click|mouse\w*|focus\w*|blur|key\w*)=|javascript:";
    for (kept, words) in [
        ("details", CALLS),
        ("iframe", r"(?i)(alert|confirm|prompt)\s*\(|script"),
        ("body", HANDLERS),
        ("xss", HANDLERS),
    ] {
        let render = move |value: &str| match regex::Regex::new(words).unwrap().is_match(value) {
            true => "<p></p>".to_string(),
            false => format!("<p>{}</p>", sanitize(value, |tag| tag == kept)),
        };
        let (_, found, sent) = scan_any("@", DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
        assert!(verified(&found), "{kept}: sent {}", sent.len());
        assert!(sent.len() < 260, "{kept}: sent {}", sent.len());
    }
}

/// Such a list has words of the harmless values as well, so these do not come back either.
#[tokio::test]
async fn a_word_in_every_harmless_value_does_not_end_the_phase() {
    const CALLS: &str = r"(alert|confirm|prompt)\s*\(";
    for (kept, words) in [
        (
            "details",
            r"<!--|--!?>|<(script|iframe|style)\b|<(form|input)",
        ),
        ("b", r"<(math|svg|script|style|template|noscript)\b"),
        ("xss", r"(<[^>]*>[^<]*){6,}"),
    ] {
        let words = regex::Regex::new(&format!("(?i){words}|{CALLS}")).unwrap();
        for shown in [false, true] {
            let words = words.clone();
            let render = move |value: &str| match words.is_match(value) {
                true if shown => format!("<p>{}</p>", escape(value)),
                true => "<p>Invalid search term</p>".to_string(),
                false => format!("<p>{}</p>", sanitize(value, |tag| tag == kept)),
            };
            let (_, found, sent) = scan_any("@", DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
            assert!(verified(&found), "{kept}, {shown}: sent {}", sent.len());
            assert!(sent.len() < 260, "{kept}, {shown}: sent {}", sent.len());
        }
    }
}

/// The proof stands if the filter refuses the only element that it would keep.
#[tokio::test]
async fn a_filter_that_keeps_no_element_costs_no_second_catalog() {
    let tags = "script|iframe|object|embed|form|input|style|svg|img|video|audio|body";
    let handlers = r"on(load|error|click|mouse\w*|focus\w*|blur|key\w*)\s*=|javascript:";
    let words = regex::Regex::new(&format!(r"(?i)<({tags})\b|{handlers}")).unwrap();
    let render = move |value: &str| match words.is_match(value) {
        true => String::new(),
        false => sanitize(value, |tag| tag == "img"),
    };
    let (_, found, sent) = scan_any("<p>@</p>", 4, render, |_| 200, |_| {}).await;
    assert!(found.is_empty());
    assert!(sent.len() < 170, "sent {}", sent.len());
}

/// `<<b>svg …>` loses its `<b>`, and nothing looks at the rest again.
#[tokio::test]
async fn tags_removed_in_one_go_leave_one_behind() {
    fn render(value: &str) -> String {
        let tag = regex::Regex::new(r"</?[a-zA-Z][^>]*(>|$)").unwrap();
        tag.replace_all(value, "").into_owned()
    }
    let (_, found, sent) = scan_any("<p>@</p>", DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
    assert!(verified(&found));
    assert!(sent.len() < 60, "sent {}", sent.len());
    // Until nothing changes.
    let render = |value: &str| {
        let mut value = value.to_string();
        while render(&value) != value {
            value = render(&value);
        }
        value
    };
    let (_, found, _) = scan_any("<p>@</p>", DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
    assert!(found.is_empty());
}

/// The input loses the words and the text loses the tags, but not one without a `>`.
#[tokio::test]
async fn two_copies_with_filters_of_their_own_are_not_taken_for_one() {
    fn render(value: &str) -> String {
        let without = |pattern: &str| {
            let pattern = regex::Regex::new(pattern).unwrap();
            pattern.replace_all(value, "").into_owned()
        };
        format!(
            "<input value=\"{}\"><p>{}</p>",
            without("(?i)<script[^>]*>|onerror|onload").replace('"', "&quot;"),
            without("(?i)<[a-z][^>]*>"),
        )
    }
    for workers in [1, DEFAULT_WORKERS] {
        let (_, found, sent) = scan_any("@", workers, render, |_| 200, |_| {}).await;
        assert!(verified(&found), "{workers}: sent {}", sent.len());
    }
}

/// Text in the document of a `srcdoc` does no more than text in the page.
#[tokio::test]
async fn text_in_a_srcdoc_is_not_reported() {
    let page = "<iframe srcdoc=\"<p>@</p>\"></iframe>";
    let render = |value: &str| value.replace(['<', '>', '"', '&'], "");
    let (_, found, _) = scan_any(page, DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
    assert!(found.is_empty(), "{:?}", found[0].payload);
    // With a reference it is markup.
    let render = |value: &str| value.replace(['<', '>', '"'], "");
    let (_, found, _) = scan_any(page, DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
    assert!(verified(&found));
    let found: Vec<_> = found.iter().map(|f| &f.payload).collect();
    assert!(found.iter().all(|p| p.contains("&lt;")), "{found:?}");
}

/// The filter leaves an element behind, but not the call in it.
#[tokio::test]
async fn a_script_that_lost_its_call_is_not_verified() {
    fn render(value: &str) -> String {
        let tag = regex::Regex::new(r"</?[a-zA-Z][^>]*(>|$)").unwrap();
        let value = tag.replace_all(value, "").into_owned();
        value.replace(['(', ')', '`', '='], "")
    }
    let (_, found, _) = scan_any("<p>@</p>", DEFAULT_WORKERS, render, |_| 200, |_| {}).await;
    assert!(!verified(&found), "{:?}", found.first().map(|f| &f.payload));
}

/// How many of `sent` have more than one payload in them.
fn sheets_in(sent: &[String]) -> usize {
    let classes = |value: &str| value.matches("dlx").count();
    let is_sheet = |value: &&String| !value.contains(markers::open_marker()) && classes(value) > 3;
    sent.iter().filter(is_sheet).count()
}

/// What an escaper does to one payload it does to many at a time.
#[tokio::test]
async fn an_escaper_gets_most_samples_in_a_few_values() {
    for (page, at_most) in [
        ("<h1>Results for @</h1>", 60),
        (r#"<input name="q" value="@">"#, 60),
        ("<script>var q = \"@\";</script>", 60),
    ] {
        let (found, sent) = scan(page, DEFAULT_WORKERS, escape).await;
        assert!(found.is_empty(), "{page}: {found:?}");
        assert!(sheets_in(&sent) > 0, "{page}");
        assert!(sent.len() < at_most, "{page}: sent {}", sent.len());
        let longest = sent.iter().map(|q| urlencoding::encode(q).len()).max();
        assert!(longest < Some(2000), "{page}: {longest:?}");
    }
}

/// These change a value as a whole for something in it, so that a value with many payloads
/// tells nothing of one that is alone.
#[tokio::test]
async fn a_filter_for_whole_values_is_still_found() {
    type Escapes = fn(&str) -> bool;
    let filters: [(&str, Escapes); 5] = [
        ("a block list", |q| {
            let q = q.to_ascii_lowercase();
            ["<script", "<svg", "<img", "onload", "onerror", "javascript"]
                .iter()
                .any(|word| q.contains(word))
        }),
        ("a list of calls", |q| {
            q.contains("alert(") || q.contains("confirm(")
        }),
        ("a sign", |q| q.contains('"') || q.contains('\'')),
        ("another sign", |q| q.contains('=') && q.contains(' ')),
        ("the length", |q| q.len() > 40),
    ];
    for (name, escapes) in filters {
        let render = move |q: &str| match escapes(q) {
            true => escape(q),
            false => q.to_string(),
        };
        let (_, found, sent) = scan_any("<h1>@</h1>", 4, render, |_| 200, |_| ()).await;
        assert!(verified(&found), "{name}: {} sent, {found:?}", sent.len());
    }
}

/// The start of a value is all that this one looks at.
#[tokio::test]
async fn an_address_is_not_judged_in_the_middle_of_a_value() {
    let is_script = |q: &str| {
        let name = q.chars().filter(|c| !c.is_control() && *c != ' ');
        String::from_iter(name.take(11)).eq_ignore_ascii_case("javascript:")
    };
    let render = move |q: &str| match is_script(q) {
        true => "about:blank".to_string(),
        false => escape(q),
    };
    let page = "<a href=\"@\">next</a>";
    let (_, found, _) = scan_any(page, 4, render, |_| 200, |_| ()).await;
    assert!(!verified(&found), "{found:?}");
    let (_, found, sent) = scan_any(page, 4, escape, |_| 200, |_| ()).await;
    assert!(!found.is_empty(), "{} sent", sent.len());
}

/// A server that decodes the value first: the probe asked in the same encoding.
#[tokio::test]
async fn an_encoded_value_that_is_escaped_is_retired_as_well() {
    let decoded = |q: &str| {
        let bytes = base64::engine::general_purpose::STANDARD.decode(q);
        String::from_utf8(bytes.unwrap_or_default()).unwrap_or_default()
    };
    let param = Param {
        pre_encoding: Some("base64".into()),
        ..Param::new("q", "a", Location::Query)
    };
    let page = "<h1>Results for @</h1>";
    let escaped = move |q: &str| escape(&decoded(q));
    let (_, found, sent) = scan_param(&param, page, 4, escaped, |_| 200, |_| ()).await;
    assert!(found.is_empty(), "{found:?}");
    assert!(sent.len() < 60, "sent {}", sent.len());
    let one_tag = move |q: &str| match decoded(q) {
        q if only_elements(&q, "a") => q,
        q => escape(&q),
    };
    let (_, found, sent) = scan_param(&param, page, 4, one_tag, |_| 200, |_| ()).await;
    assert!(verified(&found), "sent {}", sent.len());
}

/// Nothing with a `<` or a quote is taken, whatever stands behind it.
#[tokio::test]
async fn a_page_that_refuses_every_way_out_is_asked_a_few_questions() {
    let refused = |q: &str| q.contains(['<', '"']);
    let empty = move |q: &str| {
        if refused(q) {
            String::new()
        } else {
            q.to_string()
        }
    };
    let cut = |q: &str| q.split(['<', '"']).next().unwrap_or_default().to_string();
    let status = move |q: &str| if refused(q) { 403 } else { 200 };
    for page in ["<h1>@</h1>", "<input value=\"@\">"] {
        let (_, found, sent) = scan_any(page, 4, empty, |_| 200, |_| ()).await;
        assert!(found.is_empty(), "{page}: {found:?}");
        assert!(sent.len() < 64, "{page}: {} for empty values", sent.len());
        let (_, found, sent) = scan_any(page, 4, empty, status, |_| ()).await;
        assert!(found.is_empty(), "{page}: {found:?}");
        assert!(sent.len() < 64, "{page}: {} for errors", sent.len());
        let (_, found, sent) = scan_any(page, 4, cut, |_| 200, |_| ()).await;
        assert!(found.is_empty(), "{page}: {found:?}");
        assert!(sent.len() < 64, "{page}: {} for cut values", sent.len());
    }
}

/// It knows some elements, or some signs behind the way out, and refuses all others.
#[tokio::test]
async fn a_page_that_refuses_all_but_a_few_values_is_still_found() {
    for allowed in ["b", "a", "svg", "img", "details"] {
        let is_refused = move |q: &str| q.contains('<') && !only_elements(q, allowed);
        let render = move |q: &str| match is_refused(q) {
            true => String::new(),
            false => q.to_string(),
        };
        let status = move |q: &str| if is_refused(q) { 403 } else { 200 };
        let (_, found, sent) = scan_any("<h1>@</h1>", 4, render, status, |_| ()).await;
        assert!(verified(&found), "{allowed}: {} sent", sent.len());
    }
    let refused = regex::Regex::new(r#""\w|<"#).unwrap();
    let render = move |q: &str| match refused.is_match(q) {
        true => String::new(),
        false => q.to_string(),
    };
    let page = "<input value=\"@\">";
    let (_, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
    assert!(verified(&found), "{} sent", sent.len());
}

/// `<` as an escape of the string, like `json_encode()` with `JSON_HEX_TAG` and Go do.
fn in_a_string(q: &str) -> String {
    q.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
}

async fn scan_script(
    page: &'static str,
    skip_ast_analysis: bool,
) -> (Vec<crate::scanning::result::Result>, Vec<String>) {
    let param = Param::new("q", "a", Location::Query);
    let args = crate::engine_options::EngineOptions {
        skip_ast_analysis,
        ..scan_args()
    };
    let (_, found, sent) =
        scan_param_with(&param, page, 8, in_a_string, |_| 200, |_| (), args).await;
    (found, sent)
}

/// Nothing leads out of the string, but the page writes what is in it as markup.
#[tokio::test]
async fn a_string_that_a_script_writes_is_found_and_ends_the_scan() {
    for page in [
        r#"<body><script>var q = "@"; document.body.innerHTML = q;</script></body>"#,
        r#"<body><script>document.body.innerHTML = "<b>" + "@" + "</b>";</script></body>"#,
        "<body><script>const s = {q: \"@\"}; document.body.innerHTML = `<p>${s.q}</p>`;</script></body>",
    ] {
        let (found, sent) = scan_script(page, false).await;
        let types: Vec<_> = found.iter().map(|f| f.result_type.short()).collect();
        assert_eq!(types, ["A"], "{page} {found:?}");
        assert!(found[0].payload.starts_with("<img "), "{:?}", found[0]);
        assert!(sent.contains(&found[0].payload), "{sent:?}");
        assert!(sent.len() < 90, "{page} {}", sent.len());
    }
}

/// The names in the script say the same when it is not analyzed.
#[tokio::test]
async fn a_string_that_a_script_writes_is_reported_without_the_analyzer() {
    let page = r#"<body><script>var q = "@"; document.body.innerHTML = q;</script></body>"#;
    let (found, sent) = scan_script(page, true).await;
    let types: Vec<_> = found.iter().map(|f| f.result_type.short()).collect();
    assert_eq!(types, ["R"], "{found:?}");
    assert!(sent.len() < 90, "{}", sent.len());
}

#[tokio::test]
async fn a_string_that_is_defused_before_the_sink_is_not_reported() {
    for page in [
        r#"<body><script>function e(s) { return s.replace(/&/g, "&amp;").replace(/</g, "&lt;") } var q = "@"; document.body.innerHTML = e(q);</script></body>"#,
        r#"<body><script>var q = "@"; document.body.innerHTML = q.replace(/[<>"]/g, "");</script></body>"#,
        r#"<body><script>var q = "@"; document.body.innerHTML = q.length + " letters";</script></body>"#,
        r#"<body><script>var q = "@"; document.body.textContent = q;</script></body>"#,
    ] {
        let (found, sent) = scan_script(page, false).await;
        assert!(found.is_empty(), "{page} {found:?}");
        assert!(sent.len() < 90, "{page} {}", sent.len());
    }
}

/// How a check of the whole value may answer: with the value on an error page, or with a
/// page that is the same for all.
#[derive(Clone, Copy, Debug)]
enum Refusal {
    Shown(u16),
    Fixed(u16),
}

/// Scan `place` with `@` for the value, of a server that refuses what `is_refused` says.
async fn scan_validated(
    place: &'static str,
    is_refused: fn(&str) -> bool,
    refusal: Refusal,
) -> (Vec<crate::scanning::result::Result>, Vec<String>) {
    let (Refusal::Shown(code) | Refusal::Fixed(code)) = refusal;
    let render = move |q: &str| match (is_refused(q), refusal) {
        (false, _) => place.replace('@', q),
        (_, Refusal::Shown(_)) => format!("<p>Invalid value: {}</p>", escape(q)),
        (_, Refusal::Fixed(_)) => "<p>Invalid value, isn't it?</p>".to_string(),
    };
    let status = move |q: &str| if is_refused(q) { code } else { 200 };
    let (_, found, sent) = scan_any("@", 8, render, status, |_| ()).await;
    (found, sent)
}

const REFUSALS: [Refusal; 4] = [
    Refusal::Shown(200),
    Refusal::Shown(400),
    Refusal::Fixed(200),
    Refusal::Fixed(422),
];

/// The error page has the value in another place than the page, where a `<` does nothing.
#[tokio::test]
async fn a_check_that_refuses_the_only_way_out_ends_the_scan() {
    let quote = |q: &str| q.contains(['"', '\'']);
    for refusal in REFUSALS {
        for (place, is_refused) in [
            ("<input value='@'>", quote as fn(&str) -> bool),
            ("<a href='/search?q=@'>x</a>", quote),
            ("<p>@</p>", |q| q.contains('<')),
        ] {
            let (found, sent) = scan_validated(place, is_refused, refusal).await;
            assert!(found.is_empty(), "{place} {refusal:?} {found:?}");
            assert!(sent.len() < 70, "{place} {refusal:?} {}", sent.len());
        }
    }
}

/// Each of these refuses the probe, and most of the samples.
#[tokio::test]
async fn a_check_that_refuses_some_values_does_not_hide_the_others() {
    type Check = fn(&str) -> bool;
    let checks: [(&str, Check); 6] = [
        ("<input value='@'>", |q| q.contains('\'') && q.contains('<')),
        ("<input value='@'>", |q| q.contains('"')),
        ("<input value='@'>", |q| q.contains('(')),
        ("<p>@</p>", |q| q.contains('"') || q.contains('\'')),
        ("<p>@</p>", |q| {
            let lower = q.to_lowercase();
            ["<script", "<svg", "<img", "<iframe"]
                .iter()
                .any(|tag| lower.contains(tag))
        }),
        ("<p>@</p>", |q| {
            q.contains(' ') || q.contains('=') && q.contains('(')
        }),
    ];
    for refusal in REFUSALS {
        for (at, (place, is_refused)) in checks.into_iter().enumerate() {
            let (found, _) = scan_validated(place, is_refused, refusal).await;
            assert!(verified(&found), "{at} {place} {refusal:?} {found:?}");
        }
    }
}

/// The page is safe and the error page is not.
#[tokio::test]
async fn an_error_page_that_lets_the_value_out_is_still_found() {
    let is_error = |q: &str| q.contains('<');
    let render = move |q: &str| match is_error(q) {
        true => format!("<p>Unknown: {q}</p>"),
        false => format!("<p>{}</p>", escape(q)),
    };
    let status = move |q: &str| if is_error(q) { 404 } else { 200 };
    let (_, found, _) = scan_any("@", 8, render, status, |_| ()).await;
    assert!(verified(&found), "{found:?}");
}

/// CSS runs no code, so only the quote leads out of it. `;alert(1)//` stays in there too.
#[tokio::test]
async fn an_escaped_style_attribute_ends_the_scan() {
    for page in [
        r#"<div style="color:@">t</div>"#,
        r#"<div style='color:@'>t</div>"#,
    ] {
        let (found, sent) = scan(page, DEFAULT_WORKERS, escape).await;
        assert!(found.is_empty(), "{page}: {found:?}");
        assert!(sent.len() < 70, "{page}: sent {}", sent.len());
    }
}
