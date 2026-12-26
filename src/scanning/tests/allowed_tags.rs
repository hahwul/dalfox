use super::request_efficiency::{handler, worker};
use super::*;
use axum::response::{Html, IntoResponse};
use axum::{Router, extract::Query, routing::get};
use std::collections::HashMap;

/// Shown by a page that redirects instead.
const REDIRECT: &str = "redirect";

/// A filter: what the page shows of a value, if anything.
type Filter = fn(&str) -> Option<String>;

fn matches(pattern: &str, value: &str) -> Vec<String> {
    let found = regex::Regex::new(pattern).unwrap();
    let found = found.captures_iter(value);
    found.map(|c| c[1].to_ascii_lowercase()).collect()
}

/// Refuses a value with a tag or a handler that is not in the list.
fn refuse(value: &str, tags: &[&str], handlers: &[&str]) -> Option<String> {
    let known = |found: Vec<String>, list: &[&str]| found.iter().all(|f| list.contains(&&**f));
    (known(matches(r"</?([a-zA-Z]\w*)", value), tags)
        && known(matches(r"(?i)\b(on\w+)", value), handlers))
    .then(|| value.to_string())
}

/// The verified payloads for a page behind `filter` after a catalog that it lets
/// nothing of through, and the number of requests.
async fn scan(filter: Filter, adjust: fn(&mut ScanWorkerCtx, &mut Param)) -> (Vec<String>, usize) {
    let catalog = (0..150)
        .map(|i| format!("<marquee {}=alert({i})>", handler(i)))
        .collect();
    scan_with(catalog, filter, adjust).await
}

async fn scan_with(
    catalog: Vec<String>,
    filter: Filter,
    adjust: fn(&mut ScanWorkerCtx, &mut Param),
) -> (Vec<String>, usize) {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let page = move |Query(query): Query<HashMap<String, String>>| {
        count.fetch_add(1, Ordering::Relaxed);
        let shown = filter(&query["q"]).unwrap_or_else(|| "Not allowed".to_string());
        async move {
            if shown == REDIRECT {
                return axum::response::Redirect::to("/blocked").into_response();
            }
            Html(format!("<html><body><h1>{shown}</h1></body></html>")).into_response()
        }
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/", get(page));
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (mut ctx, mut param, _, unused) = worker(false).await;
    unused.abort();
    let mut target = parse_target(&format!("http://{addr}/?q=a")).unwrap();
    target.workers = 10;
    ctx.target = Arc::new(target);
    adjust(&mut ctx, &mut param);
    ctx.scan_param(param, catalog, vec![]).await;
    server.abort();
    let results = ctx.results.lock().await;
    let verified = results
        .iter()
        .filter(|r| r.result_type == FindingType::Verified)
        .map(|r| r.payload.replace(markers::class_marker(), "M"));
    (verified.collect(), requests.load(Ordering::Relaxed))
}

fn as_is(_: &mut ScanWorkerCtx, _: &mut Param) {}

#[tokio::test]
async fn a_refusing_filter_is_asked_for_its_elements() {
    let (found, requests) = scan(
        |v| refuse(v, &["svg", "animatetransform", "title"], &["onbegin"]),
        as_is,
    )
    .await;
    assert_eq!(
        found,
        ["<svg><animatetransform onbegin=alert(1) attributeName=transform>"]
    );
    assert!(requests < 80, "{requests}");

    let (found, _) = scan(|v| refuse(v, &["body"], &["onresize"]), as_is).await;
    assert_eq!(found, ["<body onresize=alert(1)>"]);

    let (found, _) = scan(|v| refuse(v, &["xss"], &["onclick"]), as_is).await;
    assert_eq!(found, ["<xss onclick=alert(1) class=M>x"]);

    let no_handler = |v: &str| {
        let link = v.contains("href=");
        refuse(v, &["a", "animate", "svg", "text"], &[]).filter(|_| !link)
    };
    let (found, _) = scan(no_handler, as_is).await;
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].contains("attributeName=href values=javascript:alert(1) class=M"));
}

/// A second copy of the value, escaped, does not tell what the filter does, and
/// is no answer to the question which elements pass.
#[tokio::test]
async fn an_escaped_copy_next_to_the_answer_does_not_hide_the_filter() {
    fn escaped(v: &str) -> String {
        v.replace('<', "&lt;").replace('>', "&gt;")
    }
    let page = |v: &str| {
        let shown = refuse(v, &["body"], &["onresize"]).unwrap_or_default();
        Some(format!("{}</h1><h1>{shown}", escaped(v)))
    };
    let (found, requests) = scan(page, as_is).await;
    assert_eq!(found, ["<body onresize=alert(1)>"]);
    assert!(requests < 80, "{requests}");

    // Where a lone `<` is escaped as well there is no other copy: not one request
    // more than without the question.
    let encodes = |_: &mut ScanWorkerCtx, param: &mut Param| {
        let probe = "&lt;&gt;";
        param.filter = Some(crate::parameter_analysis::FilterFingerprint::from_segment(
            probe,
            &['<', '>'],
        ));
    };
    let (_, asked) = scan(|v| Some(escaped(v)), encodes).await;
    let (_, never) = scan(
        |v| Some(escaped(v)),
        |_, param| param.invalid_specials = Some(vec!['<']),
    )
    .await;
    assert_eq!(asked, never);
}

/// A filter that redirects what it refuses is asked, a page that redirects every
/// value is not.
#[tokio::test]
async fn a_redirecting_filter_is_asked_for_its_elements() {
    let filter = |v: &str| refuse(v, &["xss"], &["onclick"]).or_else(|| Some(REDIRECT.into()));
    let (found, _) = scan(filter, as_is).await;
    assert_eq!(found, ["<xss onclick=alert(1) class=M>x"]);
}

/// A filter that parses the value and writes it anew puts quotes around attributes,
/// so nothing comes back as it was sent.
#[tokio::test]
async fn a_filter_that_writes_attributes_anew_is_no_obstacle() {
    fn rewritten(value: &str, tags: &[&str]) -> Option<String> {
        let attribute = regex::Regex::new(r"(\w+)=([^\s>]+)").unwrap();
        let value = refuse(value, tags, &["onclick"])?;
        Some(attribute.replace_all(&value, "$1=\"$2\"").into_owned())
    }
    let (found, requests) = scan(|v| rewritten(v, &["p"]), as_is).await;
    assert_eq!(found, ["<p onclick=alert(1) class=M>x"]);
    assert!(requests < 80, "{requests}");
    let (found, requests) = scan(|v| rewritten(v, &["form", "button"]), as_is).await;
    assert_eq!(
        found,
        ["<form><button formaction=javascript:alert(1) class=M>x"]
    );
    assert!(requests < 80, "{requests}");
}

#[tokio::test]
async fn payloads_for_allowed_elements_carry_the_custom_alert_value() {
    let (found, _) = scan(
        |v| refuse(v, &["body"], &["onresize"]),
        |ctx, _| Arc::make_mut(&mut ctx.args).custom_alert_value = "document.domain".into(),
    )
    .await;
    assert_eq!(found, ["<body onresize=alert(document.domain)>"]);
}

/// One request tells the elements that a filter removes from those it leaves.
#[tokio::test]
async fn a_removing_filter_is_asked_once() {
    let strip = |v: &str| {
        let tag = regex::Regex::new(r"</?([a-zA-Z]\w*)[^>]*>").unwrap();
        let keep = |c: &regex::Captures| {
            if &c[1] == "b" {
                c[0].to_string()
            } else {
                String::new()
            }
        };
        Some(tag.replace_all(v, keep).into_owned())
    };
    let (found, requests) = scan(strip, as_is).await;
    assert_eq!(
        found,
        [
            "<b oncontentvisibilityautostatechange=alert(1) style=display:block;content-visibility:auto class=M>"
        ]
    );
    assert!(requests < 40, "{requests}");
    let strip_all = |v: &str| {
        let tag = regex::Regex::new(r"<[^>]*>").unwrap();
        Some(tag.replace_all(v, "").into_owned())
    };
    let (found, all) = scan(strip_all, as_is).await;
    assert!(found.is_empty());
    let (_, unasked) = scan(strip_all, |_, param| {
        param.invalid_specials = Some(vec!['<']);
    })
    .await;
    assert_eq!(all, unasked + 1);
}

/// Where a tag does nothing, or an answer says nothing, nobody asks.
#[tokio::test]
async fn elements_are_asked_for_only_in_html_text() {
    use crate::parameter_analysis::{DelimiterType, InjectionContext};
    let filter = |v: &str| refuse(v, &["body"], &["onresize"]);
    for adjust in [
        (|_, param| {
            let quote = Some(DelimiterType::DoubleQuote);
            param.injection_context = Some(InjectionContext::Attribute(quote));
        }) as fn(&mut ScanWorkerCtx, &mut Param),
        |_, param| param.invalid_specials = Some(vec!['>']),
        |ctx, _| Arc::make_mut(&mut ctx.args).only_custom_payload = true,
    ] {
        let (found, _) = scan(filter, adjust).await;
        assert!(found.is_empty(), "{found:?}");
    }
}

/// Nothing runs in a comment or a `<title>`: what ends it is asked for as well, and
/// comes before the elements.
#[tokio::test]
async fn elements_are_asked_for_behind_what_the_value_is_in() {
    fn in_title(_: &mut ScanWorkerCtx, param: &mut Param) {
        param.inert_closer = Some("</title>".to_string());
    }
    let filter = |v: &str| refuse(v, &["title", "body"], &["onresize"]);
    let (found, _) = scan(filter, in_title).await;
    assert_eq!(found, ["</title><body onresize=alert(1)>"]);
    // The element passes, but not what has to come before it.
    let filter = |v: &str| refuse(v, &["body"], &["onresize"]);
    let (found, _) = scan(filter, in_title).await;
    assert!(found.is_empty(), "{found:?}");
}

/// A filter that lets no element through needs no more than one payload of each
/// shape, but it gets these: one may look unlike a tag to it.
#[tokio::test]
async fn a_filter_that_leaves_no_element_ends_the_phase() {
    fn known(_: &mut ScanWorkerCtx, param: &mut Param) {
        param.ways_out = crate::parameter_analysis::WaysOut::of(&format!(
            "<h1>{}{}</h1>",
            markers::open_marker(),
            markers::close_marker()
        ));
        assert!(param.ways_out.is_some());
    }
    fn strip(v: &str, tag: &str) -> Option<String> {
        let tag = regex::Regex::new(tag).unwrap();
        Some(tag.replace_all(v, "").into_owned())
    }
    let all_tags = |v: &str| strip(v, r"<[^>]*>?");
    let (found, all) = scan(all_tags, as_is).await;
    let (none, proven) = scan(all_tags, known).await;
    assert!(found.is_empty() && none.is_empty());
    assert!(all > 150 && proven < 40, "{all} {proven}");

    let mut catalog: Vec<String> = (0..150)
        .map(|i| format!("<marquee {}=alert({i})>", handler(i)))
        .collect();
    catalog.push("<svg onload=alert(1) ".to_string());
    let closed_tags = |v: &str| strip(v, r"<[^>]*>");
    let (found, _) = scan_with(catalog, closed_tags, known).await;
    assert_eq!(found, ["<svg onload=alert(1) "]);
}
