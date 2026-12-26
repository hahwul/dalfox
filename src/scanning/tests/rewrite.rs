//! Filters that break every payload of the catalog in the same way: a scan finds one that
//! survives, and proves it, for a few requests.

use super::shape_proof::{self, scan_any, verified};
use super::*;

fn escape(v: &str) -> String {
    let v = v.replace('&', "&amp;").replace('<', "&lt;");
    v.replace('"', "&quot;").replace('\'', "&#39;")
}

fn escape_lt(v: &str) -> String {
    v.replace('<', "&lt;")
}

fn without(pattern: &str) -> impl Fn(&str) -> String + Clone + Send + Sync + 'static {
    let pattern = regex::Regex::new(pattern).unwrap();
    move |v: &str| pattern.replace_all(v, "").into_owned()
}

type Refuses = fn(&str) -> bool;
type Render = std::sync::Arc<dyn Fn(&str) -> String + Send + Sync>;

#[tokio::test]
async fn a_filter_that_changes_every_payload_is_got_past() {
    let on = without(r"(?i)on\w+\s*=");
    let words = without(r"(?i)on\w+\s*=|alert|prompt|confirm|print|script");
    let cases: Vec<(&str, &str, Render, &str)> = vec![
        (
            "words are taken out",
            "<h1>@</h1>",
            Arc::new(words),
            "oonload=nload=",
        ),
        (
            "the first `<` is escaped",
            "<h1>@</h1>",
            Arc::new(|v: &str| v.replacen('<', "&lt;", 1)),
            "<<",
        ),
        (
            "an input that no one sees",
            "<input type=hidden value=\"@\">",
            Arc::new(move |v: &str| on(&escape_lt(v))),
            "oonx=ncoonx=ntentvisibilityautostatechange=",
        ),
    ];
    for (what, page, render, piece) in cases {
        let render = move |v: &str| render(v);
        let (_, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
        assert!(verified(&found), "{what}: {found:?}");
        let proven = found
            .iter()
            .find(|r| r.result_type == FindingType::Verified)
            .unwrap();
        assert!(proven.payload.contains(piece), "{what}: {}", proven.payload);
        assert!(sent.len() < 45, "{what}: {} requests", sent.len());
    }
}

/// It lets `<a` through, and knows no address that is written in references.
#[tokio::test]
async fn a_link_gets_past_a_filter_for_handlers_and_scripts() {
    for upper in [false, true] {
        link_gets_past(upper).await;
    }
}

/// The answers of a server that refuses, and takes something out behind that.
#[tokio::test]
async fn a_link_does_without_quotes_and_an_end() {
    let refused = regex::Regex::new(r"(?i)<svg|<script|<img|on\w+=|javascript:|alert\(").unwrap();
    let cases: Vec<(&str, Render, usize)> = vec![
        (
            "quotes are escaped",
            Arc::new(|v: &str| v.replace('"', "&quot;")),
            45,
        ),
        (
            "closing tags are taken out",
            Arc::new(without(r"</\w+>")),
            45,
        ),
        (
            "the first of each sign is escaped",
            Arc::new(|v: &str| v.replacen('<', "&lt;", 1).replacen('>', "&gt;", 1)),
            // One of every shape comes back escaped before it is asked.
            120,
        ),
    ];
    for (what, change, most) in cases {
        let refused = refused.clone();
        let render = move |v: &str| match refused.is_match(v) {
            true => String::new(),
            false => change(v),
        };
        let (_, found, sent) = scan_any("<h1>@</h1>", 4, render, |_| 200, |_| ()).await;
        assert!(verified(&found), "{what}: {found:?}");
        assert!(sent.len() < most, "{what}: {} requests", sent.len());
    }
}

/// Without white space, the handler has no class with it, but an id.
#[tokio::test]
async fn an_id_in_upper_case_is_a_marker_too() {
    let spaces = without(r"\s");
    let render = move |v: &str| spaces(&escape_lt(v)).to_ascii_uppercase();
    let page = "<input value=\"@\">";
    let place = |param: &mut Param| {
        let quote = Some(crate::parameter_analysis::DelimiterType::DoubleQuote);
        param.injection_context = Some(InjectionContext::Attribute(quote));
    };
    let (_, found, _) = scan_any(page, 4, render, |_| 200, place).await;
    assert!(verified(&found), "{found:?}");
}

async fn link_gets_past(upper: bool) {
    let filter = regex::Regex::new(
        r"(?i)</?script|</?svg|</?iframe|on\w+\s*=|javascript:|alert\s*\(|eval\s*\(",
    );
    let filter = filter.unwrap();
    let render = move |v: &str| match filter.is_match(v) {
        true => String::new(),
        false if upper => v.to_ascii_uppercase(),
        false => v.to_string(),
    };
    let (_, found, sent) = scan_any("<h1>@</h1>", 4, render, |_| 200, |_| ()).await;
    assert!(verified(&found), "{found:?}");
    let proven = &found.last().unwrap().payload;
    assert!(proven.contains("href="), "{proven}");
    assert!(sent.len() < 40, "{} requests", sent.len());
}

/// The marker came through, the handler does not fire where it stands: no proof.
#[tokio::test]
async fn a_rewritten_payload_that_cannot_run_is_not_reported_as_proven() {
    let on = without(r"(?i)on\w+\s*=|\s");
    let page = "<video><b title=\"@\"></b></video>";
    let render = move |v: &str| on(&escape_lt(v));
    let (_, found, _) = scan_any(page, 4, render, |_| 200, |_| ()).await;
    assert!(!verified(&found), "{found:?}");
}

/// It is asked nothing where a finding is proven, or where the operator asked for a list.
#[tokio::test]
async fn a_filter_is_asked_only_if_it_may_help() {
    let asked = |sent: &[String]| {
        let own = |p: &&String| p.contains(markers::open_marker()) && p.contains("alert(1)");
        sent.iter().filter(own).count()
    };
    let plain = |v: &str| v.to_string();
    for page in [
        "<h1>@</h1>",
        "<script>var q=\"@\";</script>",
        "<p title='@'>",
    ] {
        let (_, found, sent) = scan_any(page, 4, plain, |_| 200, |_| ()).await;
        assert!(verified(&found), "{page}");
        assert_eq!(asked(&sent), 0, "{page}: {sent:?}");
    }
    let words = without("(?i)svg|img|script|details");
    let unprobed = |param: &mut Param| param.valid_specials = None;
    let (_, _, sent) = scan_any("<h1>@</h1>", 4, words, |_| 200, unprobed).await;
    assert_eq!(asked(&sent), 0, "{sent:?}");
}

/// It looks again until nothing is left, so no payload gets past it. Once it has said so,
/// the catalog has little to add.
#[tokio::test]
async fn a_filter_that_nothing_gets_past_ends_the_catalog_early() {
    let pattern = r"(?i)on\w+|script|<(a|iframe|object|embed|form|base|meta|link|math)\b";
    let once = without(pattern);
    let again = move |v: &str| {
        let mut left = v.to_string();
        while once(&left) != left {
            left = once(&left);
        }
        left
    };
    let (_, found, sent) = scan_any("<h1>@</h1>", 4, again.clone(), |_| 200, |_| ()).await;
    assert!(!verified(&found), "{found:?}");
    let unasked = |param: &mut Param| param.valid_specials = None;
    let (_, _, all) = scan_any("<h1>@</h1>", 4, again, |_| 200, unasked).await;
    assert!(
        sent.len() * 3 < all.len() * 2,
        "{} of {}",
        sent.len(),
        all.len()
    );
}

/// The page has the same markup of its own, and shows the value escaped or not at all.
#[tokio::test]
async fn markup_of_the_page_is_no_proof() {
    let cut = |v: &str| shape_proof::escape(&v.chars().take(18).collect::<String>());
    let button = "<button class=\"b\" onclick=\"print()\">Print</button><p>@</p>";
    let hash = |v: &str| match v.contains(':') {
        true => "#".to_string(),
        false => shape_proof::escape(v),
    };
    let link = "<a href=\"javascript:print()\">Print</a><a href=\"@\">x</a>";
    let script = "<script>function f() { print() }</script><script>var a = \"@\";</script>";
    let pages: [(&'static str, Render); 3] = [
        (button, Arc::new(cut)),
        (link, Arc::new(hash)),
        (script, Arc::new(cut)),
    ];
    for (page, render) in pages {
        let render = move |v: &str| render(v);
        let (_, found, _) = scan_any(page, 4, render, |_| 200, |_| ()).await;
        assert!(!verified(&found), "{page}: {found:?}");
    }
}

/// What arrives does not fire where it is, and that says nothing of what else may.
#[tokio::test]
async fn a_payload_that_cannot_run_does_not_end_the_search() {
    let page = "<script src=\"/x/@\"></script>";
    let once = |v: &str| {
        let v: String = v.chars().take(44).collect();
        v.replacen('<', "&lt;", 1)
    };
    let (_, found, _) = scan_any(page, 4, once, |_| 200, |_| ()).await;
    assert!(verified(&found), "{found:?}");
    assert!(found.iter().any(|r| r.payload.contains("onerror=")));
}

/// The filter sees nothing of a value that the server decodes behind it.
#[tokio::test]
async fn a_value_is_spelled_the_way_the_server_decodes_it() {
    let percent = |v: &str| urlencoding::decode(v).unwrap_or_default().into_owned();
    let references = |v: &str| crate::scanning::check_reflection::decode_html_entities(v);
    let words = regex::Regex::new(r"(?i)on\w+|script|svg|img|alert").unwrap();
    let decoders: [(&str, Render); 2] = [("%", Arc::new(percent)), ("&#", Arc::new(references))];
    for (sign, decode) in decoders {
        let words = words.clone();
        let render = move |v: &str| match words.is_match(v) {
            true => String::new(),
            false => decode(v),
        };
        let page = "<h1>@</h1>";
        let (_, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
        assert!(verified(&found), "{sign}: {found:?}");
        assert!(sent.len() < 90, "{sign}: {} requests", sent.len());
    }
}

/// Ask about an attribute of a page that takes handlers out, as `change` has set up the
/// scan. Returns what came of it, and how many questions were out at the same time.
async fn ask(change: impl FnOnce(&mut ScanWorkerCtx)) -> (ParamScanState, usize) {
    let page = |q: &str| format!("<a href=\"/x/{}\">x</a>", without(r"(?i)on\w+\s*=")(q));
    let (state, at_once, is_found) = ask_page(page, change).await;
    assert!(is_found);
    (state, at_once)
}

/// The same about the page that `render` makes of a value, and whether something was found.
async fn ask_page(
    render: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
    change: impl FnOnce(&mut ScanWorkerCtx),
) -> (ParamScanState, usize, bool) {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::sync::atomic::AtomicUsize;
    let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (in_flight, peak) = (now.clone(), most.clone());
    let app = Router::new().route(
        "/",
        get(
            move |Query(params): Query<std::collections::HashMap<String, String>>| {
                let (in_flight, peak) = (in_flight.clone(), peak.clone());
                let render = render.clone();
                async move {
                    let at_once = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(at_once, Ordering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    in_flight.fetch_sub(1, Ordering::SeqCst);
                    let q = params.get("q").cloned().unwrap_or_default();
                    Html(format!("<html><body>{}</body></html>", render(&q)))
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (mut ctx, _, _, other) = super::request_efficiency::worker(false).await;
    other.abort();
    let mut target = parse_target(&format!("http://{addr}/?q=a")).unwrap();
    target.workers = 8;
    ctx.target = Arc::new(target);
    change(&mut ctx);
    let quote = Some(crate::parameter_analysis::DelimiterType::DoubleQuote);
    let param = Param {
        injection_context: Some(InjectionContext::AttributeUrl(quote)),
        valid_specials: Some(vec!['<', '>', '"']),
        ..Param::new("q", "a", Location::Query)
    };
    let mut state = ParamScanState {
        repeats: ctx.repeats(),
        ..Default::default()
    };
    let is_found = ctx.rewrite(&param, &mut state, &AtomicU32::new(0)).await;
    server.abort();
    (state, most.load(Ordering::SeqCst), is_found)
}

#[tokio::test]
async fn questions_go_out_one_by_one_if_the_operator_wants_that() {
    let (_, at_once) = ask(|_| ()).await;
    assert!(at_once > 1);
    let (_, at_once) = ask(|ctx| Arc::make_mut(&mut ctx.target).delay = 1).await;
    assert_eq!(at_once, 1);
}

#[tokio::test]
async fn the_dialog_shows_what_the_operator_wants() {
    let custom = |ctx: &mut ScanWorkerCtx| {
        Arc::make_mut(&mut ctx.args).custom_alert_value = "document.domain".to_string();
    };
    let (state, _) = ask(custom).await;
    let (sent, left) = state.left_by_filter.expect("a payload");
    for text in [sent.as_str(), &left] {
        assert!(text.contains("alert(document.domain)"), "{text}");
    }
}

/// The page never has the payload as it was sent, so the evidence is what it has.
#[tokio::test]
async fn the_evidence_shows_what_the_filter_left() {
    let words = without(r"(?i)on\w+\s*=|alert|prompt|confirm|print|script");
    let page: &'static str = Box::leak(format!("<h1>{}@</h1>", "x".repeat(200_000)).into());
    let (_, found, _) = scan_any(page, 4, words, |_| 200, |_| ()).await;
    let proven = found
        .iter()
        .find(|r| r.result_type == FindingType::Verified);
    let proven = proven.expect("a finding");
    let shown = proven.shown_payload.as_ref().expect("what is left");
    assert!(proven.payload.contains("oonload=nload=") && !shown.contains("oonload="));
    let evidence = proven.response.as_ref().expect("a response");
    assert!(evidence.contains(shown.as_str()));
}

/// It looks for tags with an end, and for the usual handlers.
#[tokio::test]
async fn a_tag_without_an_end_gets_past_a_filter_for_whole_tags() {
    let refused = regex::Regex::new(r"(?i)<[^>]*>|onerror|onload").unwrap();
    for is_escaped in [false, true] {
        let is_match = refused.clone();
        let render = move |v: &str| match is_match.is_match(v) {
            true if is_escaped => escape(v),
            true => String::new(),
            false => v.to_string(),
        };
        let (_, found, sent) = scan_any("<h1>@</h1>", 4, render, |_| 200, |_| ()).await;
        let sent = sent.len();
        assert!(verified(&found), "{is_escaped}: {sent} requests, {found:?}");
        assert!(sent < 130, "{is_escaped}: {sent} requests");
    }
}

/// One looks at the first sign of a value, one at the last, and one counts the quotes.
#[tokio::test]
async fn a_filter_that_looks_at_a_place_or_a_number_is_got_past() {
    let first = |v: &str| v.starts_with(['"', '\'', '<']) || v.contains('\\');
    let last = |v: &str| v.ends_with(['"', '\'', '>']) || v.contains('\\');
    let count = |v: &str| v.matches('"').count() > 1 || v.contains('<');
    let cases: [(&str, Refuses); 3] = [("first", first), ("last", last), ("count", count)];
    for (what, is_match) in cases {
        let render = move |v: &str| {
            if is_match(v) {
                escape(v)
            } else {
                v.to_string()
            }
        };
        let page = "<input name=q value=\"@\">";
        let (_, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
        let sent = sent.len();
        assert!(verified(&found), "{what}: {sent} requests, {found:?}");
        assert!(sent < 130, "{what}: {sent} requests");
    }
}

/// The end tag that one copy needs is taken out, and another copy does without it.
#[tokio::test]
async fn an_end_tag_that_is_taken_out_is_not_missed_by_every_copy() {
    let tags = without("<[^>]*>");
    let render = move |v: &str| tags(v).replace('"', "&quot;");
    let page = "<h1>@</h1><input value=\"@\"><script>var q=\"@\";</script>";
    let (_, found, sent) = scan_any(page, 4, render, |_| 200, |_| ()).await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
    assert!(sent.len() < 90, "{} requests", sent.len());
}

/// A filter that looks for whole words sees none behind a marker.
#[tokio::test]
async fn a_payload_that_is_refused_without_the_markers_did_not_arrive() {
    let common =
        regex::Regex::new(r"(?i)\b(onclick|onerror|onload|onfocus|onmouse\w+)\s*=").unwrap();
    let status = {
        let common = common.clone();
        move |v: &str| if common.is_match(v) { 403 } else { 200 }
    };
    let render = move |v: &str| match common.is_match(v) {
        true => String::new(),
        false => without(r"[\s/<]")(v),
    };
    let (_, found, sent) = scan_any("<div @>x</div>", 4, render, status, |_| ()).await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
    assert!(sent.len() < 60, "{} requests", sent.len());
}

/// What the filter of one copy answers says nothing of another one.
#[tokio::test]
async fn copies_that_differ_leave_the_catalog_as_it_is() {
    for (differ, strict) in [(true, false), (false, true)] {
        let render = move |v: &str| {
            let first = escape(v);
            let second = if differ {
                without("alert|script|print")(&first)
            } else {
                first.clone()
            };
            format!("<p>{first}</p><h1>{second}</h1>")
        };
        let (state, _, is_found) = ask_page(render, |_| ()).await;
        assert!(!is_found);
        assert_eq!(state.repeats.is_strict(), strict, "{differ}");
    }
}

/// An SVG script reads references: a quote that is sent for the filter to change is one there.
#[tokio::test]
async fn a_quote_in_a_reference_ends_a_string_in_an_svg_script() {
    let first = |v: &str| escape_lt(v).replacen('\'', "&#39;", 1);
    let code = |found: &[crate::scanning::result::Result]| {
        let is_code = |r: &&crate::scanning::result::Result| r.payload.starts_with("''-");
        found.iter().filter(is_code).count()
    };
    for (page, expected) in [
        ("<script>var a='@'</script>", 1),
        ("<svg><script>var a='@'</script></svg>", 0),
    ] {
        let (_, found, _) = scan_any(page, 4, first, |_| 200, |_| ()).await;
        assert_eq!(code(&found), expected, "{page}: {found:?}");
    }
}

/// Once the filter has answered everything, the elements are asked for before the rest of the
/// catalog.
#[tokio::test]
async fn elements_are_asked_for_before_what_is_new() {
    let common = "(?i)<(a|script|img|svg|iframe|body|video|audio|input|details|object|embed)\\b";
    let page = "<template>@</template>";
    let (_, found, sent) = scan_any(page, 8, without(common), |_| 200, |_| ()).await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
    assert!(sent.len() < 80, "{} requests", sent.len());
}

/// The first copy is escaped, and the second one ends in a tag as it was sent. That says
/// nothing of a filter that changes the first sign only.
#[test]
fn a_sign_that_one_copy_changes_is_no_question_for_another() {
    let payload = "<a onclick=alert(1)><b tabindex=1>";
    let mut param = Param {
        filter: Some(crate::parameter_analysis::FilterFingerprint {
            allowed: Vec::new(),
            encoded: vec!['<', '>'],
            blocked: Vec::new(),
            escaped: Vec::new(),
        }),
        ..Param::new("q", "a", Location::Query)
    };
    for (page, copies, expected) in [
        ("<p>&lt;a onclick=alert(1)&gt;<b tabindex=1></p>", 1, true),
        ("<p>&lt;b tabindex=1&gt;</p><h1>tabindex=1></h1>", 2, false),
    ] {
        param.sealed.copies = copies;
        let came_back = ScanWorkerCtx::sign_came_back(&param, payload, Some(page));
        assert_eq!(came_back, expected, "{page}");
    }
}

/// The web server decodes a plain percent escape before anything of the page does, and the
/// answer to it must not hide that the page decodes references.
#[tokio::test]
async fn what_the_page_decodes_comes_before_what_its_server_does() {
    let blocked = regex::Regex::new(r"(?i)<|on\w+=").unwrap();
    let refused = blocked.clone();
    let render = move |v: &str| match blocked.is_match(v) {
        true => String::new(),
        false => decode_html_entities(v),
    };
    let status = move |v: &str| if refused.is_match(v) { 403 } else { 200 };
    let (_, found, sent) = scan_any("<div @>x</div>", 8, render, status, |_| ()).await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
}
