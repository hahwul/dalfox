//! Scans of pages behind a filter that refuses a value for a word or a pattern in it.

use super::shape_proof::{scan_args, scan_param_with, verified};
use super::*;

/// What the filter in front of the page looks for. Together they refuse all of the catalog
/// but for a few payloads.
const STRICT: &[&str] = &[
    r"<(?:script|svg|img|iframe|video|audio|body|object|embed|input|marquee|math|style|details)",
    r"on(?:error|load|focus|blur|click|toggle|start|begin|mouse\w+|key\w+|animation\w+|scroll\w*)",
    r"(?:alert|confirm|prompt|print|eval)\s*[(`]",
    r"\]\s*\(",
    r"javascript:",
];

/// The findings and the values that were sent, for a page that shows `change(value)` where
/// `page` has an `@`, behind a filter for `rules` that answers with `refusal` and a number.
async fn scan_behind(
    page: &'static str,
    rules: &[&str],
    refusal: u16,
    change: fn(&str) -> String,
    bypass: &str,
) -> (Vec<crate::scanning::result::Result>, Vec<String>) {
    let rules = regex::RegexSet::new(rules.iter().map(|rule| format!("(?i){rule}"))).unwrap();
    let refuses = move |v: &str| {
        let decoded = crate::scanning::check_reflection::decode_html_entities(v);
        rules.is_match(v) || rules.is_match(&decoded)
    };
    let status = {
        let refuses = refuses.clone();
        move |v: &str| if refuses(v) { refusal } else { 200 }
    };
    let number = Arc::new(AtomicUsize::new(100_000));
    let args = crate::engine_options::EngineOptions {
        waf_bypass: bypass.to_string(),
        ..scan_args()
    };
    let param = Param::new("q", "a", Location::Query);
    // The page of the refusal has nothing of the other one.
    let render = move |v: &str| match refuses(v) {
        true => {
            let number = number.fetch_add(7, Ordering::Relaxed);
            format!("--><!-- \"'></script></textarea><h2>Blocked</h2><p>Incident {number}</p>")
        }
        false => change(v),
    };
    let (_, found, sent) = scan_param_with(&param, page, 4, render, status, |_| (), args).await;
    (found, sent)
}

#[tokio::test]
async fn a_strict_filter_is_got_past_for_a_few_requests() {
    for page in [
        "<h1>@</h1>",
        "<input value=\"@\">",
        "<!-- @ -->",
        "<script>var a = '@';</script>",
    ] {
        for refusal in [200, 403] {
            let (found, sent) = scan_behind(page, STRICT, refusal, str::to_string, "auto").await;
            assert!(verified(&found), "{page} {refusal}: {found:?}");
            assert!(sent.len() < 70, "{page} {refusal}: {} requests", sent.len());
        }
    }
}

/// It is a way to get past a WAF, which the operator may not want.
#[tokio::test]
async fn nothing_is_searched_for_without_a_bypass() {
    let asks = |sent: &[String]| {
        sent.iter()
            .any(|value| value.contains(crate::scanning::waf_search::HARMLESS))
    };
    let (_, sent) = scan_behind("<h1>@</h1>", STRICT, 403, str::to_string, "off").await;
    assert!(!asks(&sent));
    let (_, sent) = scan_behind("<h1>@</h1>", STRICT, 403, str::to_string, "auto").await;
    assert!(asks(&sent));
}

/// Behind the filter the page escapes what is needed. The refusals say nothing of that, and
/// each has a number of its own.
#[tokio::test]
async fn a_page_that_escapes_behind_a_filter_is_left_early() {
    let escape = |v: &str| {
        let v = v
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        v.replace('"', "&quot;").replace('\'', "&#39;")
    };
    for page in ["<h1>@</h1>", "<input value=\"@\">", "<!-- @ -->"] {
        for refusal in [200, 403] {
            let (found, sent) = scan_behind(page, STRICT, refusal, escape, "auto").await;
            assert!(found.is_empty(), "{page} {refusal}: {found:?}");
            let most = 200;
            assert!(
                sent.len() < most,
                "{page} {refusal}: {} requests",
                sent.len()
            );
        }
    }
}

/// Where no spelling gets past it, the rest of the catalog is not sent for each of them.
#[tokio::test]
async fn a_filter_that_takes_no_markup_is_left_after_the_search() {
    let rules = [r"<\w", r"on\w+\s*="];
    for refusal in [200, 403] {
        let (found, sent) =
            scan_behind("<h1>@</h1>", &rules, refusal, str::to_string, "auto").await;
        assert!(!verified(&found), "{refusal}: {found:?}");
        assert!(sent.len() < 320, "{refusal}: {} requests", sent.len());
    }
}

/// The filter refuses the samples that are encoded, so they do not show that the page decodes
/// a value once more than the filter does.
#[tokio::test]
async fn a_page_that_decodes_behind_the_filter_is_no_harmless_one() {
    fn decode(v: &str) -> String {
        match v.contains("&#") {
            true => crate::scanning::check_reflection::decode_html_entities(v),
            false => v
                .replace('<', "&lt;")
                .replace('"', "&quot;")
                .replace('>', "&gt;"),
        }
    }
    for page in ["<h1>@</h1>", "<!-- @ -->"] {
        let (found, sent) = scan_behind(page, STRICT, 403, decode, "auto").await;
        assert!(
            verified(&found),
            "{page}, {} requests: {found:?}",
            sent.len()
        );
    }
}

/// Nothing gets out of the element without its end tag, whatever stands behind that.
#[tokio::test]
async fn an_end_tag_that_is_refused_ends_the_search() {
    let rules = [r"</?\s*textarea", r"<script", r"on\w+\s*="];
    let page = "<textarea>@</textarea>";
    let (found, sent) = scan_behind(page, &rules, 403, str::to_string, "auto").await;
    assert!(!verified(&found), "{found:?}");
    let is_question = |value: &&String| value.contains(crate::scanning::waf_search::HARMLESS);
    let questions = sent.iter().filter(is_question).count();
    assert!((1..16).contains(&questions), "{questions} questions");
}

/// Decoded, they do not get out either, as the page escapes them after that.
#[tokio::test]
async fn a_page_that_escapes_what_it_decodes_is_left_early() {
    fn escape(v: &str) -> String {
        let v = crate::scanning::check_reflection::decode_html_entities(v);
        let v = v.replace('&', "&amp;").replace('<', "&lt;");
        v.replace('"', "&quot;").replace('>', "&gt;")
    }
    let rules = [r"alert|confirm|prompt|print"];
    for page in ["<h1>@</h1>", "<input value=\"@\">"] {
        let (found, sent) = scan_behind(page, &rules, 403, escape, "auto").await;
        assert!(found.is_empty(), "{page}: {found:?}");
        assert!(sent.len() < 80, "{page}: {} requests", sent.len());
    }
}

/// Nothing of a sample that is refused tells whether the page decodes it.
#[tokio::test]
async fn a_filter_for_a_sign_does_not_hide_that_the_page_decodes() {
    // The filter looks at the value as it is.
    let page = "<textarea>@</textarea>";
    let param = Param::new("q", "a", Location::Query);
    let status = |v: &str| if v.contains('>') { 403 } else { 200 };
    let render = move |v: &str| match v.contains('>') {
        true => "<h2>Blocked</h2>".to_string(),
        false => crate::scanning::check_reflection::decode_html_entities(v),
    };
    let args = crate::engine_options::EngineOptions {
        waf_bypass: "auto".to_string(),
        ..scan_args()
    };
    let (_, found, sent) = scan_param_with(&param, page, 4, render, status, |_| (), args).await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
}

/// Most events never reach a hidden input. A handler that came back and ran nothing there
/// does not mean that none does.
#[tokio::test]
async fn a_handler_is_found_for_a_tag_that_is_not_shown() {
    let rules = [
        r"<[^>]+>",
        r"\bclass\s*=",
        r"on(?:error|load|click|mouse\w+|focus)=",
    ];
    let page = "<input type=\"hidden\" value=\"@\">";
    let (found, sent) = scan_behind(page, &rules, 403, str::to_string, "auto").await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
    assert!(sent.len() < 120, "{} requests", sent.len());
}

/// The filter looks for a letter behind the `<`, and the page takes out white space. That
/// the page takes signs without a tag does not show that no tag gets through.
#[tokio::test]
async fn signs_without_a_tag_do_not_prove_a_page_harmless() {
    let rules = [r"<[a-z!/?]", ";"];
    let without_space = |v: &str| v.replace(' ', "");
    let (found, sent) = scan_behind("<!-- @ -->", &rules, 200, without_space, "auto").await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
}

/// A quote with a `\` in front ends the value of an attribute, but holds no value there.
#[tokio::test]
async fn a_handler_is_written_without_quotes_where_they_get_a_backslash() {
    let rules = [r"<[a-z!/?]", r"\bclass\s*="];
    let slashed = |v: &str| v.replace('"', "\\\"").replace('\'', "\\'");
    let page = "<input type=\"hidden\" value=\"@\">";
    let (found, sent) = scan_behind(page, &rules, 403, slashed, "auto").await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
    assert!(sent.len() < 120, "{} requests", sent.len());
}

/// The payloads of the search came back and did not run, as the end tag of the element was not
/// known. So the ones with that end tag are sent, although they look like those before them.
#[tokio::test]
async fn a_search_in_the_wrong_place_does_not_leave_payloads_out() {
    let place = |param: &mut Param| {
        param.injection_context = Some(crate::parameter_analysis::InjectionContext::Html(None));
        param.ways_out = None;
        param.plain_ways_out = None;
        param.sealed = Default::default();
    };
    let param = Param::new("q", "a", Location::Query);
    let rules = regex::Regex::new(r"(?i)\bclass\s*=|</style>.*alert").unwrap();
    let refuses =
        move |v: &str| rules.is_match(&crate::scanning::check_reflection::decode_html_entities(v));
    let status = {
        let refuses = refuses.clone();
        move |v: &str| if refuses(v) { 403 } else { 200 }
    };
    let render = move |v: &str| match refuses(v) {
        true => "<h2>Blocked</h2>".to_string(),
        false => v.to_string(),
    };
    let args = crate::engine_options::EngineOptions {
        waf_bypass: "auto".to_string(),
        ..scan_args()
    };
    let page = "<style>@</style>";
    let (_, found, sent) = scan_param_with(&param, page, 4, render, status, place, args).await;
    assert!(verified(&found), "{} requests: {found:?}", sent.len());
}
