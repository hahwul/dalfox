use super::*;
use crate::target_parser::parse_target;
use axum::{Router, extract::Query, response::Html, routing::get};
use std::collections::HashMap;

/// A quote as `filter` writes it; `<` and `>` never come through.
type Filter = fn(char) -> String;

fn removed(c: char) -> String {
    match c {
        '\'' | '"' | '<' | '>' => String::new(),
        c => c.to_string(),
    }
}

fn slashed(c: char) -> String {
    match c {
        '\'' | '"' | '\\' => format!("\\{c}"),
        c => removed(c),
    }
}

/// What [`payloads`] gives for the probe in the place of each `{}` in `page`.
fn observed(page: &str, filter: Filter) -> Vec<String> {
    let probe: String = SPECIAL_PROBE_CHARS.iter().map(|&c| filter(c)).collect();
    let (open, close) = (markers::open_marker(), markers::close_marker());
    let page = page.replace("{}", &format!("{open}{probe}{close}"));
    let mut fingerprint = FilterFingerprint::from_segment(&probe, SPECIAL_PROBE_CHARS);
    if probe.contains("\\'") && !probe.contains("\\\\") {
        fingerprint.demote(&['\'', '"'], true);
    }
    let param = Param {
        injection_context: Some(detect_injection_context(&page)),
        js_breakout: detect_js_breakout(&page),
        filter: Some(fingerprint),
        ..Param::new("q", "1", Location::Query)
    };
    payloads(&param, &page)
}

#[test]
fn an_attribute_decodes_what_the_filter_does_not_know() {
    let handler = "<a onclick=\"go('{}')\">x</a>";
    let reference = ["&#39;-alert(1)-&#39;"];
    assert_eq!(observed(handler, removed), reference);
    assert_eq!(observed(handler, slashed), reference);
    assert_eq!(
        observed("<a href=\"javascript:go('{}')\">x</a>", removed),
        ["&#39;-alert(1)-&#39;", "%27-alert(1)-%27"]
    );
    assert_eq!(
        observed("<a onclick='go(\"{}\")'>x</a>", removed),
        ["&#34;-alert(1)-&#34;"]
    );
    let without_calls = |c| {
        if "()".contains(c) {
            String::new()
        } else {
            removed(c)
        }
    };
    assert_eq!(observed(handler, without_calls), ["&#39;-alert`1`-&#39;"]);
    // Nothing to work around, or nothing that decodes.
    assert!(observed(handler, |c| c.to_string()).is_empty());
    assert!(observed(handler, |c| format!("&#{};", c as u32)).is_empty());
    assert!(observed("<script>go('{}')</script>", removed).is_empty());
}

#[test]
fn a_backslash_makes_the_second_copy_on_a_line_code() {
    let script = |code: &str, filter| observed(&format!("<script>{code}</script>"), filter);
    let plain = [";alert(1)//\\"];
    assert_eq!(script("var a='{}', b='{}';", removed), plain);
    assert_eq!(script("var a='{}';var b='{}';\nvar c='{}'", removed), plain);
    assert_eq!(script("f({a:'{}',b:'{}'});", removed), ["});alert(1)//\\"]);
    for code in [
        "var a='{}';",
        "var a='{}';\nvar b='{}';",
        "var a='{}', x='y', b='{}';",
        "var a='{}.', b='{}';",
        "var a='{}', b=\"{}\";",
    ] {
        assert!(script(code, removed).is_empty(), "{code}");
    }
    assert!(script("var a='{}', b='{}';", slashed).is_empty());
    let no_semicolon = |c| if c == ';' { String::new() } else { removed(c) };
    assert!(script("var a='{}', b='{}';", no_semicolon).is_empty());
}

#[test]
fn a_checked_value_gets_what_the_check_lets_through() {
    use crate::encoding::pipeline::{EncodingPipeline, EncodingStep};
    let sent = |context, prefix: &str| {
        let step = EncodingStep::Splice {
            prefix: prefix.to_string(),
            suffix: String::new(),
        };
        let param = Param {
            injection_context: Some(context),
            pre_encoding_pipeline: Some(EncodingPipeline::new(vec![step])),
            ..Param::new("q", "1", Location::Query)
        };
        payloads(&param, "").into_iter().next()
    };
    let url = || InjectionContext::AttributeUrl(Some(DelimiterType::DoubleQuote));
    let first = |payload: &str| Some(payload.to_string());
    assert_eq!(
        sent(InjectionContext::Html(None), "12"),
        first("<svg/onload=alert(1)>")
    );
    assert_eq!(sent(url(), ""), first("javascript:alert(1)//"));
    assert_eq!(
        sent(url(), "javascript://h.test/\u{2028}"),
        first("alert(1)//")
    );
    assert_eq!(sent(url(), "http://h.test/"), None);
}

/// Serves `page` with the filtered value of each parameter for `{name}`.
async fn found(page: &'static str) -> Vec<Param> {
    let app = Router::new().route(
        "/",
        get(
            move |Query(map): Query<HashMap<String, String>>| async move {
                let mut out = page.to_string();
                for name in ["a", "b"] {
                    let value: String = map[name].chars().map(removed).collect();
                    out = out.replace(&format!("{{{name}}}"), &value);
                }
                Html(out)
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut target = parse_target(&format!("http://{addr}/?a=1&b=2")).unwrap();
    target.workers = 2;
    let args = crate::cmd::scan::ScanArgs {
        skip_mining: true,
        silence: true,
        ..Default::default()
    };
    analyze_parameters(&mut target, &EngineOptions::from(&args), None).await;
    target.reflection_params
}

#[tokio::test]
async fn a_backslash_in_one_parameter_frees_the_next() {
    let sent = |params: &[Param]| -> Vec<(String, String)> {
        let base = url::Url::parse("http://h.test/?a=1&b=2").unwrap();
        params
            .iter()
            .filter(|p| !p.observed_payloads.is_empty())
            .map(|p| {
                let param = Param {
                    form_action_url: p.form_action_url.as_ref().map(|_| base.to_string()),
                    ..p.clone()
                };
                let payload = &p.observed_payloads[0];
                let base = crate::scanning::url_inject::effective_query_base(&base, &param);
                let url = crate::scanning::url_inject::build_injected_url(&base, &param, payload);
                (p.name.clone(), url.split_once('?').unwrap().1.to_string())
            })
            .collect()
    };
    let one = found("<html><script>f('{a}', '{b}');</script></html>").await;
    assert_eq!(
        sent(&one),
        [(
            "b".to_string(),
            "a=%5C&b=%29%3Balert%281%29%2F%2F".to_string()
        )]
    );
    let two = found("<html><script>f('{a}',\n'{b}');</script></html>").await;
    assert_eq!(sent(&two), []);
}
