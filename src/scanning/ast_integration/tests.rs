use super::*;

fn extract_javascript_from_html(html: &str) -> Vec<String> {
    js_blocks_from_document(&crate::utils::html::parse_document_bounded(html))
}

fn extract_js_and_script_ids(html: &str) -> (Vec<String>, HashSet<String>) {
    let document = crate::utils::html::parse_document_bounded(html);
    (
        js_blocks_from_document(&document),
        script_element_ids_from_document(&document),
    )
}

fn has_self_bootstrap_verification(js_code: &str, source: &str) -> bool {
    has_self_bootstrap_verification_normalized(&normalize_js_for_pattern_matching(js_code), source)
}

fn analyze_javascript_for_dom_xss(
    js_code: &str,
) -> Vec<(
    crate::scanning::ast_dom_analysis::DomXssVulnerability,
    String,
    String,
)> {
    analyze_javascript_for_dom_xss_with_html_context(
        js_code,
        &Default::default(),
        &Default::default(),
        false,
        &mut Default::default(),
    )
}

fn run_initial_ast_dom_analysis(
    response_text: &str,
    target_url: &str,
    target_method: &str,
    posture: PageSecurityPosture,
) -> Vec<crate::scanning::result::Result> {
    run_initial_ast_dom_analysis_for_response(
        response_text,
        "text/html",
        target_url,
        target_method,
        posture,
    )
}

impl PageSecurityPosture {
    /// Posture straight from a response: enforcing header, then report-only
    /// header, then a `<meta http-equiv>` policy.
    fn from_response(headers: &reqwest::header::HeaderMap, body: &str) -> Self {
        match crate::scanning::csp_header_from_response(headers, body) {
            Some((name, policy)) => Self::from_csp(Some(
                &crate::payload::xss_csp_bypass::analyze_csp_from(&name, &policy),
            )),
            None => Self::default(),
        }
    }
}

#[test]
fn inactive_script_bodies_do_not_produce_dom_findings() {
    for attrs in [
        "type='application/json'",
        "type='application/ld+json'",
        "type='text/template'",
        "type='importmap'",
        "type='speculationrules'",
        "type='text/javascript; charset=utf-8'",
        "language='vbscript'",
        "src='/app.js'",
        "src=''",
    ] {
        let html = format!("<script {attrs}>document.write(location.hash);</script>");
        let results = run_initial_ast_dom_analysis(
            &html,
            "https://example.com/",
            "GET",
            PageSecurityPosture::default(),
        );
        assert!(results.is_empty(), "{attrs}: {results:?}");
    }
}

#[test]
fn executable_script_types_reach_the_result_pipeline() {
    for attrs in [
        "",
        "type=''",
        "type='module'",
        "type='text/javascript'",
        "type='APPLICATION/JAVASCRIPT'",
        "type='text/javascript1.5'",
        "language='JavaScript'",
        "type='' language='vbscript'",
    ] {
        let html = format!(
            "<script {attrs}>document.write?.(new URLSearchParams(location.search)['get']('query'));</script>"
        );
        let results = run_initial_ast_dom_analysis(
            &html,
            "https://example.com/",
            "GET",
            PageSecurityPosture::default(),
        );
        assert_eq!(results.len(), 1, "{attrs}: {results:?}");
        assert_eq!(results[0].param, "query", "{attrs}: {:?}", results[0]);
        assert!(results[0].data.contains("query="));
    }
}

#[test]
fn initial_ast_uses_the_response_parser_and_suppresses_inert_types() {
    let html = r#"<!doctype html><html><body><script>document.body.innerHTML=location.hash</script></body></html>"#;
    let posture = PageSecurityPosture::default();
    for content_type in [
        "application/json",
        "text/json; charset=utf-8",
        "text/plain",
        "text/plain; charset=utf-8",
        "text/csv",
        "application/javascript",
    ] {
        let results = run_initial_ast_dom_analysis_for_response(
            html,
            content_type,
            "https://example.com/",
            "GET",
            posture,
        );
        assert!(results.is_empty(), "{content_type}: {results:?}");
    }

    for content_type in ["text/html", ""] {
        let results = run_initial_ast_dom_analysis_for_response(
            html,
            content_type,
            "https://example.com/",
            "GET",
            posture,
        );
        assert!(
            !results.is_empty(),
            "{content_type}: expected HTML AST findings"
        );
    }

    let xhtml = r#"<html xmlns="http://www.w3.org/1999/xhtml"><body><script>document.body.innerHTML=location.hash</script></body></html>"#;
    let results = run_initial_ast_dom_analysis_for_response(
        xhtml,
        "application/xhtml+xml; charset=utf-8",
        "https://example.com/",
        "GET",
        posture,
    );
    assert!(
        !results.is_empty(),
        "valid XHTML script must reach XML AST analysis"
    );

    let generic_xml = r#"<root><script>document.body.innerHTML=location.hash</script></root>"#;
    let results = run_initial_ast_dom_analysis_for_response(
        generic_xml,
        "application/xml",
        "https://example.com/",
        "GET",
        posture,
    );
    assert!(
        results.is_empty(),
        "unnamespaced XML is not an active markup document"
    );
}

#[test]
fn xml_ast_extraction_preserves_xml_names_and_active_namespaces() {
    let xml = r#"<html xmlns="http://www.w3.org/1999/xhtml"><body onload="run(location.hash)"><script id="app">document.body.innerHTML=location.hash</script><SCRIPT id="uppercase">document.write(location.hash)</SCRIPT><script type="application/json">document.write(location.hash)</script></body></html>"#;
    let (blocks, ids) = extract_js_and_script_ids_from_xml(xml);
    assert!(ids.contains("app"));
    assert!(!ids.contains("uppercase"));
    assert_eq!(blocks.len(), 2);
    assert!(blocks.iter().any(|block| block.contains("innerHTML")));
    assert!(
        blocks
            .iter()
            .any(|block| block.contains("run(location.hash)"))
    );
    assert!(!blocks.iter().any(|block| block.contains("document.write")));
}

#[test]
fn xml_ast_analysis_recovers_active_scripts_before_ten_thousand_deep_tail() {
    let deep_open = "<n>".repeat(10_000);
    let deep_close = "</n>".repeat(10_000);
    let code = "document.body.innerHTML=location.hash;";
    let xhtml_ns = "http://www.w3.org/1999/xhtml";
    let svg_ns = "http://www.w3.org/2000/svg";
    let fixtures = [
        (
            "application/xml",
            format!(
                "<root><script xmlns=\"{xhtml_ns}\">{code}</script>{deep_open}{deep_close}</root>"
            ),
        ),
        (
            "application/xhtml+xml",
            format!(
                "<html xmlns=\"{xhtml_ns}\"><body><script>{code}</script>{deep_open}{deep_close}</body></html>"
            ),
        ),
        (
            "image/svg+xml",
            format!("<svg xmlns=\"{svg_ns}\"><script>{code}</script>{deep_open}{deep_close}</svg>"),
        ),
    ];

    for (content_type, body) in fixtures {
        let results = run_initial_ast_dom_analysis_for_response(
            &body,
            content_type,
            "https://example.com/",
            "GET",
            PageSecurityPosture::default(),
        );
        assert!(
            !results.is_empty(),
            "{content_type} should recover the executable script before deeply nested markup"
        );
    }
}

#[test]
fn external_script_discovery_skips_data_blocks() {
    let html = r#"
        <script type="application/json" src="/data.json"></script>
        <script type="importmap" src="/imports.json"></script>
        <script type="module" src="/app.mjs"></script>
        <script src="/app.js"></script>
    "#;
    let urls =
        extract_same_origin_script_srcs(html, &url::Url::parse("https://example.com/").unwrap());
    assert_eq!(
        urls.iter().map(|u| u.path()).collect::<Vec<_>>(),
        ["/app.mjs", "/app.js"]
    );
}

#[test]
fn test_extract_javascript_from_html() {
    let html = r#"
<html>
<head>
<script>
    var x = 1;
</script>
</head>
<body>
<script>
    let y = location.search;
    document.getElementById('foo').innerHTML = y;
</script>
</body>
</html>
"#;
    let js_code = extract_javascript_from_html(html);
    assert_eq!(js_code.len(), 2);
    assert!(js_code[1].contains("location.search"));
}

/// The single-parse `extract_js_and_script_ids` must return byte-identical
/// results to calling the two separate extractors — that equivalence is the
/// entire safety argument for sharing one `Html::parse_document` pass.
#[test]
fn test_extract_js_and_script_ids_matches_separate_extractors() {
    let html = r#"
<html>
<head>
<script id="cfg" type="application/json">{"a":1}</script>
<script id="app">
    var y = location.hash;
    document.getElementById('foo').innerHTML = y;
</script>
</head>
<body onload="doStuff(location.search)">
<a href="javascript:alert(1)">x</a>
<script>console.log('no id here');</script>
</body>
</html>
"#;
    let (js_blocks, ids) = extract_js_and_script_ids(html);
    assert_eq!(js_blocks, extract_javascript_from_html(html));
    assert_eq!(ids, extract_script_element_ids(html));
    // Sanity: both signals were actually populated.
    assert!(ids.contains("app") && ids.contains("cfg"));
    assert!(js_blocks.iter().any(|b| b.contains("location.hash")));
    assert!(js_blocks.iter().any(|b| b.contains("doStuff")));
    assert!(js_blocks.iter().any(|b| b.contains("alert(1)")));
}

#[test]
fn test_analyze_javascript_for_dom_xss() {
    let js = r#"
let param = location.search;
document.getElementById('x').innerHTML = param;
"#;
    let findings = analyze_javascript_for_dom_xss(js);
    assert!(!findings.is_empty());
    let (_vuln, payload, description) = &findings[0];
    assert!(description.contains("DOM-based XSS"));
    assert!(description.contains("innerHTML"));
    assert!(payload.contains("alert"));
}

#[test]
fn test_generate_dom_xss_poc_for_urlsearchparams_source() {
    let (payload, description) = generate_dom_xss_poc("URLSearchParams.get(query)", "innerHTML");
    assert_eq!(
        payload,
        "query=<img src=x onerror=alert(1) class=dalfox>"
            .replace("dalfox", crate::scanning::markers::class_marker())
    );
    assert!(description.contains("URLSearchParams.get(query)"));
}

#[test]
fn test_generate_dom_xss_poc_for_nested_urlsearchparams_source() {
    let (payload, description) =
        generate_dom_xss_poc("URLSearchParams.get(blob).get(query)", "innerHTML");
    assert_eq!(
        payload,
        "query=<img src=x onerror=alert(1) class=dalfox>"
            .replace("dalfox", crate::scanning::markers::class_marker())
    );
    assert!(description.contains("URLSearchParams.get(blob).get(query)"));
}

#[test]
fn test_generate_dom_xss_poc_hash_to_src_sink_uses_data_uri() {
    // xss-game L6 shape: `script.src = location.hash.substr(1)`. The
    // HTML payload `<img onerror>` doesn't execute as a script src —
    // we need an executable URL scheme. `data:text/javascript,…` is
    // accepted by the browser; `javascript:` schemes don't execute in
    // `<script src>` on modern browsers.
    let (payload, _) = generate_dom_xss_poc("location.hash", "src");
    assert!(
        payload.starts_with("#data:text/javascript,alert(1)"),
        "expected hash-fragment data: URL payload, got {:?}",
        payload
    );
}

#[test]
fn test_generate_dom_xss_poc_hash_to_eval_sink_uses_bare_js() {
    // `eval(location.hash.substr(1))` accepts JS source directly — no
    // need to wrap with an HTML tag or URL scheme. Same for `Function`,
    // `setTimeout(stringArg)`, etc.
    let (payload, _) = generate_dom_xss_poc("location.hash", "eval");
    assert!(
        payload.starts_with("#alert(1)"),
        "expected hash-fragment bare-JS payload, got {:?}",
        payload
    );
}

#[test]
fn test_generate_dom_xss_poc_navigation_sinks_use_javascript_url() {
    // A top-level `data:` navigation is blocked and an HTML payload is just a
    // relative path, so every navigation sink needs a `javascript:` URL.
    for (source, sink, prefix) in [
        ("location.search", "href", "xss=javascript:alert(1)"),
        ("location.hash", "location.href", "#javascript:alert(1)"),
        (
            "URLSearchParams.get(u)",
            "window.open",
            "u=javascript:alert(1)",
        ),
        (
            "URLSearchParams.get(u)",
            "setAttribute:href",
            "u=javascript:alert(1)",
        ),
        ("location.hash", "attr:href", "#javascript:alert(1)"),
    ] {
        let (payload, _) = generate_dom_xss_poc(source, sink);
        assert!(payload.starts_with(prefix), "{sink}: got {payload:?}");
    }
}

#[test]
fn test_generate_dom_xss_poc_attribute_sinks_follow_the_attribute() {
    let (payload, _) = generate_dom_xss_poc("location.hash", "setAttribute:onclick");
    assert!(payload.starts_with("#alert(1)"), "got {payload:?}");
    let (payload, _) = generate_dom_xss_poc("location.hash", "setAttribute:src");
    assert!(
        payload.starts_with("#data:text/javascript,"),
        "got {payload:?}"
    );
}

#[test]
fn test_generate_dom_xss_poc_default_innerhtml_still_html_tag() {
    // Regression: keep the existing HTML payload for innerHTML-style
    // sinks (jQuery `.html()`, `document.write`, `outerHTML`, …) so we
    // don't regress all the cases tests #generate_dom_xss_poc_*_source
    // pinned. The new sink-aware branches only fire for URL / JS-eval
    // sinks.
    let (payload, _) = generate_dom_xss_poc("location.hash", "innerHTML");
    assert!(
        payload.contains("<img src=x onerror=alert(1)"),
        "expected HTML payload for innerHTML sink, got {:?}",
        payload
    );
}

#[test]
fn test_build_dom_xss_poc_url_for_hash_source() {
    let url = build_dom_xss_poc_url(
        "https://example.com/dom/level2/",
        "location.hash",
        "#<img src=x onerror=alert(1) class=dalfox>",
    );
    assert!(url.contains("/dom/level2/#"));
    assert!(url.contains("img%20src=x"));
}

#[test]
fn test_build_dom_xss_poc_url_for_search_source() {
    let url = build_dom_xss_poc_url(
        "https://example.com/dom/level8/",
        "location.search",
        "xss=<img src=x onerror=alert(1) class=dalfox>",
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    assert_eq!(parsed.path(), "/dom/level8/");
    assert_eq!(
        parsed.query(),
        Some("xss=%3Cimg%20src=x%20onerror=alert(1)%20class=dalfox%3E")
    );
}

#[test]
fn test_build_dom_xss_poc_url_for_urlsearchparams_source() {
    let url = build_dom_xss_poc_url(
        "https://example.com/dom/level32/",
        "URLSearchParams.get(query)",
        "query=<img src=x onerror=alert(1) class=dalfox>",
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    assert_eq!(parsed.path(), "/dom/level32/");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        pairs,
        vec![(
            "query".to_string(),
            "<img src=x onerror=alert(1) class=dalfox>".to_string()
        )]
    );
}

#[test]
fn test_build_dom_xss_poc_url_for_nested_urlsearchparams_source() {
    let url = build_dom_xss_poc_url(
        "https://example.com/reparse/level2/?blob=query=a",
        "URLSearchParams.get(blob).get(query)",
        "query=<img src=x onerror=alert(1) class=dalfox>",
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    assert_eq!(parsed.path(), "/reparse/level2/");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        pairs,
        vec![(
            "blob".to_string(),
            "query=<img src=x onerror=alert(1) class=dalfox>".to_string()
        )]
    );
}

#[test]
fn test_build_dom_xss_poc_url_for_nested_urlsearchparams_html_source() {
    let url = build_dom_xss_poc_url(
        "https://example.com/reparse/level4/?blob=html=a",
        "URLSearchParams.get(blob).get(html)",
        "html=<img src=x onerror=alert(1) class=dalfox>",
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    assert_eq!(parsed.path(), "/reparse/level4/");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        pairs,
        vec![(
            "blob".to_string(),
            "html=<img src=x onerror=alert(1) class=dalfox>".to_string()
        )]
    );
}

#[test]
fn test_build_dom_xss_poc_url_for_double_nested_urlsearchparams_source() {
    let url = build_dom_xss_poc_url(
        "https://example.com/reparse/level5/?blob=outer=query=a",
        "URLSearchParams.get(blob).get(outer).get(query)",
        "query=<img src=x onerror=alert(1) class=dalfox>",
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    assert_eq!(parsed.path(), "/reparse/level5/");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(
        pairs,
        vec![(
            "blob".to_string(),
            "outer=query=<img src=x onerror=alert(1) class=dalfox>".to_string()
        )]
    );
}

#[test]
fn test_build_dom_xss_poc_url_for_pathname_source() {
    let url = build_dom_xss_poc_url(
        "https://example.com/dom/level28/",
        "location.pathname",
        "<img src=x onerror=alert(1) class=dalfox>",
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    assert_eq!(
        parsed.path(),
        "/dom/level28/%3Cimg%20src=x%20onerror=alert(1)%20class=dalfox%3E"
    );
}

#[test]
fn test_build_dom_xss_poc_url_falls_back_for_non_url_sources() {
    let base = "https://example.com/dom/level13/";
    let url = build_dom_xss_poc_url(base, "window.name", "<img src=x onerror=alert(1)>");
    assert_eq!(url, base);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_window_name() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/browser-state/level1/?seed=a",
        "window.name",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    assert_eq!(parsed.path(), "/browser-state/level1/");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_window_opener() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/opener/level1/?seed=a",
        "window.opener",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_storage_source() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/browser-state/level2/?seed=a",
        "localStorage.getItem",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_event_data() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/browser-state/level4/?seed=a",
        "event.data",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_channel_message_source() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/channel/level1/?seed=a",
        "BroadcastChannel.message",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_document_referrer() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/browser-state/level5/?seed=a",
        "document.referrer",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_history_state() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/history-state/level1/?seed=a",
        "history.state",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_poc_url_uses_seed_bootstrap_for_storage_event() {
    let payload = "<img src=x onerror=alert(1) class=dalfox>";
    let url = build_dom_xss_poc_url(
        "https://example.com/storage-event/level1/?seed=a",
        "event.newValue",
        payload,
    );
    let parsed = url::Url::parse(&url).expect("valid poc url");
    let pairs: Vec<(String, String)> = parsed.query_pairs().into_owned().collect();
    assert_eq!(pairs, vec![("seed".to_string(), payload.to_string())]);
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_window_name() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/level13/",
        "window.name",
        "<img src=x onerror=alert(1)>",
    )
    .expect("window.name should produce a manual hint");
    assert!(hint.contains("window.open('about:blank')"));
    assert!(hint.contains("w.name = \"<img src=x onerror=alert(1)>\""));
    assert!(hint.contains("https://example.com/dom/level13/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_window_opener() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/opener/level1/",
        "window.opener",
        "<img src=x onerror=alert(1)>",
    )
    .expect("window.opener should produce a manual hint");
    assert!(hint.contains("same-origin page"));
    assert!(hint.contains("window.name = \"<img src=x onerror=alert(1)>\""));
    assert!(hint.contains("window.__xssmazePreview = { html: \"<img src=x onerror=alert(1)>\" }"));
    assert!(hint.contains("https://example.com/opener/level1/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_document_referrer() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/level14/",
        "document.referrer",
        "<img src=x onerror=alert(1)>",
    )
    .expect("document.referrer should produce a manual hint");
    assert!(hint.contains("attacker-controlled page"));
    assert!(hint.contains("https://example.com/dom/level14/"));
    assert!(hint.contains("<img src=x onerror=alert(1)>"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_document_cookie() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/level12/",
        "document.cookie",
        "<img src=x onerror=alert(1)>",
    )
    .expect("document.cookie should produce a manual hint");
    assert!(hint.contains("same-origin cookie"));
    assert!(hint.contains("cookie-safe variant may be needed"));
    assert!(hint.contains("https://example.com/dom/level12/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_history_state() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/history-state/level1/",
        "history.state",
        "<img src=x onerror=alert(1)>",
    )
    .expect("history.state should produce a manual hint");
    assert!(hint.contains("history.replaceState"));
    assert!(hint.contains("reload"));
    assert!(hint.contains("https://example.com/history-state/level1/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_event_data() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/level23/",
        "event.data",
        "<img src=x onerror=alert(1)>",
    )
    .expect("event.data should produce a manual hint");
    assert!(hint.contains("window.open(\"https://example.com/dom/level23/\")"));
    assert!(hint.contains("postMessage(\"<img src=x onerror=alert(1)>\", '*'"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_broadcast_channel_message() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/channel/level1/",
        "BroadcastChannel.message",
        "<img src=x onerror=alert(1)>",
    )
    .expect("BroadcastChannel message sources should produce a manual hint");
    assert!(hint.contains("BroadcastChannel"));
    assert!(hint.contains("postMessage(\"<img src=x onerror=alert(1)>\""));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_service_worker_message() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/advanced/level3/",
        "ServiceWorker.message",
        "<img src=x onerror=alert(1)>",
    )
    .expect("ServiceWorker message sources should produce a manual hint");
    assert!(hint.contains("navigator.serviceWorker.controller?.postMessage"));
    assert!(hint.contains("https://example.com/advanced/level3/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_websocket_message() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/websocket/level6/",
        "WebSocket.message",
        "<img src=x onerror=alert(1)>",
    )
    .expect("WebSocket message sources should produce a manual hint");
    assert!(hint.contains("onmessage"));
    assert!(hint.contains("https://example.com/websocket/level6/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_event_source_message() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/eventsource/level1/",
        "EventSource.message",
        "<img src=x onerror=alert(1)>",
    )
    .expect("EventSource message sources should produce a manual hint");
    assert!(hint.contains("EventSource"));
    assert!(hint.contains("MessageEvent"));
    assert!(hint.contains("https://example.com/eventsource/level1/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_storage_event_source() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/storage-event/",
        "event.newValue",
        "<img src=x onerror=alert(1)>",
    )
    .expect("storage event sources should produce a manual hint");
    assert!(hint.contains("same-origin tab"));
    assert!(hint.contains("localStorage.setItem('dalfox'"));
    assert!(hint.contains("https://example.com/dom/storage-event/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_storage_source() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/storage/",
        "localStorage.getItem(xssmaze:browser-state:level2)",
        "<img src=x onerror=alert(1)>",
    )
    .expect("localStorage should produce a manual hint");
    assert!(hint.contains("localStorage.setItem(\"xssmaze:browser-state:level2\""));
    assert!(hint.contains("https://example.com/dom/storage/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_for_session_storage_source() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/storage/",
        "sessionStorage.getItem(xssmaze:browser-state:level3)",
        "<img src=x onerror=alert(1)>",
    )
    .expect("sessionStorage should produce a manual hint");
    assert!(hint.contains("sessionStorage.setItem(\"xssmaze:browser-state:level3\""));
    assert!(hint.contains("https://example.com/dom/storage/"));
}

#[test]
fn test_build_dom_xss_manual_poc_hint_none_for_url_sources() {
    let hint = build_dom_xss_manual_poc_hint(
        "https://example.com/dom/level2/",
        "location.hash",
        "#<img src=x onerror=alert(1)>",
    );
    assert!(hint.is_none());
}

#[test]
fn test_has_self_bootstrap_verification_for_window_name() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        if (seed) {
          window.name = seed;
        } else {
          document.getElementById('output').innerHTML = window.name;
        }
    "#;

    assert!(has_self_bootstrap_verification(js, "window.name"));
}

#[test]
fn test_has_self_bootstrap_verification_for_window_opener_name_bootstrap() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        if (seed && !window.opener) {
          window.name = seed;
          window.open(location.pathname, 'xssmaze:opener:level1');
        } else if (window.opener) {
          document.getElementById('output').innerHTML = window.opener.name || '';
        }
    "#;

    assert!(has_self_bootstrap_verification(js, "window.opener"));
}

#[test]
fn test_has_self_bootstrap_verification_for_window_opener_object_bootstrap() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        if (seed && !window.opener) {
          window.__xssmazePreview = { html: seed };
          window.open(location.pathname, 'xssmaze:opener:level2');
        } else if (window.opener) {
          const bootstrap = window.opener.__xssmazePreview || {};
          document.getElementById('preview').setAttribute('srcdoc', bootstrap.html || '');
        }
    "#;

    assert!(has_self_bootstrap_verification(js, "window.opener"));
}

#[test]
fn test_has_self_bootstrap_verification_for_local_storage_keyed_source() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        if (seed) {
          localStorage.setItem('xssmaze:browser-state:level2', seed);
        } else {
          const stored = localStorage.getItem('xssmaze:browser-state:level2') || '';
          document.getElementById('output').insertAdjacentHTML('beforeend', stored);
        }
    "#;

    assert!(has_self_bootstrap_verification(
        js,
        "localStorage.getItem(xssmaze:browser-state:level2)"
    ));
}

#[test]
fn test_has_self_bootstrap_verification_for_event_source_dispatch() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        const source = new EventSource('/map/text');
        source.onmessage = function(event) {
          document.getElementById('output').innerHTML = event.data;
        };

        if (seed) {
          source.dispatchEvent(new MessageEvent('message', { data: seed }));
        }
    "#;

    assert!(has_self_bootstrap_verification(js, "EventSource.message"));
}

#[test]
fn test_has_self_bootstrap_verification_for_service_worker_dispatch() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        if ('serviceWorker' in navigator) {
          navigator.serviceWorker.addEventListener('message', function(event) {
            document.getElementById('output').innerHTML = event.data;
          });
          if (seed) {
            navigator.serviceWorker.dispatchEvent(
              new MessageEvent('message', { data: seed })
            );
          }
        }
    "#;

    assert!(has_self_bootstrap_verification(js, "ServiceWorker.message"));
}

#[test]
fn test_has_self_bootstrap_verification_for_history_state_object_bootstrap() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        if (seed) {
          history.replaceState({ html: seed }, '', location.pathname);
        }

        const state = history.state || {};
        document.getElementById('preview').setAttribute('srcdoc', state.html || '');
    "#;

    assert!(has_self_bootstrap_verification(js, "history.state"));
}

#[test]
fn test_has_self_bootstrap_verification_for_document_referrer_child_relay() {
    let js = r#"
        const url = new URL(location.href);
        const seed = url.searchParams.get('seed');
        const child = url.searchParams.get('child');
        if (child === '1') {
          document.write(document.referrer);
        } else if (seed) {
          const relayUrl = new URL(location.href);
          relayUrl.searchParams.delete('seed');
          relayUrl.searchParams.set('child', '1');
          document.getElementById('relay').src =
            relayUrl.pathname + '?' + relayUrl.searchParams.toString();
        }
    "#;

    assert!(has_self_bootstrap_verification(js, "document.referrer"));
}

#[test]
fn test_has_self_bootstrap_verification_ignores_manual_only_sources() {
    let js = r#"
        if (location.search.includes('seed')) {
          document.getElementById('relay').src = '/child';
        }
        document.write(document.referrer);
    "#;

    assert!(!has_self_bootstrap_verification(js, "document.referrer"));
}

#[test]
fn test_extract_script_element_ids_collects_only_script_ids() {
    let html = r#"
<html>
<body>
<div id='output'></div>
<script id='scriptTag'></script>
<script id='another'></script>
<script>
  document.getElementById('scriptTag').innerText = location.hash.slice(1);
</script>
</body>
</html>
"#;
    let ids = extract_script_element_ids(html);
    assert!(ids.contains("scriptTag"));
    assert!(ids.contains("another"));
    // The <div id='output'> id must NOT be in the set — only script tags.
    assert!(!ids.contains("output"));
}

#[test]
fn test_extract_script_element_ids_ignores_blank_ids() {
    let html = r#"<script id='   '></script><script></script><script id='ok'></script>"#;
    let ids = extract_script_element_ids(html);
    assert_eq!(ids.len(), 1);
    assert!(ids.contains("ok"));
}

// End-to-end pipeline coverage for issues #1021 / #1022 / #1024
// Each test feeds the actual xssmaze page HTML through the same path the
// scanner uses (extract JS from HTML -> AST analyze -> POC generation).

#[test]
fn e2e_jquery_level1_constructor_finding_and_hash_poc() {
    // xssmaze /jquery/level1/
    let html = r#"<html><head><script src='https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js'></script></head>
    <body>
    <div id='content'></div>
    <script>
      var target = decodeURIComponent(location.hash.slice(1));
      if (target) { $(target).appendTo('#content'); }
    </script>
    </body></html>"#;
    let results = run_initial_ast_dom_analysis(
        html,
        "http://t/jquery/level1/",
        "GET",
        PageSecurityPosture::default(),
    );
    assert!(
        results.iter().any(|r| r.evidence.contains("jQuery$")),
        "jQuery $() constructor must surface a finding; got {:?}",
        results
            .iter()
            .map(|r| r.evidence.clone())
            .collect::<Vec<_>>()
    );
    // location.hash source -> HTML payload carried in the fragment (the PoC
    // URL is stored in the `data` field).
    assert!(
        results
            .iter()
            .any(|r| r.data.contains('#') && r.payload.contains("onerror=alert(1)")),
        "expected a hash-fragment HTML PoC; got {:?}",
        results
            .iter()
            .map(|r| (r.data.clone(), r.payload.clone()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn e2e_codeexec_level1_dynamic_import_finding_and_data_uri_poc() {
    // xssmaze /codeexec/level1/
    let html = r#"<html><body>
    <div id='status'>loading plugin...</div>
    <script>
      var name = new URLSearchParams(location.search).get('query') || '';
      if (name) {
        import(name).then(function () {}).catch(function () {});
      }
    </script>
    </body></html>"#;
    let results = run_initial_ast_dom_analysis(
        html,
        "http://t/codeexec/level1/?query=a",
        "GET",
        PageSecurityPosture::default(),
    );
    assert!(
        results.iter().any(|r| r.evidence.contains("Sink: import")),
        "dynamic import() must surface a finding; got {:?}",
        results
            .iter()
            .map(|r| r.evidence.clone())
            .collect::<Vec<_>>()
    );
    // import takes a module specifier -> executable data: URL payload on `query`.
    assert!(
        results
            .iter()
            .any(|r| r.payload.contains("query=data:text/javascript,alert(1)")),
        "expected a data: URL module PoC on query; got {:?}",
        results
            .iter()
            .map(|r| r.payload.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn e2e_apidom_level1_fetch_innerhtml_finding() {
    // xssmaze /apidom/level1/
    let html = r#"<html><body>
    <div id='out'>loading...</div>
    <script>
      var q = new URLSearchParams(location.search).get('q') || '';
      fetch('/apidom/level1/api?q=' + encodeURIComponent(q))
        .then(function (r) { return r.text(); })
        .then(function (t) { document.getElementById('out').innerHTML = t; });
    </script>
    </body></html>"#;
    let results = run_initial_ast_dom_analysis(
        html,
        "http://t/apidom/level1/?q=a",
        "GET",
        PageSecurityPosture::default(),
    );
    assert!(
        results
            .iter()
            .any(|r| r.evidence.contains("Source: Response.text")
                && r.evidence.contains("Sink: innerHTML")),
        "fetch text response -> innerHTML must surface; got {:?}",
        results
            .iter()
            .map(|r| r.evidence.clone())
            .collect::<Vec<_>>()
    );
}

#[test]
fn e2e_apidom_level3_xhr_innerhtml_finding() {
    // xssmaze /apidom/level3/
    let html = r#"<html><body>
    <div id='out'>loading...</div>
    <script>
      var q = new URLSearchParams(location.search).get('q') || '';
      var xhr = new XMLHttpRequest();
      xhr.open('GET', '/apidom/level3/api?q=' + encodeURIComponent(q));
      xhr.onload = function () { document.getElementById('out').innerHTML = xhr.responseText; };
      xhr.send();
    </script>
    </body></html>"#;
    let results = run_initial_ast_dom_analysis(
        html,
        "http://t/apidom/level3/?q=a",
        "GET",
        PageSecurityPosture::default(),
    );
    assert!(
        results.iter().any(
            |r| r.evidence.contains("Source: XMLHttpRequest.responseText")
                && r.evidence.contains("Sink: innerHTML")
        ),
        "xhr.responseText -> innerHTML must surface; got {:?}",
        results
            .iter()
            .map(|r| r.evidence.clone())
            .collect::<Vec<_>>()
    );
}

// --- extract_same_origin_script_srcs tests ---

#[test]
fn test_extract_same_origin_script_srcs_absolute() {
    let base = url::Url::parse("https://example.com/page").unwrap();
    let html = r#"<html><body>
        <script src="https://example.com/app.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
    assert_eq!(srcs[0].as_str(), "https://example.com/app.js");
}

#[test]
fn test_extract_same_origin_script_srcs_relative() {
    let base = url::Url::parse("https://example.com/page").unwrap();
    let html = r#"<html><body>
        <script src="/bundle.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
    assert_eq!(srcs[0].as_str(), "https://example.com/bundle.js");
}

#[test]
fn test_extract_same_origin_script_srcs_drops_cross_origin() {
    let base = url::Url::parse("https://example.com/page").unwrap();
    let html = r#"<html><body>
        <script src="/local.js"></script>
        <script src="https://cdn.example.com/remote.js"></script>
        <script src="http://example.com/wrongscheme.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
    assert_eq!(srcs[0].as_str(), "https://example.com/local.js");
}

#[test]
fn test_extract_same_origin_script_srcs_dedups() {
    let base = url::Url::parse("https://example.com/page").unwrap();
    let html = r#"<html><body>
        <script src="/app.js"></script>
        <script src="/app.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
}

#[test]
fn test_extract_same_origin_script_srcs_ignores_inline_and_empty_src() {
    let base = url::Url::parse("https://example.com/page").unwrap();
    let html = r#"<html><body>
        <script>var x = 1;</script>
        <script src=""></script>
        <script src="/real.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
    assert_eq!(srcs[0].as_str(), "https://example.com/real.js");
}

#[test]
fn test_extract_same_origin_script_srcs_preserves_order() {
    let base = url::Url::parse("https://example.com/page").unwrap();
    let html = r#"<html><body>
        <script src="/first.js"></script>
        <script src="https://other.com/skip.js"></script>
        <script src="/second.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 2);
    assert!(srcs[0].as_str().ends_with("/first.js"));
    assert!(srcs[1].as_str().ends_with("/second.js"));
}

#[test]
fn test_extract_same_origin_script_srcs_skips_unparseable_src() {
    // "http://" has an empty host — url::Url::join returns Err and the entry
    // must be silently skipped (the `Err(_) => continue` branch at line 104).
    let base = url::Url::parse("https://example.com/page").unwrap();
    let html = r#"<html><body>
        <script src="http://"></script>
        <script src="/valid.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
    assert_eq!(srcs[0].as_str(), "https://example.com/valid.js");
}

#[test]
fn test_extract_same_origin_script_srcs_relative_no_slash() {
    // "classic.js" (no leading slash) resolves relative to the base path directory,
    // not the root — so https://example.com/app/page -> https://example.com/app/classic.js
    let base = url::Url::parse("https://example.com/app/page").unwrap();
    let html = r#"<html><body>
        <script src="classic.js"></script>
    </body></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
    assert_eq!(srcs[0].as_str(), "https://example.com/app/classic.js");
}

// --- extract_same_origin_external_js_urls tests ---

#[test]
fn test_external_js_urls_include_modulepreload_chunks() {
    // The shape of a Vite production build: the entry is a module script and
    // the chunks it imports are only listed as modulepreload links.
    let base = url::Url::parse("https://example.com/").unwrap();
    let html = r#"<html><head>
        <script type="module" crossorigin src="/assets/index-a1.js"></script>
        <link rel="modulepreload" crossorigin href="/assets/render-b2.js">
    </head><body></body></html>"#;
    let urls = extract_same_origin_external_js_urls(html, &base);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/assets/index-a1.js",
            "https://example.com/assets/render-b2.js"
        ]
    );
}

#[test]
fn test_static_module_imports_resolve_only_url_like_same_origin_edges() {
    let base = url::Url::parse("https://example.com/app/entry.js").unwrap();
    let js = r#"
        import './local.js';
        import '../shared.js';
        import '/root.js';
        import 'https://example.com/absolute.js';
        import 'HTTPS://example.com/upper-scheme.js';
        import 'https://cdn.example.com/remote.js';
        import 'react';
        export * from './local.js';
        import('./dynamic.js');
        import(route + '.js');
        const text = "import './string.js'";
    "#;
    let mut seen = HashSet::new();
    let mut urls = Vec::new();
    let skipped = push_same_origin_module_dependencies(
        js,
        &base,
        &base,
        &ModuleImportMap::default(),
        &mut seen,
        &mut urls,
        16,
        |_| true,
    );
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/app/local.js",
            "https://example.com/shared.js",
            "https://example.com/root.js",
            "https://example.com/absolute.js",
            "https://example.com/upper-scheme.js",
            "https://example.com/app/dynamic.js"
        ]
    );
    assert_eq!(skipped, 0);
}

#[test]
fn test_static_module_imports_respect_the_remaining_file_budget() {
    let base = url::Url::parse("https://example.com/app/entry.js").unwrap();
    let js = r#"
        import './one.js';
        import './two.js';
        import './three.js';
        import './two.js';
        import 'https://cdn.example.com/remote.js';
        import 'react';
    "#;
    let mut seen = HashSet::new();
    let mut urls = Vec::new();
    let skipped = push_same_origin_module_dependencies(
        js,
        &base,
        &base,
        &ModuleImportMap::default(),
        &mut seen,
        &mut urls,
        2,
        |url| url.ends_with("/three.js"),
    );
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/app/one.js",
            "https://example.com/app/two.js"
        ]
    );
    assert_eq!(
        skipped, 1,
        "duplicate and cross-origin imports do not count"
    );
}

#[test]
fn test_static_module_imports_count_over_budget_urls_once_across_scripts() {
    let base = url::Url::parse("https://example.com/app/entry.js").unwrap();
    let mut seen = HashSet::new();
    let mut urls = Vec::new();
    let first = push_same_origin_module_dependencies(
        "import './over.js';",
        &base,
        &base,
        &ModuleImportMap::default(),
        &mut seen,
        &mut urls,
        0,
        |_| true,
    );
    let second = push_same_origin_module_dependencies(
        "import './over.js';",
        &base,
        &base,
        &ModuleImportMap::default(),
        &mut seen,
        &mut urls,
        0,
        |_| true,
    );

    assert_eq!(first, 1);
    assert_eq!(second, 0, "the same skipped module should count once");
    assert!(urls.is_empty());
}

#[test]
fn test_external_js_urls_put_script_srcs_before_preloads() {
    let base = url::Url::parse("https://example.com/").unwrap();
    let html = r#"<html><head>
        <link rel="modulepreload" href="/chunk.js">
    </head><body>
        <script src="/first.js"></script>
        <script src="/second.js"></script>
    </body></html>"#;
    let urls = extract_same_origin_external_js_urls(html, &base);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/first.js",
            "https://example.com/second.js",
            "https://example.com/chunk.js"
        ]
    );
}

#[test]
fn test_external_js_urls_resolve_against_the_document_base() {
    let response_url = url::Url::parse("https://example.com/docs/page.html").unwrap();
    let html = r#"<base href="../assets/">
        <script type="module" src="entry.js"></script>
        <link rel="modulepreload" href="chunk.js">"#;
    let urls = extract_same_origin_external_js_urls(html, &response_url);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/assets/entry.js",
            "https://example.com/assets/chunk.js"
        ]
    );
}

#[test]
fn test_external_js_urls_keep_the_page_origin_with_a_cross_origin_base() {
    let response_url = url::Url::parse("https://example.com/docs/page.html").unwrap();
    let html = r#"<base href="https://cdn.example.net/assets/">
        <script type="module" src="entry.js"></script>
        <script type="importmap">{"imports":{"lib":"./lib.js"}}</script>
        <script type="module">
            import "./inline.js";
            import "lib";
            import "https://example.com/own.js";
        </script>"#;
    let urls = extract_same_origin_external_js_urls(html, &response_url);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(urls, ["https://example.com/own.js"]);
}

#[test]
fn test_external_js_module_info_excludes_classic_scripts() {
    let base = url::Url::parse("https://example.com/entry.html").unwrap();
    let html = r#"
        <script src="/classic.js"></script>
        <script type="module" src="/module.js"></script>
        <link rel="modulepreload" href="/preloaded.js">
    "#;
    let (urls, modules, _) = extract_same_origin_external_js_urls_with_module_info(html, &base);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/classic.js",
            "https://example.com/module.js",
            "https://example.com/preloaded.js"
        ]
    );
    assert_eq!(
        modules,
        HashSet::from([
            "https://example.com/module.js".to_string(),
            "https://example.com/preloaded.js".to_string()
        ])
    );
}

#[test]
fn test_invalid_script_type_whitespace_does_not_enable_module_imports() {
    let base = url::Url::parse("https://example.com/entry.html").unwrap();
    let html = format!(
        "<script type=\"{}module{}\">import '/must-not-follow.js';</script>",
        '\u{000B}', '\u{000B}'
    );
    assert!(extract_same_origin_external_js_urls(&html, &base).is_empty());
}

#[test]
fn test_invalid_script_type_whitespace_does_not_enable_import_maps() {
    let base = url::Url::parse("https://example.com/entry.html").unwrap();
    let html = format!(
        "<script type=\"{}importmap{}\">{{\"imports\":{{\"alias\":\"/mapped.js\"}}}}</script><script type=module>import 'alias';</script>",
        '\u{000B}', '\u{000B}'
    );
    assert!(extract_same_origin_external_js_urls(&html, &base).is_empty());
}

#[test]
fn test_inline_module_imports_resolve_import_map_aliases_and_prefixes() {
    let base = url::Url::parse("https://example.com/app/page.html").unwrap();
    let html = r#"
        <script type="importmap">{"imports":{"widget":"./vendor/widget.js","app/util.js":"./specific.js","app/":"./src/","remote":"https://cdn.example.net/remote.js"}}</script>
        <script type="module">import widget from "widget"; import "app/util.js"; import "app/other.js"; import "remote";</script>
    "#;
    let (urls, modules, import_map) =
        extract_same_origin_external_js_urls_with_module_info(html, &base);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/app/vendor/widget.js",
            "https://example.com/app/specific.js",
            "https://example.com/app/src/other.js"
        ]
    );
    assert_eq!(modules.len(), 3, "cross-origin mappings are excluded");
    assert_eq!(
        import_map.imports.get("app/").and_then(Option::as_deref),
        Some("https://example.com/app/src/")
    );
}

#[test]
fn test_url_like_import_map_keys_are_normalized_per_referrer() {
    let document_url = url::Url::parse("https://example.com/app/page.html").unwrap();
    let html = r#"<script type="importmap">{"imports":{"./module.js":"./mapped.js"}}</script>"#;
    let document = crate::utils::html::parse_document_bounded(html);
    let import_map = parse_module_import_map(&document, &document_url);

    let mut seen = HashSet::new();
    let mut mapped = Vec::new();
    push_same_origin_module_dependencies(
        "import './module.js';",
        &document_url,
        &document_url,
        &import_map,
        &mut seen,
        &mut mapped,
        4,
        |_| true,
    );
    assert_eq!(mapped[0].as_str(), "https://example.com/app/mapped.js");

    let referrer = url::Url::parse("https://example.com/app/nested/entry.js").unwrap();
    let mut seen = HashSet::new();
    let mut local = Vec::new();
    push_same_origin_module_dependencies(
        "import './module.js';",
        &referrer,
        &referrer,
        &import_map,
        &mut seen,
        &mut local,
        4,
        |_| true,
    );
    assert_eq!(
        local[0].as_str(),
        "https://example.com/app/nested/module.js",
        "a URL-like import map key is tied to the map URL"
    );
}

#[test]
fn test_import_map_scopes_override_global_aliases_by_specificity() {
    let document_url = url::Url::parse("https://example.com/index.html").unwrap();
    let html = r#"<script type="importmap">{"imports":{"pkg/":"/global/"},"scopes":{"/app/":{"pkg/":"/scope/"},"/app/deep/":{"pkg/":"/deep/"}}}</script>"#;
    let document = crate::utils::html::parse_document_bounded(html);
    let import_map = parse_module_import_map(&document, &document_url);

    for (referrer, expected) in [
        (
            "https://example.com/app/deep/entry.js",
            "https://example.com/deep/widget.js",
        ),
        (
            "https://example.com/app/entry.js",
            "https://example.com/scope/widget.js",
        ),
        (
            "https://example.com/other/entry.js",
            "https://example.com/global/widget.js",
        ),
    ] {
        let base = url::Url::parse(referrer).unwrap();
        let mut seen = HashSet::new();
        let mut urls = Vec::new();
        push_same_origin_module_dependencies(
            "import 'pkg/widget.js';",
            &base,
            &base,
            &import_map,
            &mut seen,
            &mut urls,
            4,
            |_| true,
        );
        assert_eq!(urls[0].as_str(), expected, "referrer: {referrer}");
    }
}

#[test]
fn test_import_map_null_entries_block_global_fallback() {
    let document_url = url::Url::parse("https://example.com/index.html").unwrap();
    let html = r#"<script type="importmap">{"imports":{"pkg/":"/global/"},"scopes":{"/app/":{"pkg/":null}}}</script>"#;
    let document = crate::utils::html::parse_document_bounded(html);
    let import_map = parse_module_import_map(&document, &document_url);

    let scoped_referrer = url::Url::parse("https://example.com/app/entry.js").unwrap();
    let mut seen = HashSet::new();
    let mut blocked = Vec::new();
    push_same_origin_module_dependencies(
        "import 'pkg/widget.js';",
        &scoped_referrer,
        &scoped_referrer,
        &import_map,
        &mut seen,
        &mut blocked,
        4,
        |_| true,
    );
    assert!(
        blocked.is_empty(),
        "a null scope entry blocks global fallback"
    );

    let other_referrer = url::Url::parse("https://example.com/other/entry.js").unwrap();
    let mut seen = HashSet::new();
    let mut global = Vec::new();
    push_same_origin_module_dependencies(
        "import 'pkg/widget.js';",
        &other_referrer,
        &other_referrer,
        &import_map,
        &mut seen,
        &mut global,
        4,
        |_| true,
    );
    assert_eq!(global[0].as_str(), "https://example.com/global/widget.js");
}

#[test]
fn test_import_map_aliases_share_fetch_cap_slots() {
    let base = url::Url::parse("https://example.com/app/entry.js").unwrap();
    let html = r#"<script type="importmap">{"imports":{"first":"./shared.js","second":"./shared.js"}}</script>"#;
    let document = crate::utils::html::parse_document_bounded(html);
    let import_map = parse_module_import_map(&document, &base);
    let mut seen = HashSet::new();
    let mut urls = Vec::new();
    let skipped = push_same_origin_module_dependencies(
        "import 'first'; import 'second';",
        &base,
        &base,
        &import_map,
        &mut seen,
        &mut urls,
        0,
        |_| true,
    );

    assert!(urls.is_empty());
    assert_eq!(skipped, 1, "aliases to one target share a single cap slot");
}

#[test]
fn test_external_js_urls_dedup_resolved_urls_across_scripts_and_preloads() {
    let base = url::Url::parse("https://example.com/app/").unwrap();
    let html = r#"<html><head>
        <link rel="modulepreload" href="chunk.js">
        <link rel="modulepreload" href="https://example.com/app/chunk.js">
        <link rel="modulepreload" href="/app/main.js">
    </head><body>
        <script type="module" src="main.js"></script>
    </body></html>"#;
    let urls = extract_same_origin_external_js_urls(html, &base);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/app/main.js",
            "https://example.com/app/chunk.js"
        ]
    );
}

#[test]
fn test_external_js_urls_match_rel_tokens_case_insensitively() {
    let base = url::Url::parse("https://example.com/").unwrap();
    let html = r#"<html><head>
        <link rel="ModulePreload" href="/upper.js">
        <link rel=" prefetch  modulepreload " href="/listed.js">
        <link rel="modulepreload-x" href="/not-a-token.js">
    </head></html>"#;
    let urls = extract_same_origin_external_js_urls(html, &base);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(
        urls,
        [
            "https://example.com/upper.js",
            "https://example.com/listed.js"
        ]
    );
}

#[test]
fn test_external_js_urls_skip_other_links_and_cross_origin_preloads() {
    let base = url::Url::parse("https://example.com/").unwrap();
    let html = r#"<html><head>
        <link rel="stylesheet" href="/style.css">
        <link rel="preload" as="script" href="/preload.js">
        <link rel="modulepreload" href="https://cdn.example.com/remote.js">
        <link rel="modulepreload" href="">
        <link rel="modulepreload" href="http://">
        <link rel="modulepreload" as="worker" href="/worker.js">
        <link rel="modulepreload" as="Script" href="/chunk.js">
    </head></html>"#;
    let urls = extract_same_origin_external_js_urls(html, &base);
    let urls: Vec<&str> = urls.iter().map(url::Url::as_str).collect();
    assert_eq!(urls, ["https://example.com/chunk.js"]);
}

#[test]
fn test_script_srcs_still_ignore_modulepreload_links() {
    // The reflected-script probe reads `<script src>` only.
    let base = url::Url::parse("https://example.com/").unwrap();
    let html = r#"<html><head>
        <link rel="modulepreload" href="/chunk.js">
        <script src="/app.js"></script>
    </head></html>"#;
    let srcs = extract_same_origin_script_srcs(html, &base);
    assert_eq!(srcs.len(), 1);
    assert_eq!(srcs[0].as_str(), "https://example.com/app.js");
}

#[test]
fn test_build_ast_dom_xss_result_self_bootstrap_verified_upgrades_to_high() {
    use crate::scanning::result::FindingType;
    let r = super::build_ast_dom_xss_result(super::AstDomFinding {
        target_url: "https://example.com/",
        target_method: "GET",
        vuln: &test_vuln("location.hash", "innerHTML", false),
        payload: "#<img src=x onerror=alert(1)>".to_string(),
        evidence: "example.com:1:1 - sink (Source: location.hash, Sink: innerHTML)".to_string(),
        message: "DOM-XSS via hash".to_string(),
        self_bootstrap_verified: true,
        posture: PageSecurityPosture::default(),
    });
    assert_eq!(r.result_type, FindingType::Verified);
    assert_eq!(r.severity, "High");
    assert!(
        r.message_str.contains("[static self-bootstrap confirmed]"),
        "message must carry verification note; got: {}",
        r.message_str
    );
}

#[test]
fn test_build_ast_dom_xss_result_not_verified_stays_medium_ast() {
    use crate::scanning::result::FindingType;
    let r = super::build_ast_dom_xss_result(super::AstDomFinding {
        target_url: "https://example.com/",
        target_method: "GET",
        vuln: &test_vuln("location.hash", "innerHTML", false),
        payload: "#<img src=x onerror=alert(1)>".to_string(),
        evidence: "evidence".to_string(),
        message: "DOM-XSS via hash".to_string(),
        self_bootstrap_verified: false,
        posture: PageSecurityPosture::default(),
    });
    assert_eq!(r.result_type, FindingType::AstDetected);
    assert_eq!(r.severity, "Medium");
    assert!(
        !r.message_str.contains("[static self-bootstrap confirmed]"),
        "unverified result must not carry verification note"
    );
}

// Source → reported parameter label (issue #1238)

#[test]
fn test_dom_source_param_label_reports_query_key() {
    assert_eq!(
        super::dom_source_param_label("URLSearchParams.get(q)"),
        "q",
        "query-backed sources must report the key that carries the payload"
    );
}

#[test]
fn test_dom_source_param_label_reports_outermost_key_for_nested_chain() {
    // `build_dom_xss_poc_url` nests the inner key inside the outer query
    // parameter, so the outer one is the name on the wire.
    assert_eq!(
        super::dom_source_param_label("URLSearchParams.get(outer).get(inner)"),
        "outer"
    );
}

#[test]
fn test_dom_source_param_label_falls_back_to_browser_surface() {
    for source in ["location.hash", "window.name", "document.referrer"] {
        assert_eq!(
            super::dom_source_param_label(source),
            source,
            "non-query sources report the surface the operator must control"
        );
    }
}

#[test]
fn test_build_ast_dom_xss_result_reports_source_param_not_dash() {
    let r = super::build_ast_dom_xss_result(super::AstDomFinding {
        target_url: "https://example.com/",
        target_method: "GET",
        vuln: &test_vuln("URLSearchParams.get(name)", "innerHTML", false),
        payload: "name=<img src=x onerror=alert(1)>".to_string(),
        evidence: "evidence".to_string(),
        message: "DOM-XSS via name".to_string(),
        self_bootstrap_verified: false,
        posture: PageSecurityPosture::default(),
    });
    assert_eq!(r.param, "name", "AST findings must name the affected input");
    assert!(
        r.poc_url_complete,
        "AST findings build their own POC URL and must be flagged as complete"
    );
}

#[test]
fn test_run_initial_ast_dom_analysis_drops_internal_light_check_wording() {
    let html = r#"<html><body><script>
        var q = new URLSearchParams(location.search).get('q');
        document.getElementById('out').innerHTML = q;
    </script></body></html>"#;
    let results = run_initial_ast_dom_analysis(
        html,
        "https://example.com/",
        "GET",
        PageSecurityPosture::default(),
    );
    assert!(!results.is_empty(), "expected a DOM-XSS finding");
    for r in &results {
        assert!(
            r.message_str.contains("(needs runtime confirmation)"),
            "AST findings must keep the confirmation caveat: {}",
            r.message_str
        );
        assert!(
            !r.message_str.contains("light check: no parameter"),
            "internal wording must not reach users: {}",
            r.message_str
        );
    }
}

// Confidence grading (issue #1238 tier model, Phase 1)

use crate::scanning::result::Confidence;

/// The baseline shape dalfox can claim: a link-deliverable source flowing into
/// a sink the page's CSP would let execute.
#[test]
fn test_grade_ast_finding_url_source_grades_high() {
    let (grade, reason) = super::grade_ast_finding(
        "URLSearchParams.get(q)",
        "innerHTML",
        false,
        false,
        PageSecurityPosture::default(),
    );
    assert_eq!(grade, Confidence::High);
    assert!(reason.contains("URL-carried source"), "got: {}", reason);
    assert!(
        reason.contains("inline script permitted"),
        "got: {}",
        reason
    );
}

/// Sources that need a driver page are real findings, but dalfox cannot claim
/// them from a URL alone.
#[test]
fn test_grade_ast_finding_setup_required_source_grades_low() {
    for source in [
        "window.name",
        "document.referrer",
        "event.data",
        "localStorage.getItem(x)",
    ] {
        let (grade, reason) = super::grade_ast_finding(
            source,
            "innerHTML",
            false,
            false,
            PageSecurityPosture::default(),
        );
        assert_eq!(grade, Confidence::Low, "source {} should grade low", source);
        assert!(
            reason.contains("attacker-controlled page"),
            "reason must name the blocker; got: {}",
            reason
        );
    }
}

/// A conditional flow is reported but must not be downgraded: the dominant
/// shape is `if (q) { el.innerHTML = q }`, an attacker-satisfiable presence
/// check that mitigates nothing. Grading on it made nearly every real finding
/// `Low`.
#[test]
fn test_grade_ast_finding_guarded_flow_is_noted_not_downgraded() {
    let (grade, reason) = super::grade_ast_finding(
        "location.hash",
        "innerHTML",
        true,
        false,
        PageSecurityPosture::default(),
    );
    assert_eq!(grade, Confidence::High);
    assert!(reason.contains("conditional branch"), "got: {}", reason);
}

/// An enforcing CSP without `unsafe-inline` stops the injected handler, so the
/// flow is no longer something dalfox can assert.
#[test]
fn test_grade_ast_finding_csp_blocking_inline_grades_low() {
    let posture = PageSecurityPosture {
        trusted_types_enforced: false,
        inline_script_allowed: false,
        connects_anywhere: true,
    };
    let (grade, reason) =
        super::grade_ast_finding("location.hash", "innerHTML", false, false, posture);
    assert_eq!(grade, Confidence::Low);
    assert!(reason.contains("CSP"), "got: {}", reason);
}

/// …but a sink that runs script directly does not depend on inline-handler
/// permission, so the same CSP leaves it high.
#[test]
fn test_grade_ast_finding_script_executing_sink_survives_inline_block() {
    let posture = PageSecurityPosture {
        trusted_types_enforced: false,
        inline_script_allowed: false,
        connects_anywhere: true,
    };
    for sink in ["eval", "document.write", "Function"] {
        let (grade, reason) =
            super::grade_ast_finding("location.hash", sink, false, false, posture);
        assert_eq!(grade, Confidence::High, "sink {} should stay high", sink);
        assert!(
            reason.contains("executes script directly"),
            "got: {}",
            reason
        );
    }
}

#[test]
fn test_grade_ast_finding_trusted_types_enforced_grades_low() {
    let posture = PageSecurityPosture {
        trusted_types_enforced: true,
        inline_script_allowed: true,
        connects_anywhere: true,
    };
    let (grade, reason) =
        super::grade_ast_finding("location.hash", "innerHTML", false, false, posture);
    assert_eq!(grade, Confidence::Low);
    assert!(reason.contains("Trusted Types"), "got: {}", reason);
}

// ── PageSecurityPosture derivation ──────────────────────────────────────

#[test]
fn test_posture_no_csp_allows_inline() {
    let p = PageSecurityPosture::from_csp(None);
    assert!(p.inline_script_allowed);
    assert!(!p.trusted_types_enforced);
}

#[test]
fn test_posture_report_only_csp_enforces_nothing() {
    // A report-only policy must not lower confidence — it emits reports and
    // blocks nothing.
    let mut csp = crate::payload::xss_csp_bypass::analyze_csp("script-src 'self'");
    csp.report_only = true;
    let p = PageSecurityPosture::from_csp(Some(&csp));
    assert!(
        p.inline_script_allowed,
        "report-only CSP must be treated as permissive"
    );
}

#[test]
fn test_posture_enforcing_csp_without_unsafe_inline_blocks() {
    let csp = crate::payload::xss_csp_bypass::analyze_csp("script-src 'self'");
    let p = PageSecurityPosture::from_csp(Some(&csp));
    assert!(!p.inline_script_allowed);
}

#[test]
fn test_posture_unsafe_inline_is_ignored_when_nonce_pinned() {
    // Per CSP: a nonce in `script-src` makes `'unsafe-inline'` inert, and a
    // nonce never helps an attribute the attacker injected.
    let csp = crate::payload::xss_csp_bypass::analyze_csp(
        "script-src 'unsafe-inline' 'nonce-abc123' 'self'",
    );
    let p = PageSecurityPosture::from_csp(Some(&csp));
    assert!(
        !p.inline_script_allowed,
        "nonce-pinned policy must not count as inline-permitting"
    );
}

#[test]
fn test_posture_plain_unsafe_inline_allows() {
    let csp = crate::payload::xss_csp_bypass::analyze_csp("script-src 'unsafe-inline' 'self'");
    let p = PageSecurityPosture::from_csp(Some(&csp));
    assert!(p.inline_script_allowed);
}

/// The legacy self-bootstrap upgrade flips the tier to `V` on a static pattern
/// match. The grade is computed independently, so the two can disagree — here a
/// CSP that blocks the injected handler keeps the grade `Low` while the tier
/// still reads `V`. Reporting that disagreement is the point during the
/// migration; normalizing it would hide what dalfox can actually claim.
#[test]
fn test_build_ast_dom_xss_result_grade_can_disagree_with_legacy_tier() {
    use crate::scanning::result::{FindingMethod, FindingType};
    let r = super::build_ast_dom_xss_result(super::AstDomFinding {
        target_url: "https://example.com/",
        target_method: "GET",
        vuln: &test_vuln("window.name", "innerHTML", false),
        payload: "<img src=x onerror=alert(1)>".to_string(),
        evidence: "evidence".to_string(),
        message: "DOM-XSS via window.name".to_string(),
        self_bootstrap_verified: true,
        posture: PageSecurityPosture {
            trusted_types_enforced: false,
            inline_script_allowed: false,
            connects_anywhere: true,
        },
    });
    assert_eq!(
        r.result_type,
        FindingType::Verified,
        "legacy tier preserved"
    );
    assert_eq!(
        r.confidence,
        Some(Confidence::Low),
        "grade must not be overwritten by the tier upgrade"
    );
    assert_eq!(
        r.detection_method,
        FindingMethod::Ast,
        "method stays ast even though the tier reads V"
    );
}

/// Minimal `DomXssVulnerability` for the result-building tests: only source /
/// sink / `guarded` are read there.
fn test_vuln(
    source: &str,
    sink: &str,
    guarded: bool,
) -> crate::scanning::ast_dom_analysis::DomXssVulnerability {
    crate::scanning::ast_dom_analysis::DomXssVulnerability {
        line: 1,
        column: 1,
        source: source.to_string(),
        sink: sink.to_string(),
        guarded,
        url_needs: Vec::new(),
        request: None,
    }
}

/// A page that seeds a non-URL source from a query parameter is reachable by
/// handing someone a link, so the "needs a driver page" blocker does not apply.
/// This is the xssmaze `?seed=` shape, and the signal is the same one the legacy
/// tier promotion uses — here it informs reachability, not the tier.
#[test]
fn test_grade_ast_finding_bootstrapped_source_grades_high() {
    let (grade, reason) = super::grade_ast_finding(
        "window.opener",
        "innerHTML",
        false,
        true,
        PageSecurityPosture::default(),
    );
    assert_eq!(grade, Confidence::High);
    assert!(
        reason.contains("seeded from a query parameter"),
        "got: {}",
        reason
    );
}

// ── PageSecurityPosture::from_response — CLI/server parity ──────────────

fn headers_with(pairs: &[(&str, &str)]) -> reqwest::header::HeaderMap {
    let mut h = reqwest::header::HeaderMap::new();
    for (k, v) in pairs {
        h.insert(
            reqwest::header::HeaderName::from_bytes(k.as_bytes()).unwrap(),
            reqwest::header::HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

/// The CLI reads a `<meta http-equiv>` policy during preflight, so the server /
/// MCP surfaces must too — otherwise the same page grades differently depending
/// on which interface ran the scan, and Phase 2 turns that into a tier split.
#[test]
fn test_posture_from_response_reads_meta_csp_when_no_header() {
    let body = r#"<html><head>
        <meta http-equiv="Content-Security-Policy" content="script-src 'self'">
        </head><body></body></html>"#;
    let p = PageSecurityPosture::from_response(&headers_with(&[]), body);
    assert!(
        !p.inline_script_allowed,
        "a meta-declared policy must restrict inline script"
    );
}

#[test]
fn test_posture_from_response_meta_report_only_enforces_nothing() {
    let body = r#"<html><head>
        <meta http-equiv="Content-Security-Policy-Report-Only" content="script-src 'self'">
        </head><body></body></html>"#;
    let p = PageSecurityPosture::from_response(&headers_with(&[]), body);
    assert!(p.inline_script_allowed);
}

/// A header and a meta policy are both enforced, so the restrictive header is
/// not relaxed by a permissive meta; the enforcing header wins over
/// report-only — the same precedence preflight applies.
#[test]
fn test_posture_from_response_header_precedence() {
    let permissive_meta =
        r#"<meta http-equiv="Content-Security-Policy" content="script-src 'unsafe-inline'">"#;
    let p = PageSecurityPosture::from_response(
        &headers_with(&[("content-security-policy", "script-src 'self'")]),
        permissive_meta,
    );
    assert!(!p.inline_script_allowed, "header must win over meta");

    let p = PageSecurityPosture::from_response(
        &headers_with(&[
            ("content-security-policy", "script-src 'self'"),
            (
                "content-security-policy-report-only",
                "script-src 'unsafe-inline'",
            ),
        ]),
        "",
    );
    assert!(
        !p.inline_script_allowed,
        "enforcing header must win over report-only"
    );
}

/// A report-only header enforces nothing, so it must not shadow an enforcing
/// `<meta>` policy in the same response. The report-only header used to win
/// simply for being a header, and the enforcing meta was never read.
#[test]
fn test_posture_from_response_enforcing_meta_beats_report_only_header() {
    let body = r#"<html><head>
        <meta http-equiv="Content-Security-Policy"
              content="script-src 'self'; require-trusted-types-for 'script'">
        </head><body></body></html>"#;
    let p = PageSecurityPosture::from_response(
        &headers_with(&[(
            "content-security-policy-report-only",
            "script-src 'unsafe-inline'",
        )]),
        body,
    );
    assert!(
        !p.inline_script_allowed,
        "the enforcing meta policy restricts inline script"
    );
    assert!(p.trusted_types_enforced, "the enforcing meta requires TT");
}

/// Browsers enforce every `Content-Security-Policy` header, so a restriction
/// sent in a second header line applies. Only the first line used to be read,
/// grading a Trusted-Types-hardened, nonce-only page `high`.
#[test]
fn test_posture_from_response_reads_every_enforcing_header() {
    let mut h = headers_with(&[("content-security-policy", "object-src 'none'")]);
    h.append(
        reqwest::header::CONTENT_SECURITY_POLICY,
        reqwest::header::HeaderValue::from_static(
            "script-src 'nonce-abc'; require-trusted-types-for 'script'",
        ),
    );
    let p = PageSecurityPosture::from_response(&h, "");
    assert!(
        !p.inline_script_allowed,
        "second header's script-src applies"
    );
    assert!(
        p.trusted_types_enforced,
        "second header's TT requirement applies"
    );
}

/// An enforcing header does not hide an enforcing `<meta>` policy: both apply.
#[test]
fn test_posture_from_response_combines_header_and_meta() {
    let body = r#"<meta http-equiv="Content-Security-Policy" content="require-trusted-types-for 'script'">"#;
    let p = PageSecurityPosture::from_response(
        &headers_with(&[("content-security-policy", "script-src 'unsafe-inline'")]),
        body,
    );
    assert!(
        p.inline_script_allowed,
        "neither policy restricts inline script"
    );
    assert!(p.trusted_types_enforced, "the meta policy requires TT");
}

#[test]
fn test_posture_from_response_report_only_header_is_permissive() {
    let p = PageSecurityPosture::from_response(
        &headers_with(&[("content-security-policy-report-only", "script-src 'self'")]),
        "",
    );
    assert!(p.inline_script_allowed);
}

#[test]
fn test_posture_from_response_no_csp_anywhere() {
    let p = PageSecurityPosture::from_response(&headers_with(&[]), "<html></html>");
    assert!(p.inline_script_allowed);
    assert!(!p.trusted_types_enforced);
}

/// `location.origin` / `location.host` / `document.domain` are fixed by the
/// origin the victim is already on — a link cannot change them, so they are no
/// finding at all. Next to a part a link does change, that part is the source,
/// and the grade is its grade.
#[test]
fn test_origin_fixed_sources_never_reach_the_grade() {
    let sources = |js: &str| -> Vec<String> {
        crate::scanning::ast_dom_analysis::AstDomAnalyzer::new()
            .analyze(js)
            .expect("parses")
            .into_iter()
            .map(|finding| finding.source)
            .collect()
    };
    for part in [
        "location.origin",
        "location.host",
        "location.hostname",
        "location.protocol",
        "location.port",
        "document.domain",
    ] {
        let alone = sources(&format!("el.innerHTML = {part};"));
        assert!(alone.is_empty(), "{part}: {alone:?}");

        let mixed = sources(&format!("el.innerHTML = {part} + location.hash;"));
        assert_eq!(mixed, ["location.hash"], "{part}");
        let (grade, _) = super::grade_ast_finding(
            &mixed[0],
            "innerHTML",
            false,
            false,
            PageSecurityPosture::default(),
        );
        assert_eq!(grade, Confidence::High, "{part} + location.hash");
    }
}

#[test]
fn reflected_markup_prescan_finds_marker_slots_only() {
    let m = crate::scanning::markers::open_marker();
    let html = format!(
        r#"<html><head><style>body {{ --theme: {m}; --plain: red; }}</style></head><body>
        <div id="target" data-content="{m}" data-other="x"></div>
        <noscript id="ns">{m}</noscript>
        <div data-noid="{m}"></div>
        <div id="clean" data-content="hello">plain</div>
        <span id="styled" style="--inline: {m}"></span>
        <script>1</script></body></html>"#
    );
    let (_, _, markup) = extract_js_script_ids_and_reflected_markup(&html);
    assert_eq!(
        markup
            .attrs
            .get("target")
            .map(|a| a.contains("data-content")),
        Some(true)
    );
    assert!(!markup.attrs["target"].contains("data-other"));
    assert!(!markup.attrs.contains_key("clean"));
    assert!(markup.text.contains("ns"));
    assert!(!markup.text.contains("clean"));
    assert!(markup.css_custom_properties.contains("--theme"));
    assert!(markup.css_custom_properties.contains("--inline"));
    assert!(!markup.css_custom_properties.contains("--plain"));

    // A response without this scan's marker proves nothing.
    let (_, _, empty) = extract_js_script_ids_and_reflected_markup(
        r#"<div id="t" data-content="dlxdeadbeef">x</div>"#,
    );
    assert!(empty.is_empty());
}

/// End to end through the per-param entry point's analysis: a page that reads
/// back a reflected `data-*` attribute yields a markup-sourced finding graded
/// as reachable, and the same page without the marker yields nothing.
#[test]
fn reflected_markup_flow_is_found_and_graded_reachable() {
    let m = crate::scanning::markers::open_marker();
    let page = |value: &str| {
        format!(
            r#"<div id="target" data-content="{value}"></div><script>
            document.getElementById('target').innerHTML = document.getElementById('target').dataset.content;
            </script>"#
        )
    };
    let run = |html: &str| {
        let (js, ids, markup) = extract_js_script_ids_and_reflected_markup(html);
        let (ids, markup) = (Arc::new(ids), Arc::new(markup));
        js.iter()
            .flat_map(|code| {
                analyze_javascript_for_dom_xss_with_html_context(
                    &code.code,
                    &ids,
                    &markup,
                    false,
                    &mut Default::default(),
                )
            })
            .map(|(v, _, _)| v)
            .collect::<Vec<_>>()
    };
    let found = run(&page(m));
    let v = found
        .first()
        .expect("reflected data-* read reaches innerHTML");
    assert_eq!(v.source, "markup:#target[data-content]");
    let (grade, reason) = grade_ast_finding(
        &v.source,
        &v.sink,
        false,
        false,
        PageSecurityPosture::default(),
    );
    assert_eq!(grade, crate::scanning::result::Confidence::High, "{reason}");
    assert!(run(&page("static")).is_empty());
}

/// Form ids are collected on every page (no marker needed), and a
/// `form.action` finding gets a `javascript:` payload, the only scheme a form
/// submission navigates to and runs.
#[test]
fn form_ids_prescan_and_form_action_payload() {
    let (_, _, markup) = extract_js_script_ids_and_reflected_markup(
        r#"<form id="f"></form><form></form><div id="d"></div><script>1</script>"#,
    );
    assert!(markup.form_ids.contains("f"));
    assert!(!markup.form_ids.contains("d"));
    assert!(markup.is_empty(), "form ids are not reflected slots");

    let (payload, _) = generate_dom_xss_poc("URLSearchParams.get(query)", "form.action");
    assert!(
        payload.starts_with("query=javascript:alert(1)"),
        "{payload}"
    );
}

/// A page's own bundle is read past what one response's script may hold.
#[test]
fn initial_pass_reads_an_inline_bundle() {
    use crate::scanning::ast_dom_analysis::MAX_ANALYZE_SOURCE_BYTES;
    let bundle = format!(
        "{}document.body.innerHTML = location.hash;",
        "var a=0;".repeat(MAX_ANALYZE_SOURCE_BYTES / 8)
    );
    let (results, skips) = run_initial_ast_dom_analysis_with_skips(
        &format!("<html><body><script>{bundle}</script></body></html>"),
        "text/html",
        "http://h/",
        "GET",
        PageSecurityPosture::default(),
    );
    assert_eq!(results.len(), 1, "{results:?}");
    assert_eq!(skips, AstSkips::default());
}

/// A script the analyzer refuses is counted by reason, so a page whose only
/// real code went unread is not reported as a clean one.
#[test]
fn initial_pass_counts_scripts_it_could_not_read() {
    use crate::scanning::ast_dom_analysis::MAX_BUNDLE_SOURCE_BYTES;
    let flow = "document.body.innerHTML = location.hash;";
    let big = format!("{}{flow}", "var a=0;".repeat(MAX_BUNDLE_SOURCE_BYTES / 8));
    let deep = format!("x={}{};{flow}", "[".repeat(3000), "]".repeat(3000));
    let page = |scripts: &[&str]| {
        let scripts: String = scripts
            .iter()
            .map(|script| format!("<script>{script}</script>"))
            .collect();
        run_initial_ast_dom_analysis_with_skips(
            &format!("<html><body>{scripts}</body></html>"),
            "text/html",
            "http://h/",
            "GET",
            PageSecurityPosture::default(),
        )
    };
    let unclear = format!("function a(){{}} {{}} /1/.test(1);{flow}");
    let (results, skips) = page(&[&big, &deep, &unclear, "var ok = 1;"]);
    assert!(results.is_empty(), "skipped, not analyzed: {results:?}");
    assert_eq!((skips.size, skips.nesting, skips.syntax), (1, 1, 1));
    assert_eq!(
        skips.to_json(),
        serde_json::json!({"scripts": 3, "reasons": {"size": 1, "nesting": 1, "syntax": 1}})
    );
    // What a browser would not run either is no gap in the coverage.
    let (_, none) = page(&["var ok = 1;", "{{ template }} %}", "a satisfies b"]);
    assert_eq!(none, AstSkips::default());
}

/// The trust-bypass sinks get the payload their binding runs: a
/// script-scheme URL for a resource URL, markup for HTML.
#[test]
fn trust_bypass_sinks_get_a_payload_for_their_binding() {
    let poc = |sink| generate_dom_xss_poc("location.hash", sink).0;
    for sink in ["bypassSecurityTrustResourceUrl", "trustAsResourceUrl"] {
        assert!(poc(sink).starts_with("#javascript:alert(1)"), "{sink}");
    }
    for sink in ["bypassSecurityTrustHtml", "trustAsHtml"] {
        assert!(poc(sink).starts_with("#<img "), "{sink}");
    }
}

/// The landing page's blocks are analyzed alone but in document order, each
/// with the globals the earlier ones left tainted: scripts first, then the
/// inline handlers that run after them.
#[test]
fn initial_pass_follows_a_global_across_script_blocks() {
    let flows = |html: &str| {
        run_initial_ast_dom_analysis_with_skips(
            html,
            "text/html",
            "http://h/",
            "GET",
            PageSecurityPosture::default(),
        )
        .0
        .len()
    };
    assert_eq!(
        flows(
            "<div id=x></div><script>var q = location.hash.slice(1);</script>\
             <script>document.getElementById('x').innerHTML = q;</script>"
        ),
        1
    );
    assert_eq!(
        flows(
            "<script>var q = location.hash.slice(1);</script>\
             <button onclick=\"document.body.innerHTML = q\">go</button>"
        ),
        1
    );
    // Rebound in between, and read before it is set.
    assert_eq!(
        flows(
            "<script>var q = location.hash.slice(1);</script><script>q = 'fixed';</script>\
             <script>document.body.innerHTML = q;</script>"
        ),
        0
    );
    assert_eq!(
        flows(
            "<script>document.body.innerHTML = q;</script>\
             <script>var q = location.hash.slice(1);</script>"
        ),
        0
    );
    // A handler's or a module's bindings are its own: they are not handed on,
    // and a handler's `event` is not the page's.
    for html in [
        "<script>var t='<b>hi</b>';</script>\
         <a onclick=\"var t=location.hash.slice(1); track(t)\">a</a>\
         <a onclick=\"document.body.innerHTML=t\">b</a>",
        "<script>var event=location.hash.slice(1);</script>\
         <button onclick=\"document.body.innerHTML=event.type\">x</button>",
        "<script type=\"module\">const q=location.hash.slice(1);</script>\
         <script>document.body.innerHTML=q;</script>",
        "<script>var q=location.hash.slice(1);</script>\
         <script type=\"module\">const q='safe';document.body.innerHTML=q;</script>",
        // A script repeated further down ran again there; what it did to the
        // globals is not known, so nothing is carried past it.
        "<script>var q='';</script><script>q=location.hash.slice(1);show(q)</script>\
         <script>var q='';</script><script>document.body.innerHTML=q;</script>",
    ] {
        assert_eq!(flows(html), 0, "{html}");
    }
    // A small repeated script is walked again for its effect, so an ad
    // slot's one-liner between the source and the sink changes nothing. Its
    // findings are the first copy's.
    let ad = "<script>(adsbygoogle=window.adsbygoogle||[]).push({});</script>";
    let page = |repeats: usize, filler: &str| {
        format!(
            "<script>var q=location.hash.slice(1);</script>{}\
             <script>document.body.innerHTML=q;</script>",
            filler.repeat(repeats)
        )
    };
    assert_eq!(flows(&page(3, ad)), 1);
    assert_eq!(
        flows(
            "<script>document.body.innerHTML=location.hash;</script>\
               <script>document.body.innerHTML=location.hash;</script>"
        ),
        1
    );
    // Past the repeats walked per page, or for a large one, the effect is
    // unknown and the page forgets.
    assert_eq!(flows(&page(40, ad)), 0);
    let big = format!("<script>track('{}');</script>", "x".repeat(3000));
    assert_eq!(flows(&page(2, &big)), 0);
    // A classic copy of a module's text is its own script.
    assert_eq!(
        flows(
            "<script type=\"module\">var q=location.hash.slice(1);</script>\
             <script>var q=location.hash.slice(1);</script>\
             <script>document.body.innerHTML=q;</script>"
        ),
        1
    );
    // One handler clearing the global does not hide it from the next: each
    // reads what the scripts left.
    assert_eq!(
        flows(
            "<script>var q=location.hash.slice(1);</script>\
             <button onclick=\"q=''\">clear</button>\
             <button onclick=\"document.body.innerHTML=q\">show</button>"
        ),
        1
    );
}

#[test]
fn nested_scripts_hold_only_their_own_text() {
    let levels = 200;
    let nested: String = (0..levels).map(|i| format!("<script>{i};")).collect();
    let tail = "a;".repeat(1_000);
    let html = format!("<svg>{nested}{tail}");
    let blocks = js_blocks_from_document(&crate::utils::html::parse_document_bounded(&html));
    assert_eq!(blocks.len(), levels);
    assert_eq!(blocks[0], "0;");
    assert_eq!(blocks[levels - 1], format!("{};{tail}", levels - 1));

    let xml = format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\">{nested}{tail}{}</svg>",
        "</script>".repeat(levels)
    );
    assert_eq!(extract_js_and_script_ids_from_xml(&xml).0, blocks);
}

#[test]
fn a_marked_text_is_found_from_every_element_above_it() {
    let marker = crate::scanning::markers::class_marker();
    let html = format!(
        "<div id=outer><p id=inner><b>x {marker}</b></p><i id=beside>y</i></div><u id=second>{marker}</u>"
    );
    let document = crate::utils::html::parse_document_bounded(&html);
    let markup = reflected_markup_from_document(&document, &html);
    let mut ids: Vec<_> = markup.text.iter().map(String::as_str).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["inner", "outer", "second"]);
}

/// The link and payload of the one flow in `script`.
fn flow_poc(script: &str) -> (String, String) {
    let found = script_findings(
        script,
        &Default::default(),
        &Default::default(),
        false,
        &mut Default::default(),
    )
    .0;
    assert_eq!(found.len(), 1, "one flow expected in {script}");
    let link = build_flow_poc_url("https://a.test/p?x=1", &found[0].vuln, &found[0].payload);
    let marker = found[0].payload.split("class=").nth(1).unwrap_or_default();
    let marker = marker.split('>').next().unwrap_or_default();
    (
        link.replace(marker, "M"),
        found[0].payload.replace(marker, "M"),
    )
}

/// A link that does not get past the page's own tests shows nothing.
#[test]
fn poc_links_meet_the_tests_around_the_flow() {
    let encoded = "%3Cimg%20src=x%20onerror=alert(1)%20class=M%3E";
    let query = "q=%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%20class%3DM%3E";
    for (test, sink, link) in [
        (
            "p.get('a') === '1'",
            "p.get('q')",
            format!("?x=1&{query}&a=1"),
        ),
        // Set to what the test wants, or left alone.
        ("p.get('x') === '2'", "p.get('q')", format!("?x=2&{query}")),
        ("p.has('x')", "p.get('q')", format!("?x=1&{query}")),
        ("p.has('a')", "location.hash", format!("?x=1&a=1#{encoded}")),
        (
            "p.has('a')",
            "location.search",
            format!("?xss={encoded}&a=1"),
        ),
        (
            "location.hash === '#a'",
            "p.get('q')",
            format!("?x=1&{query}#a"),
        ),
        (
            "location.hash.startsWith('#m=')",
            "location.hash",
            format!("?x=1#m={encoded}"),
        ),
    ] {
        let script = format!(
            "const p = new URLSearchParams(location.search); \
             if ({test}) document.body.innerHTML = {sink};"
        );
        assert_eq!(
            flow_poc(&script).0,
            format!("https://a.test/p{link}"),
            "{script}"
        );
    }
}

/// The parameter is read from the fragment, so that is where it goes.
#[test]
fn a_fragment_parameter_gets_its_payload_in_the_fragment() {
    let (link, payload) = flow_poc(
        "const p = new URLSearchParams(location.hash.slice(1)); \
         if (location.hash.startsWith('#msg=')) document.body.innerHTML = p.get('msg');",
    );
    assert_eq!(payload, "#msg=<img src=x onerror=alert(1) class=M>");
    assert_eq!(
        link,
        "https://a.test/p?x=1#msg=%3Cimg%20src=x%20onerror=alert(1)%20class=M%3E"
    );
    assert_eq!(
        dom_source_param_label("URLSearchParams(location.hash).get(msg)"),
        "msg"
    );
    // It stays a parameter next to what the page looks for in the fragment.
    let encoded = "%3Cimg%20src=x%20onerror=alert(1)%20class=M%3E";
    for (test, sink, link) in [
        (
            "h.get('mode') === 'a b'",
            "h.get('msg')",
            format!("?x=1#mode=a+b&msg={encoded}"),
        ),
        (
            "h.has('on')",
            "location.hash",
            format!("?x=1#on=1&{encoded}"),
        ),
        (
            "location.hash.includes('error=')",
            "h.get('error_text')",
            format!("?x=1#error=1&error_text={encoded}"),
        ),
        (
            "location.hash.includes('error=') && h.get('error') === 'no'",
            "h.get('error_text')",
            format!("?x=1#error=no&error_text={encoded}"),
        ),
        (
            "location.hash.startsWith('#token') && h.has('on')",
            "h.get('state')",
            format!("?x=1#token&on=1&state={encoded}"),
        ),
        (
            "location.hash.startsWith('#/find?')",
            "h.get('q')",
            format!("?x=1#/find?q={encoded}"),
        ),
        // It ends in the payload's own parameter.
        (
            "location.hash.startsWith('#/find?q=') && h.get('on') === '1'",
            "h.get('q')",
            format!("?x=1#/find?q={encoded}&on=1"),
        ),
        (
            "location.hash.startsWith('#/find')",
            "h.get('q')",
            format!("?x=1#/find?q={encoded}"),
        ),
        (
            "h.get('mode') === 'x'",
            "new URLSearchParams(location.search).get('x')",
            "?x=%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%20class%3DM%3E#mode=x".into(),
        ),
    ] {
        let script = format!(
            "const h = new URLSearchParams(location.hash.slice(1)); \
             if ({test}) document.body.innerHTML = {sink};"
        );
        assert_eq!(
            flow_poc(&script).0,
            format!("https://a.test/p{link}"),
            "{script}"
        );
    }
}

/// The flows of `script` as `param grade link`, the marker written as `M`.
fn request_flows(script: &str, posture: PageSecurityPosture) -> Vec<String> {
    let script = format!(
        "const p = new URLSearchParams(location.search), id = p.get('id'), \
         o = document.querySelector('#o');{script}"
    );
    let marker = regex::Regex::new("dlx[0-9a-f]+").unwrap();
    script_findings(
        &script,
        &Default::default(),
        &Default::default(),
        false,
        &mut Default::default(),
    )
    .0
    .iter()
    .map(|found| {
        let link = build_flow_poc_url("https://a.test/p", &found.vuln, &found.payload);
        let link = marker.replace(link.trim_start_matches("https://a.test/p"), "M");
        let grade = grade_flow(&found.vuln, false, posture).0;
        format!(
            "{} {grade:?} {link}",
            dom_source_param_label(found.vuln.input())
        )
    })
    .collect()
}

/// A response shown as HTML is reported with the input that picks the
/// request's address, and a link that moves the request.
#[test]
fn a_request_the_input_picks_is_named() {
    let path = "id Low ?id=..%2F..%2F..%2F..%2FM%3F";
    let whole = "id High ?id=data%3A%2C%3Cimg%20src%3Dx%20onerror%3Dalert%281%29%20class%3DM%3E";
    let text = "then(r => r.text()).then(t => { o.innerHTML = t })";
    let get = "r => r.json()).then(d => { o.innerHTML = d.html }";
    for (script, expected) in [
        (format!("fetch('/i/' + id).{text}"), path),
        (format!("fetch(`/i/${{id}}/x`).then({get})"), path),
        (format!("const u = '/i/' + id; fetch(u).{text}"), path),
        (format!("let u = '/i/'; u += id; fetch(u).{text}"), path),
        (format!("fetch(new URL('/i/' + id, location.origin)).{text}"), path),
        // What `base` holds is not known, so the host is not claimed.
        (format!("fetch(cfg.base + id).{text}"), path),
        (format!("fetch(id).{text}"), whole),
        (format!("fetch(id || '/x').{text}"), whole),
        (format!("const u = id; fetch(u).{text}"), whole),
        (
            "(async () => { const d = await (await fetch('/i/' + id)).json(); o.innerHTML = d.x })()"
                .into(),
            path,
        ),
        (
            "async function show(i) { const r = await fetch('/i/' + i); \
             o.innerHTML = await r.text() } show(id)"
                .into(),
            path,
        ),
        (
            "async function show(u) { const r = await fetch(u); o.innerHTML = await r.text() } \
             function open(x) { show(x) } open(id)"
                .into(),
            whole,
        ),
        (
            "const api = { get: u => fetch(u).then(r => r.json()) }; \
             api.get('/i/' + id).then(d => { o.innerHTML = d.x })"
                .to_string(),
            path,
        ),
        (
            "function ok(r) { if (!r.ok) throw 1; return r.text() } \
             fetch('/i/' + id).then(ok).then(t => { o.innerHTML = t })"
                .into(),
            path,
        ),
        ("$.get('/i/' + id, d => $('#o').html(d))".into(), path),
        ("$.getJSON('/i/' + id).done(d => $('#o').html(d.x))".into(), path),
        (
            "$.ajax({ url: '/i/' + id, success: function (d) { $('#o').html(d) } })".into(),
            path,
        ),
        ("$('#o').load('/i/' + id)".into(), path),
        ("axios.get(id).then(r => { o.innerHTML = r.data })".into(), whole),
        (
            "const x = new XMLHttpRequest(); x.open('GET', '/i/' + id); \
             x.onload = () => { o.innerHTML = x.responseText }"
                .into(),
            path,
        ),
        (format!("fetch((id)).{text}"), whole),
        (format!("fetch(ready ? id : '/x').{text}"), whole),
        (format!("fetch(decodeURIComponent(id)).{text}"), whole),
        (format!("fetch(id.trim()).{text}"), whole),
        (format!("fetch(id.split('|')[0]).{text}"), whole),
        (format!("fetch(new Request(`${{id}}/x`)).{text}"), whole),
        ("axios({ method: 'get', url: id }).then(r => { o.innerHTML = r.data })".into(), whole),
        ("axios.request({ url: '/i/' + id }).then(r => { o.innerHTML = r.data })".into(), path),
        // A `data:` URL cannot go after `/js/`.
        ("import('/js/' + id + '.js')".into(), path),
        (
            "const s = document.createElement('script'); s.src = '/js/' + id".into(),
            path,
        ),
        (
            "const s = document.createElement('script'); s.src = id".into(),
            "id High ?id=data%3Atext%2Fjavascript%2Calert%281%29%2F*M*%2F",
        ),
    ] {
        assert_eq!(
            request_flows(&script, Default::default()),
            [expected],
            "{script}"
        );
    }
}

/// A test that keeps the request on a host the page picks leaves its path.
#[test]
fn a_tested_url_can_only_pick_a_path() {
    let load = "fetch(id).then(r => r.text()).then(t => { o.innerHTML = t })";
    let grade = |script: &str| {
        let flows = request_flows(script, Default::default());
        assert_eq!(flows.len(), 1, "{script}");
        flows[0].split(' ').nth(1).unwrap().to_string()
    };
    for test in [
        "id.startsWith('/api/')",
        "id.startsWith('https://cdn.test/')",
        "/^\\/[a-z]/.test(id)",
        "/^\\/api\\//.test(id)",
        "new URL(id, location.href).origin === location.origin",
        "location.host == new URL(id, location).host",
        "p.has('x') && id.startsWith('/api/')",
    ] {
        for script in [
            format!("if ({test}) {load}"),
            format!("(() => {{ if (!({test})) return; {load} }})()"),
            format!("const ok = {test}; if (ok) {load}"),
            format!("function show(id) {{ {load} }} if ({test}) show(id)"),
        ] {
            assert_eq!(grade(&script), "Low", "{script}");
        }
    }
    for test in [
        // `//host` passes these, a longer host or a `data:` URL the next ones.
        "id.startsWith('/')",
        "/^\\//.test(id)",
        "id.startsWith('https://')",
        "id.startsWith('https://cdn.test')",
        "id.includes('/api/')",
        "/^\\/api|x/.test(id)",
        "/^\\/[a-z]*/.test(id)",
        "/^\\/[\\w/]+/.test(id)",
        // Browsers read `/\\host` as `//host`.
        "/^\\/[^/]/.test(id)",
        "id.startsWith('/\\\\')",
        "id.startsWith('/api/') || id.startsWith('http')",
        "new URL(id).protocol === 'https:'",
        "new URL(p.get('x')).origin === location.origin",
        "/^\\/[A-z]/.test(id)",
        "id.startsWith('https:///')",
        // Another part of the URL, or one side of two.
        "new URL(id, location.href).pathname.startsWith('/api/')",
        "id.replace(/^https?:\\/\\/[^\\/]+/, '').startsWith('/api/')",
        "id.startsWith('/api/') || p.get('x') === '1'",
        // No test of the host.
        "new URL(id, p.get('base')).origin === location.origin",
        "new URL(id, location.href).host === ''",
        "new URL(id, location.href).origin === 'null'",
        "id.startsWith('/api/', 5)",
    ] {
        assert_eq!(grade(&format!("if ({test}) {load}")), "High", "{test}");
    }
    // What is requested is not what was tested, or not only.
    for script in [
        "if (id.startsWith('/go/')) fetch(id.slice(4))SHOW",
        "if (id.startsWith('/go/')) { let u = id.slice(4); fetch(u)SHOW }",
        "const u = new URL(id, location); if (u.host === location.host) fetch(u.hash.slice(1))SHOW",
        "let u = id; if (u.startsWith('/api/')) { u = u + '?v=1' } fetch(u)SHOW",
        "let u = id, t; if (!u.startsWith('/api/')) t = u; else t = u.trim(); fetch(t)SHOW",
        "let u = id; const ok = u.startsWith('/api/'); u = u.slice(5); if (ok) fetch(u)SHOW",
        "let u = id; if (u.startsWith('/go/')) { u = u.replace('/go/', ''); fetch(u)SHOW }",
        // The same name or text for another URL.
        "let u = id; if (u.startsWith('/go/')) { [, u] = u.match(/^\\/go\\/(.*)$/); fetch(u)SHOW }",
        "let u = id; if (u.startsWith('/go/')) { ({ u } = parse(u)); fetch(u)SHOW }",
        "let u = id; if (u.startsWith('/go/')) { for (u of u.split(',')) fetch(u)SHOW }",
        "let u = id; if (u.startsWith('/go/')) { [1].forEach(() => { u = u.slice(4) }); fetch(u)SHOW }",
        "const u = id; if (u.startsWith('/go/')) u.slice(4).split(',').forEach(u => { fetch(u)SHOW })",
        "function go(u) { if (u.startsWith('/go/')) u.slice(4).split(',').forEach(u => { fetch(u)SHOW }) } \
         go(id)",
        "let u = p.get('x'); if (id.startsWith('/go/')) { if (ready) u = id; fetch(u)SHOW }",
        "let u = id; if (decodeURIComponent(u).startsWith('/go/')) { \
         u = u.slice(4); fetch(decodeURIComponent(u))SHOW }",
        "const c = {}; c.url = id; if (c.url.startsWith('/go/')) { c.url = c.url.slice(4); fetch(c.url)SHOW }",
        "const c = {}; c.url = id; if (c.url.startsWith('/go/')) { \
         [1].forEach(() => { c.url = p.get('x') }); fetch(c.url)SHOW }",
        "const u = new URL(id, location); if (u.origin === location.origin) { \
         u.hostname = p.get('h'); fetch(u)SHOW }",
        "const c = {}; c.url = new URL(id, location); if (c.url.origin === location.origin) { \
         c.url.host = p.get('h'); fetch(c.url)SHOW }",
    ] {
        let script = script.replace(
            "SHOW",
            ".then(r => r.text()).then(t => { o.innerHTML = t })",
        );
        assert_eq!(grade(&script), "High", "{script}");
    }
    // Copies of it are as good.
    for script in [
        "const u = new URL(id, location); if (u.origin === location.origin) fetch(u.href)SHOW",
        "const u = new URL(id, location); if (u.origin === location.origin) fetch(id + '&x=1')SHOW",
        "const u = id.trim(); if (id.startsWith('/api/')) fetch(new Request(u))SHOW",
        // The name of a parameter is no variable, and `other.url` another URL.
        "if (p.get('url').startsWith('/api/')) { const url = p.get('url'); fetch(url)SHOW }",
        "const c = {}; c.url = id; if (c.url.startsWith('/api/')) { d.url = 'x'; fetch(c.url)SHOW }",
        "if (p.get('u').startsWith('/api/')) fetch(p.get('u'))SHOW",
        "if (id.startsWith('/api/')) { const u = new URL(id, location); fetch(u)SHOW }",
        "let u = id; if (u.startsWith('/api/')) { u = u.trim(); fetch(u)SHOW }",
        "let u = id; if (u.startsWith('/api/')) { { let u = p.get('x'); go(u) } fetch(u)SHOW }",
        "let u = id; if (u.startsWith('/api/')) { [p.get('x')].map(u => go(u)); fetch(u)SHOW }",
        "const c = { url: id }; if (c.url.startsWith('/api/')) { c.busy = true; fetch(c.url)SHOW }",
        "const url = id, c = {}; if (url.startsWith('/api/')) { c.url = 'x'; fetch(url)SHOW }",
        "const u = new URL(id, location); if (u.origin === location.origin) { \
         u.search = p.get('h'); fetch(u)SHOW }",
    ] {
        let script = script.replace(
            "SHOW",
            ".then(r => r.text()).then(t => { o.innerHTML = t })",
        );
        assert_eq!(grade(&script), "Low", "{script}");
    }
    let after = format!("if (id.startsWith('/api/')) {{ ok() }} {load}");
    assert_eq!(grade(&after), "High", "{after}");
    let inside = "function show(u) { const url = new URL(u, location.href); \
        if (url.origin !== location.origin) return; \
        fetch(u).then(r => r.text()).then(t => { o.innerHTML = t }) } show(id)";
    assert_eq!(grade(inside), "Low", "{inside}");
}

/// Text and parameters of one fragment, for a payload in the query and in it.
#[test]
fn a_link_has_the_text_and_the_parameters_of_a_fragment() {
    for (test, value, expected) in [
        (
            "h.get('d') === '1' && location.hash.includes('new')",
            "p.get('q')",
            "?q=…#new&d=1",
        ),
        (
            "h.get('d') === '1' && location.hash.startsWith('#d=')",
            "p.get('q')",
            "?q=…#d=1",
        ),
        (
            "page() === '/list' && h.get('d') === '1'",
            "p.get('q')",
            "?q=…#/list?d=1",
        ),
        ("location.hash && h.get('d')", "p.get('q')", "?q=…#d=1"),
        ("location.hash", "p.get('q')", "?q=…#1"),
        (
            "location.hash.startsWith('#view') && h.get('d')",
            "decodeURIComponent(location.hash)",
            "#view&d=1&…",
        ),
        (
            "location.hash.startsWith('#view')",
            "decodeURIComponent(location.hash)",
            "#view…",
        ),
        (
            "location.hash.startsWith('#tab') && h.get('m') === 'tab'",
            "h.get('q')",
            "#tab&m=tab&q=…",
        ),
        (
            "location.hash.startsWith('#q=') && h.get('m')",
            "h.get('q')",
            "#q=…&m=1",
        ),
    ] {
        let script = format!(
            "const p = new URLSearchParams(location.search), \
             h = new URLSearchParams(location.hash.slice(1)); \
             function page() {{ return location.hash.slice(1).split('?')[0] }} \
             if ({test}) document.write({value})"
        );
        let found = script_findings(
            &script,
            &Default::default(),
            &Default::default(),
            false,
            &mut Default::default(),
        )
        .0;
        assert_eq!(found.len(), 1, "{script}");
        let link = build_flow_poc_url("https://t.test/", &found[0].vuln, &found[0].payload);
        let payload = link.find("%3C").unwrap()..link.rfind("%3E").unwrap() + 3;
        let link = format!("{}…{}", &link[..payload.start], &link[payload.end..]);
        assert_eq!(
            link.strip_prefix("https://t.test/").unwrap(),
            expected,
            "{script}"
        );
    }
}

/// Only the response is attacker-influenced here: the page chose the address.
#[test]
fn a_request_the_page_picks_names_no_input() {
    let show = "then(r => r.text()).then(t => { o.innerHTML = t })";
    for script in [
        format!("fetch('/i').{show}"),
        format!("fetch('/i?id=' + id).{show}"),
        format!("fetch('/i/' + encodeURIComponent(id)).{show}"),
        format!("fetch('/i/' + parseInt(id)).{show}"),
        format!("fetch('/i' + location.search).{show}"),
        format!("fetch('/i', {{ method: 'POST', body: id }}).{show}"),
    ] {
        assert_eq!(
            request_flows(&script, Default::default()),
            ["Response.text Low "],
            "{script}"
        );
    }
    for script in [
        "$('#o').load('/i?id=' + id)",
        "$.get('/i?id=' + id, d => $('#o').html(d))",
        "axios.get('/i').then(r => { o.innerHTML = r.data })",
        "fetch('/i/' + id).then(r => r.json()).then(d => { o.textContent = d.x })",
    ] {
        assert!(
            request_flows(script, Default::default()).is_empty(),
            "{script}"
        );
    }
}

/// The link of a flow that a URL test guards passes that test, whatever the
/// page's own link has.
#[test]
fn a_link_meets_the_tests_of_the_page() {
    let link = |page: &str, script: &str| {
        let found = crate::scanning::ast_dom_analysis::AstDomAnalyzer::new()
            .analyze(script)
            .unwrap();
        assert_eq!(found.len(), 1, "{script}");
        build_flow_poc_url(page, &found[0], "PAY")
    };
    let guarded = "const p = new URLSearchParams(location.search); \
                   if (p.get('view') === 'full' && p.has('id')) document.write(p.get('q'))";
    for (page, want) in [
        ("https://a.test/", "https://a.test/?q=PAY&view=full&id=1"),
        (
            "https://a.test/?view=list&id=7",
            "https://a.test/?view=full&id=7&q=PAY",
        ),
        (
            "https://a.test/?id=&view=full",
            "https://a.test/?id=1&view=full&q=PAY",
        ),
    ] {
        assert_eq!(link(page, guarded), want);
    }
    let by_hash = "const p = new URLSearchParams(location.search); \
                   if (location.hash) document.write(p.get('q'))";
    assert_eq!(link("https://a.test/", by_hash), "https://a.test/?q=PAY#1");
    assert_eq!(
        link("https://a.test/#top", by_hash),
        "https://a.test/?q=PAY#top"
    );
}

/// `connect-src` decides whether the page can load the attacker's URL.
#[test]
fn a_connect_src_policy_lowers_a_picked_url() {
    let grade = |policy: &str| {
        let csp = crate::payload::xss_csp_bypass::analyze_csp(policy);
        let flows = request_flows(
            "fetch(id).then(r => r.text()).then(t => { o.innerHTML = t })",
            PageSecurityPosture::from_csp(Some(&csp)),
        );
        flows[0].split(' ').nth(1).unwrap().to_string()
    };
    for (policy, expected) in [
        ("img-src 'self'", "High"),
        ("connect-src *", "High"),
        ("connect-src 'self' https:", "High"),
        ("connect-src 'self'", "Low"),
        ("connect-src 'self' https://api.test", "Low"),
        ("default-src 'self' 'unsafe-inline'", "Low"),
        (
            "default-src 'none'; script-src 'unsafe-inline'; connect-src data:",
            "High",
        ),
    ] {
        assert_eq!(grade(policy), expected, "{policy}");
    }
}
