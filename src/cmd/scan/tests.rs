use super::logging::{log_info, log_warn, start_spinner};
use super::output::{
    plain_findings_summary, render_dry_run, render_only_discovery, render_results,
};
use super::poc::{generate_poc, render_finding_block};
use super::postprocess::{dedupe_ast_results, extract_context};
use super::preflight::{PreflightOutcome, preflight_content_type};
use super::validation::validate_numeric_args;
use super::{
    CLI_MAX_DELAY_MS, CLI_MAX_RATE_LIMIT, CLI_MAX_RETRIES, CLI_MAX_RETRY_DELAY_MS,
    CLI_MAX_TIMEOUT_SECS, CLI_MAX_WORKERS, DEFAULT_DELAY_MS, ScanArgs, ScanOutcome, ScanState,
    finalize_scan_args,
};
use crate::REQUEST_COUNTER_TEST_LOCK as RUN_SCAN_LOCK;
use crate::parameter_analysis::{InjectionContext, Location, Param};
use crate::scanning::result::{FindingType, Result as ScanResult};
use crate::target_parser::{Target, parse_target};
use crate::utils::is_xss_scannable_content_type;
use crate::waf::bypass::{MutationStats, MutationType};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::{any, get};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

fn default_scan_args() -> ScanArgs {
    ScanArgs {
        insecure: Some(true),
        input_type: "url".to_string(),
        format: "json".to_string(),
        silence: true,
        waf_min_confidence: 0.0,
        ..Default::default()
    }
}

async fn spawn_preflight_server(
    csp_header: Option<(&'static str, &'static str)>,
    body: &'static str,
) -> (String, tokio::task::AbortHandle) {
    let app = Router::new().route(
        "/",
        get(move || async move {
            let mut headers = HeaderMap::new();
            headers.insert(
                "content-type",
                HeaderValue::from_static("text/html; charset=utf-8"),
            );
            if let Some((name, value)) = csp_header {
                headers.insert(
                    HeaderName::from_lowercase(name.as_bytes()).expect("valid static header name"),
                    HeaderValue::from_static(value),
                );
            }
            (headers, body)
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    let handle = crate::spawn_test_server(listener, app);

    (format!("http://{}/", addr), handle)
}

#[test]
fn validate_numeric_args_accepts_defaults() {
    let args = default_scan_args();
    assert!(validate_numeric_args(&args).is_ok());
}

#[test]
fn validate_numeric_args_rejects_zero_workers() {
    let mut args = default_scan_args();
    args.workers = 0;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.contains("workers"));
}

#[test]
fn validate_numeric_args_rejects_workers_over_cap() {
    let mut args = default_scan_args();
    args.workers = CLI_MAX_WORKERS + 1;
    assert!(validate_numeric_args(&args).is_err());
}

#[test]
fn validate_numeric_args_rejects_zero_timeout() {
    let mut args = default_scan_args();
    args.timeout = 0;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.contains("timeout"));
}

#[test]
fn validate_numeric_args_rejects_timeout_over_cap() {
    let mut args = default_scan_args();
    args.timeout = CLI_MAX_TIMEOUT_SECS + 1;
    assert!(validate_numeric_args(&args).is_err());
}

#[test]
fn validate_numeric_args_rejects_delay_over_cap() {
    let mut args = default_scan_args();
    args.delay = CLI_MAX_DELAY_MS + 1;
    assert!(validate_numeric_args(&args).is_err());
}

#[test]
fn validate_numeric_args_rejects_sxss_retries_over_cap() {
    // The stored-XSS re-check backoff is `500ms * attempt`, so the *total* wait
    // grows quadratically: the un-capped 3000 someone could type is ~26 days,
    // per check URL and per verified payload.
    let mut args = default_scan_args();
    args.sxss_retries = crate::cmd::scan::CLI_MAX_SXSS_RETRIES + 1;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(
        err.contains("sxss-retries"),
        "message must name the flag, got: {}",
        err
    );
}

#[test]
fn validate_numeric_args_accepts_sxss_retries_at_cap() {
    let mut args = default_scan_args();
    args.sxss_retries = crate::cmd::scan::CLI_MAX_SXSS_RETRIES;
    assert!(validate_numeric_args(&args).is_ok());
}

#[test]
fn validate_numeric_args_rejects_ignore_return_outside_status_range() {
    // `--ignore-return` is compared by exact match against the response
    // status, so `4040` or `0` would be accepted and never filter anything.
    for bad in [4040u16, 0, 99, 600] {
        let mut args = default_scan_args();
        args.ignore_return = vec![404, bad];
        let err = validate_numeric_args(&args).unwrap_err();
        assert!(
            err.contains("--ignore-return") && err.contains(&bad.to_string()),
            "message must name the flag and the bad code, got: {}",
            err
        );
    }
}

#[test]
fn validate_numeric_args_accepts_ignore_return_status_codes() {
    let mut args = default_scan_args();
    args.ignore_return = vec![100, 404, 599];
    assert!(validate_numeric_args(&args).is_ok());
    args.ignore_return = vec![];
    assert!(validate_numeric_args(&args).is_ok());
}

#[test]
fn validate_numeric_args_rejects_blind_oob_wait_over_cap() {
    // An unbounded `--blind-oob-wait` (e.g. a typo like 99999999) finishes the
    // scan and then keeps polling for OOB callbacks until Ctrl-C.
    let mut args = default_scan_args();
    args.oob.blind_oob_wait = Some(crate::cmd::scan::CLI_MAX_BLIND_OOB_WAIT_SECS + 1);
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(
        err.contains("blind-oob-wait"),
        "message must name the flag, got: {}",
        err
    );
}

#[test]
fn validate_numeric_args_accepts_blind_oob_wait_at_cap_or_unset() {
    let mut args = default_scan_args();
    args.oob.blind_oob_wait = Some(crate::cmd::scan::CLI_MAX_BLIND_OOB_WAIT_SECS);
    assert!(validate_numeric_args(&args).is_ok());
    args.oob.blind_oob_wait = Some(0);
    assert!(validate_numeric_args(&args).is_ok());
    args.oob.blind_oob_wait = None;
    assert!(validate_numeric_args(&args).is_ok());
}

#[test]
fn sxss_method_uses_the_same_parser_as_method() {
    // `--sxss-method` had no value parser, so `post` went on the wire as the
    // literal extension verb (reqwest's Method is case-sensitive) and
    // `"GET junk"` failed to parse and silently degraded to GET.
    use crate::cmd::scan::parse_http_method_arg;
    assert_eq!(parse_http_method_arg("post").unwrap(), "POST");
    assert!(parse_http_method_arg("GET junk").is_err());
}

#[test]
fn validate_numeric_args_rejects_zero_concurrent_targets() {
    let mut args = default_scan_args();
    args.max_concurrent_targets = 0;
    assert!(validate_numeric_args(&args).is_err());
}

#[test]
fn validate_numeric_args_accepts_rate_limit_and_retries() {
    let mut args = default_scan_args();
    // 0 (unlimited / off) and reasonable values all validate.
    args.rate_limit = 0;
    args.retries = 0;
    args.retry_delay = DEFAULT_DELAY_MS;
    assert!(validate_numeric_args(&args).is_ok());
    args.rate_limit = 20;
    args.retries = 3;
    args.retry_delay = 500;
    assert!(validate_numeric_args(&args).is_ok());
}

#[test]
fn validate_numeric_args_rejects_rate_limit_over_cap() {
    let mut args = default_scan_args();
    args.rate_limit = CLI_MAX_RATE_LIMIT + 1;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.contains("rate-limit"), "got: {}", err);
}

#[test]
fn validate_numeric_args_rejects_retries_over_cap() {
    let mut args = default_scan_args();
    args.retries = CLI_MAX_RETRIES + 1;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.contains("retries"), "got: {}", err);
}

#[test]
fn validate_numeric_args_rejects_retry_delay_over_cap() {
    let mut args = default_scan_args();
    args.retry_delay = CLI_MAX_RETRY_DELAY_MS + 1;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.contains("retry-delay"), "got: {}", err);
}

#[test]
fn validate_numeric_args_rejects_zero_targets_per_host() {
    let mut args = default_scan_args();
    args.max_targets_per_host = 0;
    let err = validate_numeric_args(&args).unwrap_err();
    assert!(err.contains("max-targets-per-host"));
}

#[test]
fn validate_numeric_args_accepts_waf_min_confidence_bounds() {
    for v in [0.0_f32, 0.5, 1.0] {
        let mut args = default_scan_args();
        args.waf_min_confidence = v;
        assert!(
            validate_numeric_args(&args).is_ok(),
            "{} should validate",
            v
        );
    }
}

#[test]
fn validate_numeric_args_rejects_waf_min_confidence_out_of_range() {
    let mut args = default_scan_args();
    args.waf_min_confidence = -0.1;
    assert!(validate_numeric_args(&args).is_err());
    args.waf_min_confidence = 1.5;
    assert!(validate_numeric_args(&args).is_err());
    args.waf_min_confidence = f32::NAN;
    assert!(validate_numeric_args(&args).is_err());
}

// Note: the `--proxy` / `--sxss-url` / `--session-check-url` shape validation
// is unit-tested directly against the pure validators in `validation.rs`
// (`validate_proxy_url` / `validate_http_url`), which avoids driving the
// global rate limiter that `prepare_and_validate` installs.

#[test]
fn test_allowed_content_types() {
    assert!(is_xss_scannable_content_type("text/html"));
    assert!(is_xss_scannable_content_type("text/html; charset=utf-8"));
    assert!(is_xss_scannable_content_type("application/xml"));
    assert!(is_xss_scannable_content_type("application/json"));
    assert!(is_xss_scannable_content_type("application/javascript"));
    assert!(is_xss_scannable_content_type("image/svg+xml"));
}

#[test]
fn test_denied_content_types() {
    assert!(!is_xss_scannable_content_type("image/png"));
    assert!(!is_xss_scannable_content_type("application/octet-stream"));
}

#[test]
fn test_edge_cases() {
    assert!(!is_xss_scannable_content_type(""));
    assert!(!is_xss_scannable_content_type("invalid"));
    assert!(is_xss_scannable_content_type(
        "application/json; charset=utf-8"
    ));
}

#[test]
fn test_extract_context_basic() {
    let resp = "first line\nzzzPAYzzz\nlast line";
    let (line, ctx) = extract_context(resp, "PAY").expect("should find payload");
    assert_eq!(line, 2);
    assert_eq!(ctx, "zzzPAYzzz");
}

#[test]
fn test_extract_context_trims_long_line() {
    let prefix = "a".repeat(30);
    let suffix = "b".repeat(30);
    let line = format!("{}X{}", prefix, suffix);
    let (ln, ctx) = extract_context(&line, "X").expect("should find payload");
    assert_eq!(ln, 1);
    assert!(ctx.starts_with(&"a".repeat(20)));
    assert!(ctx.contains('X'));
    assert!(ctx.ends_with(&"b".repeat(20)));
}

#[test]
fn test_extract_context_multibyte_padding_stays_bounded() {
    // 'é' is 2 bytes, so the ±20 byte window lands mid-char on one side or
    // the other; the context must still be a window, not the whole line.
    // The lone ASCII 'a' on each side shifts the parity so that both window
    // edges (pos-20, end+20) fall inside a character.
    let line = format!("{}aXa{}", "é".repeat(30), "é".repeat(31));
    let (_, ctx) = extract_context(&line, "X").expect("should find payload");
    assert!(ctx.contains('X'));
    assert!(ctx.len() <= 1 + 2 * (20 + 1), "{} bytes", ctx.len());
}

#[test]
fn test_extract_context_none() {
    assert!(extract_context("no match here", "PAY").is_none());
}

#[test]
fn test_dedupe_ast_results_prefers_verified_variant() {
    let mut ast_a = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<img src=x onerror=alert(1)>")
        .evidence("https://example.com:1:1 - desc (Source: location.search, Sink: innerHTML)")
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(0)
        .message_str("desc (needs runtime confirmation) [light check: unverified]")
        .build();
    ast_a.request = Some("GET /?q=... HTTP/1.1".to_string());

    let mut ast_v = ast_a.clone();
    ast_v.result_type = FindingType::Verified;
    ast_v.severity = "High".to_string();
    ast_v.message_str = "desc (needs runtime confirmation) [light check: verified]".to_string();

    let deduped = dedupe_ast_results(vec![ast_a, ast_v]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].result_type, FindingType::Verified);
    assert_eq!(deduped[0].severity, "High");
}

/// Dedup tiebreak after type and severity: the `high`-graded duplicate wins,
/// whichever order the stages produced them in.
#[test]
fn test_dedupe_ast_results_breaks_ties_on_confidence() {
    use crate::scanning::result::Confidence;
    let mut low = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .data("https://example.com")
        .param("q")
        .evidence("https://example.com:1:1 - desc (Source: location.search, Sink: innerHTML)")
        .severity("Medium")
        .build();
    low.confidence = Some(Confidence::Low);
    let mut high = low.clone();
    high.confidence = Some(Confidence::High);

    for input in [
        vec![low.clone(), high.clone()],
        vec![high.clone(), low.clone()],
    ] {
        let deduped = dedupe_ast_results(input);
        assert_eq!(deduped.len(), 1);
        assert_eq!(deduped[0].confidence, Some(Confidence::High));
    }
    // Type still outranks confidence.
    let mut v_low = low.clone();
    v_low.result_type = FindingType::Verified;
    let deduped = dedupe_ast_results(vec![high.clone(), v_low]);
    assert_eq!(deduped[0].result_type, FindingType::Verified);
}

#[test]
fn test_dedupe_ast_results_collapses_cross_stage_duplicates() {
    let evidence =
        "https://example.com:3:9 - DOM-based XSS via location.search to innerHTML (Source: location.search, Sink: innerHTML)".to_string();
    let ast_preflight = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com")
        .param("-")
        .payload("<img src=x onerror=alert(1) class=dlxaaa111>")
        .evidence(evidence.clone())
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(0)
        .message_str("preflight")
        .build();
    let mut ast_param_verified = ScanResult::builder(FindingType::Verified)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com/?q=%3Cimg...%3E")
        .param("q")
        .payload("<img src=x onerror=alert(1) class=dlxaaa111>")
        .evidence(evidence)
        .cwe("CWE-79")
        .severity("High")
        .message_id(0)
        .message_str("verified")
        .build();
    ast_param_verified.request = Some("GET /?q=... HTTP/1.1".to_string());

    let deduped = dedupe_ast_results(vec![ast_preflight, ast_param_verified.clone()]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].result_type, FindingType::Verified);
    assert_eq!(deduped[0].message_str, ast_param_verified.message_str);
}

#[test]
fn test_dedupe_ast_results_keeps_non_ast_entries() {
    let r1 = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("PAY")
        .evidence("e1")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(606)
        .message_str("m1")
        .build();
    let r2 = r1.clone();
    let deduped = dedupe_ast_results(vec![r1, r2]);
    assert_eq!(deduped.len(), 2);
}

#[test]
fn test_generate_poc_plain_query() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(out.contains("[POC][R][GET][inHTML]"));
    assert!(out.contains("?q=%3Cx%3E"));
}

#[test]
fn test_generate_poc_curl() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "curl");
    assert!(out.starts_with("curl -X 'GET' "));
    assert!(out.contains("?q=%3Cx%3E"));
}

#[test]
fn test_generate_poc_http_request_prefers_request_block() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.request = Some("GET / HTTP/1.1\nHost: example.com".to_string());
    let out = generate_poc(&r, "http-request");
    assert!(out.contains("GET / HTTP/1.1"));
}

#[test]
fn test_generate_poc_plain_header_does_not_synthesize_query() {
    // Regression for the xss-quiz pattern: header reflection used to be
    // rendered as `?X-Custom-Header=<svg…>` (an invented query param),
    // which couldn't reproduce the finding. The plain POC must now leave
    // the URL untouched and tag the line with `[hdr]`.
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("http://example.com/")
        .param("X-Custom-Header")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Header".to_string();
    let out = generate_poc(&r, "plain");
    assert!(
        !out.contains("?X-Custom-Header"),
        "header POC must not synthesize ?X-Custom-Header=… in URL; got: {}",
        out
    );
    assert!(
        out.contains("[hdr]"),
        "plain header POC missing [hdr] tag: {}",
        out
    );
    assert!(out.contains("http://example.com/"));
}

#[test]
fn test_generate_poc_curl_header_uses_dash_h_flag() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("http://example.com/")
        .param("X-Custom-Header")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Header".to_string();
    let out = generate_poc(&r, "curl");
    assert!(
        out.contains("-H 'X-Custom-Header: <svg/onload=alert(1)>'"),
        "curl POC missing -H: {}",
        out
    );
    assert!(!out.contains("?X-Custom-Header"));
}

#[test]
fn test_generate_poc_cookie_uses_cookie_tag_and_dash_b() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("http://example.com/")
        .param("Cookie")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Header".to_string();
    let plain = generate_poc(&r, "plain");
    assert!(
        plain.contains("[cookie]"),
        "plain cookie POC missing [cookie] tag: {}",
        plain
    );
    // A header param *named* `Cookie` is sent as `Cookie: <payload>`, so the
    // POC sets that header; `-b 'Cookie=<payload>'` would send a cookie named
    // `Cookie` instead.
    let curl = generate_poc(&r, "curl");
    assert!(
        curl.contains("-H 'Cookie: <svg/onload=alert(1)>'"),
        "curl POC must set the Cookie header as sent: {}",
        curl
    );
}

#[test]
fn test_generate_poc_cookie_param_is_sent_as_a_cookie() {
    // A per-cookie param (`Location::Header`, named after the cookie) is
    // injected as `Cookie: sid=<payload>`. Rendering it as `-H 'sid: …'`
    // set a header the application never reads.
    let mut r = reflected_result("http://example.com/", "sid", "<svg/onload=alert(1)>");
    r.location = "Header".to_string();
    r.cookie_param = true;
    assert!(generate_poc(&r, "plain").contains("[cookie]"));
    let curl = generate_poc(&r, "curl");
    assert!(
        curl.contains("-b 'sid=<svg/onload=alert(1)>'"),
        "curl: {}",
        curl
    );
    assert!(!curl.contains("-H"), "curl: {}", curl);
    let httpie = generate_poc(&r, "httpie");
    assert!(
        httpie.contains("'Cookie:sid=<svg/onload=alert(1)>'"),
        "httpie: {}",
        httpie
    );
}

#[test]
fn test_generate_poc_body_emits_data_flag() {
    let mut r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("POST")
        .data("http://example.com/login")
        .param("username")
        .payload("<svg/onload=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    r.location = "Body".to_string();
    let plain = generate_poc(&r, "plain");
    assert!(
        plain.contains("[body]"),
        "plain body POC missing [body] tag: {}",
        plain
    );
    assert!(
        !plain.contains("?username="),
        "body POC must not synthesize ?username=… in URL: {}",
        plain
    );
    let curl = generate_poc(&r, "curl");
    assert!(
        curl.contains("--data-urlencode 'username=<svg/onload=alert(1)>'"),
        "curl POC missing --data-urlencode: {}",
        curl
    );
}

#[test]
fn test_generate_poc_query_unchanged_when_location_empty() {
    // Older Result producers don't set `location` yet. The plain POC must
    // stay byte-identical to the pre-bug-5 format so unrelated downstream
    // parsers (CI, reporting scripts) don't break.
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(
        out.contains("[POC][R][GET][inHTML]"),
        "format drift: {}",
        out
    );
    assert!(out.contains("?q=%3Cx%3E"));
}

#[test]
fn test_generate_poc_path_segment_append() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://ex.com/foo/bar")
        .param("path_segment_1")
        .payload("PAY")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(out.contains("https://ex.com/foo/bar/PAY"));
}

#[test]
fn test_generate_poc_http_request_without_request_falls_back_to_url() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("<x>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "http-request");
    assert!(out.contains("https://example.com?q=%3Cx%3E"));
}

#[test]
fn test_generate_poc_unknown_type_defaults_to_plain_format() {
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com")
        .param("q")
        .payload("PAY")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "custom");
    assert!(out.starts_with("[POC][R][GET][inHTML]"));
}

#[test]
fn test_generate_poc_path_segment_selective_encoding_for_special_chars() {
    let payload = "A B#?%".to_string();
    let r = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data(format!("https://ex.com/base/{}", payload))
        .param("path_segment_2")
        .payload(payload)
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build();
    let out = generate_poc(&r, "plain");
    assert!(out.contains("A%20B%23%3F%25"));
}

/// The summary counts `[V]` only, so a DOM-XSS-only scan used to print
/// "XSS found 0 XSS" directly above three `[A]` POC blocks (issue #1238).
/// The other tiers about to be printed are now named alongside it.
#[test]
fn test_plain_findings_summary_names_unverified_tiers() {
    let mut ast = reflected_result("https://example.com", "q", "<x>");
    ast.result_type = FindingType::AstDetected;
    let reflected = reflected_result("https://example.com", "q", "<x>");
    let summary = plain_findings_summary(&[ast.clone(), ast, reflected]);
    let plain = crate::utils::term::strip_ansi(&summary);
    assert_eq!(plain, "XSS found 0 XSS (+2 A, 1 R)", "got: {}", plain);
}

/// A verified-only run keeps the historical one-number shape that scripts
/// grep for.
#[test]
fn test_plain_findings_summary_verified_only_keeps_legacy_shape() {
    let mut verified = reflected_result("https://example.com", "q", "<x>");
    verified.result_type = FindingType::Verified;
    let summary = plain_findings_summary(&[verified.clone(), verified]);
    let plain = crate::utils::term::strip_ansi(&summary);
    assert_eq!(plain, "XSS found 2 XSS", "got: {}", plain);
}

#[test]
fn test_plain_findings_summary_empty_is_zero() {
    let plain = crate::utils::term::strip_ansi(&plain_findings_summary(&[]));
    assert_eq!(plain, "XSS found 0 XSS", "got: {}", plain);
}

/// AST findings build their own POC URL (payload in the fragment / query /
/// path per the detected source). Now that they report the real source
/// parameter instead of the `"-"` sentinel, `poc_url_complete` is what stops
/// the renderer from appending `?location.hash=…` on top of a `#…` POC.
#[test]
fn test_generate_poc_leaves_complete_ast_poc_url_untouched() {
    let mut r = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com/#%3Cimg%20src=x%20onerror=alert(1)%3E")
        .param("location.hash")
        .payload("#<img src=x onerror=alert(1)>")
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(0)
        .message_str("DOM-based XSS via location.hash to innerHTML")
        .build();
    r.poc_url_complete = true;
    let poc = generate_poc(&r, "plain");
    assert!(
        poc.contains("https://example.com/#%3Cimg%20src=x%20onerror=alert(1)%3E"),
        "POC URL must survive verbatim: {}",
        poc
    );
    assert!(
        !poc.contains('?'),
        "must not synthesize a query on a complete POC URL: {}",
        poc
    );
}

#[tokio::test]
async fn test_preflight_content_type_reads_http_csp_header() {
    let (url, handle) = spawn_preflight_server(
        Some(("content-security-policy", "default-src 'self'")),
        "ok",
    )
    .await;

    let mut target = parse_target(&url).expect("valid target");
    target.headers.push(("X-Test".to_string(), "1".to_string()));
    target.user_agent = Some("dalfox-test-agent".to_string());
    target.cookies.push(("sid".to_string(), "abc".to_string()));
    target.delay = 1;

    let mut args = default_scan_args();
    args.skip_waf_probe = true; // avoid extra request in test
    let preflight = match preflight_content_type(&mut target.clone(), &args, &Default::default())
        .await
    {
        PreflightOutcome::WithContentType(r) => r,
        PreflightOutcome::NoContentType { .. } => panic!("preflight should return a Content-Type"),
        PreflightOutcome::Unreachable(_) => panic!("preflight target should be reachable in tests"),
    };
    handle.abort();

    assert!(preflight.content_type.contains("text/html"));
    let (name, value) = preflight.csp_header.expect("csp header should be present");
    assert_eq!(name, "Content-Security-Policy");
    assert_eq!(value, "default-src 'self'");
    assert_eq!(preflight.response_body.as_deref(), Some("ok"));
}

#[tokio::test]
async fn test_preflight_content_type_extracts_meta_csp_when_header_missing() {
    let html = "<html><head><meta http-equiv=\"Content-Security-Policy-Report-Only\" content=\"script-src 'none'\"></head><body>ok</body></html>";
    let (url, handle) = spawn_preflight_server(None, html).await;

    let target = parse_target(&url).expect("valid target");
    let mut args = default_scan_args();
    args.skip_waf_probe = true;
    let preflight = match preflight_content_type(&mut target.clone(), &args, &Default::default())
        .await
    {
        PreflightOutcome::WithContentType(r) => r,
        PreflightOutcome::NoContentType { .. } => panic!("preflight should return a Content-Type"),
        PreflightOutcome::Unreachable(_) => panic!("preflight target should be reachable in tests"),
    };
    handle.abort();

    assert!(preflight.content_type.contains("text/html"));
    let (name, value) = preflight.csp_header.expect("meta csp should be parsed");
    assert_eq!(name, "Content-Security-Policy-Report-Only");
    assert_eq!(value, "script-src 'none'");
    assert!(
        preflight
            .response_body
            .expect("body expected")
            .contains("http-equiv")
    );
}

#[tokio::test]
async fn preflight_keeps_sniffable_body_when_content_type_is_missing() {
    let _counter_lock = RUN_SCAN_LOCK.lock().await;
    let body = "<!doctype html><html><body><script>document.body.innerHTML=location.hash</script></body></html>";
    let app = Router::new().route(
        "/",
        any(move || async move { Response::new(Body::from(body)) }),
    );
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    let handle = crate::spawn_test_server(listener, app);
    let target = parse_target(&format!("http://{addr}/")).expect("valid target");
    let mut args = default_scan_args();
    args.skip_waf_probe = true;

    let PreflightOutcome::NoContentType {
        response_body,
        response_content_type,
        ..
    } = preflight_content_type(&mut target.clone(), &args, &Default::default()).await
    else {
        panic!("the fixture intentionally omits Content-Type");
    };
    handle.abort();

    assert_eq!(response_content_type, "");
    let body = response_body.expect("GET body must be retained without Content-Type");
    let ast = crate::scanning::ast_integration::run_initial_ast_dom_analysis_for_response(
        &body,
        &response_content_type,
        target.url.as_str(),
        "GET",
        crate::scanning::ast_integration::PageSecurityPosture::default(),
    );
    assert!(
        !ast.is_empty(),
        "sniffable HTML should still reach AST analysis"
    );
}

/// A report-only header must not shadow an enforcing `<meta>` policy: the CLI
/// preflight analyses the policy the browser actually enforces.
#[tokio::test]
async fn test_preflight_enforcing_meta_csp_beats_report_only_header() {
    let html = "<html><head><meta http-equiv=\"Content-Security-Policy\" content=\"script-src 'self'\"></head><body>ok</body></html>";
    let (url, handle) = spawn_preflight_server(
        Some((
            "content-security-policy-report-only",
            "script-src 'unsafe-inline'",
        )),
        html,
    )
    .await;

    let target = parse_target(&url).expect("valid target");
    let mut args = default_scan_args();
    args.skip_waf_probe = true;
    let preflight = match preflight_content_type(&mut target.clone(), &args, &Default::default())
        .await
    {
        PreflightOutcome::WithContentType(r) => r,
        PreflightOutcome::NoContentType { .. } => panic!("preflight should return a Content-Type"),
        PreflightOutcome::Unreachable(_) => panic!("preflight target should be reachable in tests"),
    };
    handle.abort();

    assert_eq!(
        preflight.csp_header,
        Some((
            "Content-Security-Policy".to_string(),
            "script-src 'self'".to_string()
        ))
    );
}

// Shared fixtures for the POC / output rendering tests below.

/// Minimal `Param` with sensible defaults; only `name`/`location` vary per test.
fn make_param(name: &str, location: Location) -> Param {
    Param::new(name.to_string(), "v".to_string(), location)
}

/// A `Target` carrying the given discovered reflection params.
fn target_with_params(url: &str, params: Vec<Param>) -> Target {
    let mut t = parse_target(url).expect("valid target");
    t.reflection_params = params;
    t
}

/// Wrap targets into the `host_groups` shape the output renderers consume.
fn host_group(targets: Vec<Target>) -> std::collections::BTreeMap<String, Vec<Target>> {
    let mut m = std::collections::BTreeMap::new();
    m.insert("host".to_string(), targets);
    m
}

/// A `Reflected` finding with the common boilerplate filled in.
fn reflected_result(url: &str, param: &str, payload: &str) -> ScanResult {
    ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data(url.to_string())
        .param(param.to_string())
        .payload(payload.to_string())
        .evidence("evidence")
        .cwe("CWE-79")
        .severity("Info")
        .message_id(0)
        .message_str("msg")
        .build()
}

/// Summary rows for `GET` targets whose key is the URL itself. The renderers
/// treat the key as opaque, so tests can seed the side maps (and stamp
/// `origin_target`) with plain URLs.
fn refs(urls: &[String]) -> Vec<super::TargetRef> {
    urls.iter()
        .map(|u| super::TargetRef {
            key: u.clone(),
            url: u.clone(),
            method: "GET".to_string(),
            credentials: false,
            custom_headers: Vec::new(),
        })
        .collect()
}

/// A `ScanState` with empty shared handles and the supplied results preloaded.
fn make_scan_state(results: Vec<ScanResult>) -> ScanState {
    ScanState::with_results(results)
}

/// Per-test temp file path (test names are unique, so paths never collide).
fn temp_out_path(tag: &str) -> String {
    let mut p = std::env::temp_dir();
    p.push(format!("dalfox_cov_{}.out", tag));
    p.to_string_lossy().into_owned()
}

// poc.rs — httpie POC rendering (was entirely uncovered)

#[test]
fn test_generate_poc_httpie_query() {
    let r = reflected_result("https://example.com", "q", "<x>");
    let out = generate_poc(&r, "httpie");
    assert!(out.starts_with("http 'get' "), "got: {}", out);
    assert!(out.contains("?q=%3Cx%3E"), "got: {}", out);
}

#[test]
fn test_generate_poc_httpie_header_uses_header_arg() {
    let mut r = reflected_result(
        "http://example.com/",
        "X-Custom-Header",
        "<svg/onload=alert(1)>",
    );
    r.location = "Header".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(
        out.contains("'X-Custom-Header:<svg/onload=alert(1)>'"),
        "httpie header POC missing header arg: {}",
        out
    );
    assert!(!out.contains("?X-Custom-Header"), "got: {}", out);
}

#[test]
fn test_generate_poc_httpie_cookie_uses_cookie_arg() {
    let mut r = reflected_result("http://example.com/", "Cookie", "<svg/onload=alert(1)>");
    r.location = "Header".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(
        out.contains("'Cookie:<svg/onload=alert(1)>'"),
        "httpie must set the Cookie header as sent: {}",
        out
    );
}

#[test]
fn test_generate_poc_httpie_body_uses_form_flag() {
    let mut r = reflected_result(
        "http://example.com/login",
        "username",
        "<svg/onload=alert(1)>",
    );
    r.method = "POST".to_string();
    r.location = "Body".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(out.starts_with("http -f 'post' "), "got: {}", out);
    assert!(
        out.contains("'username=<svg/onload=alert(1)>'"),
        "httpie body POC missing form field: {}",
        out
    );
}

#[test]
fn test_generate_poc_httpie_jsonbody() {
    let mut r = reflected_result("http://example.com/api", "field", "<x>");
    r.method = "POST".to_string();
    r.location = "JsonBody".to_string();
    let out = generate_poc(&r, "httpie");
    assert!(out.starts_with("http 'post' "), "got: {}", out);
    assert!(out.contains("'field=<x>'"), "got: {}", out);
}

// poc.rs — curl JsonBody / MultipartBody and escaping (were uncovered)

#[test]
fn test_generate_poc_curl_jsonbody_emits_json_content_type() {
    let mut r = reflected_result("http://example.com/api", "field", "<x>");
    r.method = "POST".to_string();
    r.location = "JsonBody".to_string();
    let out = generate_poc(&r, "curl");
    assert!(
        out.contains("-H 'Content-Type: application/json'"),
        "curl json POC missing content-type: {}",
        out
    );
    assert!(
        out.contains("--data '{\"field\":\"<x>\"}'"),
        "curl json POC missing json body: {}",
        out
    );
}

#[test]
fn test_generate_poc_curl_multipart_uses_form_string() {
    let mut r = reflected_result("http://example.com/upload", "file", "<x>");
    r.method = "POST".to_string();
    r.location = "MultipartBody".to_string();
    let out = generate_poc(&r, "curl");
    // A multipart finding must reproduce as multipart, not urlencoded. curl's
    // `--form-string` sends a literal multipart field; `-F` would read the
    // leading `<` as a filename and `--data` would send the wrong wire format.
    assert!(
        out.contains("--form-string 'file=<x>'"),
        "curl multipart POC should use --form-string: {}",
        out
    );
    assert!(
        !out.contains("--data"),
        "curl multipart POC must not fall back to urlencoded --data: {}",
        out
    );
}

#[test]
fn test_generate_poc_curl_single_quotes_quotes_and_backslashes() {
    // Under single quoting `"` is already literal and survives verbatim; `\`
    // goes out-of-quote (`'\\'`) because fish escapes it inside quotes.
    let mut r = reflected_result("http://example.com/", "X-H", "a\"b\\c");
    r.location = "Header".to_string();
    let out = generate_poc(&r, "curl");
    assert!(
        out.contains("-H 'X-H: a\"b'\\\\'c'"),
        "curl POC mangled quotes/backslashes: {}",
        out
    );
}

// poc.rs — render_finding_block (full plain block; was uncovered)

#[test]
fn test_render_finding_block_reflected_plain() {
    let r = reflected_result("https://example.com", "q", "<x>");
    let block = render_finding_block(&r, "plain", false, false);
    // Reflected → yellow POC line.
    assert!(
        block.contains("\x1b[33m"),
        "missing reflected color: {}",
        block
    );
    assert!(block.contains("Issue:"), "missing Issue section: {}", block);
    assert!(block.contains("XSS payload reflected"), "got: {}", block);
    assert!(
        block.contains("Payload:"),
        "missing Payload section: {}",
        block
    );
    assert!(block.contains("<x>"), "missing payload text: {}", block);
    // Payload is the last section here → closing bullet.
    assert!(block.contains("└──"), "missing closing bullet: {}", block);
}

#[test]
fn test_render_finding_block_shows_confidence_grade() {
    use crate::scanning::result::Confidence;
    let mut r = reflected_result("https://example.com", "q", "<x>");
    r.confidence = Some(Confidence::Low);
    r.confidence_reason = "payload echoed".to_string();
    let block = render_finding_block(&r, "plain", false, false);
    // Last section here → it carries the closing bullet, and Payload no longer does.
    assert!(
        block.contains("└──\x1b[0m \x1b[38;5;247mConfidence:\x1b[0m \x1b[38;5;247mlow"),
        "got: {}",
        block
    );
    assert!(
        block.contains("├──\x1b[0m \x1b[38;5;247mPayload:"),
        "got: {}",
        block
    );
    assert_eq!(block.matches("└──").count(), 1, "got: {}", block);

    // Ungraded findings keep their historical shape.
    r.confidence = None;
    let block = render_finding_block(&r, "plain", false, false);
    assert!(!block.contains("Confidence:"), "got: {}", block);
}

#[test]
fn test_render_finding_block_filter_line_only_on_reflected() {
    let mut r = reflected_result("https://example.com", "q", "<x>");
    r.filter = Some(crate::scanning::result::FilterFingerprint {
        allowed: vec!['<', '>'],
        encoded: vec![],
        blocked: vec!['('],
        escaped: vec![],
    });
    let block = render_finding_block(&r, "plain", false, false);
    assert!(
        block.contains("Filter:") && block.contains("allowed <>  blocked ("),
        "got: {}",
        block
    );
    // Filter is the last section → closing bullet sits on it.
    assert!(
        block.contains("└──\x1b[0m \x1b[38;5;247mFilter:"),
        "got: {}",
        block
    );

    r.result_type = FindingType::Verified;
    let block = render_finding_block(&r, "plain", false, false);
    assert!(
        !block.contains("Filter:"),
        "V needs no filter line: {}",
        block
    );
}

#[test]
fn test_render_finding_block_names_the_page_that_showed_a_stored_payload() {
    let mut r = reflected_result("https://example.com", "q", "<x>");
    r.stored_on = Some("https://example.com/board\x1b[2J".to_string());
    let block = render_finding_block(&r, "plain", false, false);
    assert!(
        block.contains("└──\x1b[0m \x1b[38;5;247mStored on:"),
        "got: {}",
        block
    );
    assert!(
        block.contains("https://example.com/board") && !block.contains("\x1b[2J"),
        "got: {}",
        block
    );
}

#[test]
fn test_render_finding_block_verified_with_context_and_response() {
    let mut r = reflected_result("https://example.com", "q", "PAYZ");
    r.result_type = FindingType::Verified;
    r.response = Some("line one\nzzzPAYZzz\nline three".to_string());
    let block = render_finding_block(&r, "plain", false, true);
    // Verified → red POC line.
    assert!(
        block.contains("\x1b[31m"),
        "missing verified color: {}",
        block
    );
    // Verified issue wording differs from Reflected.
    assert!(
        block.contains("XSS payload DOM object identified"),
        "got: {}",
        block
    );
    // Response contains the payload → context "Line" section is emitted.
    assert!(block.contains("L2:"), "missing context line: {}", block);
    // include_response → Response section with the body lines.
    assert!(
        block.contains("Response:"),
        "missing Response section: {}",
        block
    );
    assert!(
        block.contains("line three"),
        "missing response body: {}",
        block
    );
}

#[test]
fn test_render_finding_block_ast_with_request() {
    let mut r = reflected_result("https://example.com", "q", "<x>");
    r.result_type = FindingType::AstDetected;
    r.request = Some("GET /?q=<x> HTTP/1.1\nHost: example.com".to_string());
    let block = render_finding_block(&r, "plain", true, false);
    // AstDetected → magenta POC line.
    assert!(block.contains("\x1b[35m"), "missing ast color: {}", block);
    assert!(
        block.contains("Request:"),
        "missing Request section: {}",
        block
    );
    assert!(
        block.contains("Host: example.com"),
        "missing request body: {}",
        block
    );
}

/// An AST DOM-XSS finding must render the description it actually carries —
/// which names the source→sink flow and its confirmation status — instead of
/// the generic "DOM object identified" label, which described a static
/// inference as an observation (issue #1238).
#[test]
fn test_render_finding_block_ast_dom_shows_source_sink_and_caveat() {
    let r = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .method("GET")
        .data("https://example.com/?q=%3Cimg%3E")
        .param("q")
        .payload("q=<img src=x onerror=alert(1)>")
        .evidence("https://example.com/:3:12 - … (Source: URLSearchParams.get(q), Sink: innerHTML)")
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(0)
        .message_str(
            "DOM-based XSS via URLSearchParams.get(q) to innerHTML (needs runtime confirmation)",
        )
        .build();
    let block = render_finding_block(&r, "plain", false, false);
    assert!(
        block.contains("DOM-based XSS via URLSearchParams.get(q) to innerHTML"),
        "AST block must name the source→sink flow: {}",
        block
    );
    assert!(
        block.contains("needs runtime confirmation"),
        "AST block must keep the confirmation caveat: {}",
        block
    );
    assert!(
        !block.contains("XSS payload DOM object identified"),
        "AST block must not claim a DOM observation: {}",
        block
    );
}

/// Findings from the reflection pipeline keep their catalog wording — the
/// message_str override above is scoped to the AST DOM-XSS producers.
#[test]
fn test_render_finding_block_non_ast_keeps_generic_issue_label() {
    let mut r = reflected_result("https://example.com", "q", "<x>");
    r.result_type = FindingType::AstDetected;
    let block = render_finding_block(&r, "plain", false, false);
    assert!(
        block.contains("XSS payload DOM object identified"),
        "non-DOM-XSS finding should keep the generic label: {}",
        block
    );
}

#[test]
fn test_render_finding_block_curl_poc_type_has_no_ansi_on_poc_line() {
    // Non-plain POC types are meant to be copy-pasted, so the POC line must
    // not be wrapped in ANSI color codes.
    let r = reflected_result("https://example.com", "q", "<x>");
    let block = render_finding_block(&r, "curl", false, false);
    let first_line = block.lines().next().unwrap_or("");
    assert!(
        first_line.starts_with("curl -X 'GET' "),
        "got: {}",
        first_line
    );
    assert!(
        !first_line.contains("\x1b["),
        "curl POC line should be plain: {}",
        first_line
    );
}

// output.rs — render_only_discovery (sync; json / jsonl / plain)

#[tokio::test]
async fn test_render_only_discovery_plain() {
    let target = target_with_params(
        "https://example.com",
        vec![
            make_param("q", Location::Query),
            make_param("id", Location::Path),
        ],
    );
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    let outcome = render_only_discovery(
        &args,
        &host_group(vec![target]),
        &make_scan_state(vec![]),
        &[],
    )
    .await;
    assert!(matches!(outcome, ScanOutcome::Clean));
}

#[tokio::test]
async fn test_render_only_discovery_json() {
    let target = target_with_params(
        "https://example.com",
        vec![make_param("q", Location::Query)],
    );
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let outcome = render_only_discovery(
        &args,
        &host_group(vec![target]),
        &make_scan_state(vec![]),
        &[],
    )
    .await;
    assert!(matches!(outcome, ScanOutcome::Clean));
}

#[tokio::test]
async fn test_render_only_discovery_jsonl() {
    let target = target_with_params(
        "https://example.com",
        vec![make_param("q", Location::Query)],
    );
    let mut args = default_scan_args();
    args.format = "jsonl".to_string();
    let outcome = render_only_discovery(
        &args,
        &host_group(vec![target]),
        &make_scan_state(vec![]),
        &[],
    )
    .await;
    assert!(matches!(outcome, ScanOutcome::Clean));
}

// output.rs — render_dry_run (async; needs ScanState)

/// A dead host or typo'd URL must not read as a clean pass in the preview
/// modes either: every input target skipped => Error, and the skip codes are in
/// the report. A partial skip stays Clean.
#[tokio::test]
async fn previews_exit_error_when_every_target_was_skipped() {
    let all = vec![
        "http://127.0.0.1:1/x".to_string(),
        "http://127.0.0.1:1/y".to_string(),
    ];
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.output = Some(temp_out_path("preview_all_skipped"));

    let mut state = make_scan_state(vec![]);
    state.total_targets = all.len();
    {
        let mut skipped = state.skipped_targets.lock().await;
        skipped.insert(all[0].clone(), crate::cmd::error_codes::CONNECTION_FAILED);
        skipped.insert(
            all[1].clone(),
            crate::cmd::error_codes::DNS_RESOLUTION_FAILED,
        );
    }
    let none = host_group(vec![]);
    let read_report = || {
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(args.output.as_ref().unwrap()).unwrap())
                .unwrap();
        v
    };

    let outcome = render_only_discovery(&args, &none, &state, &refs(&all)).await;
    assert!(matches!(outcome, ScanOutcome::Error));
    let report = read_report();
    assert_eq!(report["meta"]["targets_skipped"], 2);
    assert_eq!(report["meta"]["skipped"][0]["target"], all[0]);
    assert_eq!(
        report["meta"]["skipped"][0]["error_code"],
        "CONNECTION_FAILED"
    );

    let outcome = render_dry_run(&args, &none, &state, &refs(&all)).await;
    assert!(matches!(outcome, ScanOutcome::Error));
    let report = read_report();
    assert_eq!(report["meta"]["targets_skipped"], 2);
    assert_eq!(
        report["meta"]["skipped"][1]["error_code"],
        "DNS_RESOLUTION_FAILED"
    );

    // One survivor => not "everything skipped".
    let survivor = "http://127.0.0.1:1/z";
    let mixed: Vec<String> = all.iter().cloned().chain([survivor.to_string()]).collect();
    state.total_targets = mixed.len();
    let survivors = host_group(vec![parse_target(survivor).unwrap()]);
    let outcome = render_only_discovery(&args, &survivors, &state, &refs(&mixed)).await;
    assert!(matches!(outcome, ScanOutcome::Clean));
    assert_eq!(read_report()["meta"]["targets_skipped"], 2);
    let outcome = render_dry_run(&args, &survivors, &state, &refs(&mixed)).await;
    assert!(matches!(outcome, ScanOutcome::Clean));
    assert_eq!(read_report()["meta"]["targets_skipped"], 2);
    let _ = std::fs::remove_file(args.output.as_ref().unwrap());
}

#[tokio::test]
async fn previews_report_worker_failure_alongside_a_healthy_target() {
    let failed = parse_target("https://example.test/failed").unwrap();
    let healthy = target_with_params(
        "https://example.test/healthy?name=1",
        vec![make_param("name", Location::Query)],
    );
    let all = [
        super::TargetRef::from(&failed),
        super::TargetRef::from(&healthy),
    ];
    let survivors = host_group(vec![healthy]);
    let mut state = make_scan_state(vec![]);
    state.total_targets = all.len();
    state
        .skipped_targets
        .lock()
        .await
        .insert(failed.state_key(), crate::cmd::error_codes::INTERNAL_ERROR);
    let dir = tempfile::tempdir().unwrap();
    let report_path = dir.path().join("preview.json");
    let mut args = default_scan_args();
    args.output = Some(report_path.to_string_lossy().into_owned());

    for dry_run in [true, false] {
        let (outcome, results_key) = if dry_run {
            (
                render_dry_run(&args, &survivors, &state, &all).await,
                "targets",
            )
        } else {
            (
                render_only_discovery(&args, &survivors, &state, &all).await,
                "params",
            )
        };
        assert_eq!(outcome, ScanOutcome::Error);
        let report: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&report_path).unwrap()).unwrap();
        assert_eq!(report["meta"]["incomplete"], true);
        assert!(report["meta"].get("targets_interrupted").is_none());
        assert_eq!(report["meta"]["targets_skipped"], 1);
        assert_eq!(report["meta"]["skipped"][0]["error_code"], "INTERNAL_ERROR");
        assert_eq!(report[results_key].as_array().unwrap().len(), 1);
    }
}

/// The plain report gives the reason for each parameter of a target without a finding, and
/// never more than a screen of them.
#[test]
fn plain_report_says_why_nothing_was_found() {
    use crate::scanning::outcome::ParamOutcome;
    let outcome = |name: &str, result: &str| -> ParamOutcome {
        serde_json::from_value(serde_json::json!({
            "param": name, "location": "Query", "result": result,
        }))
        .expect("an outcome")
    };
    let target = |key: &str| crate::cmd::scan::TargetRef {
        key: key.to_string(),
        url: format!("http://{key}/"),
        method: "GET".to_string(),
        credentials: false,
        custom_headers: vec![],
    };
    let row = |findings: usize| serde_json::json!({ "findings_count": findings });
    let of = |outcomes: Vec<(&str, Vec<ParamOutcome>)>, rows: &[serde_json::Value]| {
        let targets: Vec<_> = outcomes.iter().map(|(key, _)| target(key)).collect();
        let outcomes = outcomes
            .into_iter()
            .map(|(key, all)| (key.to_string(), all));
        super::output::why_nothing_was_found(rows, &targets, &outcomes.collect())
    };

    let one = of(
        vec![("a", vec![outcome("q\u{1b}[2J", "blocked")])],
        &[row(0)],
    );
    assert_eq!(one.len(), 1);
    assert!(one[0].contains("(Query): payloads were refused"), "{one:?}");
    assert!(!one[0].contains('\u{1b}'), "{one:?}");

    let none = of(vec![("a", vec![])], &[row(0)]);
    assert_eq!(none, ["no response showed a value that was sent"]);

    // A target with a finding needs no reason. The others are named if there are several.
    let two = of(
        vec![
            ("a", vec![outcome("q", "finding")]),
            ("b", vec![outcome("q", "not_reflected")]),
        ],
        &[row(1), row(0)],
    );
    assert_eq!(two.len(), 1);
    assert!(two[0].starts_with("http://b/ q (Query): "), "{two:?}");

    let all = (0..50)
        .map(|n| outcome(&format!("p{n}"), "inert"))
        .collect();
    let many = of(vec![("a", all)], &[row(0)]);
    assert_eq!(many.len(), 21);
    assert_eq!(many[20], "30 more, see --format json");
}

#[test]
fn a_callback_marks_the_parameter_of_its_target() {
    let outcome = || {
        let outcome = serde_json::json!({"param": "q", "location": "Query", "result": "inert"});
        serde_json::from_value::<crate::scanning::outcome::ParamOutcome>(outcome).unwrap()
    };
    let mut outcomes = ["GET http://a/", "GET http://b/"]
        .map(|target| (target.to_string(), vec![outcome()]))
        .into();
    let mut result = ScanResult::builder(FindingType::Verified)
        .param("q")
        .build();
    result.location = "Query".to_string();
    result.origin_target = Some("GET http://a/".to_string());
    super::output::mark_late_findings(&mut outcomes, &[result]);
    let result_of = |target: &str| serde_json::json!(outcomes[target][0])["result"].clone();
    assert_eq!(result_of("GET http://a/"), "finding");
    assert_eq!(result_of("GET http://b/"), "inert");
}

/// `--dry-run` must quote the same number REST / MCP preflight do: both the
/// reflection and the DOM-verification halves, nothing for fragment params.
#[test]
fn dry_run_estimate_includes_dom_half_and_skips_fragment() {
    use super::output::estimate_target_requests;
    let args = default_scan_args();
    let mut q = make_param("q", Location::Query);
    q.injection_context = Some(InjectionContext::Html(None));
    let frag = make_param("hash", Location::Fragment);
    let target = target_with_params("https://example.com", vec![q.clone(), frag]);

    let cap = crate::scanning::effective_payload_cap(args.max_payloads_per_param, args.deep_scan);
    let apply_cap = |n: usize| if cap == 0 { n } else { n.min(cap) };
    let shared = crate::scanning::estimate_requests(
        &q,
        &crate::engine_options::EngineOptions::from(&args),
        &args.encoders,
        cap,
    );
    let reflection_only = apply_cap(
        crate::scanning::xss_common::get_dynamic_payloads(
            q.injection_context.as_ref().unwrap(),
            &crate::engine_options::EngineOptions::from(&args),
            &crate::encoding::Selection::all(),
        )
        .unwrap()
        .len(),
    );

    assert_eq!(estimate_target_requests(&args, &target), shared);
    // A scan ends long before it has sent all of that, unless it is told not to.
    assert!(shared.likely < shared.most / 10, "{shared:?}");
    for args in [
        ScanArgs {
            deep_scan: true,
            ..default_scan_args()
        },
        ScanArgs {
            custom_payload: Some("unused".to_string()),
            only_custom_payload: true,
            ..default_scan_args()
        },
    ] {
        let all = estimate_target_requests(&args, &target);
        assert_eq!(all.likely, all.most);
    }
    assert!(
        shared.most > reflection_only,
        "the DOM-verification half must be counted ({shared:?} vs {reflection_only})"
    );
}

#[tokio::test]
async fn test_render_dry_run_plain() {
    let mut p = make_param("q", Location::Query);
    p.injection_context = Some(InjectionContext::Html(None));
    let target = target_with_params(
        "https://example.com",
        vec![p, make_param("name", Location::Query)],
    );
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    args.targets = vec!["https://example.com".to_string()];
    let state = make_scan_state(vec![]);
    let outcome = render_dry_run(&args, &host_group(vec![target]), &state, &[]).await;
    assert!(matches!(outcome, ScanOutcome::Clean));
}

#[tokio::test]
async fn test_preview_output_escapes_plain_fields_and_preserves_json() {
    let name = "line\r\nfield\x07";
    let spec = "missing\nsegment:path";
    let target = target_with_params(
        "https://example.com",
        vec![make_param(name, Location::Query)],
    );
    let group = host_group(vec![target]);
    let state = make_scan_state(vec![]);
    let path = temp_out_path("preview_control_bytes");
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    args.output = Some(path.clone());
    args.param = vec![spec.to_string()];

    assert!(matches!(
        render_dry_run(&args, &group, &state, &[]).await,
        ScanOutcome::Clean
    ));
    let dry_run = std::fs::read_to_string(&path).unwrap();
    assert!(matches!(
        render_only_discovery(&args, &group, &state, &[]).await,
        ScanOutcome::Clean
    ));
    let discovery = std::fs::read_to_string(&path).unwrap();

    args.format = "json".to_string();
    assert!(matches!(
        render_dry_run(&args, &group, &state, &[]).await,
        ScanOutcome::Clean
    ));
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    std::fs::remove_file(path).unwrap();

    assert!(dry_run.contains(r"line\r\nfield\x07 (Query)"));
    assert!(dry_run.contains(r"missing\nsegment:path"));
    assert!(discovery.contains(r"line\r\nfield\x07 (Query)"));
    assert_eq!(report["targets"][0]["params"][0]["name"], name);
    assert!(
        report["meta"]["warnings"][0]
            .as_str()
            .unwrap()
            .contains(spec)
    );
}

#[tokio::test]
async fn test_render_dry_run_json_with_encoders() {
    let target = target_with_params(
        "https://example.com",
        vec![make_param("q", Location::Query)],
    );
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.targets = vec!["https://example.com".to_string()];
    // Non-"none" encoders exercise the request-estimation expansion factor.
    args.encoders = vec!["url".to_string(), "html".to_string()];
    args.max_payloads_per_param = 5;
    let state = make_scan_state(vec![]);
    let outcome = render_dry_run(&args, &host_group(vec![target]), &state, &[]).await;
    assert!(matches!(outcome, ScanOutcome::Clean));
}

#[tokio::test]
async fn test_render_dry_run_warns_on_unresolved_explicit_params() {
    // path cannot be synthesized by name; dry-run should still complete cleanly
    // while emitting a machine-readable warning path via unresolved specs.
    let target = target_with_params("https://example.com", vec![]);
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.targets = vec!["https://example.com".to_string()];
    args.param = vec!["seg:path".to_string()];
    let state = make_scan_state(vec![]);
    let outcome = render_dry_run(&args, &host_group(vec![target]), &state, &[]).await;
    assert!(matches!(outcome, ScanOutcome::Clean));
    // Ensure the helper itself flags the unsynthesizable spec (source of warnings).
    let missing = crate::parameter_analysis::unresolved_explicit_param_specs(
        &[],
        &args.param,
        &parse_target("https://example.com").unwrap(),
    );
    assert_eq!(missing, vec!["seg:path".to_string()]);
}

// output.rs — render_results (async; all format branches via file output)

async fn render_results_to_file(
    mut args: ScanArgs,
    results: Vec<ScanResult>,
    urls: Vec<String>,
    tag: &str,
) -> String {
    let path = temp_out_path(tag);
    args.output = Some(path.clone());
    let state = make_scan_state(results);
    let _ = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally {
            sent: 42,
            failed: 0,
        },
        false,
        None,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("output file written");
    let _ = std::fs::remove_file(&path);
    content
}

/// Like `render_results_to_file`, but the caller picks the request tally so a
/// test can describe a run that lost part of its traffic.
async fn render_results_to_file_with_tally(
    mut args: ScanArgs,
    results: Vec<ScanResult>,
    urls: Vec<String>,
    tag: &str,
    requests: crate::cmd::scan::output::RequestTally,
) -> String {
    let path = temp_out_path(tag);
    args.output = Some(path.clone());
    let state = make_scan_state(results);
    let _ = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(7),
        requests,
        false,
        None,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("output file written");
    let _ = std::fs::remove_file(&path);
    content
}

#[tokio::test]
async fn test_a_run_that_lost_most_of_its_requests_is_not_a_clean_bill_of_health() {
    // A target that resets or drops injection requests still answers the
    // reachability probe, so every per-target status stays `clean` and a zero
    // finding count reads as a verdict. The transport failures have to reach
    // the envelope, or the run is indistinguishable from a genuinely clean one.
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file_with_tally(
        args,
        vec![],
        urls,
        "lost_requests",
        crate::cmd::scan::output::RequestTally {
            sent: 170,
            failed: 148,
        },
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(v["meta"]["findings_count"], 0);
    assert_eq!(v["meta"]["failed_requests"], 148);
    assert_eq!(
        v["meta"]["incomplete"], true,
        "a run that lost 148 of 170 requests must not report a trustworthy clean, got {}",
        v["meta"]
    );
}

#[tokio::test]
async fn a_transport_incomplete_empty_scan_does_not_exit_clean() {
    let mut args = default_scan_args();
    args.silence = true;
    let urls = vec!["https://example.com".to_string()];
    let requests = crate::cmd::scan::output::RequestTally {
        sent: 170,
        failed: 148,
    };
    let path = temp_out_path("incomplete_exit_code");
    args.output = Some(path.clone());
    let state = make_scan_state(vec![]);
    let (results, report_delivery) = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(7),
        requests,
        false,
        None,
    )
    .await;
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("report written"))
            .expect("valid JSON");
    let _ = std::fs::remove_file(&path);
    assert_eq!(report["meta"]["incomplete"], true);

    let outcome = super::output::derive_outcome(
        &args,
        &refs(&urls),
        &state,
        &results,
        requests,
        report_delivery,
    )
    .await;
    assert_eq!(
        outcome,
        ScanOutcome::Error,
        "an empty report marked incomplete because most requests failed must not exit with the clean code"
    );
}

/// Other tests run in this process at the same time, and their failed requests
/// used to make a run here report itself incomplete.
#[tokio::test]
async fn a_run_counts_only_the_request_failures_of_its_own_runtime() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let ticked = Arc::new(std::sync::Once::new());
    let app = Router::new().route(
        "/",
        get(move || {
            let ticked = ticked.clone();
            async move {
                ticked.call_once(|| {
                    // The server shares the run's runtime, so this one counts.
                    crate::tick_request_failure();
                    std::thread::spawn(|| {
                        tokio::runtime::Builder::new_current_thread()
                            .build()
                            .expect("another test's runtime")
                            .block_on(async {
                                for _ in 0..1000 {
                                    crate::tick_request_failure();
                                }
                            })
                    })
                    .join()
                    .expect("another test");
                });
                ([("content-type", "text/html")], "<html>healthy</html>")
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);
    let path = temp_out_path("foreign_request_failures");
    let args = ScanArgs {
        targets: vec![format!("http://{addr}/?q=1")],
        output: Some(path.clone()),
        skip_ast_analysis: true,
        ..analysis_only_args(1)
    };

    let outcome = super::run_scan(&args).await;
    server.abort();
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("report written"))
            .expect("valid JSON");
    let _ = std::fs::remove_file(&path);
    assert_eq!(report["meta"]["failed_requests"], 1, "{}", report["meta"]);
    assert_eq!(outcome, ScanOutcome::Clean);
}

#[tokio::test]
async fn a_later_scan_does_not_inherit_request_failures_from_an_earlier_run() {
    use std::sync::atomic::Ordering;
    let _serial = RUN_SCAN_LOCK.lock().await;

    // A stale tally left by an earlier run, far above anything a real scan
    // (or a foreign lib test ticking the global concurrently) could add. The
    // assertion is only that it did not survive into this run's report, so
    // unrelated failures elsewhere in the binary cannot flip it.
    const STALE_FAILURES: u64 = 1 << 40;
    crate::REQUEST_FAILURE_COUNT.store(STALE_FAILURES, Ordering::Relaxed);
    let app = Router::new().route(
        "/",
        get(|| async {
            (
                [("content-type", "text/html; charset=utf-8")],
                "<html><body>healthy</body></html>",
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);
    let path = temp_out_path("stale_request_failures");
    let args = ScanArgs {
        input_type: "url".to_string(),
        targets: vec![format!("http://{addr}/?q=1")],
        format: "json".to_string(),
        output: Some(path.clone()),
        silence: true,
        skip_xss_scanning: true,
        skip_discovery: true,
        skip_mining: true,
        skip_mining_dict: true,
        skip_mining_dom: true,
        skip_waf_probe: true,
        skip_ast_analysis: true,
        insecure: Some(true),
        ..ScanArgs::default()
    };

    let outcome = super::run_scan(&args).await;
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("report written"))
            .expect("valid JSON");
    server.abort();
    let _ = std::fs::remove_file(&path);

    let failed = report["meta"]["failed_requests"]
        .as_u64()
        .expect("failed_requests");
    assert!(
        failed < STALE_FAILURES,
        "a scan must report only failures from this run, got {failed}"
    );
    // The exit code is deliberately not asserted: other lib tests tick the
    // global counters while this scan runs, which could legitimately push a
    // two-request scan over the incomplete threshold.
    let _ = outcome;
}

#[tokio::test]
async fn test_a_healthy_run_is_not_marked_incomplete() {
    // The control: no failures must never flip the flag, or it means nothing.
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file_with_tally(
        args,
        vec![],
        urls,
        "healthy_run",
        crate::cmd::scan::output::RequestTally {
            sent: 170,
            failed: 0,
        },
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(v["meta"]["failed_requests"], 0);
    assert_eq!(v["meta"]["incomplete"], false);
}

#[tokio::test]
async fn test_a_handful_of_lost_requests_does_not_flip_incomplete() {
    // Below the ratio the count is still reported — a consumer that wants a
    // stricter bar has the number — but the flag stays clear so it keeps
    // meaning something on a long run over a real network.
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file_with_tally(
        args,
        vec![],
        urls,
        "few_lost_requests",
        crate::cmd::scan::output::RequestTally {
            sent: 1000,
            failed: 3,
        },
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(v["meta"]["failed_requests"], 3);
    assert_eq!(v["meta"]["incomplete"], false);
}

#[tokio::test]
async fn test_a_single_reset_on_a_short_scan_does_not_flip_incomplete() {
    // The ratio is scale-free: a one-parameter target sends fewer than a dozen
    // requests, so one transient connection reset already clears 10% and would
    // stamp `incomplete` on a run that was, in fact, scanned. The flag is a
    // machine-read trust signal — it needs a floor on the absolute count too.
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file_with_tally(
        args,
        vec![],
        urls,
        "short_scan_one_reset",
        crate::cmd::scan::output::RequestTally { sent: 9, failed: 1 },
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(
        v["meta"]["failed_requests"], 1,
        "the count is still reported"
    );
    assert_eq!(
        v["meta"]["incomplete"], false,
        "one reset out of nine is not 'this run was not really scanned', got {}",
        v["meta"]
    );
}

#[tokio::test]
async fn test_a_short_scan_that_lost_nearly_everything_is_still_incomplete() {
    // The floor must not become a hole: a small run that lost almost all of its
    // traffic is exactly the case the flag exists for.
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file_with_tally(
        args,
        vec![],
        urls,
        "short_scan_all_lost",
        crate::cmd::scan::output::RequestTally { sent: 6, failed: 5 },
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(
        v["meta"]["incomplete"], true,
        "5 of 6 requests lost is not a clean bill of health, got {}",
        v["meta"]
    );
}

#[tokio::test]
async fn test_render_results_stopped_early_targets_are_not_clean() {
    // `--limit 1` over four targets: `a` found one, `b` found one past the
    // display cut, `c` and `d` found nothing and were cut short. None of
    // `b`-`d` is clean. `b` and `c` hit `--scan-timeout` and carry its code
    // (even `b`, which has findings); `d` (Ctrl-C / never dispatched) has none.
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.limit = Some(1);
    let path = temp_out_path("stopped_early");
    args.output = Some(path.clone());
    let urls: Vec<String> = [
        "https://a.example/",
        "https://b.example/",
        "https://c.example/",
        "https://d.example/",
    ]
    .map(String::from)
    .to_vec();
    let results = ["https://a.example/", "https://b.example/"].map(|u| {
        let mut r = reflected_result(u, "q", "<x>");
        r.message_id = 606; // not the AST-dedup sentinel 0
        r
    });
    let state = make_scan_state(results.to_vec());
    state.interrupted_targets.lock().await.extend([
        (
            "https://b.example/".to_string(),
            Some(crate::cmd::error_codes::SCAN_TIMEOUT),
        ),
        (
            "https://c.example/".to_string(),
            Some(crate::cmd::error_codes::SCAN_TIMEOUT),
        ),
        ("https://d.example/".to_string(), None),
    ]);
    let _ = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally {
            sent: 42,
            failed: 0,
        },
        false,
        None,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("output file written");
    let _ = std::fs::remove_file(&path);
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    let statuses: Vec<&str> = v["meta"]["target_summary"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["status"].as_str().unwrap())
        .collect();
    assert_eq!(
        statuses,
        ["findings", "findings", "incomplete", "incomplete"],
        "{}",
        v["meta"]
    );
    let codes: Vec<Option<&str>> = v["meta"]["target_summary"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["error_code"].as_str())
        .collect();
    assert_eq!(
        codes,
        [None, Some("SCAN_TIMEOUT"), Some("SCAN_TIMEOUT"), None],
        "{}",
        v["meta"]
    );
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);
    assert_eq!(v["meta"]["incomplete"], true);
}

/// A scan that was cut short, or lost its session, may not say that no response showed a value,
/// nor that what it judged is settled.
#[tokio::test]
async fn a_cut_scan_claims_nothing_about_its_parameters() {
    let judged = || -> Vec<crate::scanning::outcome::ParamOutcome> {
        serde_json::from_value(serde_json::json!([{
            "param": "q", "location": "Query", "result": "inert", "conclusive": true,
        }]))
        .expect("outcomes")
    };
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let path = temp_out_path("cut_scan_params");
    args.output = Some(path.clone());
    let urls = [
        "done",
        "done-empty",
        "cut",
        "cut-empty",
        "lost",
        "lost-empty",
    ]
    .map(|name| format!("https://{name}.example/"));
    let state = make_scan_state(Vec::new());
    for url in &urls {
        let outcomes = match url.contains("empty") {
            true => Vec::new(),
            false => judged(),
        };
        state
            .param_outcomes
            .lock()
            .await
            .insert(url.clone(), outcomes);
        if url.contains("cut") {
            let mut interrupted = state.interrupted_targets.lock().await;
            interrupted.insert(url.clone(), None);
        } else if url.contains("lost") {
            let mut lost = state.session_lost.lock().await;
            lost.insert(url.clone(), "HTTP 401".to_string());
        }
    }
    let _ = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(1),
        crate::cmd::scan::output::RequestTally::default(),
        false,
        None,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("output file written");
    let _ = std::fs::remove_file(&path);
    let report: serde_json::Value = serde_json::from_str(&content).expect("valid JSON");
    let told: Vec<String> = (report["meta"]["target_summary"].as_array().unwrap().iter())
        .map(|target| match target["params"].as_array() {
            None => "nothing".to_string(),
            Some(params) if params.is_empty() => "empty".to_string(),
            Some(params) => format!("conclusive: {}", params[0]["conclusive"]),
        })
        .collect();
    assert_eq!(
        told,
        [
            "conclusive: true",
            "empty",
            "conclusive: true",
            "nothing",
            "conclusive: false",
            "nothing",
        ],
        "{}",
        report["meta"]
    );
}

#[tokio::test]
async fn test_parameter_cap_marks_empty_scan_incomplete() {
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let path = temp_out_path("param_cap_incomplete");
    args.output = Some(path.clone());
    let url = "https://wide.example/".to_string();
    let state = make_scan_state(Vec::new());
    state.interrupted_targets.lock().await.insert(
        url.clone(),
        Some(crate::cmd::error_codes::TRUNCATED_PARAM_CAP),
    );

    let targets = refs(std::slice::from_ref(&url));
    let (results, report_delivery) = render_results(
        &args,
        &state,
        &targets,
        std::time::Duration::from_millis(1),
        crate::cmd::scan::output::RequestTally::default(),
        false,
        None,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("output file written");
    let _ = std::fs::remove_file(&path);
    let report: serde_json::Value = serde_json::from_str(&content).expect("valid JSON");
    let outcome = super::output::derive_outcome(
        &args,
        &targets,
        &state,
        &results,
        crate::cmd::scan::output::RequestTally::default(),
        report_delivery,
    )
    .await;

    assert_eq!(outcome, ScanOutcome::Error);
    assert_eq!(report["meta"]["incomplete"], true);
    assert_eq!(report["meta"]["target_summary"][0]["status"], "incomplete");
    assert_eq!(
        report["meta"]["target_summary"][0]["error_code"],
        crate::cmd::error_codes::TRUNCATED_PARAM_CAP
    );
}

/// A target with more discovered parameters than the scan-worker bound must
/// show partial coverage and stay retryable in the resume file. Fragment-only
/// params exercise the cap without sending hundreds of HTTP requests.
#[tokio::test]
async fn scan_host_group_caps_parameter_fanout_and_records_retryable_state() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let tag = format!("param_cap_e2e_{}", std::process::id());
    let state_file = temp_out_path(&format!("{tag}_state"));
    let args = Arc::new(ScanArgs {
        silence: false,
        skip_ast_analysis: true,
        ..default_scan_args()
    });
    let state_file_handle =
        Arc::new(super::state_file::StateFile::open(&state_file, &args).expect("open state file"));
    let mut target = parse_target("http://example.test/").expect("valid target");
    target.reflection_params = (0..=crate::parameter_analysis::MAX_DISCOVERED_PARAMS)
        .map(|i| Param::new(format!("fragment{i}"), "FUZZ", Location::Fragment))
        .collect();
    let key = target.state_key();
    // A prior non-specific incomplete marker must be upgraded to the concrete
    // reason when the per-target cap is discovered.
    let interrupted_targets = Arc::new(Mutex::new(HashMap::from([(key.clone(), None)])));
    let group_semaphore = Arc::new(tokio::sync::Semaphore::new(1));
    let group_permit = group_semaphore
        .clone()
        .acquire_owned()
        .await
        .expect("group permit");

    super::scan_loop::scan_host_group(super::scan_loop::HostGroupCtx {
        host: "example.test".to_string(),
        group: vec![target],
        group_permit,
        global_semaphore_clone: Arc::new(tokio::sync::Semaphore::new(1)),
        multi_pb_clone: None,
        engine_opts: Arc::new(crate::engine_options::EngineOptions::from(args.as_ref())),
        args_arc: args,
        results_clone: Arc::new(Mutex::new(Vec::new())),
        findings_count_group: Arc::new(AtomicUsize::new(0)),
        finding_tx_group: None,
        scan_idx: Arc::new(AtomicUsize::new(0)),
        overall_done_clone: Arc::new(AtomicUsize::new(0)),
        cancel_flag_group: Arc::new(AtomicBool::new(false)),
        session_monitor_group: None,
        skipped_targets_group: Arc::new(Mutex::new(HashMap::new())),
        interrupted_targets_group: interrupted_targets.clone(),
        param_outcomes_group: Default::default(),
        state_file_group: Some(state_file_handle.clone()),
        session_lost_group: Arc::new(AtomicBool::new(false)),
        total_targets: 1,
        spinner_allowed: false,
    })
    .await;

    assert_eq!(
        interrupted_targets.lock().await.get(&key),
        Some(&Some(crate::cmd::error_codes::TRUNCATED_PARAM_CAP))
    );
    drop(state_file_handle);
    let state = std::fs::read_to_string(&state_file).expect("state record written");
    let _ = std::fs::remove_file(state_file);
    assert!(
        state.contains("\"outcome\":\"cancelled\""),
        "partially scanned target must be retried on resume: {state}"
    );
}

#[tokio::test]
async fn test_render_results_attributes_stamped_findings_to_their_origin() {
    // Query-less siblings in one directory (a HAR / POST list): the URL
    // heuristic credits a finding to every sibling; the stamped origin to one.
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let urls: Vec<String> = ["https://h/api/a", "https://h/api/b"]
        .map(String::from)
        .to_vec();
    let mut r = reflected_result("https://h/api/b", "q", "<x>");
    r.message_id = 606;
    r.origin_target = Some("https://h/api/b".to_string());
    let content = render_results_to_file(args, vec![r], urls, "origin_attr").await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    let summary = &v["meta"]["target_summary"];
    assert_eq!(summary[0]["status"], "clean", "{summary}");
    assert_eq!(summary[1]["status"], "findings", "{summary}");
}

/// #1527: an OpenAPI / HAR import puts `GET`, `POST` and `PUT` on one URL.
/// Keyed by URL, the `POST`'s skip turned every row `skipped` and the `GET`'s
/// finding was counted on all three.
#[tokio::test]
async fn test_target_summary_keeps_methods_on_one_url_apart() {
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let path = temp_out_path("summary_per_method");
    args.output = Some(path.clone());

    let url = "https://h/items/1";
    let get = parse_target(url).unwrap();
    let post = Target {
        method: "POST".to_string(),
        data: Some("a=1".to_string()),
        ..parse_target(url).unwrap()
    };
    let put = Target {
        method: "PUT".to_string(),
        data: Some("a=1".to_string()),
        ..parse_target(url).unwrap()
    };
    let all: Vec<super::TargetRef> = [&get, &post, &put].map(super::TargetRef::from).to_vec();
    assert_eq!(all.len(), 3, "three distinct keys");

    let mut finding = reflected_result(url, "q", "<x>");
    finding.message_id = 606;
    let mut batch = vec![finding];
    crate::scanning::result::stamp_origin(&mut batch, &get.state_key());
    let state = make_scan_state(batch);
    state.skipped_targets.lock().await.insert(
        post.state_key(),
        crate::cmd::error_codes::CONTENT_TYPE_MISMATCH,
    );

    let _ = render_results(
        &args,
        &state,
        &all,
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally { sent: 1, failed: 0 },
        false,
        None,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("output file written");
    let _ = std::fs::remove_file(&path);
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    let rows: Vec<(String, String, u64)> = v["meta"]["target_summary"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            assert_eq!(t["target"], url);
            (
                t["method"].as_str().unwrap().to_string(),
                t["status"].as_str().unwrap().to_string(),
                t["findings_count"].as_u64().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        rows,
        vec![
            ("GET".to_string(), "findings".to_string(), 1),
            ("POST".to_string(), "skipped".to_string(), 0),
            ("PUT".to_string(), "clean".to_string(), 0),
        ]
    );
}

#[tokio::test]
async fn test_render_results_json_writes_envelope() {
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let results = vec![reflected_result("https://example.com", "q", "<x>")];
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file(args, results, urls, "results_json").await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(v["meta"]["findings_count"], 1);
    assert_eq!(v["meta"]["total_requests"], 42);
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);
    assert_eq!(v["meta"]["target_summary"][0]["status"], "findings");
}

// `target_summary` attribution used to filter every finding once per target
// (O(targets x findings): ~4.3 s in a release build at 8000 x 8000). It is
// indexed now; this pins both the counts and that the summary no longer scales
// quadratically.
#[tokio::test]
async fn test_render_results_target_summary_scales_with_many_targets_and_findings() {
    const N: usize = 6000;
    let mut args = default_scan_args();
    args.format = "json".to_string();
    let urls: Vec<String> = (0..N)
        .map(|i| format!("https://example.com/p{i}?q=1"))
        .collect();
    // Two findings for even targets, none for odd ones.
    let results: Vec<ScanResult> = (0..N)
        .map(|i| {
            let t = (i / 2) * 2;
            // Non-zero message_id + unique evidence: not folded by the
            // render-time AST dedup, so every finding reaches the summary.
            ScanResult::builder(FindingType::Reflected)
                .inject_type("inHTML")
                .method("GET")
                .data(format!("https://example.com/p{t}?q=x{i}"))
                .param("q".to_string())
                .payload("<x>".to_string())
                .evidence(format!("evidence {i}"))
                .cwe("CWE-79")
                .severity("Info")
                .message_id(1)
                .message_str("msg")
                .build()
        })
        .collect();
    let state = make_scan_state(results);
    let path = temp_out_path("summary_scaling");
    args.output = Some(path.clone());
    let t = std::time::Instant::now();
    let _ = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally { sent: 1, failed: 0 },
        false,
        None,
    )
    .await;
    let elapsed = t.elapsed();
    let content = std::fs::read_to_string(&path).expect("output written");
    let _ = std::fs::remove_file(&path);
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    let summary = v["meta"]["target_summary"]
        .as_array()
        .expect("summary array");
    assert_eq!(summary.len(), N);
    assert_eq!(summary[0]["findings_count"], 2);
    assert_eq!(summary[1]["findings_count"], 0);
    assert_eq!(summary[1]["status"], "clean");
    assert_eq!(summary[N - 2]["findings_count"], 2);
    // Debug build: the quadratic version spent well over this on attribution
    // alone; the indexed one is dominated by serialization.
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "render_results took {elapsed:?} for {N} targets x {N} findings"
    );
}

// Regression: `--limit N` combined with `--limit-result-type T` must not hide
// the T-typed findings behind earlier non-T ones. The scan-time stop condition
// counts only T findings, so a run that stops after N verified findings then
// truncated the display to the first N of ALL findings would show only the
// earlier reflected results and drop the verified ones the user limited on.
#[tokio::test]
async fn test_render_results_limit_result_type_keeps_matching_findings() {
    // Distinct evidence per result so the AST dedupe (keyed on
    // inject_type|method|evidence for message_id==0 findings) keeps all five.
    fn typed(ft: FindingType, param: &str, evidence: &str) -> ScanResult {
        ScanResult::builder(ft)
            .inject_type("inHTML")
            .method("GET")
            .data("https://example.com".to_string())
            .param(param.to_string())
            .payload("<x>".to_string())
            .evidence(evidence.to_string())
            .cwe("CWE-79")
            .severity("High")
            .message_id(0)
            .message_str("msg")
            .build()
    }

    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.limit = Some(2);
    args.limit_result_type = "v".to_string();

    // Reflected findings recorded before the verified ones the user limited on,
    // plus a trailing reflected finding AFTER the 2nd verified one. Truncation
    // must end at the 2nd verified finding: the leading reflected ones stay
    // (they precede the limit), but the trailing `p6` must be dropped.
    let results = vec![
        typed(FindingType::Reflected, "p1", "e1"),
        typed(FindingType::Reflected, "p2", "e2"),
        typed(FindingType::Reflected, "p3", "e3"),
        typed(FindingType::Verified, "p4", "e4"),
        typed(FindingType::Verified, "p5", "e5"),
        typed(FindingType::Reflected, "p6", "e6"),
    ];
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file(args, results, urls, "results_limit_type").await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    let findings = v["findings"].as_array().expect("findings array");
    let verified = findings.iter().filter(|f| f["type"] == "V").count();
    assert_eq!(
        verified, 2,
        "both verified findings the scan limited on must be shown, not hidden \
         behind earlier reflected findings; got: {content}"
    );
    // Proves `--limit` still truncates: everything after the 2nd verified
    // finding (the point the stop condition fires) is dropped. Without
    // truncation this trailing reflected finding would leak into the output.
    let params: Vec<&str> = findings
        .iter()
        .filter_map(|f| f["param"].as_str())
        .collect();
    assert!(
        !params.contains(&"p6"),
        "the reflected finding after the limit-th verified one must be truncated; got: {content}"
    );
}

#[tokio::test]
async fn test_render_results_jsonl_meta_then_findings() {
    let mut args = default_scan_args();
    args.format = "jsonl".to_string();
    let results = vec![reflected_result("https://example.com", "q", "<x>")];
    let urls = vec!["https://example.com".to_string()];
    let content = render_results_to_file(args, results, urls, "results_jsonl").await;
    let lines: Vec<&str> = content.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(lines.len(), 2, "expected meta line + one finding");
    let meta: serde_json::Value = serde_json::from_str(lines[0]).expect("meta json");
    assert_eq!(meta["meta"]["findings_count"], 1);
    let finding: serde_json::Value = serde_json::from_str(lines[1]).expect("finding json");
    assert_eq!(finding["param"], "q");
}

#[tokio::test]
async fn test_render_results_markdown() {
    let mut args = default_scan_args();
    args.format = "markdown".to_string();
    let results = vec![reflected_result("https://example.com", "q", "<x>")];
    let content = render_results_to_file(
        args,
        results,
        vec!["https://example.com".to_string()],
        "results_md",
    )
    .await;
    assert!(
        content.contains("# Dalfox Scan Results"),
        "got: {}",
        content
    );
    // meta envelope now included (issue #1093)
    assert!(
        content.contains("## Scan Metadata"),
        "missing scan meta in md: {}",
        content
    );
    assert!(
        content.contains("Total Requests"),
        "md should have Total Requests row"
    );
    assert!(content.contains("7 ms"), "uses the 7ms passed to render");
}

#[tokio::test]
async fn test_render_results_sarif() {
    let mut args = default_scan_args();
    args.format = "sarif".to_string();
    let results = vec![reflected_result("https://example.com", "q", "<x>")];
    let content = render_results_to_file(
        args,
        results,
        vec!["https://example.com".to_string()],
        "results_sarif",
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid sarif json");
    assert_eq!(v["version"], "2.1.0");
    // meta envelope carried into run.properties and driver.properties (issue #1093)
    let run_props = &v["runs"][0]["properties"];
    assert_eq!(run_props["total_requests"], 42);
    assert_eq!(run_props["scan_duration_ms"], 7);
    assert!(run_props["target_summary"].is_array());
    let drv_props = &v["runs"][0]["tool"]["driver"]["properties"];
    assert_eq!(drv_props["dalfox_version"], env!("CARGO_PKG_VERSION"));
}

#[tokio::test]
async fn test_render_results_toml() {
    let mut args = default_scan_args();
    args.format = "toml".to_string();
    let results = vec![reflected_result("https://example.com", "q", "<x>")];
    let content = render_results_to_file(
        args,
        results,
        vec!["https://example.com".to_string()],
        "results_toml",
    )
    .await;
    assert!(content.contains("[[results]]"), "got: {}", content);
    // meta envelope as [meta] table (issue #1093)
    assert!(
        content.contains("[meta]"),
        "missing [meta] in toml: {}",
        content
    );
    assert!(content.contains("scan_duration_ms = 7"));
    assert!(content.contains("total_requests = 42"));
    assert!(content.contains("target_summary"));
}

#[test]
fn test_stream_findings_disabled_by_end_of_scan_transforms() {
    let base = || {
        let mut a = default_scan_args();
        a.format = "plain".to_string();
        a.stream_findings = true;
        a
    };
    assert!(super::stream_findings_enabled(&base()));

    // Each of these removes or re-counts findings after the streamer already
    // printed them, so live output would contradict the summary and exit code.
    let mut with_output = base();
    with_output.output = Some("out.json".to_string());
    let mut with_limit = base();
    with_limit.limit = Some(5);
    let mut with_only_poc = base();
    with_only_poc.only_poc = vec!["v".to_string()];
    let mut with_baseline = base();
    with_baseline.baseline = Some("baseline.json".to_string());

    for (label, args) in [
        ("--output", with_output),
        ("--limit", with_limit),
        ("--only-poc", with_only_poc),
        ("--baseline", with_baseline),
    ] {
        assert!(
            !super::stream_findings_enabled(&args),
            "{} must disable --stream-findings",
            label
        );
        // ...and is the flag the startup warning names.
        assert_eq!(super::stream_findings_blocker(&args), Some(label));
    }

    // Streaming is plain-only regardless.
    let mut json = base();
    json.format = "json".to_string();
    assert!(!super::stream_findings_enabled(&json));
    assert_eq!(super::stream_findings_blocker(&json), Some("--format"));
}

// output.rs — `--baseline` end-to-end through render_results (issue #1274)
//
// The unit-level key/mode behavior lives in `baseline/tests.rs`; these check
// the wiring: that suppression happens before `--limit` and the per-target
// summary, that the returned vector (which decides the exit code) shrinks,
// and that the `meta.baseline` block survives each renderer — TOML in
// particular, where a nested table has to be emitted after the scalars.

/// A `Reflected` finding with distinct evidence, so `dedupe_ast_results`
/// (which keys on `inject_type|method|evidence`) doesn't collapse the pair
/// before the baseline diff ever sees it.
fn baseline_finding(url: &str, param: &str) -> ScanResult {
    let mut r = reflected_result(url, param, "<x>");
    r.evidence = format!("reflected in body for {}", param);
    r
}

/// Write a JSON baseline report for `results` and return its path.
fn write_baseline(tag: &str, results: &[ScanResult]) -> String {
    let path = temp_out_path(tag);
    let findings: Vec<serde_json::Value> = results
        .iter()
        .map(|r| r.to_json_value(false, false))
        .collect();
    let body = serde_json::json!({
        "meta": { "dalfox_version": env!("CARGO_PKG_VERSION") },
        "findings": findings,
    });
    std::fs::write(&path, body.to_string()).expect("write baseline");
    path
}

#[tokio::test]
async fn test_render_results_baseline_filter_suppresses_known_findings() {
    let known = baseline_finding("https://example.com/s?q=%3Cx%3E", "q");
    let fresh = baseline_finding("https://example.com/s?q=1", "id");
    let baseline_path = write_baseline("baseline_filter_src", std::slice::from_ref(&known));

    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.baseline = Some(baseline_path.clone());
    let out_path = temp_out_path("baseline_filter_out");
    args.output = Some(out_path.clone());

    let bl = crate::cmd::scan::baseline::load(&baseline_path, "filter");
    assert!(bl.is_active(), "warning: {:?}", bl.warning);

    let state = make_scan_state(vec![known, fresh]);
    let (final_results, _) = render_results(
        &args,
        &state,
        &refs(&["https://example.com/s".to_string()]),
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally {
            sent: 42,
            failed: 0,
        },
        false,
        Some(&bl),
    )
    .await;
    let content = std::fs::read_to_string(&out_path).expect("output written");
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&baseline_path);

    // The returned vector is what run_scan turns into the exit code.
    assert_eq!(final_results.len(), 1);
    assert_eq!(final_results[0].param, "id");

    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(v["meta"]["findings_count"], 1);
    assert_eq!(v["findings"].as_array().unwrap().len(), 1);
    assert_eq!(v["meta"]["baseline"]["enabled"], true);
    assert_eq!(v["meta"]["baseline"]["new"], 1);
    assert_eq!(v["meta"]["baseline"]["known"], 1);
    // The per-target summary counts only what survived the diff.
    assert_eq!(v["meta"]["target_summary"][0]["findings_count"], 1);
}

#[tokio::test]
async fn test_render_results_baseline_annotate_marks_every_finding() {
    let known = baseline_finding("https://example.com/s?q=%3Cx%3E", "q");
    let fresh = baseline_finding("https://example.com/s?q=1", "id");
    let baseline_path = write_baseline("baseline_annotate_src", std::slice::from_ref(&known));

    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.baseline = Some(baseline_path.clone());
    args.baseline_mode_arg = Some("annotate".to_string());
    let out_path = temp_out_path("baseline_annotate_out");
    args.output = Some(out_path.clone());

    let bl = crate::cmd::scan::baseline::load(&baseline_path, "annotate");
    let state = make_scan_state(vec![known, fresh]);
    let (final_results, _) = render_results(
        &args,
        &state,
        &refs(&["https://example.com/s".to_string()]),
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally {
            sent: 42,
            failed: 0,
        },
        false,
        Some(&bl),
    )
    .await;
    let content = std::fs::read_to_string(&out_path).expect("output written");
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&baseline_path);

    assert_eq!(final_results.len(), 2, "annotate drops nothing");
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(v["meta"]["findings_count"], 2);
    assert_eq!(v["findings"][0]["new"], false);
    assert_eq!(v["findings"][1]["new"], true);
    assert_eq!(v["meta"]["baseline"]["mode"], "annotate");
}

#[tokio::test]
async fn test_render_results_baseline_meta_survives_toml_and_markdown() {
    let known = baseline_finding("https://example.com/s?q=%3Cx%3E", "q");
    let fresh = baseline_finding("https://example.com/s?q=1", "id");
    let baseline_path = write_baseline("baseline_formats_src", std::slice::from_ref(&known));
    let bl = crate::cmd::scan::baseline::load(&baseline_path, "filter");

    for (format, needle) in [("toml", "[meta.baseline]"), ("markdown", "**Baseline**")] {
        let mut args = default_scan_args();
        args.format = format.to_string();
        args.baseline = Some(baseline_path.clone());
        let out_path = temp_out_path(&format!("baseline_formats_{}", format));
        args.output = Some(out_path.clone());

        let state = make_scan_state(vec![known.clone(), fresh.clone()]);
        let _ = render_results(
            &args,
            &state,
            &refs(&["https://example.com/s".to_string()]),
            std::time::Duration::from_millis(7),
            crate::cmd::scan::output::RequestTally {
                sent: 42,
                failed: 0,
            },
            false,
            Some(&bl),
        )
        .await;
        let content = std::fs::read_to_string(&out_path).expect("output written");
        let _ = std::fs::remove_file(&out_path);
        assert!(
            content.contains(needle),
            "{} output missing baseline block: {}",
            format,
            content
        );
    }
    let _ = std::fs::remove_file(&baseline_path);
}

#[tokio::test]
async fn test_render_results_baseline_counts_match_the_only_poc_filtered_set() {
    // `--only-poc` runs first, so `new` + `known` describe exactly the set
    // `findings_count` describes. Reporting suppression of `R`s the operator
    // already excluded would make the two disagree for no reason.
    let mut known_v = baseline_finding("https://example.com/s?q=%3Cx%3E", "q");
    known_v.result_type = FindingType::Verified;
    let known_r = baseline_finding("https://example.com/s?q=1", "id");
    let baseline_path = write_baseline("baseline_onlypoc_src", &[known_v.clone(), known_r.clone()]);

    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.only_poc = vec!["v".to_string()];
    args.baseline = Some(baseline_path.clone());
    let out_path = temp_out_path("baseline_onlypoc_out");
    args.output = Some(out_path.clone());

    let bl = crate::cmd::scan::baseline::load(&baseline_path, "filter");
    let state = make_scan_state(vec![known_v, known_r]);
    let _ = render_results(
        &args,
        &state,
        &refs(&["https://example.com/s".to_string()]),
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally {
            sent: 42,
            failed: 0,
        },
        false,
        Some(&bl),
    )
    .await;
    let content = std::fs::read_to_string(&out_path).expect("output written");
    let _ = std::fs::remove_file(&out_path);
    let _ = std::fs::remove_file(&baseline_path);

    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    // The `R` was removed by --only-poc, so only the `V` is accounted for.
    assert_eq!(v["meta"]["baseline"]["known"], 1);
    assert_eq!(v["meta"]["baseline"]["new"], 0);
    assert_eq!(v["meta"]["findings_count"], 0);
}

#[tokio::test]
async fn test_render_results_truncated_baseline_reports_itself() {
    // A pipeline must be able to tell "nothing new" from "the diff never ran".
    let known = ScanResult::builder(FindingType::Informational)
        .data("https://example.com")
        .param("component")
        .build();
    let baseline_file = tempfile::NamedTempFile::new().unwrap();
    let baseline_path = baseline_file.path().to_str().unwrap();
    let row = known.to_json_value(false, false);
    std::fs::write(
        baseline_path,
        format!("{{\"meta\":{{\"findings_count\":2}}}}\n{row}\n"),
    )
    .unwrap();
    let bl = crate::cmd::scan::baseline::load(baseline_path, "filter");
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.baseline = Some(baseline_path.to_string());
    let out_path = temp_out_path("baseline_disabled_out");
    args.output = Some(out_path.clone());

    let state = make_scan_state(vec![known]);
    let (final_results, _) = render_results(
        &args,
        &state,
        &refs(&["https://example.com".to_string()]),
        std::time::Duration::from_millis(7),
        crate::cmd::scan::output::RequestTally {
            sent: 42,
            failed: 0,
        },
        false,
        Some(&bl),
    )
    .await;
    let content = std::fs::read_to_string(&out_path).expect("output written");
    let _ = std::fs::remove_file(&out_path);

    assert_eq!(
        final_results.len(),
        1,
        "a broken baseline suppresses nothing"
    );
    let v: serde_json::Value = serde_json::from_str(&content).expect("valid json");
    assert_eq!(v["meta"]["baseline"]["enabled"], false);
    assert!(
        v["meta"]["baseline"]["warning"]
            .as_str()
            .unwrap()
            .contains("findings_count=2 but contains 1 finding entries")
    );
    assert_eq!(v["meta"]["findings_count"], 1);
    assert!(v["findings"][0].get("new").is_none());
}

#[tokio::test]
async fn test_render_results_plain_summary() {
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    let mut verified = reflected_result("https://example.com", "q", "<x>");
    verified.result_type = FindingType::Verified;
    let content = render_results_to_file(
        args,
        vec![verified],
        vec!["https://example.com".to_string()],
        "results_plain",
    )
    .await;
    // Plain renders the per-finding POC block when streaming is disabled.
    assert!(content.contains("[POC]"), "missing POC block: {}", content);
}

#[tokio::test]
async fn test_render_results_default_format_branch() {
    // An unrecognized format falls through to the "Found XSS: …" branch.
    let mut args = default_scan_args();
    args.format = "xml".to_string();
    let content = render_results_to_file(
        args,
        vec![reflected_result("https://example.com", "q", "PAY")],
        vec!["https://example.com".to_string()],
        "results_default",
    )
    .await;
    assert!(content.contains("Found XSS: q - PAY"), "got: {}", content);
}

#[tokio::test]
async fn test_render_results_only_poc_filter_drops_non_matching() {
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.only_poc = vec!["V".to_string()]; // keep only Verified
    let reflected = reflected_result("https://example.com", "q", "<x>");
    let mut verified = reflected_result("https://example.com", "id", "<y>");
    verified.result_type = FindingType::Verified;
    let content = render_results_to_file(
        args,
        vec![reflected, verified],
        vec!["https://example.com".to_string()],
        "results_onlypoc",
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("json");
    assert_eq!(v["meta"]["findings_count"], 1);
    assert_eq!(v["findings"][0]["param"], "id");
}

#[tokio::test]
async fn test_render_results_limit_truncates() {
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.limit = Some(1);
    let results = vec![
        reflected_result("https://example.com", "q", "<x>"),
        reflected_result("https://example.com", "id", "<y>"),
    ];
    let content = render_results_to_file(
        args,
        results,
        vec!["https://example.com".to_string()],
        "results_limit",
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&content).expect("json");
    assert_eq!(v["meta"]["findings_count"], 1);
}

#[tokio::test]
async fn test_render_results_includes_waf_summary() {
    // Exercise the per-target WAF/bypass summary folding in render_results.
    let args = {
        let mut a = default_scan_args();
        a.format = "json".to_string();
        a
    };
    let url = "https://example.com".to_string();
    let path = temp_out_path("results_waf");
    let mut args = args;
    args.output = Some(path.clone());

    let state = make_scan_state(vec![reflected_result(&url, "q", "<x>")]);
    {
        let mut meta = state.target_meta.lock().await;
        meta.insert(
            url.clone(),
            serde_json::json!({
                "name": "ModSecurity",
                "bypass": { "strategy": "auto" },
            }),
        );
    }
    {
        let stats = Arc::new(MutationStats::default());
        stats.record_variant(MutationType::SlashSeparator);
        stats.record_request(false);
        stats.record_request(true);
        stats.record_skipped(5);
        stats.record_restored(2);
        let mut sm = state.target_mutation_stats.lock().await;
        sm.insert(url.clone(), stats);
    }

    let _ = render_results(
        &args,
        &state,
        &refs(std::slice::from_ref(&url)),
        std::time::Duration::from_millis(1),
        crate::cmd::scan::output::RequestTally { sent: 3, failed: 0 },
        false,
        None,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("output written");
    let _ = std::fs::remove_file(&path);
    let v: serde_json::Value = serde_json::from_str(&content).expect("json");
    let waf = &v["meta"]["target_summary"][0]["waf"];
    assert_eq!(waf["name"], "ModSecurity");
    let applied = &waf["bypass"]["mutations_applied"];
    assert_eq!(applied[0]["type"], "SlashSeparator");
    assert_eq!(waf["bypass"]["requests_sent"], 2);
    assert_eq!(waf["bypass"]["requests_blocked"], 1);
    assert_eq!(waf["bypass"]["requests_skipped"], 3);
}

#[tokio::test]
async fn alibaba_block_page_is_reported_without_scan_strategy() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let requests = Arc::new(AtomicUsize::new(0));
    let app = Router::new().route(
        "/{case}",
        any({
            let requests = Arc::clone(&requests);
            move |axum::extract::Path(case): axum::extract::Path<String>| {
                let requests = Arc::clone(&requests);
                async move {
                    requests.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    let page = r#"<h1>Sorry, your request has been blocked as it may cause potential threats to the server's security.</h1>
                        <img src="https://errors.aliyun.com/images/block.png">"#;
                    let response = match case.as_str() {
                        "html" => Response::builder()
                            .status(StatusCode::METHOD_NOT_ALLOWED)
                            .header("content-type", "text/html")
                            .body(Body::from(page)),
                        "no-type" => Response::builder()
                            .status(StatusCode::METHOD_NOT_ALLOWED)
                            .body(Body::from(page)),
                        "cdn" => Response::builder()
                            .status(StatusCode::TOO_MANY_REQUESTS)
                            .header("content-type", "text/html")
                            .header("set-cookie", "acw_tc=fixture; Path=/")
                            .body(Body::from("Too Many Requests")),
                        _ => unreachable!("fixture path"),
                    };
                    response.expect("valid response")
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    let server = crate::spawn_test_server(listener, app);
    let urls = ["html", "no-type", "cdn"].map(|case| format!("http://{addr}/{case}"));
    let dir = tempfile::tempdir().expect("output dir");
    let path = dir.path().join("out.json");
    let args = ScanArgs {
        targets: urls.to_vec(),
        output: Some(path.to_string_lossy().into_owned()),
        skip_ast_analysis: true,
        waf_min_confidence: super::DEFAULT_WAF_MIN_CONFIDENCE,
        ..analysis_only_args(3)
    };

    let outcome = super::run_scan(&args).await;
    server.abort();
    assert_eq!(outcome, ScanOutcome::Clean);
    assert_eq!(requests.load(std::sync::atomic::Ordering::Relaxed), 3);

    let report: serde_json::Value =
        serde_json::from_slice(&std::fs::read(path).expect("report written")).expect("JSON");
    let summary = report["meta"]["target_summary"]
        .as_array()
        .expect("targets");
    assert_eq!(summary.len(), urls.len());
    for (index, url) in urls.iter().enumerate() {
        let entry = summary
            .iter()
            .find(|entry| entry["target"] == url.as_str())
            .expect("matching target");
        if index == 2 {
            assert!(entry.get("waf").is_none(), "{entry}");
            continue;
        }
        let waf = &entry["waf"];
        let detected = waf["detected"].as_array().expect("reported observations");
        assert_eq!(detected.len(), 1, "{waf}");
        assert_eq!(detected[0]["type"], "AlibabaCloud");
        assert!(waf.get("bypass").is_none(), "{waf}");
    }
}

#[tokio::test]
async fn test_render_results_stdout_path_returns_results() {
    // No --output → renders to stdout; the returned final_results still
    // reflects the deduped/filtered set.
    let args = {
        let mut a = default_scan_args();
        a.format = "plain".to_string();
        a
    };
    let state = make_scan_state(vec![reflected_result("https://example.com", "q", "<x>")]);
    let (final_results, report_delivery) = render_results(
        &args,
        &state,
        &refs(&["https://example.com".to_string()]),
        std::time::Duration::from_millis(1),
        crate::cmd::scan::output::RequestTally { sent: 1, failed: 0 },
        true, // stream_findings_enabled → skip per-finding re-render
        None,
    )
    .await;
    assert_eq!(final_results.len(), 1);
    assert!(
        !report_delivery.failed(),
        "stdout path must write successfully"
    );
}

#[tokio::test]
async fn test_render_results_reports_output_write_failure() {
    // An `--output` path that can't be written (parent dir doesn't exist) must
    // be reported via the returned flag so the caller can exit with an error —
    // even under `--silence`, where the stderr message alone wouldn't reach a
    // script checking the exit code.
    let mut args = default_scan_args(); // format=json, silence=true
    args.output = Some(
        std::env::temp_dir()
            .join("dalfox-no-such-dir-xyz")
            .join("out.json")
            .to_string_lossy()
            .to_string(),
    );
    let state = make_scan_state(vec![reflected_result("https://example.com", "q", "<x>")]);
    let (_results, report_delivery) = render_results(
        &args,
        &state,
        &refs(&["https://example.com".to_string()]),
        std::time::Duration::from_millis(1),
        crate::cmd::scan::output::RequestTally { sent: 1, failed: 0 },
        true,
        None,
    )
    .await;
    assert!(
        report_delivery.failed(),
        "unwritable --output path must report a write failure"
    );
}

// logging.rs — log lines + spinner gating

#[test]
fn test_log_helpers_emit_in_plain_mode() {
    // format=plain + not silenced → bodies execute (output goes to stdout).
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    args.silence = false;
    log_info(&args, "info line");
    log_warn(&args, "warn line");
    // dbg_log! is gated on the global DEBUG flag, which defaults to off here;
    // invoking it exercises the gate without touching globals (no stderr output).
    crate::dbg_log!("debug line");
}

#[test]
fn test_log_helpers_suppressed_when_silenced() {
    let args = default_scan_args(); // format=json, silence=true
    log_info(&args, "should be suppressed");
    log_warn(&args, "should be suppressed");
}

#[test]
fn test_start_spinner_returns_none_when_disabled() {
    assert!(start_spinner(true, false, "label".to_string()).is_none());
    assert!(start_spinner(false, true, "label".to_string()).is_none());
}

#[tokio::test]
async fn test_start_spinner_runs_and_stops() {
    let handle = start_spinner(true, true, "scanning".to_string());
    let (stop_tx, done_rx) = handle.expect("spinner should start when allowed and enabled");
    // Signal the spinner task to stop, then await its acknowledgement.
    let _ = stop_tx.send(());
    let _ = done_rx.await;
}

// input.rs — resolve_targets (target resolution, dedup, scope filters)

use super::input::resolve_targets;

/// [`resolve_targets`] reduced to just the target list, for the cases that
/// don't assert on dedup statistics.
async fn resolve(
    args: &super::ScanArgs,
) -> std::result::Result<Vec<crate::target_parser::Target>, super::ScanOutcome> {
    resolve_targets(args).await.map(|r| r.targets)
}

/// Write `content` to a per-test temp file and return its path.
fn write_temp_file(tag: &str, content: &str) -> String {
    let mut p = std::env::temp_dir();
    p.push(format!("dalfox_cov_input_{}.txt", tag));
    std::fs::write(&p, content).expect("write temp file");
    p.to_string_lossy().into_owned()
}

#[tokio::test]
async fn test_resolve_targets_url_basic() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/?q=1".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.as_str(), "https://example.com/?q=1");
    // No --user-agent → user_agent is set to an empty string sentinel.
    assert_eq!(targets[0].user_agent.as_deref(), Some(""));
}

#[tokio::test]
async fn test_resolve_targets_url_applies_cli_overrides() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    args.method = "POST".to_string();
    args.headers = vec!["X-Test: 1".to_string(), ": noname".to_string()];
    args.cookies = vec!["sid=abc".to_string()];
    args.user_agent = Some("dalfox-ua".to_string());
    args.data = Some("a=b".to_string());
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    let t = &targets[0];
    assert_eq!(t.method, "POST");
    assert_eq!(t.data.as_deref(), Some("a=b"));
    // Empty-named header is dropped; X-Test + appended User-Agent remain.
    assert!(t.headers.iter().any(|(n, v)| n == "X-Test" && v == "1"));
    assert!(t.headers.iter().any(|(n, _)| n == "User-Agent"));
    assert_eq!(t.user_agent.as_deref(), Some("dalfox-ua"));
    assert_eq!(t.cookies, vec![("sid".to_string(), "abc".to_string())]);
}

#[tokio::test]
async fn test_resolve_targets_splits_multi_cookie_values() {
    // `--cookies "a=1; b=2"` is one flag carrying a whole Cookie header value.
    // A bare `split_once('=')` folded it into a single cookie named `a` with
    // value `1; b=2`: requests still went out byte-identical, so nothing looked
    // wrong, but `b` was never enumerated as a cookie parameter and therefore
    // never probed — a silent false negative for cookie-reflected XSS.
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    args.cookies = vec!["session=abc; csrf=xyz".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(
        targets[0].cookies,
        vec![
            ("session".to_string(), "abc".to_string()),
            ("csrf".to_string(), "xyz".to_string()),
        ]
    );
}

#[tokio::test]
async fn test_resolve_targets_lifts_cookie_header_into_cookies() {
    // `-H 'Cookie: …'` used to stay a literal header: cookie discovery iterates
    // `target.cookies` only, so no per-cookie param was probed and a reflecting
    // cookie was reported clean.
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    args.headers = vec!["cookie: other=1; sid=abc".to_string(), "X-A: 1".to_string()];
    args.cookies = vec!["sid=lost".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    let t = &targets[0];
    // The header replaces `--cookies`, as it always did on the wire.
    assert_eq!(
        t.cookies,
        vec![
            ("other".to_string(), "1".to_string()),
            ("sid".to_string(), "abc".to_string()),
        ]
    );
    assert_eq!(t.headers, vec![("X-A".to_string(), "1".to_string())]);
}

#[tokio::test]
async fn test_resolve_targets_drops_nameless_cookie_pairs() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    args.cookies = vec!["=orphan; k=v".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets[0].cookies, vec![("k".to_string(), "v".to_string())]);
}

#[tokio::test]
async fn test_resolve_targets_empty_user_agent_sends_no_header() {
    // `--user-agent ""` means "no override", not "send a literal empty
    // User-Agent header on every request" (the server path already guarded
    // this; the CLI did not).
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    args.user_agent = Some(String::new());
    let targets = resolve(&args).await.expect("resolve ok");
    assert!(
        !targets[0]
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("user-agent")),
        "an empty --user-agent must not push a User-Agent header"
    );
}

#[tokio::test]
async fn test_resolve_targets_dedupes_identical() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec![
        "https://example.com/".to_string(),
        "https://example.com/".to_string(),
    ];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1, "identical url+method should dedupe");
}

#[tokio::test]
async fn test_resolve_targets_file_skips_blanks_and_comments() {
    let path = write_temp_file(
        "file_list",
        "https://a.example.com/\n# a comment\n\nhttps://b.example.com/\n",
    );
    let mut args = default_scan_args();
    args.input_type = "file".to_string();
    args.targets = vec![path];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 2);
}

#[tokio::test]
async fn test_resolve_targets_file_without_path_errors() {
    let mut args = default_scan_args();
    args.input_type = "file".to_string();
    args.targets = vec![];
    assert!(matches!(resolve(&args).await, Err(ScanOutcome::Error)));
}

#[tokio::test]
async fn test_resolve_targets_file_missing_errors() {
    let mut args = default_scan_args();
    args.input_type = "file".to_string();
    args.targets = vec!["/nonexistent/dalfox/path/xyz.txt".to_string()];
    assert!(matches!(resolve(&args).await, Err(ScanOutcome::Error)));
}

#[tokio::test]
async fn test_resolve_targets_invalid_input_type_errors() {
    let mut args = default_scan_args();
    args.input_type = "bogus".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    assert!(matches!(resolve(&args).await, Err(ScanOutcome::Error)));
}

#[tokio::test]
async fn test_resolve_targets_raw_http_literal() {
    let mut args = default_scan_args();
    args.input_type = "raw-http".to_string();
    args.targets = vec!["GET /path?q=1 HTTP/1.1\r\nHost: example.com\r\n\r\n".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.host_str(), Some("example.com"));
    assert_eq!(targets[0].method, "GET");
}

#[tokio::test]
async fn test_resolve_targets_raw_http_invalid_errors() {
    let mut args = default_scan_args();
    args.input_type = "raw-http".to_string();
    // Looks raw-ish but missing a parseable request line / host.
    args.targets = vec!["NOTAMETHOD ?? HTTP/1.1\r\n\r\n".to_string()];
    assert!(matches!(resolve(&args).await, Err(ScanOutcome::Error)));
}

#[tokio::test]
async fn test_resolve_targets_include_url_filter() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec![
        "https://example.com/api/v1".to_string(),
        "https://example.com/home".to_string(),
    ];
    args.include_url = vec![".*/api/.*".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    assert!(targets[0].url.as_str().contains("/api/"));
}

#[tokio::test]
async fn test_resolve_targets_exclude_url_filter() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec![
        "https://example.com/admin".to_string(),
        "https://example.com/home".to_string(),
    ];
    args.exclude_url = vec![".*admin.*".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    assert!(!targets[0].url.as_str().contains("admin"));
}

#[tokio::test]
async fn test_resolve_targets_scope_filter_emptying_all_errors() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/home".to_string()];
    args.include_url = vec!["this-matches-nothing".to_string()];
    assert!(matches!(resolve(&args).await, Err(ScanOutcome::Error)));
}

#[tokio::test]
async fn test_resolve_targets_out_of_scope_domain_filter() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec![
        "https://keep.example.com/".to_string(),
        "https://evil.com/".to_string(),
    ];
    args.out_of_scope = vec!["evil.com".to_string()];
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.host_str(), Some("keep.example.com"));
}

#[tokio::test]
async fn test_resolve_targets_out_of_scope_file() {
    let path = write_temp_file("oos", "evil.com\n# comment\n");
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec![
        "https://keep.example.com/".to_string(),
        "https://evil.com/".to_string(),
    ];
    args.out_of_scope_file = Some(path);
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.host_str(), Some("keep.example.com"));
}

#[tokio::test]
async fn test_resolve_targets_cookie_from_raw_file() {
    let path = write_temp_file(
        "cookie_raw",
        "GET / HTTP/1.1\r\nHost: example.com\r\nCookie: sid=abc; foo=bar\r\n\r\n",
    );
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    args.cookie_from_raw = Some(path);
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    let cookies = &targets[0].cookies;
    assert!(cookies.iter().any(|(k, v)| k == "sid" && v == "abc"));
    assert!(cookies.iter().any(|(k, v)| k == "foo" && v == "bar"));
}

#[tokio::test]
async fn test_resolve_targets_cookie_from_raw_case_insensitive() {
    // HTTP header names are case-insensitive (HTTP/2 even mandates lowercase),
    // so a raw request whose Cookie header is lowercase / mixed-case and lacks a
    // space after the colon must still yield cookies.
    let path = write_temp_file(
        "cookie_raw_ci",
        "GET / HTTP/2\r\nhost: example.com\r\ncookie:sid=abc; foo=bar\r\n\r\n",
    );
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    args.targets = vec!["https://example.com/".to_string()];
    args.cookie_from_raw = Some(path);
    let targets = resolve(&args).await.expect("resolve ok");
    assert_eq!(targets.len(), 1);
    let cookies = &targets[0].cookies;
    assert!(cookies.iter().any(|(k, v)| k == "sid" && v == "abc"));
    assert!(cookies.iter().any(|(k, v)| k == "foo" && v == "bar"));
}

#[tokio::test]
async fn test_resolve_targets_parse_error_errors() {
    let mut args = default_scan_args();
    args.input_type = "url".to_string();
    // A scheme that parse_target_with_method can't turn into a usable target.
    args.targets = vec!["http://".to_string()];
    assert!(matches!(resolve(&args).await, Err(ScanOutcome::Error)));
}

// mod.rs — emit_error (structured stderr error for each format)

#[test]
fn test_emit_error_renders_all_format_branches() {
    // emit_error writes to stderr; we just exercise each format branch so a
    // formatting regression (e.g. a serde panic) would surface here.
    super::emit_error("json", crate::cmd::error_codes::NO_TARGETS, "no targets");
    super::emit_error("jsonl", crate::cmd::error_codes::PARSE_ERROR, "bad parse");
    super::emit_error("plain", crate::cmd::error_codes::FILE_READ_ERROR, "io fail");
}

// HAR input resolution (issue #1095). These exercise `resolve_targets` end to
// end — explicit `-i har`, content-based auto-detection, CLI override append,
// and the shared url|method dedupe — with no network involved.

mod har_input {
    use super::*;

    const TWO_ENTRY_HAR: &str = r#"{"log":{"version":"1.2","entries":[
        {"request":{"method":"GET","url":"https://demo.test/search?q=1",
          "headers":[{"name":"Cookie","value":"sid=xyz"}],"cookies":[]}},
        {"request":{"method":"POST","url":"https://demo.test/comment",
          "headers":[{"name":"Content-Type","value":"application/x-www-form-urlencoded"}],
          "cookies":[],
          "postData":{"mimeType":"application/x-www-form-urlencoded","text":"body=hi"}}}
    ]}}"#;

    /// Per-call sequence number for [`write_temp_har`]. **Not decoration.**
    ///
    /// The name used to be `pid + SystemTime::now().as_nanos()`, which is not
    /// unique: `as_nanos()` reports nanoseconds but the clock behind it is
    /// quantised far more coarsely (1 µs on macOS — 200k back-to-back reads
    /// yield ~8.5k distinct values, and 8 threads sampling at once produced 7).
    /// Every test below writes *different* HAR content through this one
    /// helper, and they run in parallel in a single process, so a collision
    /// means one test reads another's fixture and asserts against the wrong
    /// entry count. That is the intermittent
    /// `explicit_har_resolves_get_and_post_targets` failure.
    ///
    /// A monotonic counter cannot collide, so the name no longer depends on
    /// clock resolution.
    static HAR_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn temp_har_path() -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!(
            "dalfox-har-test-{}-{}.har",
            std::process::id(),
            HAR_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        path
    }

    fn write_temp_har(body: &str) -> std::path::PathBuf {
        let path = temp_har_path();
        std::fs::write(&path, body).expect("write temp HAR");
        path
    }

    // Guards the fix above: if the name generator ever goes back to a
    // timestamp, this fails instead of the HAR tests flaking once a fortnight.
    #[test]
    fn temp_har_paths_are_unique_under_parallel_use() {
        let handles: Vec<_> = (0..16)
            .map(|_| std::thread::spawn(|| (0..64).map(|_| temp_har_path()).collect::<Vec<_>>()))
            .collect();
        let all: Vec<std::path::PathBuf> = handles
            .into_iter()
            .flat_map(|h| h.join().expect("thread"))
            .collect();
        let unique: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(
            unique.len(),
            all.len(),
            "temp HAR paths must be unique across threads; every test writes different content to this helper"
        );
    }

    #[tokio::test]
    async fn explicit_har_resolves_get_and_post_targets() {
        let har = write_temp_har(TWO_ENTRY_HAR);
        let mut args = default_scan_args();
        args.input_type = "har".to_string();
        args.targets = vec![har.to_string_lossy().to_string()];

        let targets = super::resolve(&args).await.expect("HAR should resolve");
        let _ = std::fs::remove_file(&har);

        assert_eq!(targets.len(), 2);
        let get = targets
            .iter()
            .find(|t| t.method == "GET")
            .expect("GET target");
        assert_eq!(get.url.as_str(), "https://demo.test/search?q=1");
        assert!(get.cookies.iter().any(|(k, v)| k == "sid" && v == "xyz"));
        let post = targets
            .iter()
            .find(|t| t.method == "POST")
            .expect("POST target");
        assert_eq!(post.url.as_str(), "https://demo.test/comment");
        assert_eq!(post.data.as_deref(), Some("body=hi"));
    }

    #[tokio::test]
    async fn auto_detects_har_file_by_content() {
        // `-i auto` (the default) must route a HAR file to the HAR parser based
        // on its content, not its extension — the user-facing "auto distinguishes
        // HAR" requirement.
        let har = write_temp_har(TWO_ENTRY_HAR);
        let mut args = default_scan_args();
        args.input_type = "auto".to_string();
        args.targets = vec![har.to_string_lossy().to_string()];

        let targets = super::resolve(&args)
            .await
            .expect("auto-detected HAR should resolve");
        let _ = std::fs::remove_file(&har);

        assert_eq!(targets.len(), 2);
        assert!(targets.iter().any(|t| t.method == "GET"));
        assert!(targets.iter().any(|t| t.method == "POST"));
    }

    #[tokio::test]
    async fn cli_header_is_appended_to_every_har_target() {
        let har = write_temp_har(TWO_ENTRY_HAR);
        let mut args = default_scan_args();
        args.input_type = "har".to_string();
        args.targets = vec![har.to_string_lossy().to_string()];
        args.headers = vec!["Authorization: Bearer t0ken".to_string()];

        let targets = super::resolve(&args).await.expect("HAR should resolve");
        let _ = std::fs::remove_file(&har);

        assert_eq!(targets.len(), 2);
        for t in &targets {
            assert!(
                t.headers
                    .iter()
                    .any(|(k, v)| k == "Authorization" && v == "Bearer t0ken"),
                "every HAR target should carry the CLI-supplied header, got {:?}",
                t.headers
            );
        }
    }

    #[tokio::test]
    async fn duplicate_url_method_entries_are_deduped() {
        // Two identical GET requests collapse to one via the shared url|method
        // dedupe; a differing method survives as its own target.
        let har = r#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://demo.test/a?x=1"}},
            {"request":{"method":"GET","url":"https://demo.test/a?x=1"}},
            {"request":{"method":"POST","url":"https://demo.test/a?x=1"}}
        ]}}"#;
        let path = write_temp_har(har);
        let mut args = default_scan_args();
        args.input_type = "har".to_string();
        args.targets = vec![path.to_string_lossy().to_string()];

        let targets = super::resolve(&args).await.expect("HAR should resolve");
        let _ = std::fs::remove_file(&path);

        assert_eq!(targets.len(), 2, "duplicate GET should be deduped");
    }

    #[tokio::test]
    async fn out_of_scope_filter_applies_to_har_targets() {
        let har = r#"{"log":{"entries":[
            {"request":{"method":"GET","url":"https://keep.test/a?x=1"}},
            {"request":{"method":"GET","url":"https://drop.test/b?y=2"}}
        ]}}"#;
        let path = write_temp_har(har);
        let mut args = default_scan_args();
        args.input_type = "har".to_string();
        args.targets = vec![path.to_string_lossy().to_string()];
        args.out_of_scope = vec!["drop.test".to_string()];

        let targets = super::resolve(&args).await.expect("HAR should resolve");
        let _ = std::fs::remove_file(&path);

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url.host_str(), Some("keep.test"));
    }

    #[tokio::test]
    async fn auto_detects_a_large_har() {
        let big_q = "A".repeat(16 * 1024);
        let har = format!(
            r#"{{"log":{{"entries":[{{"request":{{"method":"GET","url":"https://demo.test/?q={big_q}"}}}}]}}}}"#
        );
        let path = write_temp_har(&har);
        let mut args = default_scan_args();
        args.input_type = "auto".to_string();
        args.targets = vec![path.to_string_lossy().to_string()];

        let targets = super::resolve(&args)
            .await
            .expect("a large HAR should auto-detect");
        let _ = std::fs::remove_file(&path);

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].method, "GET");
    }

    #[tokio::test]
    async fn auto_detects_a_har_whose_entries_come_late() {
        // Browsers write a title for every page before `entries`. Only the first
        // 8 KiB used to be looked at, and such a capture was read as a URL list.
        let pad = " ".repeat(16 * 1024);
        let har = format!(
            r#"{{"log":{{"comment":"{pad}","entries":[{{"request":{{"method":"GET","url":"https://demo.test/?q=1"}}}}]}}}}"#
        );
        let path = write_temp_har(&har);
        let mut args = default_scan_args();
        args.input_type = "auto".to_string();
        args.targets = vec![path.to_string_lossy().to_string()];

        let targets = super::resolve(&args)
            .await
            .expect("a HAR is detected wherever `entries` is");
        let _ = std::fs::remove_file(&path);

        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url.as_str(), "https://demo.test/?q=1");
    }
}

// analysis.rs — analyze_external_js branch in run_preflight_and_analysis

#[tokio::test]
async fn test_run_preflight_and_analysis_analyze_external_js_produces_finding() {
    use super::analysis::run_preflight_and_analysis;

    // Serve HTML that loads a same-origin <script src> whose body contains
    // a DOM-XSS sink. The inline HTML has no sink so any finding must come
    // from fetching and analyzing the external script.
    let app = Router::new()
        .route(
            "/",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers.insert(
                    "content-type",
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                (
                    headers,
                    r#"<html><head><script src="/sink.js"></script></head><body>ok</body></html>"#,
                )
            }),
        )
        .route(
            "/sink.js",
            get(|| async {
                let mut headers = HeaderMap::new();
                headers.insert(
                    "content-type",
                    HeaderValue::from_static("application/javascript"),
                );
                (headers, "document.write(location.hash.substring(1));")
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);

    let url = format!("http://{}/", addr);
    let target = parse_target(&url).expect("valid target");
    let host = target.url.host_str().unwrap_or("127.0.0.1").to_string();

    let mut args = default_scan_args();
    args.analyze_external_js = true;
    args.skip_ast_analysis = false;
    args.skip_xss_scanning = true;
    args.skip_mining = true;
    args.skip_waf_probe = true;

    let state = make_scan_state(vec![]);
    let mut host_groups = std::collections::BTreeMap::new();
    host_groups.insert(host, vec![target]);

    run_preflight_and_analysis(&args, &mut host_groups, &state, &AtomicBool::new(false)).await;

    let results = state.results.lock().await;
    assert!(
        !results.is_empty(),
        "analyze_external_js must yield at least one DOM-XSS finding from the external script"
    );
    assert!(
        results.iter().any(|f| f.evidence.contains("sink.js")),
        "finding evidence must reference the external script; findings: {:?}",
        *results
    );
}

/// Both the external-JS pass and DOM mining read the page's bundle, but it is
/// fetched once per target: the pass runs first and leaves the names on the
/// target. A query name that only the bundle carries, and that the page
/// reflects, is still mined.
#[tokio::test]
async fn test_run_preflight_and_analysis_mines_bundle_names_without_refetch() {
    use super::analysis::run_preflight_and_analysis;
    use axum::extract::Query;
    use std::collections::HashMap;
    use std::sync::atomic::Ordering;

    let bundle_hits = Arc::new(AtomicUsize::new(0));
    let hits = bundle_hits.clone();
    let app = Router::new()
        .route(
            "/",
            get(|Query(q): Query<HashMap<String, String>>| async move {
                let echoed = q.get("bundleOnly").cloned().unwrap_or_default();
                let mut headers = HeaderMap::new();
                headers.insert(
                    "content-type",
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                (
                    headers,
                    format!(
                        r#"<html><head><script src="/app.js"></script></head><body>{echoed}</body></html>"#
                    ),
                )
            }),
        )
        .route(
            "/app.js",
            get(move || {
                let hits = hits.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        "content-type",
                        HeaderValue::from_static("application/javascript"),
                    );
                    (headers, r#"fetch("/api/items?bundleOnly=" + v);"#)
                }
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test server");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);

    let target = parse_target(&format!("http://{}/", addr)).expect("valid target");
    let host = target.url.host_str().unwrap_or("127.0.0.1").to_string();

    let mut args = default_scan_args();
    args.analyze_external_js = true;
    args.skip_ast_analysis = false;
    args.skip_xss_scanning = true;
    args.skip_mining_dict = true;
    args.skip_waf_probe = true;

    let state = make_scan_state(vec![]);
    let mut host_groups = std::collections::BTreeMap::new();
    host_groups.insert(host.clone(), vec![target]);

    run_preflight_and_analysis(&args, &mut host_groups, &state, &AtomicBool::new(false)).await;

    assert_eq!(
        bundle_hits.load(Ordering::SeqCst),
        1,
        "bundle fetched more than once"
    );
    let params = &host_groups[&host][0].reflection_params;
    assert!(
        params
            .iter()
            .any(|p| p.name == "bundleOnly" && p.location == Location::Query),
        "{params:?}"
    );
}

/// A `text/html` server whose every response takes `delay_ms`, counting the
/// peak number of requests in flight at once.
async fn spawn_slow_counting_server(delay_ms: u64) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    use std::sync::atomic::Ordering;
    let in_flight = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let (in_flight_h, peak_h) = (in_flight.clone(), peak.clone());
    let app = Router::new().route(
        "/",
        get(move || {
            let (in_flight, peak) = (in_flight_h.clone(), peak_h.clone());
            async move {
                let now = in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                in_flight.fetch_sub(1, Ordering::SeqCst);
                let mut h = HeaderMap::new();
                h.insert("content-type", HeaderValue::from_static("text/html"));
                (h, "<html><body>ok</body></html>")
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    (addr, peak)
}

fn analysis_only_args(max_concurrent_targets: usize) -> ScanArgs {
    let mut args = default_scan_args();
    args.skip_xss_scanning = true;
    args.skip_mining = true;
    args.skip_waf_probe = true;
    args.skip_discovery = true;
    args.max_concurrent_targets = max_concurrent_targets;
    args
}

// Preflight/analysis used to build a fresh semaphore + LocalSet per host group
// and await it before starting the next group, so `--max-concurrent-targets`
// never let two *different* hosts overlap: a mass scan (one URL per host) ran
// the whole stage strictly serially. 6 groups x 300 ms was ~1.8 s+; under one
// shared bound it is a single round.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analysis_runs_host_groups_concurrently() {
    use super::analysis::run_preflight_and_analysis;
    let (addr, peak) = spawn_slow_counting_server(300).await;
    let args = analysis_only_args(8);
    let mut groups = std::collections::BTreeMap::new();
    for i in 0..6 {
        groups.insert(
            format!("h{i}"),
            vec![parse_target(&format!("http://{addr}/?q={i}")).unwrap()],
        );
    }
    let t = std::time::Instant::now();
    run_preflight_and_analysis(
        &args,
        &mut groups,
        &make_scan_state(vec![]),
        &AtomicBool::new(false),
    )
    .await;
    let elapsed = t.elapsed();
    assert!(
        elapsed < std::time::Duration::from_millis(1500),
        "host groups must overlap under --max-concurrent-targets; took {elapsed:?}"
    );
    assert!(peak.load(std::sync::atomic::Ordering::SeqCst) > 1);
    assert!(groups.values().all(|g| g.len() == 1));
}

// Ctrl-C during preflight/analysis was ignored: the stage took no cancel flag,
// so every remaining target was still preflighted, discovered and mined (hours
// on a mass list) before the scan loop noticed and marked them all
// interrupted. Once the flag is set no new target may be dispatched, and the
// undispatched ones must still reach the scan loop so they are reported
// `incomplete` instead of vanishing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analysis_dispatches_nothing_after_ctrl_c() {
    use super::analysis::run_preflight_and_analysis;
    let (addr, peak) = spawn_slow_counting_server(20).await;
    let args = analysis_only_args(2);
    let mut groups = std::collections::BTreeMap::new();
    groups.insert(
        "h".to_string(),
        (0..5)
            .map(|i| parse_target(&format!("http://{addr}/?q={i}")).unwrap())
            .collect::<Vec<_>>(),
    );
    let cancel = AtomicBool::new(true);
    run_preflight_and_analysis(&args, &mut groups, &make_scan_state(vec![]), &cancel).await;
    assert_eq!(
        peak.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no target may be preflighted after Ctrl-C"
    );
    assert_eq!(groups["h"].len(), 5, "undispatched targets must be kept");
}

#[tokio::test]
async fn previews_report_partial_results_when_analysis_is_interrupted() {
    let cancel = Arc::new(AtomicBool::new(false));
    let cancel_on_request = cancel.clone();
    let app = Router::new().route(
        "/first",
        get(move || {
            let cancel = cancel_on_request.clone();
            async move {
                cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                ([("content-type", "text/html")], "<html>ok</html>")
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let server = crate::spawn_test_server(listener, app);
    let targets = vec![
        parse_target(&format!("{base}/first?name=fixture")).unwrap(),
        parse_target(&format!("{base}/second?name=fixture")).unwrap(),
        parse_target(&format!("{base}/third?name=fixture")).unwrap(),
    ];
    let target_refs: Vec<_> = targets.iter().map(super::TargetRef::from).collect();
    let dir = tempfile::tempdir().unwrap();
    let report_file = dir.path().join("preview.txt");

    for dry_run in [true, false] {
        cancel.store(false, std::sync::atomic::Ordering::Relaxed);
        let mut args = analysis_only_args(1);
        args.dry_run = dry_run;
        args.only_discovery = !dry_run;
        args.max_targets_per_host = 2;
        args.skip_ast_analysis = true;
        args.inject_marker = Some("fixture".to_string());
        args.output = Some(report_file.to_string_lossy().into_owned());
        let mut state = make_scan_state(vec![]);
        state.total_targets = targets.len();
        let mut groups = host_group(targets.clone());
        state.preview_interrupted_targets =
            super::analysis::run_preflight_and_analysis(&args, &mut groups, &state, &cancel).await;

        for format in ["json", "jsonl", "plain"] {
            args.format = format.to_string();
            let outcome = if dry_run {
                render_dry_run(&args, &groups, &state, &target_refs).await
            } else {
                render_only_discovery(&args, &groups, &state, &target_refs).await
            };
            assert_eq!(outcome, ScanOutcome::Error, "{dry_run} {format}");
            let text = std::fs::read_to_string(&report_file).unwrap();
            if format == "plain" {
                if dry_run {
                    assert!(text.contains("Targets (interrupted): 1"), "{text}");
                }
                assert!(text.contains("/first"), "{text}");
                assert!(!text.contains("/second"), "{text}");
                continue;
            }
            let header = if format == "jsonl" {
                text.lines().next().unwrap()
            } else {
                &text
            };
            let report: serde_json::Value = serde_json::from_str(header).unwrap();
            let meta = &report["meta"];
            assert_eq!(meta["incomplete"], true);
            assert_eq!(meta["targets_interrupted"], 1);
            assert_eq!(meta["targets_skipped"], 1);
            assert_eq!(meta["skipped"][0]["target"], targets[2].url.as_str());
            if dry_run {
                assert_eq!(meta["targets_scannable"], 1);
            }
            assert!(text.contains("/first"), "{text}");
            assert!(!text.contains("/second"), "{text}");
        }
    }
    server.abort();
}

// The shared bound is still a bound: with `--max-concurrent-targets 1`, targets
// from different host groups must never be in flight together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analysis_bound_applies_across_host_groups() {
    use super::analysis::run_preflight_and_analysis;
    let (addr, peak) = spawn_slow_counting_server(100).await;
    let args = analysis_only_args(1);
    let mut groups = std::collections::BTreeMap::new();
    for i in 0..4 {
        groups.insert(
            format!("h{i}"),
            vec![
                parse_target(&format!("http://{addr}/?q={i}a")).unwrap(),
                parse_target(&format!("http://{addr}/?q={i}b")).unwrap(),
            ],
        );
    }
    let t = std::time::Instant::now();
    run_preflight_and_analysis(
        &args,
        &mut groups,
        &make_scan_state(vec![]),
        &AtomicBool::new(false),
    )
    .await;
    assert_eq!(peak.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(t.elapsed() >= std::time::Duration::from_millis(800));
    assert!(groups.values().all(|g| g.len() == 2));
}

// Survivors go back into their own group, in original order, and dropped
// targets (unreachable / over the per-host cap) are recorded, not lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn analysis_restores_survivors_per_group_in_order() {
    use super::analysis::run_preflight_and_analysis;
    let (addr, _peak) = spawn_slow_counting_server(20).await;
    // A port nothing listens on: preflight drops the target as unreachable.
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let mut args = analysis_only_args(4);
    args.max_targets_per_host = 3;
    let url = |s: &str| parse_target(s).unwrap();
    let mut groups = std::collections::BTreeMap::new();
    groups.insert(
        "a".to_string(),
        vec![
            url(&format!("http://{addr}/?q=a1")),
            url(&format!("http://{dead}/?q=a2")),
            url(&format!("http://{addr}/?q=a3")),
            url(&format!("http://{addr}/?q=a4")), // over the per-host cap
        ],
    );
    groups.insert("b".to_string(), vec![url(&format!("http://{dead}/?q=b1"))]);
    groups.insert(
        "c".to_string(),
        vec![
            url(&format!("http://{addr}/?q=c1")),
            url(&format!("http://{addr}/?q=c2")),
        ],
    );
    let state = make_scan_state(vec![]);
    run_preflight_and_analysis(&args, &mut groups, &state, &AtomicBool::new(false)).await;

    let urls = |k: &str| -> Vec<String> {
        groups[k]
            .iter()
            .map(|t| t.url.query().unwrap_or("").to_string())
            .collect()
    };
    assert_eq!(urls("a"), vec!["q=a1", "q=a3"]);
    assert!(urls("b").is_empty());
    assert_eq!(urls("c"), vec!["q=c1", "q=c2"]);

    let skipped = state.skipped_targets.lock().await;
    assert_eq!(
        skipped
            .get(&url(&format!("http://{addr}/?q=a4")).state_key())
            .copied(),
        Some(crate::cmd::error_codes::TRUNCATED_PER_HOST_CAP)
    );
    assert!(skipped.contains_key(&url(&format!("http://{dead}/?q=a2")).state_key()));
    assert!(skipped.contains_key(&url(&format!("http://{dead}/?q=b1")).state_key()));
    assert_eq!(skipped.len(), 3);
}

#[tokio::test]
async fn per_host_cap_records_only_keys_without_a_retained_target() {
    let retained = parse_target("https://example.test/retained").unwrap();
    let dropped = parse_target("https://example.test/dropped").unwrap();
    let mut groups = host_group(vec![retained.clone(), retained.clone(), dropped.clone()]);
    let args = ScanArgs {
        max_targets_per_host: 1,
        silence: true,
        ..Default::default()
    };
    let skipped = Mutex::new(HashMap::new());

    super::analysis::apply_per_host_cap(&args, &mut groups, &skipped).await;

    assert_eq!(groups.values().flatten().count(), 1);
    assert_eq!(groups.values().flatten().next().unwrap().url, retained.url);
    assert_eq!(
        *skipped.lock().await,
        HashMap::from([(
            dropped.state_key(),
            crate::cmd::error_codes::TRUNCATED_PER_HOST_CAP,
        )])
    );
}

// finalize_scan_args — the shared preamble that the bare `scan` path and the
// `url`/`file`/`pipe` subcommands all run. Regression cover for the bug where
// those subcommands skipped config overlay and `--include-all`.
#[test]
fn test_finalize_scan_args_overlays_config_on_default_fields() {
    let cfg = crate::config::Config {
        scan: Some(crate::config::ScanConfig {
            format: Some("jsonl".to_string()),
            ..Default::default()
        }),
    };
    let mut args = default_scan_args();
    args.format = "plain".to_string(); // clap default → config may override
    let out = finalize_scan_args(args, false, false, Some(&cfg));
    assert_eq!(
        out.format, "jsonl",
        "config format applies when arg is default"
    );
}

#[test]
fn test_finalize_scan_args_keeps_explicit_over_config() {
    let cfg = crate::config::Config {
        scan: Some(crate::config::ScanConfig {
            format: Some("jsonl".to_string()),
            ..Default::default()
        }),
    };
    let mut args = default_scan_args();
    // `--format sarif`: the value *and* the record that the operator typed it.
    // Precedence keys off the latter, so the value alone is no longer enough.
    args.format = "sarif".to_string();
    args.explicit.insert("format");
    let out = finalize_scan_args(args, false, false, Some(&cfg));
    assert_eq!(out.format, "sarif", "explicit format outranks config");
}

#[test]
fn test_finalize_scan_args_folds_globals_and_expands_include_all() {
    let mut args = default_scan_args();
    args.no_color = false;
    args.silence = false;
    args.include_all = true;
    args.include_request = false;
    args.include_response = false;
    let out = finalize_scan_args(args, /*no_color*/ true, /*silence*/ true, None);
    assert!(out.no_color && out.silence, "global flags are folded in");
    assert!(
        out.include_request && out.include_response,
        "--include-all expands to request+response"
    );
}

// output.rs — report file permissions

#[cfg(unix)]
#[tokio::test]
async fn test_output_report_file_is_created_private() {
    use std::os::unix::fs::PermissionsExt;

    let path = std::env::temp_dir().join(format!(
        "dalfox-report-perm-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let path_str = path.to_string_lossy().to_string();
    let _ = std::fs::remove_file(&path);

    let target = target_with_params(
        "https://example.com",
        vec![make_param("q", Location::Query)],
    );
    let mut args = default_scan_args();
    args.format = "json".to_string();
    args.silence = true;
    args.output = Some(path_str.clone());
    let outcome = render_only_discovery(
        &args,
        &host_group(vec![target.clone()]),
        &make_scan_state(vec![]),
        &[],
    )
    .await;
    assert!(matches!(outcome, ScanOutcome::Clean));

    // A report carries the raw request under --include-request, headers and
    // cookie jar included; it must not be world-readable.
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "report file mode was {:o}", mode);

    // Re-running still overwrites in place rather than appending.
    let first_len = std::fs::metadata(&path).unwrap().len();
    let outcome = render_only_discovery(
        &args,
        &host_group(vec![target]),
        &make_scan_state(vec![]),
        &[],
    )
    .await;
    assert!(matches!(outcome, ScanOutcome::Clean));
    assert_eq!(std::fs::metadata(&path).unwrap().len(), first_len);

    let _ = std::fs::remove_file(&path);
}

/// A scan worker that panicked is swallowed by `run_scanning`'s join loop and
/// only surfaces as `ScanRunReport::worker_panics`. The CLI ignored it: the
/// target read `clean`, the run exited 0, and `--state-file` recorded it
/// `completed`, so every resume skipped a parameter that was never tested.
#[tokio::test]
async fn a_worker_panic_fails_the_target_instead_of_reading_clean() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let app = Router::new().route(
        "/",
        get(
            |axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| async move {
                let echo: String = q.values().cloned().collect();
                (
                    [("content-type", "text/html")],
                    format!("<html><body>{echo}</body></html>"),
                )
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let dir = std::env::temp_dir();
    let tag = format!(
        "{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    );
    let out = dir.join(format!("dalfox-worker-panic-{tag}.json"));
    let state = dir.join(format!("dalfox-worker-panic-{tag}.jsonl"));
    let target = format!(
        "http://{addr}/?{}=1",
        crate::scanning::TEST_WORKER_PANIC_PARAM
    );
    let args = ScanArgs {
        input_type: "url".to_string(),
        format: "json".to_string(),
        output: Some(out.to_string_lossy().to_string()),
        state_file: Some(state.to_string_lossy().to_string()),
        silence: true,
        targets: vec![target],
        // Query discovery has to run: it is what turns the URL's parameter
        // into a scan worker.
        skip_mining: true,
        skip_reflection_header: true,
        skip_reflection_cookie: true,
        skip_reflection_path: true,
        skip_waf_probe: true,
        skip_ast_analysis: true,
        insecure: Some(true),
        ..ScanArgs::default()
    };
    let outcome = super::run_scan(&args).await;
    server.abort();

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("report written"))
            .expect("valid JSON");
    let summary = &report["meta"]["target_summary"][0];
    let recorded = std::fs::read_to_string(&state).unwrap_or_default();
    let _ = std::fs::remove_file(&out);
    let _ = std::fs::remove_file(&state);

    assert_ne!(summary["status"], "clean", "{summary}");
    assert_eq!(
        summary["error_code"],
        crate::cmd::error_codes::INTERNAL_ERROR,
        "{summary}"
    );
    assert_eq!(report["meta"]["incomplete"], true);
    assert!(
        !matches!(outcome, ScanOutcome::Clean),
        "a panicked scan must not exit 0"
    );
    assert!(
        recorded.contains("\"error\"") && !recorded.contains("\"completed\""),
        "the target must be retried on resume: {recorded}"
    );
}

/// The `--scan-timeout` cap must reach `target_summary` as `SCAN_TIMEOUT`
/// (#1497), not just as an anonymous `incomplete`.
#[tokio::test]
async fn a_scan_timeout_cut_reports_scan_timeout() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    // Escaped echo after a delay: every payload reflects, none verifies, so
    // the target keeps going until the 1s cap fires.
    let app = Router::new().route(
        "/",
        get(
            |axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| async move {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                let echo: String = q
                    .values()
                    .flat_map(|v| v.chars())
                    .map(|c| match c {
                        '<' => "&lt;".to_string(),
                        '>' => "&gt;".to_string(),
                        '"' => "&quot;".to_string(),
                        '\'' => "&#39;".to_string(),
                        '&' => "&amp;".to_string(),
                        c => c.to_string(),
                    })
                    .collect();
                (
                    [("content-type", "text/html")],
                    format!("<html><body>{echo}</body></html>"),
                )
            },
        ),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);
    let out = std::env::temp_dir().join(format!(
        "dalfox-scan-timeout-{}-{}.json",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let args = ScanArgs {
        input_type: "url".to_string(),
        format: "json".to_string(),
        output: Some(out.to_string_lossy().to_string()),
        silence: true,
        targets: vec![format!("http://{addr}/?q=1")],
        scan_timeout: 1,
        skip_mining: true,
        skip_reflection_header: true,
        skip_reflection_cookie: true,
        skip_reflection_path: true,
        skip_waf_probe: true,
        skip_ast_analysis: true,
        ..ScanArgs::default()
    };
    let _ = super::run_scan(&args).await;
    server.abort();
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).expect("report written"))
            .expect("valid JSON");
    let _ = std::fs::remove_file(&out);
    let summary = &report["meta"]["target_summary"][0];
    assert_eq!(summary["status"], "incomplete", "{summary}");
    assert_eq!(
        summary["error_code"],
        crate::cmd::error_codes::SCAN_TIMEOUT,
        "{summary}"
    );
    assert_eq!(report["meta"]["incomplete"], true);
}

/// Blind payloads are stored attack traffic. A target the
/// `--max-targets-per-host` cap reports as skipped must not receive them.
#[tokio::test]
async fn blind_dispatch_respects_per_host_cap() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let s = seen.clone();
    let app = Router::new().fallback(any(move |uri: axum::http::Uri| {
        let s = s.clone();
        async move {
            s.lock().unwrap().push(uri.path().to_string());
            ([("content-type", "text/html")], "<html>ok</html>")
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let args = ScanArgs {
        targets: vec![
            format!("http://{addr}/one?a=1"),
            format!("http://{addr}/two?b=1"),
            format!("http://{addr}/three?c=1"),
        ],
        max_targets_per_host: 1,
        blind_callback_url: Some("https://cb.example/x".to_string()),
        skip_mining: true,
        skip_discovery: true,
        skip_waf_probe: true,
        ..default_scan_args()
    };
    let _ = super::run_scan(&args).await;
    server.abort();

    let seen = seen.lock().unwrap();
    assert!(seen.iter().any(|p| p == "/one"), "kept target is scanned");
    assert!(
        !seen.iter().any(|p| p == "/two" || p == "/three"),
        "capped-out targets must receive no requests, saw {seen:?}"
    );
}

/// A target preflight drops (here: content-type mismatch) is never scanned,
/// so it must not receive stored blind payloads either.
#[tokio::test]
async fn blind_dispatch_skips_targets_preflight_dropped() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let seen: Arc<std::sync::Mutex<Vec<String>>> = Arc::new(std::sync::Mutex::new(Vec::new()));
    let s = seen.clone();
    let app = Router::new().fallback(any(move |uri: axum::http::Uri| {
        let s = s.clone();
        async move {
            s.lock().unwrap().push(uri.to_string());
            ([("content-type", "image/png")], "png")
        }
    }));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let args = ScanArgs {
        targets: vec![format!("http://{addr}/img?a=1")],
        blind_callback_url: Some("https://cb.example/x".to_string()),
        skip_mining: true,
        skip_discovery: true,
        skip_waf_probe: true,
        ..default_scan_args()
    };
    let _ = super::run_scan(&args).await;
    server.abort();

    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty(), "preflight ran");
    assert!(
        !seen.iter().any(|u| u.contains("cb.example")),
        "a content-type-mismatched target got blind payloads: {seen:?}"
    );
}

#[tokio::test]
async fn a_session_marker_beyond_the_preflight_range_does_not_fail_the_scan() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let marker = "signed-in-marker";
    let full_body = format!(
        "{}{}",
        "x".repeat(crate::cmd::scan::preflight::PREFLIGHT_BODY_BYTES),
        marker
    );
    let full_len = full_body.len();
    let app = Router::new().route(
        "/",
        axum::routing::any(move |headers: HeaderMap| {
            let full_body = full_body.clone();
            async move {
                if headers.contains_key(axum::http::header::RANGE) {
                    Response::builder()
                        .status(StatusCode::PARTIAL_CONTENT)
                        .header("content-type", "text/html")
                        .header("content-range", format!("bytes 0-8191/{full_len}"))
                        .body(Body::from(
                            full_body[..crate::cmd::scan::preflight::PREFLIGHT_BODY_BYTES]
                                .to_string(),
                        ))
                        .expect("partial response")
                } else {
                    Response::builder()
                        .status(StatusCode::OK)
                        .header("content-type", "text/html")
                        .body(Body::from(full_body))
                        .expect("full response")
                }
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let path = temp_out_path("partial_session_marker");
    let args = ScanArgs {
        targets: vec![format!("http://{addr}/?q=1")],
        session_check: Some(marker.to_string()),
        skip_xss_scanning: true,
        skip_discovery: true,
        skip_mining: true,
        output: Some(path.clone()),
        ..default_scan_args()
    };
    let outcome = super::run_scan(&args).await;
    server.abort();

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("report written"))
            .expect("valid JSON");
    let _ = std::fs::remove_file(path);
    assert_eq!(
        outcome,
        ScanOutcome::Clean,
        "the check marker is present on the full response, outside the preflight Range sample: {}",
        report["meta"]
    );
    assert_eq!(report["meta"]["incomplete"], false);
    assert_eq!(report["meta"]["target_summary"][0]["status"], "clean");
}

/// `--dry-run` (and the REST / MCP preflight, which runs as one) promises not
/// to send attack payloads; the WAF provocation probe carries a `<script>`.
#[tokio::test]
async fn finish_waf_detection_sends_no_provocation_probe_on_a_dry_run() {
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new().route(
        "/",
        get(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                "ok"
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);
    let target = parse_target(&format!("http://{addr}/")).expect("target");
    let client = target.build_client_or_default();

    for (dry_run, expected_hits) in [(true, 0), (false, 1)] {
        hits.store(0, std::sync::atomic::Ordering::Relaxed);
        let args = ScanArgs {
            dry_run,
            ..ScanArgs::default()
        };
        super::finish_waf_detection(Default::default(), None, &target, &client, &args).await;
        assert_eq!(
            hits.load(std::sync::atomic::Ordering::Relaxed),
            expected_hits,
            "dry_run={dry_run}"
        );
    }
    server.abort();
}

/// Bypass is held back only when the provocation probe was answered like the
/// landing page. Anything else is a block, or not known, and keeps it on.
#[tokio::test]
async fn finish_waf_detection_tells_a_passive_waf_from_a_blocking_one() {
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    const HOME: &str = "<title>Shop</title><p>hello</p>";
    // (name, landing status and body, probe status and body, held back)
    let cases: [(&str, u16, &str, u16, &str, bool); 8] = [
        ("same page", 200, HOME, 200, HOME, true),
        // The preflight asks for a byte range; the probe does not.
        ("partial content", 206, HOME, 200, HOME, true),
        ("blocked", 200, HOME, 403, HOME, false),
        (
            "known interstitial",
            200,
            "<p>hello</p>",
            200,
            "<p>Attention Required! | Cloudflare</p>",
            false,
        ),
        (
            "unknown interstitial",
            200,
            HOME,
            200,
            "<title>Security check</title>",
            false,
        ),
        ("block redirect", 200, HOME, 302, "", false),
        (
            "landing page is a block page",
            200,
            "<p>Attention Required! | Cloudflare</p>",
            200,
            "",
            false,
        ),
        ("auth wall", 403, HOME, 403, HOME, false),
    ];
    for (name, landing_status, landing, status, body, held_back) in cases {
        let app =
            Router::new().route(
                "/",
                get(move || async move {
                    (StatusCode::from_u16(status).unwrap(), body).into_response()
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = crate::spawn_test_server(listener, app);
        let mut target = parse_target(&format!("http://{addr}/")).expect("target");
        target.follow_redirects = false;
        let client = target.build_client_or_default();
        let detect = |args: ScanArgs, port_open: bool| {
            let mut headers = HeaderMap::new();
            headers.insert("cf-ray", "8c1f0a2b3c4d5e6f-ICN".parse().unwrap());
            let seed =
                crate::waf::fingerprint_from_response(&headers, Some(landing), landing_status);
            assert!(!seed.is_empty());
            let mut target = target.clone();
            if !port_open {
                target.url.set_port(Some(1)).unwrap();
            }
            let client = client.clone();
            async move {
                super::finish_waf_detection(seed, Some(landing_status), &target, &client, &args)
                    .await
                    .passive_baseline
            }
        };
        let passive = detect(ScanArgs::default(), true).await;
        assert_eq!(passive.is_some(), held_back, "{name}: {passive:?}");
        let forced = ScanArgs {
            force_waf: Some("cloudflare".into()),
            ..ScanArgs::default()
        };
        let skipped = ScanArgs {
            skip_waf_probe: true,
            ..ScanArgs::default()
        };
        assert_eq!(detect(forced, true).await, None, "{name}: --force-waf");
        assert_eq!(
            detect(skipped, true).await,
            None,
            "{name}: --skip-waf-probe"
        );
        assert_eq!(
            detect(ScanArgs::default(), false).await,
            None,
            "{name}: probe failed"
        );
        server.abort();
    }
}

/// With `--stream-findings`, only what the streaming printer already emitted is
/// left out of the end-of-scan output. Findings produced outside
/// `run_scanning` (initial AST pass, outdated libs, OOB callbacks) never reach
/// the printer and were printed by neither path.
#[test]
fn stream_findings_end_of_scan_renders_what_the_printer_never_saw() {
    let make = |ty: FindingType, param: &str| {
        ScanResult::builder(ty)
            .inject_type("inHTML")
            .method("GET")
            .data("https://example.com/?q=1")
            .param(param)
            .payload("<b>x</b>")
            .cwe("CWE-79")
            .severity("High")
            .message_id(0)
            .message_str("m")
            .build()
    };
    let streamed = make(FindingType::Verified, "streamedparam");
    let unstreamed = make(FindingType::AstDetected, "astparam");
    let mut seen = std::collections::HashSet::new();
    seen.insert(super::output::stream_key(&streamed));
    let args = default_scan_args();
    let results = vec![streamed, unstreamed];

    let out = super::output::render_plain_finding_blocks(&args, &results, Some(&seen));
    assert!(out.contains("[POC][A]"), "{out}");
    assert!(!out.contains("[POC][V]"), "{out}");

    // Streaming off: every block is rendered.
    let out = super::output::render_plain_finding_blocks(&args, &results, None);
    assert!(
        out.contains("[POC][A]") && out.contains("[POC][V]"),
        "{out}"
    );
}

/// One page-level DOM sink is re-found by every parameter's AST pass (and by the
/// initial pass), each copy carrying its own `param`. The final report folds them
/// into one finding; the streamer must fold them the same way, or it prints one
/// block per parameter live and the folded survivor once more at the end.
#[test]
fn stream_findings_folds_ast_duplicates_like_the_final_report() {
    let evidence = "http://t/dom:1:16 - DOM-based XSS via location.hash to document.write (Source: location.hash, Sink: document.write)";
    let make = |ty: FindingType, param: &str, msg: &str| {
        ScanResult::builder(ty)
            .inject_type("DOM-XSS")
            .method("GET")
            .data("http://t/dom#%3Cimg%3E")
            .param(param)
            .payload("#<img>")
            .evidence(evidence)
            .cwe("CWE-79")
            .severity("Medium")
            .message_id(0)
            .message_str(msg)
            .build()
    };
    let initial = make(FindingType::AstDetected, "hash", "initial pass");
    let from_a = make(FindingType::AstDetected, "a", "param a");
    let from_b = make(FindingType::AstDetected, "b", "param b");

    // The printer inserts each streamed finding's key and skips repeats.
    let mut seen = std::collections::HashSet::new();
    assert!(seen.insert(super::output::stream_key(&from_a)));
    assert!(
        !seen.insert(super::output::stream_key(&from_b)),
        "a second parameter's copy of the same AST finding must not print again"
    );

    let final_results = dedupe_ast_results(vec![initial, from_a, from_b]);
    assert_eq!(final_results.len(), 1);
    let args = default_scan_args();
    let out = super::output::render_plain_finding_blocks(&args, &final_results, Some(&seen));
    assert!(out.is_empty(), "survivor was already streamed: {out}");

    // A stronger survivor than what was streamed is still shown at the end.
    let upgraded = make(FindingType::Verified, "a", "verified");
    let final_results =
        dedupe_ast_results(vec![make(FindingType::AstDetected, "a", "m"), upgraded]);
    let out = super::output::render_plain_finding_blocks(&args, &final_results, Some(&seen));
    assert!(out.contains("[POC][V]"), "{out}");
}

/// The aggregate exit code must also escalate: a panicked-but-empty target
/// alongside a healthy sibling used to fall through to Clean (exit 0), because
/// `all_unreachable` only fires when *every* target is skipped. That is the
/// "a panic reads as a clean scan" class, for the whole-run code.
#[tokio::test]
async fn a_worker_panic_alongside_a_healthy_target_still_fails_the_run() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    // `/safe` never reflects, so the healthy target scans clean (0 findings)
    // and the run's report is empty — the escalation is not masked by a finding
    // elsewhere (which would correctly exit 1 instead). `/echo` reflects so the
    // panic param becomes a scannable worker that then panics.
    let app = Router::new()
        .route(
            "/safe",
            get(|| async { ([("content-type", "text/html")], "<html><body>ok</body></html>") }),
        )
        .route(
            "/echo",
            get(
                |axum::extract::Query(q): axum::extract::Query<HashMap<String, String>>| async move {
                    let echo: String = q.values().cloned().collect();
                    (
                        [("content-type", "text/html")],
                        format!("<html><body>{echo}</body></html>"),
                    )
                },
            ),
        );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    // A healthy target (a param that does not reflect → clean, 0 findings) and
    // a target whose worker panics.
    let healthy = format!("http://{addr}/safe?x=1");
    let panicky = format!(
        "http://{addr}/echo?{}=1",
        crate::scanning::TEST_WORKER_PANIC_PARAM
    );
    let args = ScanArgs {
        input_type: "url".to_string(),
        format: "json".to_string(),
        silence: true,
        targets: vec![healthy, panicky],
        skip_mining: true,
        skip_reflection_header: true,
        skip_reflection_cookie: true,
        skip_reflection_path: true,
        skip_waf_probe: true,
        skip_ast_analysis: true,
        insecure: Some(true),
        ..ScanArgs::default()
    };
    let outcome = super::run_scan(&args).await;
    server.abort();
    assert_eq!(
        outcome,
        ScanOutcome::Error,
        "a run with a panicked target must not exit 0 just because a sibling was clean"
    );
}

/// End to end: a header and a cookie param behind a size-limited WAF window
/// are only reachable with the `wafpad` prefix. The scan sends it and finds
/// the reflection; the `curl` / `httpie` POCs rendered from those findings
/// must send it too — and the cookie param as a cookie — or pasting them just
/// hits the WAF (or a header the application never reads).
#[tokio::test]
async fn side_channel_pocs_from_a_real_scan_carry_the_wafpad_prefix() {
    fn window_blocked(v: &str) -> bool {
        v.chars().take(100).any(|c| c == '<' || c == '>')
    }
    let app = Router::new().route(
        "/",
        get(|headers: HeaderMap| async move {
            let hdr = headers
                .get("x-q")
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string();
            let sid = headers
                .get("cookie")
                .and_then(|v| v.to_str().ok())
                .and_then(|c| {
                    c.split("; ")
                        .find_map(|kv| kv.strip_prefix("sid=").map(str::to_string))
                })
                .unwrap_or_default();
            if window_blocked(&hdr) || window_blocked(&sid) {
                return (
                    axum::http::StatusCode::FORBIDDEN,
                    axum::response::Html("blocked".to_string()),
                );
            }
            (
                axum::http::StatusCode::OK,
                axum::response::Html(format!(
                    "<html><body><div>{hdr}</div><p>{sid}</p></body></html>"
                )),
            )
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let mut target = parse_target(&format!("http://{addr}/")).expect("target");
    target.cookies = vec![("sid".to_string(), "abc".to_string())];
    for name in ["X-Q", "sid"] {
        let mut p = Param::new(name.to_string(), String::new(), Location::Header);
        p.injection_context = Some(InjectionContext::Html(None));
        p.pre_encoding = Some("wafpad".to_string());
        target.reflection_params.push(p);
    }
    let args = Arc::new(ScanArgs {
        skip_mining: true,
        skip_discovery: true,
        skip_ast_analysis: true,
        skip_waf_probe: true,
        waf_bypass: "off".to_string(),
        encoders: vec!["none".to_string()],
        timeout: 5,
        workers: 4,
        ..default_scan_args()
    });
    let results = Arc::new(Mutex::new(Vec::new()));
    crate::scanning::run_scanning(
        &target,
        Arc::new(crate::engine_options::EngineOptions::from(args.as_ref())),
        crate::scanning::ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0))),
    )
    .await;
    server.abort();

    let pad = crate::encoding::pre_encoding::waf_window_pad();
    let results = results.lock().await;
    for name in ["X-Q", "sid"] {
        let r = results
            .iter()
            .find(|r| r.param == name)
            .unwrap_or_else(|| panic!("no finding for {name}: {} results", results.len()));
        let wire = format!("{pad}{}", r.payload);
        let curl = generate_poc(r, "curl");
        let httpie = generate_poc(r, "httpie");
        let (curl_arg, httpie_arg) = if name == "sid" {
            (format!("-b 'sid={wire}'"), format!("'Cookie:sid={wire}'"))
        } else {
            (format!("-H 'X-Q: {wire}'"), format!("'X-Q:{wire}'"))
        };
        assert!(curl.contains(&curl_arg), "{name} curl: {curl}");
        assert!(httpie.contains(&httpie_arg), "{name} httpie: {httpie}");
    }
}

/// An origin that answers *every* request with the same blocking status (an
/// auth wall's 403, a maintenance page's 503) is not a WAF: the provocation
/// probe getting that status too says nothing about the payload. Reading it as
/// `Unknown(HTTP 503)` engaged a bypass strategy — mutations, extra encoders
/// and a 1.5 s per-request delay hint — against a WAF-less target.
#[tokio::test]
async fn preflight_does_not_infer_a_waf_from_a_status_the_page_always_returns() {
    for status in [403u16, 503] {
        let app = Router::new().route(
            "/",
            get(move || async move {
                (
                    axum::http::StatusCode::from_u16(status).unwrap(),
                    [("content-type", "text/html")],
                    "<html><body>unavailable</body></html>",
                )
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = crate::spawn_test_server(listener, app);

        let target = parse_target(&format!("http://{addr}/")).expect("target");
        let args = default_scan_args();
        let preflight =
            match preflight_content_type(&mut target.clone(), &args, &Default::default()).await {
                PreflightOutcome::WithContentType(r) => r,
                _ => panic!("preflight should return a Content-Type"),
            };
        server.abort();
        assert!(
            preflight.waf_result.is_empty(),
            "HTTP {status} on every request is not a WAF: {:?}",
            preflight.waf_result.detected
        );
    }
}

/// Render a JSON report and derive the exit code for `findings` under
/// `--min-confidence min` — the same two steps `run_scan` ends with.
async fn render_with_min_confidence(
    min: Option<&str>,
    findings: Vec<ScanResult>,
    tag: &str,
) -> (String, ScanOutcome) {
    let mut args = default_scan_args();
    args.min_confidence = min.map(String::from);
    let requests = crate::cmd::scan::output::RequestTally {
        sent: 42,
        failed: 0,
    };
    render_and_exit(args, make_scan_state(findings), requests, tag).await
}

/// JSON report + exit code for `findings` under `args`, the two steps
/// `run_scan` ends with.
async fn render_and_exit(
    mut args: ScanArgs,
    state: ScanState,
    requests: crate::cmd::scan::output::RequestTally,
    tag: &str,
) -> (String, ScanOutcome) {
    args.format = "json".to_string();
    let path = temp_out_path(tag);
    args.output = Some(path.clone());
    let urls = vec!["https://example.com".to_string()];
    let (results, report_delivery) = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(7),
        requests,
        false,
        None,
    )
    .await;
    let outcome = super::output::derive_outcome(
        &args,
        &refs(&urls),
        &state,
        &results,
        requests,
        report_delivery,
    )
    .await;
    let content = std::fs::read_to_string(&path).expect("report written");
    let _ = std::fs::remove_file(&path);
    (content, outcome)
}

/// `--min-confidence high` end to end through the render + exit-code path: a
/// low-graded finding disappears from the findings, the per-target summary
/// and the exit code; an ungraded informational one stays; and with no flag
/// (or the explicit `low`) the report is byte-identical to the unfiltered one.
#[tokio::test]
async fn min_confidence_filters_output_summary_and_exit_code() {
    use crate::scanning::result::Confidence;
    let url = "https://example.com";
    let mut low = reflected_result(url, "q", "<x>");
    low.confidence = Some(Confidence::Low);
    let mut high = reflected_result(url, "id", "<y>");
    high.result_type = FindingType::Verified;
    high.confidence = Some(Confidence::High);
    let mut info = reflected_result(url, "lib", "");
    info.result_type = FindingType::Informational;
    for r in [&mut low, &mut high, &mut info] {
        r.origin_target = Some(url.to_string());
        // Non-zero so AST dedup (keyed on `message_id == 0`) leaves them apart.
        r.message_id = 606;
    }
    let all = vec![low.clone(), high.clone(), info.clone()];

    // Default vs explicit `low`: byte-identical report, nothing dropped.
    let (default_out, default_exit) =
        render_with_min_confidence(None, all.clone(), "minconf_default").await;
    let (low_out, low_exit) =
        render_with_min_confidence(Some("low"), all.clone(), "minconf_low").await;
    // The explicit `low` only adds its own meta block; everything else is
    // byte-identical to the flagless report.
    let mut low_v: serde_json::Value = serde_json::from_str(&low_out).expect("json");
    assert_eq!(
        low_v["meta"]["min_confidence"],
        serde_json::json!({"level": "low", "dropped": 0})
    );
    low_v["meta"]
        .as_object_mut()
        .unwrap()
        .remove("min_confidence");
    assert_eq!(
        serde_json::to_string_pretty(&low_v).unwrap() + "\n",
        default_out
    );
    assert_eq!(default_exit, ScanOutcome::Findings);
    assert_eq!(low_exit, ScanOutcome::Findings);
    let v: serde_json::Value = serde_json::from_str(&default_out).expect("json");
    assert_eq!(v["meta"]["findings_count"], 3);
    assert_eq!(v["meta"]["target_summary"][0]["findings_count"], 3);
    assert!(
        v["meta"].get("min_confidence").is_none(),
        "absent by default"
    );

    // `high`: the low-graded R is gone from findings and the summary; the
    // high-graded V and the ungraded I stay.
    let (high_out, high_exit) = render_with_min_confidence(Some("high"), all, "minconf_high").await;
    let v: serde_json::Value = serde_json::from_str(&high_out).expect("json");
    assert_eq!(v["meta"]["findings_count"], 2);
    assert_eq!(v["meta"]["target_summary"][0]["findings_count"], 2);
    let params: Vec<&str> = v["findings"]
        .as_array()
        .expect("findings array")
        .iter()
        .map(|f| f["param"].as_str().unwrap_or_default())
        .collect();
    assert_eq!(params, vec!["id", "lib"]);
    assert_eq!(high_exit, ScanOutcome::Findings);
    assert_eq!(
        v["meta"]["min_confidence"],
        serde_json::json!({"level": "high", "dropped": 1})
    );

    // Only low-graded findings: the flag turns exit 1 into a clean exit 0.
    let (_, exit) =
        render_with_min_confidence(None, vec![low.clone()], "minconf_lowonly_default").await;
    assert_eq!(exit, ScanOutcome::Findings);
    let (out, exit) =
        render_with_min_confidence(Some("high"), vec![low], "minconf_lowonly_high").await;
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["meta"]["findings_count"], 0);
    assert_eq!(v["meta"]["target_summary"][0]["status"], "clean");
    assert_eq!(exit, ScanOutcome::Clean);
}

/// The confidence filter runs before AST dedup: a `V`/low duplicate must not
/// beat — and then take down with it — the `A`/high flow it duplicates.
#[tokio::test]
async fn min_confidence_filters_before_ast_dedup() {
    use crate::scanning::result::Confidence;
    let mut a_high = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .data("https://example.com")
        .param("q")
        .evidence("https://example.com:1:1 - d (Source: location.hash, Sink: innerHTML)")
        .severity("Medium")
        .build();
    a_high.confidence = Some(Confidence::High);
    let mut v_low = a_high.clone();
    v_low.result_type = FindingType::Verified;
    v_low.severity = "High".to_string();
    v_low.confidence = Some(Confidence::Low);

    let (out, _) =
        render_with_min_confidence(Some("high"), vec![a_high, v_low], "minconf_dedup_order").await;
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["meta"]["findings_count"], 1, "{out}");
    assert_eq!(v["findings"][0]["type"], "A");
    assert_eq!(v["findings"][0]["confidence"], "high");
}

/// `meta.min_confidence.dropped` counts findings the report lost, not raw
/// copies: one low-graded DOM sink re-found by three passes is one finding
/// in the unfiltered report, so filtering it drops one.
#[tokio::test]
async fn min_confidence_dropped_counts_folded_ast_duplicates_once() {
    use crate::scanning::result::Confidence;
    let ast = |param: &str| {
        let mut r = ScanResult::builder(FindingType::AstDetected)
            .inject_type("DOM-XSS")
            .data("https://example.com")
            .param(param)
            .evidence("https://example.com:1:1 - d (Source: location.hash, Sink: innerHTML)")
            .severity("Medium")
            .build();
        r.confidence = Some(Confidence::Low);
        r
    };
    let all = vec![ast("-"), ast("a"), ast("b")];
    let (out, _) =
        render_with_min_confidence(None, all.clone(), "minconf_dropped_unfiltered").await;
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["meta"]["findings_count"], 1, "the three copies fold");
    let (out, _) = render_with_min_confidence(Some("high"), all, "minconf_dropped_folded").await;
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["meta"]["findings_count"], 0);
    assert_eq!(
        v["meta"]["min_confidence"],
        serde_json::json!({"level": "high", "dropped": 1})
    );
}

/// The `--stream-findings` printer skips what `--min-confidence` drops (and
/// does not record it, so it cannot shadow a later kept finding), and still
/// folds a repeat of a printed finding.
#[test]
fn stream_printer_skips_findings_min_confidence_drops() {
    use crate::scanning::result::Confidence;
    let mut low = reflected_result("https://example.com", "q", "<x>");
    low.message_id = 606;
    low.confidence = Some(Confidence::Low);
    let mut high = reflected_result("https://example.com", "id", "<y>");
    high.message_id = 606;
    high.result_type = FindingType::Verified;
    high.confidence = Some(Confidence::High);

    let mut seen = std::collections::HashSet::new();
    assert!(!super::output::admit_streamed(
        &low,
        Some("high"),
        &mut seen
    ));
    assert!(seen.is_empty(), "a dropped finding is not recorded");
    assert!(super::output::admit_streamed(
        &high,
        Some("high"),
        &mut seen
    ));
    assert!(!super::output::admit_streamed(
        &high,
        Some("high"),
        &mut seen
    ));

    let mut seen = std::collections::HashSet::new();
    assert!(super::output::admit_streamed(&low, None, &mut seen));
    assert!(!super::output::admit_streamed(&low, Some("low"), &mut seen));
}

/// `--inject-marker` whose marker sits in no query, body, header or cookie
/// value used to run nothing and report the target `clean` (exit 0). It must be
/// `skipped` with `INJECT_MARKER_NOT_FOUND`, exit 2, and never touch the
/// server; a target that does carry the marker is still scanned.
#[tokio::test]
async fn inject_marker_not_found_skips_the_target_without_a_request() {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new().route(
        "/",
        get(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                "ok"
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let path = temp_out_path(&format!("inject_marker_missing_{}", std::process::id()));
    let args = ScanArgs {
        targets: vec![format!("http://{addr}/?q=hello")],
        inject_marker: Some("FUZZ".to_string()),
        output: Some(path.clone()),
        ..default_scan_args()
    };
    let outcome = super::run_scan(&args).await;
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("report written"))
            .expect("valid JSON");
    let _ = std::fs::remove_file(&path);

    assert_eq!(outcome, ScanOutcome::Error, "nothing was tested");
    assert_eq!(hits.load(std::sync::atomic::Ordering::Relaxed), 0);
    let row = &report["meta"]["target_summary"][0];
    assert_eq!(row["status"], "skipped", "{row}");
    assert_eq!(
        row["error_code"],
        crate::cmd::error_codes::INJECT_MARKER_NOT_FOUND,
        "{row}"
    );

    // A marker-less target must not take a `--max-targets-per-host` slot:
    // with a cap of 1 and the marker-less URL first, the marked one is still
    // the one that gets scanned (it used to be truncated behind it).
    let args = ScanArgs {
        targets: vec![
            format!("http://{addr}/?q=hello"),
            format!("http://{addr}/?q=FUZZ"),
        ],
        inject_marker: Some("FUZZ".to_string()),
        max_targets_per_host: 1,
        skip_xss_scanning: true,
        output: Some(path.clone()),
        ..default_scan_args()
    };
    let _ = super::run_scan(&args).await;
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("report written"))
            .expect("valid JSON");
    let _ = std::fs::remove_file(&path);
    server.abort();
    let rows = report["meta"]["target_summary"]
        .as_array()
        .expect("target_summary");
    let row_for = |needle: &str| {
        rows.iter()
            .find(|r| r["target"].as_str().is_some_and(|t| t.ends_with(needle)))
            .unwrap_or_else(|| panic!("no row for {needle}: {rows:?}"))
    };
    assert_eq!(
        row_for("q=hello")["error_code"],
        crate::cmd::error_codes::INJECT_MARKER_NOT_FOUND
    );
    let marked = row_for("q=FUZZ");
    assert_ne!(marked["status"], "skipped", "{marked}");
    assert!(
        hits.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "the marked target must have been requested"
    );
}

/// `--fail-on high` changes only the exit code: every finding is still in the
/// report; only a `high`-graded one exits 1. `I` and `R` never do, and a run
/// with nothing gating that was also cut short is still an error, not clean.
#[tokio::test]
async fn fail_on_high_gates_only_the_exit_code() {
    use crate::scanning::result::Confidence;
    let url = "https://example.com";
    let mut low = reflected_result(url, "q", "<x>");
    low.confidence = Some(Confidence::Low);
    let mut high = reflected_result(url, "id", "<y>");
    high.result_type = FindingType::Verified;
    high.confidence = Some(Confidence::High);
    let mut info = reflected_result(url, "lib", "");
    info.result_type = FindingType::Informational;
    for r in [&mut low, &mut high, &mut info] {
        r.origin_target = Some(url.to_string());
        r.message_id = 606;
    }
    let ok = crate::cmd::scan::output::RequestTally {
        sent: 42,
        failed: 0,
    };
    let fail_on = |level: Option<&str>| ScanArgs {
        fail_on: level.map(String::from),
        ..default_scan_args()
    };

    // R + I only: reported, counted, but exit 0 under `high`.
    let (out, exit) = render_and_exit(
        fail_on(Some("high")),
        make_scan_state(vec![low.clone(), info.clone()]),
        ok,
        "failon_high_ri",
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["meta"]["findings_count"], 2);
    assert_eq!(v["meta"]["target_summary"][0]["status"], "findings");
    assert_eq!(
        v["meta"]["fail_on"],
        serde_json::json!({"level": "high", "matched": 0})
    );
    assert_eq!(exit, ScanOutcome::Clean);

    // Adding a `high` V fails the run.
    let (out, exit) = render_and_exit(
        fail_on(Some("high")),
        make_scan_state(vec![low.clone(), high, info.clone()]),
        ok,
        "failon_high_v",
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&out).expect("json");
    assert_eq!(v["meta"]["fail_on"]["matched"], 1);
    assert_eq!(exit, ScanOutcome::Findings);

    // `I` alone is not an XSS claim.
    let (_, exit) = render_and_exit(
        fail_on(Some("high")),
        make_scan_state(vec![info.clone()]),
        ok,
        "failon_high_i",
    )
    .await;
    assert_eq!(exit, ScanOutcome::Clean);

    // `any` (and unset) fail on everything; the report differs only by meta.
    let (default_out, default_exit) = render_and_exit(
        fail_on(None),
        make_scan_state(vec![info.clone()]),
        ok,
        "failon_unset",
    )
    .await;
    let (any_out, any_exit) = render_and_exit(
        fail_on(Some("any")),
        make_scan_state(vec![info]),
        ok,
        "failon_any",
    )
    .await;
    assert_eq!(default_exit, ScanOutcome::Findings);
    assert_eq!(any_exit, ScanOutcome::Findings);
    let mut any_v: serde_json::Value = serde_json::from_str(&any_out).expect("json");
    assert_eq!(
        any_v["meta"]["fail_on"],
        serde_json::json!({"level": "any", "matched": 1})
    );
    any_v["meta"].as_object_mut().unwrap().remove("fail_on");
    assert_eq!(
        serde_json::to_string_pretty(&any_v).unwrap() + "\n",
        default_out
    );

    // Error branches see "no gating finding": an R-only run that lost most
    // of its requests exits 2 under `high`, where the default exits 1.
    let lossy = crate::cmd::scan::output::RequestTally {
        sent: 170,
        failed: 148,
    };
    let (_, exit) = render_and_exit(
        fail_on(None),
        make_scan_state(vec![low.clone()]),
        lossy,
        "failon_lossy_any",
    )
    .await;
    assert_eq!(exit, ScanOutcome::Findings);
    let (_, exit) = render_and_exit(
        fail_on(Some("high")),
        make_scan_state(vec![low.clone()]),
        lossy,
        "failon_lossy_high",
    )
    .await;
    assert_eq!(exit, ScanOutcome::Error);

    // The grade decides, not the type: a legacy-promoted `V` graded `low`
    // does not fail the run, an `A` graded `high` does.
    let mut v_low = reflected_result(url, "vl", "<v>");
    v_low.result_type = FindingType::Verified;
    v_low.confidence = Some(Confidence::Low);
    let mut a_high = reflected_result(url, "ah", "<a>");
    a_high.result_type = FindingType::AstDetected;
    a_high.confidence = Some(Confidence::High);
    for r in [&mut v_low, &mut a_high] {
        r.origin_target = Some(url.to_string());
        r.message_id = 606;
    }
    let (_, exit) = render_and_exit(
        fail_on(Some("high")),
        make_scan_state(vec![v_low]),
        ok,
        "failon_vlow",
    )
    .await;
    assert_eq!(exit, ScanOutcome::Clean);
    let (_, exit) = render_and_exit(
        fail_on(Some("high")),
        make_scan_state(vec![a_high]),
        ok,
        "failon_ahigh",
    )
    .await;
    assert_eq!(exit, ScanOutcome::Findings);

    // A lost session and an early stop (`--limit` ending on the first `R`)
    // with nothing gating are errors under `high`, findings under `any`.
    let lost = || {
        let state = make_scan_state(vec![low.clone()]);
        state
            .session_lost
            .try_lock()
            .expect("fresh state")
            .insert(url.to_string(), "401".to_string());
        state
    };
    let stopped = || {
        let state = make_scan_state(vec![low.clone()]);
        state
            .interrupted_targets
            .try_lock()
            .expect("fresh state")
            .insert(url.to_string(), None);
        state
    };
    let crashed = || {
        let state = make_scan_state(vec![low.clone()]);
        state
            .skipped_targets
            .try_lock()
            .expect("fresh state")
            .insert(
                "https://sibling.example/".to_string(),
                crate::cmd::error_codes::INTERNAL_ERROR,
            );
        state
    };
    for (name, make) in [
        ("crashed", &crashed as &dyn Fn() -> ScanState),
        ("lost", &lost),
        ("stopped", &stopped),
    ] {
        let (_, exit) =
            render_and_exit(fail_on(None), make(), ok, &format!("failon_{name}_any")).await;
        assert_eq!(exit, ScanOutcome::Findings, "{name} under any");
        let (_, exit) = render_and_exit(
            fail_on(Some("high")),
            make(),
            ok,
            &format!("failon_{name}_high"),
        )
        .await;
        assert_eq!(exit, ScanOutcome::Error, "{name} under high");
    }
}

/// A host that honours preflight's `Range: bytes=0-8191` answers `206` with
/// only that prefix; the landing-page consumers (AST pass, outdated-library
/// and tech detection, `<meta>` CSP) must still get the whole page.
#[tokio::test]
async fn preflight_refetches_the_page_when_the_range_was_honoured() {
    let page: &'static str = Box::leak(
        format!(
            "<html><body><p>{}</p><script>el.innerHTML = location.hash; // TAIL</script></body></html>",
            "x".repeat(20_000)
        )
        .into_boxed_str(),
    );
    let app = Router::new().route(
        "/",
        get(move |headers: HeaderMap| async move {
            let mut out = HeaderMap::new();
            out.insert("content-type", HeaderValue::from_static("text/html"));
            match headers.get("range") {
                Some(_) => (axum::http::StatusCode::PARTIAL_CONTENT, out, &page[..8192]),
                None => (axum::http::StatusCode::OK, out, page),
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = crate::spawn_test_server(listener, app);

    let target = parse_target(&format!("http://{addr}/")).expect("valid target");
    let mut args = default_scan_args();
    args.skip_waf_probe = true;
    let preflight =
        match preflight_content_type(&mut target.clone(), &args, &Default::default()).await {
            PreflightOutcome::WithContentType(r) => r,
            _ => panic!("preflight should succeed"),
        };
    handle.abort();
    let body = preflight.response_body.expect("body");
    assert!(body.contains("// TAIL"), "got only {} bytes", body.len());
}

/// When the follow-up GET fails, preflight keeps the prefix it has rather
/// than dropping the body.
#[tokio::test]
async fn preflight_keeps_the_prefix_when_the_full_page_fetch_fails() {
    let app = Router::new().route(
        "/",
        get(|headers: HeaderMap| async move {
            let mut out = HeaderMap::new();
            out.insert("content-type", HeaderValue::from_static("text/html"));
            match headers.get("range") {
                Some(_) => (axum::http::StatusCode::PARTIAL_CONTENT, out, "<html>prefix"),
                None => (axum::http::StatusCode::INTERNAL_SERVER_ERROR, out, "boom"),
            }
        }),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = crate::spawn_test_server(listener, app);
    let target = parse_target(&format!("http://{addr}/")).expect("valid target");
    let mut args = default_scan_args();
    args.skip_waf_probe = true;
    let preflight =
        match preflight_content_type(&mut target.clone(), &args, &Default::default()).await {
            PreflightOutcome::WithContentType(r) => r,
            _ => panic!("preflight should succeed"),
        };
    handle.abort();
    assert_eq!(preflight.response_body.as_deref(), Some("<html>prefix"));
}

/// Scripts the AST pass could not read surface on the target's summary row
/// and in `meta`, without changing its status: "clean" still means nothing
/// was found, `ast_skipped` says what was never read.
#[tokio::test]
async fn ast_skipped_scripts_surface_in_the_meta_envelope() {
    let requests = crate::cmd::scan::output::RequestTally { sent: 3, failed: 0 };
    let (plain, outcome) = render_and_exit(
        default_scan_args(),
        make_scan_state(vec![]),
        requests,
        "ast_skip_none",
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&plain).expect("valid json");
    assert!(
        v["meta"].get("ast_skipped").is_none(),
        "absent when nothing was skipped"
    );
    assert!(v["meta"]["target_summary"][0].get("ast_skipped").is_none());
    assert_eq!(outcome, ScanOutcome::Clean);

    let state = make_scan_state(vec![]);
    state.ast_skipped.lock().await.insert(
        "https://example.com".to_string(),
        crate::scanning::ast_integration::AstSkips {
            size: 2,
            nesting: 1,
            ..Default::default()
        },
    );
    let (out, outcome) =
        render_and_exit(default_scan_args(), state, requests, "ast_skip_some").await;
    let v: serde_json::Value = serde_json::from_str(&out).expect("valid json");
    let expected = serde_json::json!({"scripts": 3, "reasons": {"size": 2, "nesting": 1}});
    assert_eq!(v["meta"]["ast_skipped"], expected);
    let row = &v["meta"]["target_summary"][0];
    assert_eq!(row["ast_skipped"], expected);
    assert_eq!(row["status"], "clean", "no detection change, only the note");
    assert_eq!(outcome, ScanOutcome::Clean);

    // The plain renderer prints the WRN line from the same total.
    let state = make_scan_state(vec![]);
    state.ast_skipped.lock().await.insert(
        "https://example.com".to_string(),
        crate::scanning::ast_integration::AstSkips {
            size: 1,
            ..Default::default()
        },
    );
    let mut args = default_scan_args();
    args.format = "plain".to_string();
    args.output = Some(temp_out_path("ast_skip_plain"));
    let urls = vec!["https://example.com".to_string()];
    let (results, report_delivery) = render_results(
        &args,
        &state,
        &refs(&urls),
        std::time::Duration::from_millis(7),
        requests,
        false,
        None,
    )
    .await;
    assert!(results.is_empty() && !report_delivery.failed());
}

mod confidence_model;
