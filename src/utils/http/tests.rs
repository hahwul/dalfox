use super::*;
use crate::target_parser::parse_target;

#[test]
fn test_compose_cookie_header_empty() {
    let cookies: Vec<(String, String)> = vec![];
    assert!(compose_cookie_header(&cookies).is_none());
}

#[test]
fn test_compose_cookie_header_basic() {
    let cookies = vec![
        ("a".to_string(), "1".to_string()),
        ("b".to_string(), "2".to_string()),
    ];
    let s = compose_cookie_header(&cookies).unwrap();
    assert!(s == "a=1; b=2" || s == "b=2; a=1"); // order not guaranteed by this helper
}

#[test]
fn test_compose_cookie_header_excluding() {
    let cookies = vec![
        ("a".to_string(), "1".to_string()),
        ("b".to_string(), "2".to_string()),
    ];
    let s = compose_cookie_header_excluding(&cookies, Some("a")).unwrap();
    assert_eq!(s, "b=2");
    assert!(compose_cookie_header_excluding(&cookies, Some("a_non")).is_some());
}

#[test]
fn test_compose_cookie_header_excluding_to_none() {
    let cookies = vec![("only".to_string(), "1".to_string())];
    let s = compose_cookie_header_excluding(&cookies, Some("only"));
    assert!(s.is_none());
}

#[test]
fn test_has_header_case_insensitive() {
    let headers = vec![
        ("X-Test".to_string(), "v".to_string()),
        ("content-type".to_string(), "x".to_string()),
    ];
    assert!(has_header(&headers, "Content-Type"));
    assert!(has_header(&headers, "content-type"));
    assert!(!has_header(&headers, "missing"));
}

#[test]
fn test_parse_header_line_trims_and_splits_once() {
    let parsed = parse_header_line("X-Test: value:with:colons").expect("valid header");
    assert_eq!(parsed.0, "X-Test");
    assert_eq!(parsed.1, "value:with:colons");
}

#[test]
fn test_parse_header_line_invalid_cases() {
    assert!(parse_header_line("NoColon").is_none());
    assert!(parse_header_line(": value").is_none());
    assert!(parse_header_line("   : value").is_none());
}

#[test]
fn test_parse_headers_filters_invalid_entries() {
    let input = ["X-One: 1", "BrokenHeader", ": missing-name", "X-Two: 2"];
    let parsed: Vec<_> = input.into_iter().filter_map(parse_header_line).collect();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0], ("X-One".to_string(), "1".to_string()));
    assert_eq!(parsed[1], ("X-Two".to_string(), "2".to_string()));
}

#[test]
fn test_content_type_primary_normalization() {
    assert_eq!(
        content_type_primary(" Text/HTML ; charset=UTF-8 "),
        Some("text/html".to_string())
    );
    assert_eq!(
        content_type_primary("application/xhtml+xml;charset=utf-8"),
        Some("application/xhtml+xml".to_string())
    );
}

#[test]
fn test_content_type_primary_invalid_inputs() {
    assert_eq!(content_type_primary(""), None);
    assert_eq!(content_type_primary("text"), None);
    assert_eq!(content_type_primary("/html"), None);
    assert_eq!(content_type_primary("text/"), None);
}

#[test]
fn test_is_htmlish_content_type_allow_list() {
    assert!(is_htmlish_content_type("text/html"));
    assert!(is_htmlish_content_type("application/xhtml+xml"));
}

#[test]
fn test_is_htmlish_content_type_deny_list() {
    assert!(!is_htmlish_content_type("application/json"));
    assert!(!is_htmlish_content_type("text/plain"));
    assert!(!is_htmlish_content_type("image/svg+xml"));
    assert!(!is_htmlish_content_type("application/xml; charset=utf-8"));
    assert!(!is_htmlish_content_type("text/xml"));
    assert!(!is_htmlish_content_type("application/rss+xml"));
    assert!(!is_htmlish_content_type("application/atom+xml"));
    assert!(!is_htmlish_content_type("invalid"));
}

#[test]
fn response_has_markup_document_follows_browser_parser_type() {
    let html = "<!doctype html><html><body><script>alert(1)</script></body></html>";
    let xhtml = "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><script>alert(1)</script></body></html>";
    let svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";

    assert!(response_has_markup_document(
        "text/html; charset=utf-8",
        html
    ));
    assert!(response_has_markup_document(
        "application/xhtml+xml; charset=utf-8",
        xhtml
    ));
    assert!(response_has_markup_document(
        "image/svg+xml; charset=utf-8",
        svg
    ));

    for content_type in [
        "application/json",
        "application/javascript",
        "text/plain",
        "text/plain; charset=utf-8",
        "text/plain; charset=windows-1252",
        "text/csv",
        "image/png",
    ] {
        assert!(
            !response_has_markup_document(content_type, html),
            "{content_type} must not be parsed as an HTML document"
        );
    }
}

#[test]
fn response_has_markup_document_sniffs_only_unknown_types_and_valid_xml_documents() {
    let html = "  \n<!DOCTYPE html><html><script>alert(1)</script></html>";
    let json = r#"{"q":"<script>alert(1)</script>"}"#;
    let bare_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>";
    let valid_xhtml = "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body /></html>";
    let valid_svg = "<svg xmlns=\"http://www.w3.org/2000/svg\"><script /></svg>";

    assert!(response_has_markup_document("", html));
    assert!(response_has_markup_document("not a mime type", html));
    for unknown_type in ["unknown/unknown", "application/unknown", "*/*"] {
        assert!(response_has_markup_document(unknown_type, html));
    }
    assert!(!response_has_markup_document("", json));
    assert!(!response_has_markup_document("", bare_svg));
    assert!(!response_has_markup_document(
        "",
        "<script\t>alert(1)</script>"
    ));
    assert!(!response_has_markup_document(
        "",
        "<script\n>alert(1)</script>"
    ));
    assert!(!response_has_markup_document(
        "application/xhtml+xml",
        "<html><body><script>alert(1)</script></body></html>"
    ));
    assert!(!response_has_markup_document(
        "application/xhtml+xml",
        "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><script>alert(1)</body></html>"
    ));
    assert!(response_has_markup_document(
        "application/xhtml+xml",
        valid_xhtml
    ));
    assert!(response_has_markup_document("image/svg+xml", valid_svg));
    let namespaced_xhtml =
        "<doc xmlns:h=\"http://www.w3.org/1999/xhtml\"><h:script>alert(1)</h:script></doc>";
    let namespaced_svg = "<doc xmlns:s=\"http://www.w3.org/2000/svg\"><s:svg><s:script>alert(1)</s:script></s:svg></doc>";
    // Chrome shows a feed as text and downloads other `+xml` types.
    for xml_type in ["application/rss+xml", "application/atom+xml", "a/b+xml"] {
        assert!(!response_has_markup_document(xml_type, namespaced_xhtml));
    }
    for xml_type in ["application/xml", "text/xml; charset=utf-8"] {
        assert!(response_has_markup_document(xml_type, namespaced_xhtml));
        assert!(response_has_markup_document(xml_type, namespaced_svg));
        assert!(!response_has_markup_document(
            xml_type,
            "<doc><script>alert(1)</script></doc>"
        ));
    }
    assert!(!response_has_markup_document(
        "image/svg+xml",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</svg>"
    ));
}

#[test]
fn xml_doctypes_and_recovery_documents_keep_browser_active_markup() {
    let xhtml_doctype = concat!(
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" ",
        "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">",
        "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body>&nbsp;</body></html>"
    );
    let svg_doctype = concat!(
        "<!DOCTYPE svg PUBLIC \"-//W3C//DTD SVG 1.1//EN\" ",
        "\"http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd\">",
        "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script></svg>"
    );
    let malformed_xhtml = concat!(
        "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body>",
        "<script>alert(1)</script><broken></body></html>"
    );

    assert!(response_has_markup_document(
        "application/xhtml+xml",
        xhtml_doctype
    ));
    assert!(response_has_markup_document("image/svg+xml", svg_doctype));
    assert!(response_has_markup_document(
        "application/xhtml+xml",
        malformed_xhtml
    ));
}

#[test]
fn xml_response_types_at_ten_thousand_depth_use_bounded_recovery() {
    let deep = "<n>".repeat(10_000);
    let close = "</n>".repeat(10_000);
    let fixtures = [
        (
            "application/xml",
            format!(
                "<root><script xmlns=\"http://www.w3.org/1999/xhtml\">alert(1)</script>{deep}{close}</root>"
            ),
        ),
        (
            "application/xhtml+xml",
            format!(
                "<html xmlns=\"http://www.w3.org/1999/xhtml\"><body><script>alert(1)</script>{deep}{close}</body></html>"
            ),
        ),
        (
            "image/svg+xml",
            format!(
                "<svg xmlns=\"http://www.w3.org/2000/svg\"><script>alert(1)</script>{deep}{close}</svg>"
            ),
        ),
    ];

    for (content_type, body) in fixtures {
        assert!(
            response_has_markup_document(content_type, &body),
            "{content_type} should use its active markup prefix after depth overflow"
        );
    }
}

#[test]
fn test_is_javascript_content_type() {
    // Executable-JavaScript bodies: run as script, never HTML-parsed.
    assert!(is_javascript_content_type("application/javascript"));
    assert!(is_javascript_content_type("text/javascript; charset=utf-8"));
    assert!(is_javascript_content_type("application/ecmascript"));
    assert!(is_javascript_content_type("text/ecmascript"));
    assert!(is_javascript_content_type("application/x-javascript"));
    // Not JS: HTML, structured data, and the sniffable grey-zone types that
    // browsers CAN render as HTML — these must stay eligible for HTML evidence.
    assert!(!is_javascript_content_type("text/html"));
    assert!(!is_javascript_content_type("application/json"));
    assert!(!is_javascript_content_type("text/plain"));
    assert!(!is_javascript_content_type("image/svg+xml"));
    assert!(!is_javascript_content_type(""));
}

#[test]
fn test_is_xss_scannable_content_type_allow_list() {
    assert!(is_xss_scannable_content_type("text/html"));
    assert!(is_xss_scannable_content_type("application/json"));
    assert!(is_xss_scannable_content_type("application/javascript"));
    assert!(is_xss_scannable_content_type("application/xml"));
    assert!(is_xss_scannable_content_type("application/atom+xml"));
    assert!(is_xss_scannable_content_type(
        "text/javascript; charset=utf-8"
    ));
    assert!(is_xss_scannable_content_type("image/svg+xml"));
}

#[test]
fn test_is_xss_scannable_content_type_deny_list() {
    assert!(!is_xss_scannable_content_type("image/png"));
    assert!(!is_xss_scannable_content_type("application/octet-stream"));
    assert!(!is_xss_scannable_content_type("invalid"));
}

#[test]
fn test_content_type_is_inert_data_deny_renders_as_data() {
    // Structured data and binary types: a reflected payload is never parsed
    // as markup, so these are inert.
    assert!(content_type_is_inert_data("application/json"));
    assert!(content_type_is_inert_data(
        "application/json; charset=utf-8"
    ));
    assert!(content_type_is_inert_data("text/json"));
    assert!(content_type_is_inert_data("text/csv"));
    assert!(content_type_is_inert_data("application/octet-stream"));
    assert!(content_type_is_inert_data("application/vnd.api+json"));
    assert!(content_type_is_inert_data("application/problem+json"));
    assert!(content_type_is_inert_data("image/png"));
    assert!(content_type_is_inert_data("font/woff2"));
    assert!(content_type_is_inert_data("video/mp4"));
}

#[test]
fn test_content_type_is_inert_data_keeps_executable_and_sniffable() {
    // Markup, script, and sniffable/empty types stay scannable — treating
    // them as inert would drop real findings (JSONP, sniffed text/plain,
    // SVG inline scripts).
    assert!(!content_type_is_inert_data("text/html"));
    assert!(!content_type_is_inert_data("application/xhtml+xml"));
    assert!(!content_type_is_inert_data("image/svg+xml"));
    assert!(!content_type_is_inert_data("application/xml"));
    assert!(!content_type_is_inert_data("application/atom+xml"));
    assert!(!content_type_is_inert_data("application/javascript"));
    assert!(!content_type_is_inert_data(
        "text/javascript; charset=utf-8"
    ));
    assert!(!content_type_is_inert_data("text/plain"));
    assert!(!content_type_is_inert_data(""));
    assert!(!content_type_is_inert_data("invalid"));
}

#[test]
fn test_is_xss_scannable_content_type_text_plain_allowed() {
    assert!(is_xss_scannable_content_type("text/plain"));
    assert!(is_xss_scannable_content_type("text/plain; charset=utf-8"));
}

#[test]
fn test_build_preflight_request_get_sets_range_and_headers() {
    let mut target = parse_target("https://example.com/path").unwrap();
    target.headers = vec![("X-Test".to_string(), "1".to_string())];
    target.user_agent = Some("Dalfox-Test-UA".to_string());
    target.cookies = vec![("sid".to_string(), "abc".to_string())];

    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_preflight_request(&client, &target, false, Some(128))
        .build()
        .expect("request should build");

    assert_eq!(req.method(), reqwest::Method::GET);
    assert_eq!(
        req.headers()
            .get("Range")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "bytes=0-127"
    );
    assert_eq!(
        req.headers()
            .get("X-Test")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "1"
    );
    assert_eq!(
        req.headers()
            .get("User-Agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or(""),
        "Dalfox-Test-UA"
    );
    assert!(
        req.headers().get("Cookie").is_some(),
        "cookies should be auto-attached"
    );
}

#[test]
fn test_build_preflight_request_head_ignores_range() {
    let target = parse_target("https://example.com/path").unwrap();
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_preflight_request(&client, &target, true, Some(128))
        .build()
        .expect("request should build");

    assert_eq!(req.method(), reqwest::Method::HEAD);
    assert!(
        req.headers().get("Range").is_none(),
        "HEAD preflight should not set Range header"
    );
}

#[test]
fn user_accept_encoding_header_is_dropped_to_keep_decompression() {
    // A user-supplied Accept-Encoding (-H or raw-request import) disables
    // reqwest's transparent decompression, so the body returns as raw gzip/br
    // bytes and every reflection/marker check silently fails. It must be dropped
    // while unrelated headers are preserved.
    let mut target = parse_target("https://example.com/path").unwrap();
    target.headers = vec![
        ("Accept-Encoding".to_string(), "gzip".to_string()),
        ("X-Keep".to_string(), "1".to_string()),
    ];
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_preflight_request(&client, &target, false, None)
        .build()
        .expect("request should build");
    assert!(
        req.headers().get("Accept-Encoding").is_none(),
        "user Accept-Encoding must be dropped so decompression stays on"
    );
    assert_eq!(
        req.headers().get("X-Keep").and_then(|v| v.to_str().ok()),
        Some("1"),
        "unrelated user headers must be preserved"
    );
}

// retry policy (decide_retry / next_backoff_ms)

#[test]
fn backoff_is_exponential_and_capped() {
    // base 1000 => 1s, 2s, 4s, 8s, 16s, then clamp at 32s? no: cap is 30s.
    assert_eq!(next_backoff_ms(1000, 0), 1000);
    assert_eq!(next_backoff_ms(1000, 1), 2000);
    assert_eq!(next_backoff_ms(1000, 2), 4000);
    assert_eq!(next_backoff_ms(1000, 3), 8000);
    assert_eq!(next_backoff_ms(1000, 4), 16000);
    // 2^5 * 1000 = 32000 -> clamped to the 30s ceiling.
    assert_eq!(next_backoff_ms(1000, 5), BACKOFF_CAP_MS);
    // shift saturates at BACKOFF_SHIFT_CAP, then the cap holds.
    assert_eq!(next_backoff_ms(1000, 99), BACKOFF_CAP_MS);
    // base of 0 is floored to 1ms so a request still makes progress.
    assert_eq!(next_backoff_ms(0, 0), 1);
}

#[test]
fn retry_429_always_even_when_transient_disabled() {
    // --retries 0 (transient off) must still retry 429 up to MAX_429_RETRIES.
    let st = RetryState::default();
    let d = decide_retry(SendOutcome::Status(429), st, 0, 1000, None);
    assert_eq!(
        d,
        RetryDecision::Sleep {
            ms: 1000,
            rate_limited: true
        }
    );
}

#[test]
fn retry_429_honors_retry_after_capped() {
    let st = RetryState::default();
    // Retry-After 5s is used verbatim.
    let d = decide_retry(SendOutcome::Status(429), st, 0, 1000, Some(5000));
    assert_eq!(
        d,
        RetryDecision::Sleep {
            ms: 5000,
            rate_limited: true
        }
    );
    // A huge Retry-After is clamped to the ceiling.
    let d = decide_retry(SendOutcome::Status(429), st, 0, 1000, Some(10 * 60 * 1000));
    assert_eq!(
        d,
        RetryDecision::Sleep {
            ms: BACKOFF_CAP_MS,
            rate_limited: true
        }
    );
}

#[test]
fn retry_429_zero_retry_after_falls_back_to_backoff() {
    // A `Retry-After: 0` (or a past HTTP-date, which parses to 0) must NOT sleep
    // 0ms and re-send immediately — that turned each 429 into a back-to-back
    // retry burst. It should fall back to the exponential backoff for this
    // attempt instead.
    let st = RetryState::default();
    let d = decide_retry(SendOutcome::Status(429), st, 0, 1000, Some(0));
    assert_eq!(
        d,
        RetryDecision::Sleep {
            ms: next_backoff_ms(1000, 0),
            rate_limited: true
        }
    );
    // Still rate-limited semantics, and the backoff grows with prior 429s.
    let st = RetryState {
        rl_done: 2,
        tr_done: 0,
    };
    let d = decide_retry(SendOutcome::Status(429), st, 0, 1000, Some(0));
    assert_eq!(
        d,
        RetryDecision::Sleep {
            ms: next_backoff_ms(1000, 2),
            rate_limited: true
        }
    );
}

#[test]
fn retry_429_stops_after_budget() {
    let st = RetryState {
        rl_done: MAX_429_RETRIES,
        tr_done: 0,
    };
    assert_eq!(
        decide_retry(SendOutcome::Status(429), st, 0, 1000, None),
        RetryDecision::Stop
    );
}

#[test]
fn transient_retries_are_opt_in() {
    let st = RetryState::default();
    // Default budget 0 => 5xx and network errors are NOT retried.
    assert_eq!(
        decide_retry(SendOutcome::Status(503), st, 0, 1000, None),
        RetryDecision::Stop
    );
    assert_eq!(
        decide_retry(SendOutcome::TransientError, st, 0, 1000, None),
        RetryDecision::Stop
    );
    // With a budget of 2, both are retried with exponential backoff.
    assert_eq!(
        decide_retry(SendOutcome::Status(503), st, 2, 1000, None),
        RetryDecision::Sleep {
            ms: 1000,
            rate_limited: false
        }
    );
    assert_eq!(
        decide_retry(SendOutcome::TransientError, st, 2, 500, None),
        RetryDecision::Sleep {
            ms: 500,
            rate_limited: false
        }
    );
}

#[test]
fn transient_retries_respect_budget_and_advance_backoff() {
    // Second transient retry (tr_done=1) uses the next backoff step.
    let st = RetryState {
        rl_done: 0,
        tr_done: 1,
    };
    assert_eq!(
        decide_retry(SendOutcome::Status(500), st, 2, 1000, None),
        RetryDecision::Sleep {
            ms: 2000,
            rate_limited: false
        }
    );
    // Budget exhausted (tr_done == max) => stop.
    let st = RetryState {
        rl_done: 0,
        tr_done: 2,
    };
    assert_eq!(
        decide_retry(SendOutcome::Status(500), st, 2, 1000, None),
        RetryDecision::Stop
    );
}

#[test]
fn success_and_fatal_never_retry() {
    let st = RetryState::default();
    assert_eq!(
        decide_retry(SendOutcome::Status(200), st, 5, 1000, None),
        RetryDecision::Stop
    );
    // 4xx (other than 429) is a real answer, not a retryable failure.
    assert_eq!(
        decide_retry(SendOutcome::Status(404), st, 5, 1000, None),
        RetryDecision::Stop
    );
    assert_eq!(
        decide_retry(SendOutcome::FatalError, st, 5, 1000, None),
        RetryDecision::Stop
    );
}

#[test]
fn parse_retry_after_accepts_seconds_and_http_date() {
    use reqwest::header::HeaderMap;
    let with = |val: &str| {
        let mut h = HeaderMap::new();
        h.insert("retry-after", val.parse().unwrap());
        parse_retry_after_ms(&h)
    };
    // delta-seconds form (unchanged).
    assert_eq!(with("120"), Some(120_000));
    // HTTP-date form (IMF-fixdate) — previously ignored, falling back to a fast
    // exponential backoff and burning the 429 retry budget.
    let future = with("Wed, 21 Oct 2099 07:28:00 GMT").expect("future HTTP-date must parse");
    assert!(
        future > 0,
        "future date should yield a positive wait, got {future}"
    );
    // A past date means "retry now": 0ms, not None.
    assert_eq!(with("Wed, 21 Oct 1999 07:28:00 GMT"), Some(0));
    // Unparseable -> None so the caller falls back to exponential backoff.
    assert_eq!(with("not-a-date"), None);
}

#[test]
fn parse_http_date_retry_ms_handles_future_past_and_invalid_dates() {
    let future = parse_http_date_retry_ms("Wed, 21 Oct 2099 07:28:00 GMT")
        .expect("future HTTP-date must parse");
    assert!(future > 0, "future date should yield a positive wait");
    assert_eq!(
        parse_http_date_retry_ms("Wed, 21 Oct 1999 07:28:00 GMT"),
        Some(0)
    );
    assert_eq!(parse_http_date_retry_ms("not a date"), None);
}

#[test]
fn parse_http_date_retry_ms_ignores_weekday() {
    // 21 October 2099 is a Wednesday, but a weekday typo must not discard the
    // server's otherwise valid retry hint.
    assert!(parse_http_date_retry_ms("Mon, 21 Oct 2099 07:28:00 GMT").is_some_and(|ms| ms > 0));
    assert!(parse_http_date_retry_ms("21 Oct 2099 07:28:00 GMT").is_some_and(|ms| ms > 0));
}

/// Spawn a one-shot localhost server that replies with `body` and return its
/// URL. Used to exercise the real `reqwest::Response::chunk()` read path.
async fn serve_once(body: Vec<u8>) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut scratch = [0u8; 1024];
            let _ = sock.read(&mut scratch).await; // drain the request line/headers
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = sock.write_all(header.as_bytes()).await;
            let _ = sock.write_all(&body).await;
            let _ = sock.flush().await;
        }
    });
    format!("http://{addr}/")
}

#[tokio::test]
async fn test_read_body_capped_returns_small_body_whole() {
    crate::ensure_crypto_provider();
    let url = serve_once(b"hello world".to_vec()).await;
    let resp = reqwest::Client::new().get(&url).send().await.unwrap();
    let body = read_body_capped(resp, 1024).await.unwrap();
    assert_eq!(body, "hello world");
}

#[tokio::test]
async fn test_read_body_capped_truncates_oversized_body() {
    crate::ensure_crypto_provider();
    // 20-byte body, 10-byte cap: exactly the first 10 bytes come back and the
    // rest of the stream is dropped (no unbounded buffering).
    let url = serve_once(b"0123456789ABCDEFGHIJ".to_vec()).await;
    let resp = reqwest::Client::new().get(&url).send().await.unwrap();
    let body = read_body_capped(resp, 10).await.unwrap();
    assert_eq!(body, "0123456789");
}

#[test]
fn test_scraper_parse_error_collection_stays_disabled() {
    // Companion bound to MAX_RESPONSE_BODY_BYTES. The byte cap limits what we
    // READ; this limits what PARSING those bytes can cost.
    //
    // scraper's default features include `errors`, which makes every `Html`
    // retain one heap-allocated message per tokenizer parse error for the life
    // of the document. That vec grows with the number of MALFORMED characters
    // rather than with body size, so a body of `<` or NUL bytes costs one
    // allocation per byte: at our 16 MiB cap that measured ~16.7M allocations
    // and 1-2 GB of RSS from a 521 KB gzipped response. Nothing reads
    // `Html::errors`, so the feature is pure overhead — but a plain
    // `scraper = "0.27"` silently turns it back on, and the cost is invisible
    // until someone points a bomb at us. Pin it here.
    let manifest = include_str!("../../../Cargo.toml");
    let dep = manifest
        .lines()
        .find(|l| l.starts_with("scraper "))
        .expect("scraper dependency line in Cargo.toml");
    assert!(
        dep.contains("default-features = false"),
        "scraper must keep default-features off (its `errors` feature is an \
         unbounded per-parse-error allocation on hostile bodies); found: {dep}"
    );
}

#[tokio::test]
async fn test_read_body_capped_handles_utf8_split_at_cap() {
    crate::ensure_crypto_provider();
    // Body is "a" + 'é' (0x61, 0xC3, 0xA9). A 2-byte cap lands inside the
    // multi-byte codepoint; from_utf8_lossy must replace it instead of
    // panicking on a non-char-boundary slice.
    let url = serve_once(vec![0x61, 0xC3, 0xA9]).await;
    let resp = reqwest::Client::new().get(&url).send().await.unwrap();
    let body = read_body_capped(resp, 2).await.unwrap();
    assert_eq!(body, "a\u{FFFD}");
}

/// Reply with headers promising `Content-Length: 100000`, then close after a
/// few bytes: the failure surfaces mid-body, not at `send()`.
async fn serve_truncated_body() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut scratch = [0u8; 1024];
            let _ = sock.read(&mut scratch).await;
            let _ = sock
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 100000\r\nConnection: close\r\n\r\n<html>partial",
                )
                .await;
            let _ = sock.flush().await;
        }
    });
    format!("http://{addr}/")
}

#[tokio::test]
async fn read_body_counted_counts_a_mid_body_failure() {
    crate::ensure_crypto_provider();
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let c = counter.clone();
    crate::REQUEST_FAILURE_COUNT_JOB
        .scope(counter, async move {
            // The plain reader is shared with non-scan callers (OOB poll,
            // session probe) and must not count.
            let url = serve_truncated_body().await;
            let resp = reqwest::Client::new().get(&url).send().await.unwrap();
            assert!(read_body(resp).await.is_err());
            assert_eq!(c.load(std::sync::atomic::Ordering::Relaxed), 0);

            let url = serve_truncated_body().await;
            let resp = reqwest::Client::new().get(&url).send().await.unwrap();
            assert!(read_body_counted(resp).await.is_err());
            assert_eq!(
                c.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "a body that dies mid-read is a payload sent but never tested"
            );
        })
        .await;
}

#[test]
fn test_content_type_is_never_markup_covers_text_plain() {
    // `text/plain` stays out of the plain deny-list (that list is consulted
    // where a `text/plain` body still has to be treated as live), but it is
    // inert here. Per the MIME Sniffing standard a *supplied* `text/plain` can
    // never become `text/html`: sniffing to HTML requires an absent or
    // `unknown`/`*/*` type. Confirmed against real Chrome — the same
    // `<h1 id=marker>` + `<script>` body was HTML-parsed as `text/html` and not
    // parsed under any `text/plain` spelling, with or without `nosniff`.
    assert!(!content_type_is_inert_data("text/plain"));
    for ct in [
        "text/plain",
        "text/plain; charset=utf-8",
        "text/plain; charset=windows-1252",
        "TEXT/PLAIN",
    ] {
        assert!(
            content_type_is_never_markup(ct),
            "{ct} must be inert — no browser HTML-parses a supplied text/plain"
        );
    }
}

#[test]
fn test_a_typeless_response_is_still_treated_as_live() {
    // The carve-out: an absent or empty content-type is exactly the case the
    // standard *does* sniff, and sniffing an unknown type can produce
    // `text/html`. Widening `text/plain` must not widen this.
    assert!(!content_type_is_never_markup(""));
}

#[test]
fn test_content_type_is_never_markup_keeps_live_types_live() {
    // A type whose body may contain active markup must reach the body-aware
    // gate. XML is conditional on namespace and well-formedness.
    for ct in [
        "text/html",
        "application/xhtml+xml",
        "image/svg+xml",
        "application/xml",
        "application/atom+xml",
        "application/javascript",
        "text/javascript",
    ] {
        assert!(
            !content_type_is_never_markup(ct),
            "{ct} must stay scannable"
        );
    }
    assert!(!content_type_is_never_markup(""));
}

#[test]
fn test_content_type_is_never_markup_is_superset() {
    // Whatever the plain version calls inert stays inert here, so this gate can
    // never *lose* a suppression the plain one would have made.
    for ct in ["application/json", "text/csv", "image/png", "font/woff2"] {
        assert!(content_type_is_never_markup(ct));
    }
}

// build_body_request_base: captured Content-Type suppression

#[test]
fn build_body_request_base_drops_inherited_content_type() {
    // A body injector/probe sets the injected body's Content-Type itself, and
    // reqwest appends. A Content-Type inherited from an imported (raw-http/HAR)
    // target's headers must be dropped here so it can't survive as a duplicate
    // first value the server frames the body with. Every "build a new body in
    // format X" sender (the url_inject injectors and the discovery/mining body
    // probes) routes through this helper to avoid that class of drift.
    let mut target = parse_target("https://example.com/path").unwrap();
    target.headers = vec![
        (
            "Content-Type".to_string(),
            "multipart/form-data; boundary=----OLD".to_string(),
        ),
        ("X-Keep".to_string(), "1".to_string()),
    ];
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_body_request_base(
        &client,
        &target,
        reqwest::Method::POST,
        target.url.clone(),
        Some("a=b".to_string()),
    )
    .build()
    .expect("request should build");

    assert!(
        req.headers().get(reqwest::header::CONTENT_TYPE).is_none(),
        "the inherited Content-Type must be dropped so the caller's is the only one"
    );
    assert_eq!(
        req.headers().get("X-Keep").and_then(|v| v.to_str().ok()),
        Some("1"),
        "unrelated inherited headers must be preserved"
    );
}

#[test]
fn build_request_keeps_inherited_content_type() {
    // The plain builder (query/path/header injection re-sends the original body
    // verbatim) must NOT drop the captured Content-Type — only the body-format
    // senders do.
    let mut target = parse_target("https://example.com/path").unwrap();
    target.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_request(
        &client,
        &target,
        reqwest::Method::POST,
        target.url.clone(),
        target.data.clone(),
    )
    .build()
    .expect("request should build");
    assert_eq!(
        req.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json"),
    );
}

#[tokio::test]
async fn send_counted_counts_a_request_that_never_answers() {
    // Scoped to the per-job task-local so the assertion is isolated from the
    // process-wide counter the rest of the suite shares.
    let counter = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let c = counter.clone();
    crate::REQUEST_FAILURE_COUNT_JOB
        .scope(counter.clone(), async move {
            // Bind then drop a listener: the port is closed, but was definitely
            // free, so a connection there cannot succeed.
            let dead_listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind dead listener");
            let dead_port = dead_listener.local_addr().expect("dead addr").port();
            drop(dead_listener);

            // Explicit: reqwest resolves the rustls provider when a `Client`
            // is built, and this test must not depend on some earlier test in
            // the binary having installed it first.
            crate::ensure_crypto_provider();
            let client = reqwest::Client::new();
            let dead = format!("http://127.0.0.1:{dead_port}/");
            assert!(
                send_counted(client.get(&dead)).await.is_err(),
                "a closed port must not answer"
            );
            assert_eq!(
                c.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "a request that never reached the target must be counted"
            );

            // A request that does answer must not be counted. Served by axum
            // rather than a hand-rolled socket: a raw one-shot responder races
            // the client's connection handling differently across platforms
            // (it failed on Windows).
            let live_listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind live listener");
            let live_addr = live_listener.local_addr().expect("live addr");
            tokio::spawn(async move {
                let app = axum::Router::new().route("/", axum::routing::get(|| async { "ok" }));
                let _ = axum::serve(live_listener, app).await;
            });
            let live = format!("http://{live_addr}/");
            assert!(
                send_counted(client.get(&live)).await.is_ok(),
                "the live server must answer"
            );
            assert_eq!(
                c.load(std::sync::atomic::Ordering::Relaxed),
                1,
                "a successful request must not bump the failure counter"
            );
        })
        .await;
}

// header overrides replace rather than append

#[test]
fn apply_header_overrides_replaces_a_same_named_target_header() {
    // reqwest's `.header()` appends. When the injected/probed value landed
    // *second*, a server that reads the first value of a repeated header never
    // saw the payload at all: the request looked delivered, nothing reflected,
    // and the parameter read as clean. The override must be the only value.
    let mut target = parse_target("https://example.com/").unwrap();
    target.headers = vec![
        (
            "Referer".to_string(),
            "https://original.example/".to_string(),
        ),
        ("X-Keep".to_string(), "1".to_string()),
    ];
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let base = build_request(
        &client,
        &target,
        reqwest::Method::GET,
        target.url.clone(),
        None,
    );
    let req = apply_header_overrides(base, &[("Referer".to_string(), "PAYLOAD".to_string())])
        .build()
        .expect("request should build");

    let seen: Vec<&str> = req
        .headers()
        .get_all("referer")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(
        seen,
        vec!["PAYLOAD"],
        "the override must replace the captured Referer, not ride behind it"
    );
    assert_eq!(
        req.headers().get("X-Keep").and_then(|v| v.to_str().ok()),
        Some("1"),
        "unrelated headers are untouched"
    );
}

#[test]
fn apply_header_overrides_keeps_the_last_entry_for_a_repeated_name() {
    crate::ensure_crypto_provider();
    let target = parse_target("https://example.com/").unwrap();
    let client = reqwest::Client::new();
    let base = build_request(
        &client,
        &target,
        reqwest::Method::GET,
        target.url.clone(),
        None,
    );
    let req = apply_header_overrides(
        base,
        &[
            ("X-Probe".to_string(), "first".to_string()),
            ("X-Probe".to_string(), "second".to_string()),
        ],
    )
    .build()
    .expect("request should build");

    let seen: Vec<&str> = req
        .headers()
        .get_all("x-probe")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(seen, vec!["second"], "override semantics: last entry wins");
}

#[test]
fn a_user_agent_is_never_sent_twice() {
    // `--user-agent X` is deliberately recorded in BOTH `target.headers` (so the
    // header-reflection probe enumerates it) and `target.user_agent` (which
    // drives the common sweep). The wire must still carry one `User-Agent`.
    let mut target = parse_target("https://example.com/").unwrap();
    target.headers = vec![("User-Agent".to_string(), "dalfox-ua".to_string())];
    target.user_agent = Some("dalfox-ua".to_string());
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_request(
        &client,
        &target,
        reqwest::Method::GET,
        target.url.clone(),
        None,
    )
    .build()
    .expect("request should build");

    assert_eq!(
        req.headers().get_all("user-agent").iter().count(),
        1,
        "one User-Agent on the wire"
    );
}

#[test]
fn an_explicit_user_agent_beats_a_captured_one() {
    // raw-http/HAR imports carry the captured UA in `target.headers`. An
    // explicit `--user-agent` must win outright rather than trail it as a
    // second value the server may ignore.
    let mut target = parse_target("https://example.com/").unwrap();
    target.headers = vec![("User-Agent".to_string(), "captured-from-har".to_string())];
    target.user_agent = Some("explicit-override".to_string());
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_request(
        &client,
        &target,
        reqwest::Method::GET,
        target.url.clone(),
        None,
    )
    .build()
    .expect("request should build");

    let seen: Vec<&str> = req
        .headers()
        .get_all("user-agent")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(seen, vec!["explicit-override"]);
}

#[test]
fn an_explicit_cookie_header_replaces_a_captured_one() {
    // Documented precedence: an explicit cookie override wins over a Cookie
    // captured into `target.headers`. Appending sent both, and a server that
    // reads the first never saw the injected cookie value.
    let mut target = parse_target("https://example.com/").unwrap();
    target.headers = vec![("Cookie".to_string(), "sid=original".to_string())];
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let req = build_request_with_cookie(
        &client,
        &target,
        reqwest::Method::GET,
        target.url.clone(),
        None,
        Some("sid=PAYLOAD".to_string()),
    )
    .build()
    .expect("request should build");

    let seen: Vec<&str> = req
        .headers()
        .get_all("cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(seen, vec!["sid=PAYLOAD"]);
}

#[test]
fn an_unparsable_override_still_surfaces_as_a_builder_error() {
    // The replace path goes through `HeaderName`/`HeaderValue` parsing. A name
    // reqwest cannot parse must keep failing at build/send time rather than
    // being silently dropped.
    crate::ensure_crypto_provider();
    let target = parse_target("https://example.com/").unwrap();
    let client = reqwest::Client::new();
    let base = build_request(
        &client,
        &target,
        reqwest::Method::GET,
        target.url.clone(),
        None,
    );
    let built =
        apply_header_overrides(base, &[("Bad Header".to_string(), "x".to_string())]).build();
    assert!(
        built.is_err(),
        "an invalid header name must not be swallowed"
    );
}

#[test]
fn is_same_origin_compares_scheme_host_and_port() {
    let u = |s: &str| url::Url::parse(s).unwrap();
    assert!(is_same_origin(
        &u("https://example.com/a"),
        &u("https://example.com/b?x=1")
    ));
    // Implicit and explicit default ports are the same origin.
    assert!(is_same_origin(
        &u("https://example.com/a"),
        &u("https://example.com:443/b")
    ));
    for (a, b) in [
        ("https://example.com/a", "https://evil.example/b"),
        ("https://example.com/a", "http://example.com/b"),
        ("https://example.com/a", "https://example.com:8443/b"),
        // Same scheme, different port: a different service on the same host.
        ("http://example.com:8765/a", "http://example.com:9988/b"),
    ] {
        assert!(!is_same_origin(&u(a), &u(b)), "{a} vs {b}");
    }
}

#[test]
fn same_origin_or_tls_upgrade_allows_only_the_default_port_http_to_https_hop() {
    let u = |s: &str| url::Url::parse(s).unwrap();

    // Everything same-origin still passes...
    assert!(same_origin_or_tls_upgrade(
        &u("https://example.com/page"),
        &u("https://example.com/login")
    ));
    // ...plus the "page over HTTP, form posts over TLS" shape this exists for.
    assert!(same_origin_or_tls_upgrade(
        &u("http://example.com/page"),
        &u("https://example.com/login")
    ));
    assert!(same_origin_or_tls_upgrade(
        &u("http://example.com:80/page"),
        &u("https://example.com:443/login")
    ));

    for (page, dest, why) in [
        (
            "https://example.com/page",
            "http://example.com/login",
            "a TLS downgrade would walk credentials onto plaintext",
        ),
        (
            "http://example.com/page",
            "https://evil.example/login",
            "a different host is foreign however the scheme changes",
        ),
        (
            "http://example.com:8080/page",
            "https://example.com/login",
            "the carve-out is only for the default port pair",
        ),
        (
            "http://example.com/page",
            "https://example.com:8443/login",
            "likewise on the destination side",
        ),
        (
            "http://example.com:8765/page",
            "http://example.com:9988/login",
            "a same-scheme port hop is a different service, carve-out or not",
        ),
        (
            "http://example.com/page",
            "https://example.com.evil/login",
            "a suffix-extended host is a different host",
        ),
        (
            "http://example.com/page",
            "https://evil.example\\@example.com/login",
            "an authority-confusing spelling resolves to the host before the backslash",
        ),
    ] {
        assert!(
            !same_origin_or_tls_upgrade(&u(page), &u(dest)),
            "{page} -> {dest} must be refused: {why}"
        );
    }
}

/// The gate both form-parsing paths now share. Covers what neither
/// `check_form_discovery` nor `xss_blind::blind_scan_forms_with` can assert
/// end to end without standing up a TLS listener.
#[test]
fn resolve_probeable_form_action_gates_the_destination() {
    let page = url::Url::parse("http://example.com/page").unwrap();
    let probe = |action: &str| {
        crate::utils::http::resolve_probeable_form_action(&page, action).map(|u| u.to_string())
    };

    // Empty and "#" actions submit back to the page itself.
    assert_eq!(probe(""), Some("http://example.com/page".to_string()));
    assert_eq!(probe("#"), Some("http://example.com/page".to_string()));
    // Relative and absolute same-origin actions resolve normally.
    assert_eq!(
        probe("/login"),
        Some("http://example.com/login".to_string())
    );
    assert_eq!(
        probe("http://example.com/login"),
        Some("http://example.com/login".to_string())
    );
    // The upgrade this carve-out exists for.
    assert_eq!(
        probe("https://example.com/login"),
        Some("https://example.com/login".to_string())
    );

    for action in [
        "https://attacker.example/collect",
        "http://example.com:8443/collect",
        // Authority terminated by a backslash: resolves to `attacker.example`,
        // which a textual check against the page URL would miss.
        "https://attacker.example\\@example.com/collect",
        "//attacker.example/collect",
    ] {
        assert_eq!(probe(action), None, "action {action} must be skipped");
    }

    // A TLS page must not be talked back down to plaintext.
    let tls_page = url::Url::parse("https://example.com/page").unwrap();
    assert_eq!(
        crate::utils::http::resolve_probeable_form_action(&tls_page, "http://example.com/login"),
        None
    );
}

#[test]
fn is_attachment_reads_raw_utf8_filenames() {
    use reqwest::header::{CONTENT_DISPOSITION, HeaderMap, HeaderValue};
    let mut h = HeaderMap::new();
    h.insert(
        CONTENT_DISPOSITION,
        HeaderValue::from_bytes("attachment; filename=\"메모.html\"".as_bytes()).unwrap(),
    );
    assert!(is_attachment(&h));
    h.insert(CONTENT_DISPOSITION, HeaderValue::from_static("inline"));
    assert!(!is_attachment(&h));
}

#[test]
fn a_response_that_runs_no_script_is_told_by_its_headers() {
    let runs_no_script_with = |headers: &[(&str, &str)]| {
        let mut map = reqwest::header::HeaderMap::new();
        for (name, value) in headers {
            let name = reqwest::header::HeaderName::from_bytes(name.as_bytes()).unwrap();
            map.append(name, value.parse().unwrap());
        }
        runs_no_script(&map)
    };
    const HTML: (&str, &str) = ("content-type", "text/html");
    const CSP: &str = "content-security-policy";
    for headers in [
        &[HTML, ("content-disposition", "attachment; filename=a.html")][..],
        &[HTML, (CSP, "sandbox")],
        &[HTML, (CSP, "default-src 'self'; Sandbox allow-forms")],
        // Each policy has to allow it.
        &[HTML, (CSP, "sandbox allow-scripts, sandbox")],
        &[HTML, (CSP, "sandbox allow-scripts"), (CSP, "sandbox")],
        &[("x-content-type-options", "NoSniff")],
        &[("content-type", ""), ("x-content-type-options", "nosniff")],
        // Only the first word counts.
        &[("x-content-type-options", "nosniff, nosniff")],
    ] {
        assert!(runs_no_script_with(headers), "{headers:?}");
    }
    for headers in [
        &[HTML][..],
        &[],
        &[HTML, ("x-content-type-options", "nosniff")],
        &[HTML, (CSP, "sandbox allow-same-origin allow-scripts")],
        // The second of a name does not count.
        &[HTML, (CSP, "sandbox allow-scripts; sandbox")],
        &[HTML, (CSP, "default-src 'self'")],
        // This one only tells.
        &[HTML, ("content-security-policy-report-only", "sandbox")],
        // The policy of the page that loads it counts for a script.
        &[("content-type", "text/javascript"), (CSP, "sandbox")],
    ] {
        assert!(!runs_no_script_with(headers), "{headers:?}");
    }
}
