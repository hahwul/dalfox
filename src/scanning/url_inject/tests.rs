use super::*;
use url::Url;

fn make_url(u: &str) -> Url {
    Url::parse(u).expect("valid url")
}

#[test]
fn test_query_injection_replace() {
    let base = make_url("https://example.com/path?a=1&b=2");
    let param = Param::new("a", "1", Location::Query);
    let out = build_injected_url(&base, &param, "PAY");
    assert!(out.contains("a=PAY"));
    assert!(out.contains("b=2"));
}

#[test]
fn test_query_injection_append() {
    let base = make_url("https://example.com/path");
    let param = Param::new("q", "", Location::Query);
    let out = build_injected_url(&base, &param, "X");
    assert!(out.contains("q=X"));
}

#[test]
fn test_query_injection_on_fragmented_url_reaches_server() {
    // A target URL with a fragment (and no real query) must still get the
    // injected pair into the *query*, not the fragment. Regression: the prefix
    // was cut at the first '?' anywhere in the serialized URL, which for these
    // shapes is absent or lives inside the fragment, so the pair landed in the
    // re-emitted fragment and the server saw no query at all.
    for base_str in [
        "https://example.com/a/b#section",         // fragment, no '?' in it
        "https://example.com/a/b#x?y=z",           // fragment containing a '?'
        "https://example.com/search#/route?tab=1", // SPA hash router
    ] {
        let base = make_url(base_str);
        let param = Param::new("q", "", Location::Query);
        let out = build_injected_url(&base, &param, "PAY");
        let parsed = Url::parse(&out).expect("parseable");
        assert_eq!(
            parsed.query(),
            Some("q=PAY"),
            "payload must reach the server as a query for base {base_str:?}, got {out:?}"
        );
    }
}

#[test]
fn test_query_injection_with_query_and_fragment_appends_to_query() {
    // Control: a real query present means the '?' split is already correct, and
    // the fragment must be preserved untouched at the end.
    let base = make_url("https://example.com/a/b?c=d#frag");
    let param = Param::new("q", "", Location::Query);
    let out = build_injected_url(&base, &param, "PAY");
    let parsed = Url::parse(&out).expect("parseable");
    assert_eq!(parsed.query(), Some("c=d&q=PAY"));
    assert_eq!(parsed.fragment(), Some("frag"));
}

#[test]
fn test_hpp_url_on_fragmented_url_reaches_server() {
    // Same defect in the HPP builder: the duplicated pairs must land in the
    // query even when the base URL carries a fragment.
    let base = make_url("https://example.com/a/b#section");
    let param = Param::new("q", "safe", Location::Query);
    let out = build_hpp_url(&base, &param, "PAY", HppPosition::Last).expect("query location");
    let parsed = Url::parse(&out).expect("parseable");
    assert_eq!(parsed.query(), Some("q=safe&q=PAY"));
    assert_eq!(parsed.fragment(), Some("section"));
}

#[test]
fn test_query_injection_preserves_existing_percent_encoding() {
    let base = make_url("https://example.com/path?q=seed");
    let param = Param::new("q", "seed", Location::Query);
    let out = build_injected_url(&base, &param, "%3Cimg%20src=x%3E");
    assert!(out.contains("q=%3Cimg%20src%3Dx%3E"));
    assert!(!out.contains("%253Cimg"));
}

#[test]
fn query_injection_preserves_literal_percent_sequences_in_other_values() {
    // `query_pairs()` returns decoded values. A literal "%2F" therefore
    // comes back from the source URL `other=%252F`; reusing the payload
    // encoder for that decoded value turns it into `/` on the next request.
    let base = make_url("https://example.com/path?other=%252F&q=seed");
    let param = Param::new("q", "seed", Location::Query);
    let out = build_injected_url(&base, &param, "PAY");
    let parsed = Url::parse(&out).expect("injected URL must parse");
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    assert_eq!(
        pairs,
        vec![("other".into(), "%2F".into()), ("q".into(), "PAY".into())]
    );
}

#[test]
fn hpp_injection_preserves_literal_percent_sequences() {
    let base = make_url("https://example.com/path?other=%252F&q=%252F");
    let param = Param::new("q", "%2F", Location::Query);
    let out = build_hpp_url(&base, &param, "PAY", HppPosition::Last)
        .expect("query params have HPP variants");
    let parsed = Url::parse(&out).expect("injected URL must parse");
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    assert_eq!(
        pairs,
        vec![
            ("other".into(), "%2F".into()),
            ("q".into(), "%2F".into()),
            ("q".into(), "PAY".into()),
        ]
    );
}

#[test]
fn query_injection_replaces_every_occurrence_of_a_duplicate_name() {
    // The scanner stores query params by name, so all wire occurrences must
    // carry the probe. Otherwise last-value servers never see it when the
    // first duplicate is changed.
    let base = make_url("https://example.com/path?q=first&q=last");
    let param = Param::new("q", "first", Location::Query);
    let out = build_injected_url(&base, &param, "PAY");
    let parsed = Url::parse(&out).expect("injected URL must parse");
    let values: Vec<String> = parsed
        .query_pairs()
        .filter(|(k, _)| k == "q")
        .map(|(_, v)| v.into_owned())
        .collect();

    assert_eq!(values, vec!["PAY", "PAY"]);
}

#[test]
fn test_query_injection_encodes_raw_spaces_without_plus() {
    let base = make_url("https://example.com/path?q=seed");
    let param = Param::new("q", "seed", Location::Query);
    let out = build_injected_url(&base, &param, "PAY LOAD");
    assert!(out.contains("q=PAY%20LOAD"));
}

#[test]
fn test_path_injection_basic() {
    let base = make_url("https://example.com/a/b/c");
    let param = Param::new("path_segment_1", "b", Location::Path);
    let out = build_injected_url(&base, &param, "PAY LOAD");
    // space should be %20
    assert!(out.contains("/a/PAY%20LOAD/c"));
}

#[test]
fn path_injection_preserves_empty_and_trailing_segments() {
    // Empty path segments and a trailing slash can select different routes.
    // Replacing one segment must keep the rest of the captured path intact.
    let base = make_url("https://example.com/a//b/");
    let param = Param::new("path_segment_0", "a", Location::Path);
    let out = build_injected_url(&base, &param, "PAY");
    let parsed = Url::parse(&out).expect("injected URL must parse");

    assert_eq!(parsed.path(), "/PAY//b/");
}

/// Only the space arm of the path-segment encoder was exercised. The rest of
/// the table encodes the characters that would otherwise *truncate or reshape*
/// the URL — `#` starts a fragment, `?` starts a query, `%` would corrupt the
/// following bytes, and CR/LF/TAB are request-splitting material. If any arm
/// regressed to a raw push the injected payload would silently land in a
/// different URL component than the path segment under test.
#[test]
fn test_path_injection_encodes_url_structural_characters() {
    let base = make_url("https://example.com/a/b/c");
    let param = Param::new("path_segment_1", "b", Location::Path);
    let out = build_injected_url(&base, &param, "x#y?z%w\nq\tr\ns");
    assert!(
        out.contains("%23") && out.contains("%3F") && out.contains("%25"),
        "#, ? and % must be percent-encoded, got: {out}"
    );
    assert!(
        out.contains("%0A") && out.contains("%09"),
        "LF and TAB must be percent-encoded, got: {out}"
    );
    // The payload must stay inside the path: no fragment, no query.
    assert!(
        !out.contains('#') && !out.contains('?'),
        "structural characters leaked out of the path segment: {out}"
    );
    assert!(out.starts_with("https://example.com/a/"));
    assert!(out.ends_with("/c"));
}

/// CR is on the encode table too, but a bare `\r` in a path is also something
/// `Url::set_path` would reject or rewrite — pin that the encoder gets there
/// first and the result stays a well-formed URL.
#[test]
fn test_path_injection_encodes_carriage_return() {
    let base = make_url("https://example.com/a/b");
    let param = Param::new("path_segment_1", "b", Location::Path);
    let out = build_injected_url(&base, &param, "a\rb");
    assert!(
        out.contains("%0D"),
        "CR must be percent-encoded, got: {out}"
    );
    assert!(!out.contains('\r'), "raw CR must not survive: {out:?}");
}

#[test]
fn test_path_injection_index_out_of_bounds() {
    let base = make_url("https://example.com/a");
    let param = Param::new("path_segment_5", "", Location::Path);
    let out = build_injected_url(&base, &param, "X");
    assert_eq!(out, "https://example.com/a");
}

#[test]
fn test_non_target_location_passthrough() {
    let base = make_url("https://example.com/x?y=1");
    let param = Param::new("headerX", "", Location::Header);
    let out = build_injected_url(&base, &param, "IGNORED");
    assert_eq!(out, base.as_str());
}

#[test]
fn test_fragment_injection_spa_route() {
    let base = make_url("http://example.com/#/redir?url=foo");
    let param = Param::new("url", "foo", Location::Fragment);
    let out = build_injected_url(&base, &param, "javascript:alert()");
    assert_eq!(out, "http://example.com/#/redir?url=javascript:alert()");
}

#[test]
fn test_fragment_injection_simple_kv() {
    let base = make_url("http://example.com/#key=val&other=123");
    let param = Param::new("key", "val", Location::Fragment);
    let out = build_injected_url(&base, &param, "PAYLOAD");
    assert_eq!(out, "http://example.com/#key=PAYLOAD&other=123");
}

#[test]
fn test_fragment_injection_append_when_absent() {
    let base = make_url("http://example.com/#/path?existing=1");
    let param = Param::new("newparam", "", Location::Fragment);
    let out = build_injected_url(&base, &param, "INJECTED");
    assert_eq!(
        out,
        "http://example.com/#/path?existing=1&newparam=INJECTED"
    );
}

#[test]
fn test_fragment_injection_no_existing_fragment() {
    let base = make_url("http://example.com/page");
    let param = Param::new("url", "", Location::Fragment);
    let out = build_injected_url(&base, &param, "PAY");
    assert_eq!(out, "http://example.com/page#url=PAY");
}

#[test]
fn test_fragment_injection_multiple_params() {
    let base = make_url("http://example.com/#/app?a=1&b=2&c=3");
    let param = Param::new("b", "2", Location::Fragment);
    let out = build_injected_url(&base, &param, "XSS");
    assert_eq!(out, "http://example.com/#/app?a=1&b=XSS&c=3");
}

// --- HPP tests ---

#[test]
fn test_hpp_last_position() {
    let base = make_url("https://example.com/path?q=safe&b=2");
    let param = Param::new("q", "safe", Location::Query);
    let out = build_hpp_url(&base, &param, "<script>", HppPosition::Last).unwrap();
    assert!(out.contains("q=safe&q=%3Cscript%3E"));
    assert!(out.contains("b=2"));
}

#[test]
fn test_hpp_first_position() {
    let base = make_url("https://example.com/path?q=safe&b=2");
    let param = Param::new("q", "safe", Location::Query);
    let out = build_hpp_url(&base, &param, "<script>", HppPosition::First).unwrap();
    assert!(out.contains("q=%3Cscript%3E&q=safe"));
    assert!(out.contains("b=2"));
}

#[test]
fn test_hpp_both_position() {
    let base = make_url("https://example.com/path?q=safe");
    let param = Param::new("q", "safe", Location::Query);
    let out = build_hpp_url(&base, &param, "PAYLOAD", HppPosition::Both).unwrap();
    assert!(out.contains("q=PAYLOAD&q=PAYLOAD"));
}

#[test]
fn test_hpp_non_query_returns_none() {
    let base = make_url("https://example.com/path");
    let param = Param::new("path_segment_0", "path", Location::Path);
    assert!(build_hpp_url(&base, &param, "PAYLOAD", HppPosition::Last).is_none());
}

#[test]
fn test_hpp_absent_param_appended() {
    let base = make_url("https://example.com/path?other=1");
    let param = Param::new("q", "", Location::Query);
    let out = build_hpp_url(&base, &param, "XSS", HppPosition::Last).unwrap();
    assert!(out.contains("other=1"));
    assert!(out.contains("q=&q=XSS"));
}

/// The append branch (param absent from the original query) has one arm per
/// position, and only `Last` was covered. `First`/`Both` emit the *same*
/// pair ordering as their replace-branch counterparts — a mismatch here would
/// mean `--hpp` silently probes only one real ordering on mined/dictionary
/// params, which are exactly the ones absent from the URL.
#[test]
fn test_hpp_absent_param_appended_first_position() {
    let base = make_url("https://example.com/path?other=1");
    let param = Param::new("q", "safe", Location::Query);
    let out = build_hpp_url(&base, &param, "XSS", HppPosition::First).unwrap();
    assert_eq!(out, "https://example.com/path?other=1&q=XSS&q=safe");
}

#[test]
fn test_hpp_absent_param_appended_both_position() {
    let base = make_url("https://example.com/path?other=1");
    let param = Param::new("q", "safe", Location::Query);
    let out = build_hpp_url(&base, &param, "XSS", HppPosition::Both).unwrap();
    assert_eq!(out, "https://example.com/path?other=1&q=XSS&q=XSS");
}

/// Appending onto a URL with *no* existing query must not emit a leading `&`
/// (`?&q=...`), which several servers parse as an empty first parameter and
/// which would make the whole HPP probe malformed.
#[test]
fn test_hpp_absent_param_appended_on_bare_url_has_no_leading_amp() {
    let base = make_url("https://example.com/path");
    let param = Param::new("q", "safe", Location::Query);
    for (position, expected) in [
        (HppPosition::Last, "https://example.com/path?q=safe&q=XSS"),
        (HppPosition::First, "https://example.com/path?q=XSS&q=safe"),
        (HppPosition::Both, "https://example.com/path?q=XSS&q=XSS"),
    ] {
        let out = build_hpp_url(&base, &param, "XSS", position).unwrap();
        assert_eq!(out, expected, "position {:?}", position);
    }
}

#[test]
fn test_hpp_preserves_fragment() {
    let base = make_url("https://example.com/path?q=safe#frag");
    let param = Param::new("q", "safe", Location::Query);
    let out = build_hpp_url(&base, &param, "PAY", HppPosition::Last).unwrap();
    assert!(out.ends_with("#frag"));
}

fn build_hpp_urls(base: &url::Url, param: &Param, injected: &str) -> Vec<(String, HppPosition)> {
    [HppPosition::Last, HppPosition::First, HppPosition::Both]
        .iter()
        .filter_map(|&pos| build_hpp_url(base, param, injected, pos).map(|url| (url, pos)))
        .collect()
}

#[test]
fn test_build_hpp_urls_returns_3_variants() {
    let base = make_url("https://example.com/?q=safe");
    let param = Param::new("q", "safe", Location::Query);
    let variants = build_hpp_urls(&base, &param, "XSS");
    assert_eq!(variants.len(), 3);
    assert_eq!(variants[0].1, HppPosition::Last);
    assert_eq!(variants[1].1, HppPosition::First);
    assert_eq!(variants[2].1, HppPosition::Both);
}

// Regression: issue #424 — Query param discovered via `<form action=...>`
// must be probed at the action endpoint, not the page hosting the form.
#[test]
fn effective_query_base_uses_form_action_for_query_params() {
    let target = make_url("https://example.com/page");
    let mut param = Param {
        form_action_url: Some("https://example.com/app.php".to_string()),
        form_origin_url: Some("https://example.com/page".to_string()),
        ..Param::new("xss", "", Location::Query)
    };
    let base = effective_query_base(&target, &param);
    assert_eq!(base.as_str(), "https://example.com/app.php");

    // Building the injected URL on top of the resolved base must hit /app.php
    let out = build_injected_url(&base, &param, "PAY");
    assert!(
        out.starts_with("https://example.com/app.php?"),
        "expected app.php probe, got: {out}"
    );
    assert!(out.contains("xss=PAY"));

    // No form_action_url -> stays on target
    param.form_action_url = None;
    assert_eq!(
        effective_query_base(&target, &param).as_str(),
        target.as_str()
    );
}

#[test]
fn body_location_method_forces_post_for_bodyless_verbs() {
    for verb in ["GET", "get", "HEAD", "OPTIONS", "TRACE", "", "  "] {
        assert_eq!(
            body_location_method(verb),
            reqwest::Method::POST,
            "expected POST for body-less verb {verb:?}"
        );
    }
}

#[test]
fn body_location_method_preserves_body_capable_verbs() {
    for (verb, expected) in [
        ("POST", "POST"),
        ("PUT", "PUT"),
        ("PATCH", "PATCH"),
        ("DELETE", "DELETE"),
        ("QUERY", "QUERY"),
        ("query", "QUERY"),
        ("  Query ", "QUERY"),
    ] {
        assert_eq!(
            body_location_method(verb).as_str(),
            expected,
            "expected {expected} for {verb:?}"
        );
    }
}

#[test]
fn effective_method_body_locations_respect_query_method() {
    let mut param = Param::new("q", "", Location::Body);
    for loc in [Location::Body, Location::JsonBody, Location::MultipartBody] {
        param.location = loc;
        assert_eq!(effective_method("QUERY", &param), "QUERY");
        assert_eq!(effective_method("GET", &param), "POST");
        assert_eq!(effective_method("PUT", &param), "PUT");
    }
    param.location = Location::Query;
    assert_eq!(effective_method("QUERY", &param), "QUERY");
    assert_eq!(effective_method("GET", &param), "GET");
}

#[test]
fn form_discovered_body_params_always_post_even_on_query_target() {
    // HTML forms submit as POST regardless of how the page was loaded
    // (QUERY/PUT/…). Without this, -X QUERY would mis-verb form fields.
    let mut param = Param {
        form_action_url: Some("https://example.com/submit".to_string()),
        form_origin_url: Some("https://example.com/page".to_string()),
        ..Param::new("comment", "", Location::Body)
    };
    for loc in [Location::Body, Location::JsonBody, Location::MultipartBody] {
        param.location = loc;
        assert_eq!(
            body_location_method_for_param("QUERY", &param),
            reqwest::Method::POST
        );
        assert_eq!(effective_method("QUERY", &param), "POST");
        assert_eq!(effective_method("PUT", &param), "POST");
    }
}

#[test]
fn effective_query_base_uses_form_action_for_body_locations() {
    let target = make_url("https://example.com/page");
    let mut param = Param {
        form_action_url: Some("https://example.com/app.php".to_string()),
        ..Param::new("xss", "", Location::Body)
    };
    // Body / JsonBody / MultipartBody params point at the form's action URL,
    // so the displayed PoC matches the POST that was actually sent (not the
    // page the form was discovered on).
    for loc in [Location::Body, Location::JsonBody, Location::MultipartBody] {
        param.location = loc;
        assert_eq!(
            effective_query_base(&target, &param).as_str(),
            "https://example.com/app.php"
        );
    }
}

#[test]
fn effective_query_base_ignores_form_action_for_header_fragment() {
    let target = make_url("https://example.com/page");
    let mut param = Param {
        form_action_url: Some("https://example.com/app.php".to_string()),
        ..Param::new("xss", "", Location::Header)
    };
    for loc in [Location::Header, Location::Fragment] {
        param.location = loc;
        assert_eq!(
            effective_query_base(&target, &param).as_str(),
            target.as_str()
        );
    }
}

#[test]
fn effective_query_base_preserves_existing_query_on_action() {
    // `<form action="/app.php?ref=login">` — the action URL already has
    // its own query params. Injecting our target field must keep them.
    let target = make_url("https://example.com/page");
    let param = Param {
        form_action_url: Some("https://example.com/app.php?ref=login".to_string()),
        ..Param::new("xss", "", Location::Query)
    };
    let base = effective_query_base(&target, &param);
    let out = build_injected_url(&base, &param, "PAY");
    assert!(
        out.starts_with("https://example.com/app.php?"),
        "expected app.php probe, got: {out}"
    );
    assert!(out.contains("ref=login"), "lost preexisting query: {out}");
    assert!(out.contains("xss=PAY"), "missing injected param: {out}");
}

#[test]
fn effective_query_base_falls_back_when_action_unparseable() {
    let target = make_url("https://example.com/page");
    let param = Param {
        form_action_url: Some("::not a url::".to_string()),
        ..Param::new("xss", "", Location::Query)
    };
    assert_eq!(
        effective_query_base(&target, &param).as_str(),
        target.as_str()
    );
}

// --- Shared body-injection helpers -----------------------------------------
// These consolidate logic that was previously copy-pasted across the
// reflection / light-verify / DOM-verify / PoC / probe builders. Cover the
// replace-vs-append and no-data branches so the single source of truth stays
// honest.

#[test]
fn urlencoded_body_replaces_existing_value() {
    let out = urlencoded_body(Some("a=1&b=2"), "a", "PAY");
    assert_eq!(out, "a=PAY&b=2");
}

#[test]
fn urlencoded_body_appends_when_absent() {
    let out = urlencoded_body(Some("a=1"), "b", "PAY");
    assert_eq!(out, "a=1&b=PAY");
}

#[test]
fn urlencoded_body_no_data_encodes_pair() {
    let out = urlencoded_body(None, "q", "a b&c");
    assert_eq!(out, "q=a%20b%26c");
}

#[test]
fn urlencoded_body_only_replaces_exact_name_not_substring() {
    // `id` must not rewrite `userid`.
    let out = urlencoded_body(Some("userid=9&id=1"), "id", "PAY");
    assert_eq!(out, "userid=9&id=PAY");
}

#[test]
fn json_body_inserts_into_object() {
    let out = json_body(Some(r#"{"a":"1"}"#), "b", "", "PAY");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["a"], "1");
    assert_eq!(v["b"], "PAY");
}

#[test]
fn json_body_empty_param_value_reserializes_not_splices() {
    // A non-JSON body with an empty param value must NOT go through
    // `str::replace("")`, which would splice the payload between every byte.
    let out = json_body(Some("not json"), "q", "", "PAY");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["q"], "PAY");
}

#[test]
fn json_body_non_empty_param_value_textual_replace() {
    let out = json_body(Some("prefix ORIG suffix"), "q", "ORIG", "PAY");
    assert_eq!(out, "prefix PAY suffix");
}

#[test]
fn json_body_no_data_builds_object() {
    let out = json_body(None, "q", "", "PAY");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["q"], "PAY");
}

// Cookie params are headers by Location but must be injected into `Cookie`.

#[test]
fn test_param_is_cookie_distinguishes_cookies_from_headers() {
    let target = cookie_target(&[("session", "abc")]);
    let cookie_param = make_param(Location::Header, "session");
    let header_param = make_param(Location::Header, "X-Forwarded-For");
    // Same name, but a query param is never a cookie.
    let query_param = make_param(Location::Query, "session");

    assert!(param_is_cookie(&target, &cookie_param));
    assert!(!param_is_cookie(&target, &header_param));
    assert!(!param_is_cookie(&target, &query_param));
}

#[test]
fn test_build_header_request_routes_cookie_params_into_the_cookie_header() {
    // Regression: a cookie param used to be injected as an HTTP header named
    // after the cookie (`session: <payload>`), which the application never
    // reads — so the payload never reached the sink, no reflection was seen,
    // and the parameter was dropped. A page reflecting the FIRST of three
    // cookies was detected when it was the only cookie and missed entirely
    // once two others followed it.
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let target = cookie_target(&[("first", "a"), ("second", "b")]);
    let param = make_param(Location::Header, "first");
    let req = build_header_request(&client, &target, &param, "PAYLOAD", reqwest::Method::GET)
        .build()
        .expect("request builds");

    let cookie = req
        .headers()
        .get(reqwest::header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .expect("a Cookie header is set");

    // The payload lands on the right cookie...
    assert!(
        cookie.contains("first=PAYLOAD"),
        "payload must be injected into the cookie, got: {cookie}"
    );
    // ...the neighbours survive, so the app still renders the sink...
    assert!(
        cookie.contains("second=b"),
        "other cookies must be preserved, got: {cookie}"
    );
    // ...and no header named after the cookie is added.
    assert!(
        req.headers().get("first").is_none(),
        "a cookie param must not become a header of the same name"
    );
}

#[test]
fn test_build_header_request_still_sets_plain_headers() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let target = cookie_target(&[("session", "abc")]);
    let param = make_param(Location::Header, "X-Forwarded-For");
    let req = build_header_request(&client, &target, &param, "PAYLOAD", reqwest::Method::GET)
        .build()
        .expect("request builds");

    assert_eq!(
        req.headers()
            .get("X-Forwarded-For")
            .and_then(|v| v.to_str().ok()),
        Some("PAYLOAD")
    );
}

/// A `Body` injection must declare `application/x-www-form-urlencoded`.
///
/// Regression: the reflection and DOM-verify paths set this, but the
/// light-verify path built its own request and omitted it. A form-parsing
/// server given a body with no `Content-Type` never binds the parameter, so
/// the payload never reached the sink and light verification reported a
/// negative — a silent false negative on every `Body` param it re-checked.
/// All three paths now share `build_inject_request`, so the header is set once.
#[test]
fn test_build_inject_request_body_sets_urlencoded_content_type() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let target = crate::target_parser::parse_target("http://example.test/").expect("target");
    let param = make_param(Location::Body, "q");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    assert_eq!(
        req.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/x-www-form-urlencoded"),
        "a urlencoded body must declare its Content-Type or the server won't parse it"
    );
    let body = req
        .body()
        .and_then(|b| b.as_bytes())
        .map(|b| String::from_utf8_lossy(b).to_string())
        .expect("a body is sent");
    assert!(
        body.contains("q=PAYLOAD"),
        "payload must be in the body: {body}"
    );
}

/// A `JsonBody` injection must declare `application/json`.
#[test]
fn test_build_inject_request_json_body_sets_json_content_type() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let target = crate::target_parser::parse_target("http://example.test/").expect("target");
    let param = make_param(Location::JsonBody, "q");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    assert_eq!(
        req.headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
        Some("application/json")
    );
}

/// Multipart must NOT get a hand-written `Content-Type`: reqwest derives it
/// from the form so it carries the generated boundary. Overriding it with a
/// bare `multipart/form-data` would make the body unparseable.
#[test]
fn test_build_inject_request_multipart_keeps_generated_boundary() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let target = crate::target_parser::parse_target("http://example.test/").expect("target");
    let param = make_param(Location::MultipartBody, "q");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    let ct = req
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .expect("multipart sets a Content-Type");
    assert!(
        ct.starts_with("multipart/form-data; boundary="),
        "multipart Content-Type must carry the boundary, got: {ct}"
    );
}

/// An imported (raw-http/HAR) target carries its captured `Content-Type` in
/// `target.headers`. reqwest *appends* headers, so a body injector that also
/// sets a `Content-Type` would send two — and a server frames the body with the
/// first (captured) one. Every body-injection path must therefore emit exactly
/// one `Content-Type`, its own.
#[test]
fn test_body_injection_drops_captured_content_type_urlencoded() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let mut target = crate::target_parser::parse_target("http://example.test/").expect("target");
    // Simulate a raw-http/HAR import that captured a JSON Content-Type.
    target.headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    let param = make_param(Location::Body, "q");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    let cts: Vec<_> = req
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(
        cts,
        vec!["application/x-www-form-urlencoded"],
        "exactly one Content-Type, the injector's, must be on the wire"
    );
}

#[test]
fn test_body_injection_drops_captured_content_type_json() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let mut target = crate::target_parser::parse_target("http://example.test/").expect("target");
    target.headers = vec![(
        "content-type".to_string(),
        "text/plain; charset=utf-8".to_string(),
    )];
    let param = make_param(Location::JsonBody, "q");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    let cts: Vec<_> = req
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(cts, vec!["application/json"]);
}

/// The worst case: a captured `multipart/form-data; boundary=OLD` left beside
/// reqwest's boundary-carrying one makes the server frame the body with the
/// stale boundary and see zero parts. Only reqwest's may survive.
#[test]
fn test_multipart_injection_drops_captured_multipart_content_type() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let mut target = crate::target_parser::parse_target("http://example.test/").expect("target");
    target.headers = vec![(
        "Content-Type".to_string(),
        "multipart/form-data; boundary=----OLD".to_string(),
    )];
    let param = make_param(Location::MultipartBody, "q");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    let cts: Vec<_> = req
        .headers()
        .get_all(reqwest::header::CONTENT_TYPE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    assert_eq!(cts.len(), 1, "exactly one Content-Type, got: {cts:?}");
    assert!(
        cts[0].starts_with("multipart/form-data; boundary=") && !cts[0].contains("----OLD"),
        "only reqwest's generated boundary may survive, got: {}",
        cts[0]
    );
}

/// A cookie param routes to the `Cookie` header, not a same-named header —
/// the dispatcher must keep delegating `Header` to `build_header_request`.
#[test]
fn test_build_inject_request_header_location_routes_cookies() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let target = cookie_target(&[("session", "abc")]);
    let param = make_param(Location::Header, "session");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    assert!(
        req.headers()
            .get(reqwest::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.contains("session=PAYLOAD")),
        "a cookie param must be injected into the Cookie header"
    );
    assert!(req.headers().get("session").is_none());
}

/// Query injection puts the payload in the URL and leaves headers alone.
#[test]
fn test_build_inject_request_query_injects_into_url() {
    crate::ensure_crypto_provider();
    let client = reqwest::Client::new();
    let target = crate::target_parser::parse_target("http://example.test/?q=1").expect("target");
    let param = make_param(Location::Query, "q");
    let req = build_inject_request(&client, &target, &param, "PAYLOAD")
        .build()
        .expect("request builds");

    assert!(
        req.url().as_str().contains("q=PAYLOAD"),
        "payload must be in the query string, got: {}",
        req.url()
    );
}

/// A target carrying `cookies`, for the cookie-injection tests above.
fn cookie_target(cookies: &[(&str, &str)]) -> Target {
    let mut target = crate::target_parser::parse_target("http://example.test/").expect("target");
    target.cookies = cookies
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    target
}

/// Minimal `Param` for the cookie-injection tests above.
fn make_param(location: Location, name: &str) -> Param {
    Param::new(name, "", location)
}

/// `build_injected_url` reassembles the query/fragment by hand rather than
/// going through `Url`'s serializer, so its output must still be parseable by
/// `Url::parse` for every shape a real target URL can take. Discovery builds a
/// probe URL this way for each query parameter, and unparseable output there
/// used to abort the whole run.
///
/// This is the invariant; `parameter_analysis::discovery` no longer *relies* on
/// it (an unparseable probe URL skips that one parameter), but a regression
/// here would silently drop parameters from discovery, so it is pinned.
#[test]
fn build_injected_url_output_is_always_parseable() {
    const BASES: &[&str] = &[
        "http://example.com",
        "http://example.com/",
        "http://example.com/a/b",
        "http://example.com/a/b?c=d",
        "http://example.com/a/b?c=d&e=f",
        "http://example.com/a/b#frag",
        // fragment containing a `?` with no query present: the prefix scan
        // looks for the first `?` in the whole serialized URL.
        "http://example.com/a/b#x?y=z",
        "http://example.com/a/b#/route?url=v",
        "http://example.com/#a=1&b=2",
        "http://example.com/a/b?c=d#e?f=g",
        "http://example.com/?=",
        "http://example.com/?&&&",
        "http://example.com/?a",
        "http://example.com/?%C3%A9=%41",
        "http://example.com/?a=%",
        "http://example.com/?a=%zz",
        "http://example.com/?a=%2",
        "http://example.com/%C3%A9/%EA%B0%80?%C3%A9=%EA%B0%80#%C3%A9",
        "https://u:p@example.com:8443/p%20a?q=1#f",
        "http://[::1]:8080/a?b=c",
        "http://example.com/a?a=1&a=2&a=3",
        "http://example.com/?a[b]=c",
        "http://example.com/#",
        "http://example.com/?#",
    ];
    const NAMES: &[&str] = &[
        "a",
        "c",
        "e",
        "",
        " ",
        "=",
        "&",
        "?",
        "#",
        "%",
        "%41",
        "%zz",
        "é",
        "가",
        "𝔘",
        "__dalfox_key_inject__",
        "path_segment_0",
        "path_segment_1",
        "path_segment_99",
        "path_segment_-1",
        "path_segment_",
        "url",
        "a\nb",
        "a\0b",
        "\u{200b}",
        "..",
        "/",
        "//",
    ];
    const INJECTED: &[&str] = &[
        "<script>alert(1)</script>",
        "\"><svg onload=alert(1)>",
        "a b",
        "%",
        "%41",
        "%zz",
        "#frag",
        "?q=1",
        "&x=y",
        "=",
        "é가𝔘",
        "\u{0}",
        "\n",
        "\r\n",
        "javascript:alert(1)",
        "a%c3%a9b",
        "%%%",
        "\u{feff}",
    ];
    const LOCATIONS: &[Location] = &[
        Location::Query,
        Location::Body,
        Location::JsonBody,
        Location::MultipartBody,
        Location::Header,
        Location::Path,
        Location::Fragment,
    ];

    for base_str in BASES {
        let base = make_url(base_str);
        for location in LOCATIONS {
            for name in NAMES {
                let param = make_param(location.clone(), name);
                for injected in INJECTED {
                    let out = build_injected_url(&base, &param, injected);
                    assert!(
                        Url::parse(&out).is_ok(),
                        "unparseable injected URL: base={base_str:?} location={location:?} \
                         name={name:?} injected={injected:?} -> {out:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn xml_content_type_prefers_declared_xml_family() {
    for (declared, expected) in [
        ("text/xml", "text/xml"),
        (
            "application/xml; charset=utf-8",
            "application/xml; charset=utf-8",
        ),
        (
            "application/soap+xml; action=\"x\"",
            "application/soap+xml; action=\"x\"",
        ),
        ("application/vnd.acme+xml", "application/vnd.acme+xml"),
    ] {
        let target = Target {
            headers: vec![("Content-Type".to_string(), declared.to_string())],
            ..Target::for_url(Url::parse("http://x/").unwrap())
        };
        assert_eq!(xml_request_content_type(&target), expected);
    }
}

#[test]
fn xml_content_type_defaults_when_non_xml_or_absent() {
    // A non-XML captured type must not override the XML body we send.
    let json_target = Target {
        headers: vec![("content-type".to_string(), "application/json".to_string())],
        ..Target::for_url(Url::parse("http://x/").unwrap())
    };
    assert_eq!(xml_request_content_type(&json_target), "application/xml");
    // No content-type at all → default.
    let bare = Target::for_url(Url::parse("http://x/").unwrap());
    assert_eq!(xml_request_content_type(&bare), "application/xml");
}

#[test]
fn a_json_body_keeps_a_json_type_that_the_request_declares() {
    for (declared, expected) in [
        ("application/vnd.api+json", "application/vnd.api+json"),
        (
            "Application/JSON; charset=utf-8",
            "Application/JSON; charset=utf-8",
        ),
        ("text/plain", "application/json"),
        ("application/x-www-form-urlencoded", "application/json"),
        ("application/xml", "application/json"),
    ] {
        let target = Target {
            headers: vec![("content-type".to_string(), declared.to_string())],
            ..Target::for_url(Url::parse("http://x/").unwrap())
        };
        assert_eq!(json_request_content_type(&target), expected);
    }
    let bare = Target::for_url(Url::parse("http://x/").unwrap());
    assert_eq!(json_request_content_type(&bare), "application/json");
}

#[test]
fn a_nested_field_of_a_json_body_is_replaced_in_its_place() {
    let data = r#"{"user":{"name":"a","tags":["x","y"]},"csrf":"t"}"#;
    for (name, expected) in [
        (
            "user.name",
            r#"{"user":{"name":"PAY","tags":["x","y"]},"csrf":"t"}"#,
        ),
        (
            "user.tags.1",
            r#"{"user":{"name":"a","tags":["x","PAY"]},"csrf":"t"}"#,
        ),
        // Not a path in this body, so a key as before.
        (
            "user.age",
            r#"{"user":{"name":"a","tags":["x","y"]},"csrf":"t","user.age":"PAY"}"#,
        ),
    ] {
        let parse = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
        assert_eq!(
            parse(&json_body(Some(data), name, "", "PAY")),
            parse(expected)
        );
    }
    assert_eq!(
        json_body(Some(r#"[{"q":1}]"#), "0.q", "", "PAY"),
        r#"[{"q":"PAY"}]"#
    );
}

#[test]
fn multipart_fields_replace_preserve_append() {
    // Named field's value replaced, siblings kept in order.
    let f = field_pairs(Some("a=1&q=seed&b=2"), "q", "PAY");
    assert_eq!(
        f,
        vec![
            ("a".to_string(), "1".to_string()),
            ("q".to_string(), "PAY".to_string()),
            ("b".to_string(), "2".to_string()),
        ]
    );
    // Absent field appended after the existing ones.
    let f = field_pairs(Some("a=1"), "q", "PAY");
    assert_eq!(
        f,
        vec![
            ("a".to_string(), "1".to_string()),
            ("q".to_string(), "PAY".to_string()),
        ]
    );
    // No data at all: just the injected field.
    assert_eq!(
        field_pairs(None, "q", "PAY"),
        vec![("q".to_string(), "PAY".to_string())]
    );
}

#[test]
fn multipart_poc_body_serializes_exactly_the_shared_fields() {
    // The PoC body must contain every field `multipart_fields` selects — the
    // same set the wire `multipart_form` sends — framed by the boundary its
    // Content-Type declares. This is the drift guard binding the displayed PoC
    // to the sent request.
    let data = Some("a=1&q=seed");
    let (body, content_type) = multipart_poc_body(data, "q", "<svg/onload=alert(1)>");
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .expect("content-type carries a boundary");
    for (k, v) in field_pairs(data, "q", "<svg/onload=alert(1)>") {
        assert!(
            body.contains(&format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n"
            )),
            "field {k}={v} missing from body:\n{body}"
        );
    }
    assert!(
        body.ends_with(&format!("--{boundary}--\r\n")),
        "body:\n{body}"
    );
}

/// Both request-building sites that consume a stored `form_action_url` must
/// refuse a cross-origin one. `check_form_discovery` no longer records such an
/// action, so these are defence in depth — and without a test, deleting either
/// predicate is completely silent.
#[test]
fn form_action_consumers_ignore_a_cross_origin_action() {
    let target = make_url("https://example.com/page");
    let target_obj = crate::target_parser::parse_target("https://example.com/page").unwrap();

    for action in [
        "https://attacker.example/collect",
        // Same host, different port and different scheme are both foreign.
        "https://example.com:8443/collect",
        "http://example.com/collect",
        // Authority terminated by a backslash: `Url::parse` resolves the host
        // to `attacker.example`, which a textual check against the target URL
        // would miss.
        "https://attacker.example\\@example.com/collect",
    ] {
        let param = Param {
            form_action_url: Some(action.to_string()),
            form_origin_url: Some("https://example.com/page".to_string()),
            ..Param::new("xss", "", Location::Query)
        };

        assert_eq!(
            effective_query_base(&target, &param).as_str(),
            target.as_str(),
            "effective_query_base must stay on the target for action {action}"
        );
        assert_eq!(
            resolve_form_action_url(&param, &target_obj).as_str(),
            target.as_str(),
            "resolve_form_action_url must stay on the target for action {action}"
        );
    }
}

/// The counterpart: a genuinely same-origin action still redirects the probe,
/// so the guard above cannot be satisfied by simply never honouring an action.
#[test]
fn form_action_consumers_still_honour_a_same_origin_action() {
    let target = make_url("https://example.com/page");
    let target_obj = crate::target_parser::parse_target("https://example.com/page").unwrap();
    let param = Param {
        form_action_url: Some("https://example.com/app.php".to_string()),
        form_origin_url: Some("https://example.com/page".to_string()),
        ..Param::new("xss", "", Location::Query)
    };

    assert_eq!(
        effective_query_base(&target, &param).as_str(),
        "https://example.com/app.php"
    );
    assert_eq!(
        resolve_form_action_url(&param, &target_obj).as_str(),
        "https://example.com/app.php"
    );
}

/// A form on an `http://` page that posts to `https://` on the same host is the
/// classic "page in the clear, credentials over TLS" shape. Discovery records
/// such an action, so both consumers must honour it — gating them on strict
/// origin equality would send the payloads to the page URL instead, which is
/// not where the sink is.
#[test]
fn form_action_consumers_follow_a_same_host_tls_upgrade() {
    let target = make_url("http://example.com/page");
    let target_obj = crate::target_parser::parse_target("http://example.com/page").unwrap();
    let param = Param {
        form_action_url: Some("https://example.com/login".to_string()),
        form_origin_url: Some("http://example.com/page".to_string()),
        ..Param::new("xss", "", Location::Query)
    };

    assert_eq!(
        effective_query_base(&target, &param).as_str(),
        "https://example.com/login"
    );
    assert_eq!(
        resolve_form_action_url(&param, &target_obj).as_str(),
        "https://example.com/login"
    );

    // The reverse hop stays refused: credentials must not move onto plaintext.
    let downgrade_target = make_url("https://example.com/page");
    let downgrade_obj = crate::target_parser::parse_target("https://example.com/page").unwrap();
    let param = Param {
        form_action_url: Some("http://example.com/login".to_string()),
        ..param
    };
    assert_eq!(
        effective_query_base(&downgrade_target, &param).as_str(),
        downgrade_target.as_str()
    );
    assert_eq!(
        resolve_form_action_url(&param, &downgrade_obj).as_str(),
        downgrade_target.as_str()
    );
}

#[test]
fn hpp_on_nested_field_param_pollutes_the_wire_key_with_the_wire_decoy() {
    // `qs[move_url]` is a display name: the server reads `qs` (base64 JSON). HPP
    // must duplicate `qs` itself, decoyed with the pair's own original value,
    // not append `qs[move_url]=...` pairs the server never reads.
    let base = make_url("https://example.com/p?a=1&qs=ORIG");
    let mut param = Param::new("qs[move_url]", "x", Location::Query);
    param.wire_name = Some("qs".to_string());

    let pairs = |pos| -> Vec<(String, String)> {
        let out = build_hpp_url(&base, &param, "PAY", pos).expect("query location");
        assert!(
            !out.contains("%5B"),
            "display name leaked onto the wire: {out}"
        );
        Url::parse(&out)
            .expect("parseable")
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect()
    };
    let kv = |k: &str, v: &str| (k.to_string(), v.to_string());
    assert_eq!(
        pairs(HppPosition::Last),
        vec![kv("a", "1"), kv("qs", "ORIG"), kv("qs", "PAY")]
    );
    assert_eq!(
        pairs(HppPosition::First),
        vec![kv("a", "1"), kv("qs", "PAY"), kv("qs", "ORIG")]
    );
    assert_eq!(
        pairs(HppPosition::Both),
        vec![kv("a", "1"), kv("qs", "PAY"), kv("qs", "PAY")]
    );
}

/// `multipart_fields` as `(name, value)` pairs, for the text-field tests.
fn field_pairs(data: Option<&str>, name: &str, value: &str) -> Vec<(String, String)> {
    multipart_fields(data, name, value)
        .into_iter()
        .map(|p| (p.name, p.value))
        .collect()
}

const UPLOAD_BODY: &str = "--b\r\nContent-Disposition: form-data; name=\"t\"\r\n\r\nhi\r\n\
    --b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n\
    Content-Type: image/png\r\n\r\nPNG\r\n--b--\r\n";

#[test]
fn multipart_file_part_injection_slots() {
    // Content slot: value replaced, filename and type kept.
    let f = multipart_fields(Some(UPLOAD_BODY), "file", "PAY");
    assert_eq!(f[1].value, "PAY");
    assert_eq!(f[1].filename.as_deref(), Some("a.png"));
    assert_eq!(f[1].content_type.as_deref(), Some("image/png"));
    // Filename slot: filename replaced, content kept, nothing appended.
    let f = multipart_fields(Some(UPLOAD_BODY), "file[filename]", "PAY");
    assert_eq!(f.len(), 2);
    assert_eq!(f[1].value, "PNG");
    assert_eq!(f[1].filename.as_deref(), Some("PAY"));
    // `[filename]` on a text field is just an (appended) field name.
    assert_eq!(
        multipart_file_target(Some(UPLOAD_BODY), "t[filename]"),
        None
    );
    assert!(multipart_file_target(Some(UPLOAD_BODY), "t").is_none());
    assert_eq!(
        multipart_file_target(Some(UPLOAD_BODY), "file[filename]").map(|(_, f)| f),
        Some(true)
    );
}

#[test]
fn multipart_poc_body_renders_the_file_part() {
    let (body, _) = multipart_poc_body(
        Some(UPLOAD_BODY),
        "file[filename]",
        "<img src=x onerror=alert(1)>.png",
    );
    assert!(
        body.contains(
            "Content-Disposition: form-data; name=\"file\"; filename=\"<img src=x onerror=alert(1)>.png\"\r\nContent-Type: image/png\r\n\r\nPNG\r\n"
        ),
        "{body}"
    );
}

#[test]
fn multipart_poc_type_matches_the_wire() {
    // A text part's captured Content-Type is dropped (form.text sends none),
    // and an unparseable file-part type is dropped (the part goes out untyped),
    // so the rendered PoC never shows a type the wire omits.
    let body = "--b\r\nContent-Disposition: form-data; name=\"meta\"\r\n\
        Content-Type: application/json\r\n\r\n{}\r\n\
        --b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\
        Content-Type: not a mime\r\n\r\nX\r\n--b--\r\n";
    let f = multipart_fields(Some(body), "meta", "PAY");
    assert_eq!(f[0].content_type, None, "text part type dropped");
    assert_eq!(f[1].content_type, None, "unparseable file type dropped");
    let (poc, _) = multipart_poc_body(Some(body), "meta", "PAY");
    assert_eq!(poc.matches("Content-Type:").count(), 0, "{poc}");
}

/// `query_wire_value` encodes runs between `%XX` at once; it must match the
/// per-char encoding it replaced on every edge (`%` at the end, bad hex,
/// multi-byte chars, already-encoded twins).
#[test]
fn query_wire_value_matches_per_char_encoding() {
    fn per_char(raw: &str) -> String {
        let bytes = raw.as_bytes();
        let mut out = String::new();
        let mut idx = 0;
        while idx < bytes.len() {
            if bytes[idx] == b'%'
                && idx + 2 < bytes.len()
                && bytes[idx + 1].is_ascii_hexdigit()
                && bytes[idx + 2].is_ascii_hexdigit()
            {
                out.push_str(&raw[idx..idx + 3]);
                idx += 3;
                continue;
            }
            let len = raw[idx..].chars().next().unwrap().len_utf8();
            urlencoding::Encoded(&raw[idx..idx + len]).append_to(&mut out);
            idx += len;
        }
        out
    }
    for raw in [
        "",
        "%",
        "%4",
        "%41",
        "a%41",
        "%zz%41%",
        "<svg onload=alert(1)>",
        "%3Csvg%20onload%3Dalert(1)%3E",
        "\u{ff1c}script\u{ff1e}%e2%80%8b&#x3c;",
        "100%%41 é",
    ] {
        assert_eq!(query_wire_value(raw), per_char(raw), "{raw:?}");
    }
    assert_eq!(
        query_wire_value("<svg onload=alert(1)>"),
        query_wire_value(&crate::encoding::url_encode("<svg onload=alert(1)>"))
    );
}

#[test]
fn multipart_poc_body_keeps_a_hostile_field_name_inside_its_header() {
    // The name comes from the scanned page. Left raw it would add a filename
    // and a type here, and the curl PoC would treat the field as an upload.
    let name = "f\"; filename=\"x\"\r\nContent-Type: image/png,/etc/passwd\r\nX: \"";
    let (body, _) = multipart_poc_body(None, name, "PAY");
    let parts = crate::target_parser::raw_multipart_parts(&body).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].filename, None);
    assert_eq!(parts[0].content_type, None);
    assert_eq!(parts[0].value, "PAY");
    assert_eq!(body.matches("Content-Disposition").count(), 1);
}

/// The name on the wire is the one the PoC shows, in the plain form every
/// server reads, and a hostile one cannot leave its header.
#[tokio::test]
async fn multipart_request_sends_the_field_names_the_poc_shows() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for name in ["q", "x y", "a\"b", "p%q", "이름", "a\"\r\nX: \"b"] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut seen = Vec::new();
            let mut chunk = [0u8; 4096];
            while !seen.ends_with(b"--\r\n") {
                let n = stream.read(&mut chunk).await.unwrap();
                assert_ne!(n, 0, "closed early");
                seen.extend_from_slice(&chunk[..n]);
            }
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
                .await;
            String::from_utf8(seen).unwrap()
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        with_multipart_field(client.post(url), None, name, "PAY")
            .send()
            .await
            .unwrap();
        let wire = server.await.unwrap();
        let header = |text: &str| {
            text.lines()
                .find(|line| line.starts_with("Content-Disposition"))
                .map(str::to_string)
        };
        assert_eq!(
            header(&wire),
            header(&multipart_poc_body(None, name, "PAY").0)
        );
        assert!(wire.contains("form-data; name=\""), "{name:?}: {wire}");
        assert!(!wire.contains("\r\nX:"), "{name:?}: {wire}");
    }
}

/// A reqwest `Form` nests one stream per part. 60,000 parts, a 180 KB request to
/// the server, overflowed the stack and took every other job down with it.
#[test]
fn a_multipart_body_is_flat_however_many_parts_it_has() {
    crate::ensure_crypto_provider();
    let data = "a=&".repeat(100_000);
    let request = with_multipart_field(
        Client::new().post("http://127.0.0.1:1/"),
        Some(&data),
        "f",
        "PAY",
    )
    .build()
    .unwrap();
    let body = request.body().and_then(|body| body.as_bytes());
    let body = std::str::from_utf8(body.expect("not a stream")).unwrap();
    let content_type = request.headers()["content-type"].to_str().unwrap();
    let boundary = content_type
        .strip_prefix("multipart/form-data; boundary=")
        .unwrap();
    assert_eq!(body.matches(&format!("--{boundary}\r\n")).count(), 100_001);
    assert!(body.ends_with(&format!("name=\"f\"\r\n\r\nPAY\r\n--{boundary}--\r\n")));
}

#[test]
fn form_fields_replace_action_keys_and_append_the_rest() {
    let base = |action: &str, fields: &str| {
        let action = url::Url::parse(action).unwrap();
        with_form_fields(action, fields)
            .query()
            .unwrap()
            .to_string()
    };
    assert_eq!(
        base("http://h/s?a=1&mode=search&a=2&c=3", "a=x&b=y&a=z&b=w&c=v"),
        "a=z&mode=search&a=z&c=v&b=y&b=w"
    );
    // The page chooses the length of both lists.
    let start = std::time::Instant::now();
    let action = format!("http://h/s?{}", vec!["a"; 20_000].join("&"));
    let query = base(&action, &vec!["a="; 20_000].join("&"));
    assert_eq!(query.split('&').count(), 20_000);
    assert!(start.elapsed() < std::time::Duration::from_secs(2));
}
