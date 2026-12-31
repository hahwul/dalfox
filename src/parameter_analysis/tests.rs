use super::*;
use crate::engine_options::EngineOptions;
use crate::target_parser::parse_target;
use std::sync::Arc;
use tokio::sync::Semaphore;

#[test]
fn cap_reflection_params_bounds_scan_inputs() {
    let mut target = parse_target("http://example.test/").unwrap();
    target.reflection_params = (0..=MAX_DISCOVERED_PARAMS)
        .map(|i| Param::new(format!("p{i}"), "", Location::Query))
        .collect();

    assert_eq!(cap_reflection_params(&mut target), 1);
    assert_eq!(target.reflection_params.len(), MAX_DISCOVERED_PARAMS);
    // Fields of a JSON body that were too many to be looked at count as well.
    target.session.note_fields_left_out(7);
    assert_eq!(cap_reflection_params(&mut target), 7);
}

// Mock mining function for testing
fn mock_mine_parameters(_target: &mut Target, _args: &EngineOptions) {
    // Simulate adding a reflection param
    _target.reflection_params.push(Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new(
            "test_param".to_string(),
            "test_value".to_string(),
            Location::Query,
        )
    });
}

#[test]
fn test_analyze_parameters_with_mock_mining() {
    let mut target = parse_target("https://example.com").unwrap();
    let args = EngineOptions {
        workers: 10,
        max_concurrent_targets: 10,
        ..Default::default()
    };

    // Mock mining instead of real mining
    mock_mine_parameters(&mut target, &args);

    assert!(!target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].name, "test_param");
    assert_eq!(target.reflection_params[0].value, "test_value");
    assert_eq!(target.reflection_params[0].location, Location::Query);
    assert_eq!(
        target.reflection_params[0].injection_context,
        Some(InjectionContext::Html(None))
    );
}

#[test]
fn test_analyze_parameters_skip_mining() {
    let target = parse_target("https://example.com").unwrap();
    let _args = EngineOptions {
        skip_mining: true, // Skip mining
        skip_mining_dict: false,
        workers: 10,
        max_concurrent_targets: 10,
        ..Default::default()
    };

    // Even with mock, if skip_mining is true, no params should be added
    // But since we call mock manually, this tests the logic flow
    assert!(target.reflection_params.is_empty());
}

#[test]
fn test_probe_body_params_mock() {
    let mut target = parse_target("https://example.com").unwrap();
    let _args = EngineOptions {
        data: Some("key1=value1&key2=value2".to_string()),
        method: "POST".to_string(),
        workers: 10,
        max_concurrent_targets: 10,
        ..Default::default()
    };

    // Mock body param reflection
    target.reflection_params.push(Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("key1".to_string(), "dalfox".to_string(), Location::Body)
    });

    assert!(!target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].location, Location::Body);
}

#[test]
fn test_check_header_discovery_mock() {
    let mut target = parse_target("https://example.com").unwrap();
    target
        .headers
        .push(("X-Test".to_string(), "value".to_string()));

    // Mock header discovery
    target.reflection_params.push(Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("X-Test".to_string(), "dalfox".to_string(), Location::Header)
    });

    assert!(!target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].location, Location::Header);
}

#[test]
fn test_check_cookie_discovery_mock() {
    let mut target = parse_target("https://example.com").unwrap();
    target
        .cookies
        .push(("session".to_string(), "abc".to_string()));

    // Mock cookie discovery
    target.reflection_params.push(Param {
        // Cookies are sent in Header
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new(
            "session".to_string(),
            "dalfox".to_string(),
            Location::Header,
        )
    });

    assert!(!target.reflection_params.is_empty());
    assert_eq!(target.reflection_params[0].location, Location::Header);
}

#[test]
fn test_cookie_from_raw() {
    let mut target = parse_target("https://example.com").unwrap();
    let args = EngineOptions {
        cookie_from_raw: Some("tests/fixtures/sample_request.txt".to_string()),
        workers: 10,
        max_concurrent_targets: 10,
        ..Default::default()
    };

    // Simulate cookie loading
    if let Some(path) = &args.cookie_from_raw
        && let Ok(content) = std::fs::read_to_string(path)
    {
        for line in content.lines() {
            if let Some(cookie_line) = line.strip_prefix("Cookie: ") {
                for cookie in cookie_line.split("; ") {
                    if let Some((name, value)) = cookie.split_once('=') {
                        target
                            .cookies
                            .push((name.trim().to_string(), value.trim().to_string()));
                    }
                }
            }
        }
    }

    assert!(!target.cookies.is_empty());
    assert_eq!(target.cookies.len(), 2);
    assert_eq!(
        target.cookies[0],
        ("session".to_string(), "abc".to_string())
    );
    assert_eq!(target.cookies[1], ("user".to_string(), "123".to_string()));
}

#[test]
fn test_cookie_from_raw_no_file() {
    let mut target = parse_target("https://example.com").unwrap();
    let args = EngineOptions {
        cookie_from_raw: Some("nonexistent.txt".to_string()),
        workers: 10,
        max_concurrent_targets: 10,
        ..Default::default()
    };

    // Simulate cookie loading - file doesn't exist
    if let Some(path) = &args.cookie_from_raw
        && let Ok(content) = std::fs::read_to_string(path)
    {
        for line in content.lines() {
            if let Some(cookie_line) = line.strip_prefix("Cookie: ") {
                for cookie in cookie_line.split("; ") {
                    if let Some((name, value)) = cookie.split_once('=') {
                        target
                            .cookies
                            .push((name.trim().to_string(), value.trim().to_string()));
                    }
                }
            }
        }
    }

    // Should remain empty since file doesn't exist
    assert!(target.cookies.is_empty());
}

#[test]
fn test_cookie_from_raw_malformed() {
    let mut target = parse_target("https://example.com").unwrap();
    let malformed_content = "Cookie: session=abc; invalid_cookie; user=123";

    for line in malformed_content.lines() {
        if let Some(cookie_line) = line.strip_prefix("Cookie: ") {
            for cookie in cookie_line.split("; ") {
                if let Some((name, value)) = cookie.split_once('=') {
                    target
                        .cookies
                        .push((name.trim().to_string(), value.trim().to_string()));
                }
            }
        }
    }

    // Should parse valid cookies, skip invalid ones
    assert_eq!(target.cookies.len(), 2);
    assert_eq!(
        target.cookies[0],
        ("session".to_string(), "abc".to_string())
    );
    assert_eq!(target.cookies[1], ("user".to_string(), "123".to_string()));
}

#[test]
fn test_filter_params_by_name_and_type() {
    let mut target = parse_target("https://example.com").unwrap();
    target
        .cookies
        .push(("session".to_string(), "abc".to_string()));

    let params = vec![
        Param {
            injection_context: Some(InjectionContext::Html(None)),
            ..Param::new("sort".to_string(), "asc".to_string(), Location::Query)
        },
        Param {
            injection_context: Some(InjectionContext::Html(None)),
            ..Param::new("sort".to_string(), "asc".to_string(), Location::Body)
        },
        Param {
            injection_context: Some(InjectionContext::Html(None)),
            ..Param::new("id".to_string(), "123".to_string(), Location::Query)
        },
        Param {
            injection_context: Some(InjectionContext::Html(None)),
            ..Param::new("session".to_string(), "abc".to_string(), Location::Header)
        },
    ];

    // Filter by name only
    let filtered = filter_params(params.clone(), &["sort".to_string()], &target);
    assert_eq!(filtered.len(), 2);
    assert!(filtered.iter().all(|p| p.name == "sort"));

    // Filter by name and type
    let filtered = filter_params(params.clone(), &["sort:query".to_string()], &target);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "sort");
    assert_eq!(filtered[0].location, Location::Query);

    // Filter by cookie type
    let filtered = filter_params(params.clone(), &["session:cookie".to_string()], &target);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "session");
    assert_eq!(filtered[0].location, Location::Header);

    // No match
    let filtered = filter_params(params.clone(), &["nonexistent".to_string()], &target);
    assert_eq!(filtered.len(), 0);
}

#[test]
fn test_filter_params_multiple_filters() {
    let mut target = parse_target("https://example.com").unwrap();
    target
        .cookies
        .push(("session".to_string(), "abc".to_string()));

    let params = vec![
        Param {
            injection_context: Some(InjectionContext::Html(None)),
            ..Param::new("sort".to_string(), "asc".to_string(), Location::Query)
        },
        Param {
            injection_context: Some(InjectionContext::Html(None)),
            ..Param::new("id".to_string(), "123".to_string(), Location::Query)
        },
        Param {
            injection_context: Some(InjectionContext::Html(None)),
            ..Param::new("session".to_string(), "abc".to_string(), Location::Header)
        },
    ];

    // Multiple filters
    let filtered = filter_params(
        params.clone(),
        &["sort".to_string(), "id".to_string()],
        &target,
    );
    assert_eq!(filtered.len(), 2);
    assert!(filtered.iter().any(|p| p.name == "sort"));
    assert!(filtered.iter().any(|p| p.name == "id"));
}

#[test]
fn test_filter_params_empty_filters() {
    let target = parse_target("https://example.com").unwrap();
    let params = vec![Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("sort".to_string(), "asc".to_string(), Location::Query)
    }];

    // Empty filters should return all params
    let filtered = filter_params(params.clone(), &[], &target);
    assert_eq!(filtered.len(), 1);
}

#[test]
fn test_filter_params_invalid_filter_format() {
    let target = parse_target("https://example.com").unwrap();
    let params = vec![Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("sort".to_string(), "asc".to_string(), Location::Query)
    }];

    // Invalid filter format (too many colons) should be treated as name only
    let filtered = filter_params(params.clone(), &["sort:query:extra".to_string()], &target);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].name, "sort");
}

fn bare_param(name: &str, location: Location) -> Param {
    Param::new(name.to_string(), String::new(), location)
}

#[test]
fn test_infer_location_for_bare_param_query_takes_precedence() {
    let mut target = parse_target("https://example.com/?shared=query").unwrap();
    target.data = Some("shared=body".to_string());
    target
        .cookies
        .push(("shared".to_string(), "cookie".to_string()));
    target
        .headers
        .push(("shared".to_string(), "header".to_string()));

    assert_eq!(
        infer_location_for_bare_param("shared", &target),
        Location::Query
    );
}

#[test]
fn test_infer_location_for_bare_param_form_body_takes_precedence() {
    let mut target = parse_target("https://example.com/submit").unwrap();
    target.data = Some("shared=body".to_string());
    target
        .cookies
        .push(("shared".to_string(), "cookie".to_string()));
    target
        .headers
        .push(("shared".to_string(), "header".to_string()));

    assert_eq!(
        infer_location_for_bare_param("shared", &target),
        Location::Body
    );
}

#[test]
fn test_infer_location_for_bare_param_json_body_takes_precedence() {
    let mut target = parse_target("https://example.com/submit").unwrap();
    target.data = Some(r#"{"shared":"body"}"#.to_string());
    target
        .cookies
        .push(("shared".to_string(), "cookie".to_string()));
    target
        .headers
        .push(("shared".to_string(), "header".to_string()));

    assert_eq!(
        infer_location_for_bare_param("shared", &target),
        Location::JsonBody
    );
}

#[test]
fn a_bare_name_may_be_the_path_to_a_json_field() {
    let mut target = parse_target("https://example.com/api").unwrap();
    target.data = Some(r#"{"user":{"name":"a"}}"#.to_string());
    let location = |name| infer_location_for_bare_param(name, &target);
    assert_eq!(location("user.name"), Location::JsonBody);
    assert_eq!(location("user.mail"), Location::Query);
}

#[test]
fn test_infer_location_for_bare_param_cookie_uses_header_location() {
    let mut target = parse_target("https://example.com/").unwrap();
    target
        .cookies
        .push(("session".to_string(), "cookie".to_string()));

    assert_eq!(
        infer_location_for_bare_param("session", &target),
        Location::Header
    );
}

#[test]
fn test_infer_location_for_bare_param_header_name_is_case_insensitive() {
    let mut target = parse_target("https://example.com/").unwrap();
    target
        .headers
        .push(("X-Trace-Id".to_string(), "header".to_string()));

    assert_eq!(
        infer_location_for_bare_param("x-trace-id", &target),
        Location::Header
    );
}

#[test]
fn test_infer_location_for_bare_param_defaults_to_query() {
    let target = parse_target("https://example.com/").unwrap();

    assert_eq!(
        infer_location_for_bare_param("missing", &target),
        Location::Query
    );
}

#[test]
fn test_ensure_explicit_params_synthesizes_missing_targets() {
    let target = parse_target("https://example.com/?present=1").unwrap();
    // Discovery seeded only `present`; the other explicit targets were dropped
    // (e.g. a --skip-* flag suppressed their phase).
    let mut params = vec![bare_param("present", Location::Query)];
    let specs = vec![
        "present:query".to_string(),      // already seeded → not duplicated
        "id:query".to_string(),           // synthesized
        "X-Api-Token:header".to_string(), // synthesized
        "sid:cookie".to_string(),         // synthesized (Header location)
    ];
    ensure_explicit_params(&mut params, &specs, &target);

    assert_eq!(
        params.iter().filter(|p| p.name == "present").count(),
        1,
        "existing target must not be duplicated"
    );
    assert!(
        params
            .iter()
            .any(|p| p.name == "id" && p.location == Location::Query)
    );
    assert!(
        params
            .iter()
            .any(|p| p.name == "X-Api-Token" && p.location == Location::Header)
    );
    assert!(
        params
            .iter()
            .any(|p| p.name == "sid" && p.location == Location::Header)
    );
}

#[test]
fn test_ensure_explicit_params_skips_unsynthesizable_typed_specs() {
    let target = parse_target("https://example.com").unwrap();
    let mut params: Vec<Param> = vec![];
    // path (positional) and fragment (never scanned) still cannot be synthesized
    let specs = vec!["seg:path".to_string(), "h:fragment".to_string()];
    ensure_explicit_params(&mut params, &specs, &target);
    assert!(
        params.is_empty(),
        "path / fragment specs must not be synthesized, got {:?}",
        params.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
}

#[test]
fn test_ensure_explicit_params_bare_name_defaults_to_query() {
    // Fast-smoke recipe: -p q --skip-discovery must still seed the param.
    let target = parse_target("https://example.com/").unwrap();
    let mut params: Vec<Param> = vec![];
    ensure_explicit_params(&mut params, &["q".to_string()], &target);
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].name, "q");
    assert_eq!(params[0].location, Location::Query);
}

#[test]
fn test_ensure_explicit_params_bare_name_infers_from_url_query() {
    let target = parse_target("https://example.com/search?q=test&lang=en").unwrap();
    let mut params: Vec<Param> = vec![];
    ensure_explicit_params(&mut params, &["q".to_string()], &target);
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].location, Location::Query);
}

#[test]
fn test_ensure_explicit_params_bare_name_infers_body() {
    let mut target = parse_target("https://example.com/submit").unwrap();
    target.data = Some("user=alice&token=abc".to_string());
    let mut params: Vec<Param> = vec![];
    ensure_explicit_params(&mut params, &["token".to_string()], &target);
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].name, "token");
    assert_eq!(params[0].location, Location::Body);
}

#[test]
fn test_ensure_explicit_params_bare_name_does_not_duplicate_existing() {
    let target = parse_target("https://example.com/?q=1").unwrap();
    let mut params = vec![bare_param("q", Location::Query)];
    ensure_explicit_params(&mut params, &["q".to_string()], &target);
    assert_eq!(
        params.len(),
        1,
        "bare name must not duplicate a filtered match"
    );
}

#[test]
fn test_unresolved_explicit_param_specs_reports_path_fragment() {
    let target = parse_target("https://example.com/").unwrap();
    let params: Vec<Param> = vec![];
    let missing = unresolved_explicit_param_specs(
        &params,
        &[
            "q".to_string(),
            "seg:path".to_string(),
            "h:fragment".to_string(),
        ],
        &target,
    );
    // After synthesis "q" would be present; unresolved is for post-ensure checks.
    // With empty params, all three are missing.
    assert!(missing.iter().any(|s| s == "seg:path"));
    assert!(missing.iter().any(|s| s == "h:fragment"));
    assert!(missing.iter().any(|s| s == "q"));
}

#[test]
fn test_ensure_sxss_candidate_params_seeds_query_and_body_inputs() {
    // Regression: under --sxss the write endpoint does not echo, so every
    // discovery probe (which gates on immediate-response reflection) kept zero
    // params and the scan reported clean without ever fetching --sxss-url.
    // The request's own declared inputs must be seeded as candidates.
    let mut target = parse_target("https://example.com/store?msg=1&other=2").unwrap();
    target.data = Some("comment=hi&author=bob".to_string());
    let mut args = default_scan_args();
    args.sxss = true;
    args.data = Some("comment=hi&author=bob".to_string());

    let mut params: Vec<Param> = vec![];
    ensure_sxss_candidate_params(&mut params, &target, &args);

    for (name, loc) in [
        ("msg", Location::Query),
        ("other", Location::Query),
        ("comment", Location::Body),
        ("author", Location::Body),
    ] {
        assert!(
            params.iter().any(|p| p.name == name && p.location == loc),
            "stored-XSS candidate {name} ({loc:?}) must be seeded, got {:?}",
            params
                .iter()
                .map(|p| (&p.name, &p.location))
                .collect::<Vec<_>>()
        );
    }
}

#[test]
fn test_ensure_sxss_candidate_params_preserves_discovered_metadata() {
    // A param discovery *did* find (inline-echoing stored sink) carries probed
    // specials / injection context. Seeding must not shadow it with a bare
    // duplicate, which would both double the scan cost and lose the metadata.
    let target = parse_target("https://example.com/store?msg=1").unwrap();
    let mut args = default_scan_args();
    args.sxss = true;

    let mut discovered = bare_param("msg", Location::Query);
    discovered.valid_specials = Some(vec!['<', '>']);
    let mut params = vec![discovered];
    ensure_sxss_candidate_params(&mut params, &target, &args);

    assert_eq!(
        params.iter().filter(|p| p.name == "msg").count(),
        1,
        "discovered param must not be duplicated by seeding"
    );
    assert_eq!(
        params[0].valid_specials.as_deref(),
        Some(['<', '>'].as_slice()),
        "probe metadata must survive seeding"
    );
}

#[test]
fn test_ensure_sxss_candidate_params_honours_ignore_param() {
    let target = parse_target("https://example.com/store?msg=1&csrf=abc").unwrap();
    let mut args = default_scan_args();
    args.sxss = true;
    args.ignore_param = vec!["csrf".to_string()];

    let mut params: Vec<Param> = vec![];
    ensure_sxss_candidate_params(&mut params, &target, &args);

    assert!(params.iter().any(|p| p.name == "msg"));
    assert!(
        !params.iter().any(|p| p.name == "csrf"),
        "--ignore-param must still exclude a seeded stored-XSS candidate"
    );
}

#[test]
fn test_ensure_sxss_candidate_params_seeds_json_body_keys() {
    let target = parse_target("https://example.com/api/comment").unwrap();
    let mut args = default_scan_args();
    args.sxss = true;
    args.data = Some(r#"{"body":"hi","author":"bob"}"#.to_string());

    let mut params: Vec<Param> = vec![];
    ensure_sxss_candidate_params(&mut params, &target, &args);

    assert!(
        params
            .iter()
            .any(|p| p.name == "body" && p.location == Location::JsonBody)
    );
    assert!(
        params
            .iter()
            .any(|p| p.name == "author" && p.location == Location::JsonBody)
    );
}

/// Each item costs a scan of its own.
#[test]
fn a_few_items_of_a_list_are_stored_candidates() {
    let mut args = default_scan_args();
    args.sxss = true;
    let item = r#"{"a":"x","b":"y"}"#;
    args.data = Some(format!(r#"{{"items":[{}],"c":"z"}}"#, [item; 20].join(",")));
    let candidates = |args: &EngineOptions| {
        let target = parse_target("https://example.com/api/comment").unwrap();
        let mut params: Vec<Param> = vec![];
        ensure_sxss_candidate_params(&mut params, &target, args);
        (params.len(), target.session.fields_left_out())
    };
    assert_eq!(candidates(&args), (17, 24));
    args.param = vec!["items.12.a:json".to_string()];
    assert_eq!(candidates(&args), (41, 0));
    args = EngineOptions {
        param: vec![],
        deep_scan: true,
        ..args
    };
    assert_eq!(candidates(&args), (41, 0));
}

#[test]
fn stored_candidates_of_a_json_body_are_its_fields_and_not_what_holds_them() {
    let mut args = default_scan_args();
    args.sxss = true;
    let target = parse_target("https://example.com/api/comment").unwrap();
    for (data, expected) in [
        (
            r#"{"post":{"text":"hi","tags":["a"],"meta":{}},"id":1,"none":[]}"#,
            &["id", "none", "post.tags.0", "post.text"][..],
        ),
        (r#"[{"text":"hi"}]"#, &["0.text"]),
        ("[text]=hi", &["[text]"]),
    ] {
        args.data = Some(data.to_string());
        let mut params: Vec<Param> = vec![];
        ensure_sxss_candidate_params(&mut params, &target, &args);
        let mut names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, expected);
    }
}

fn default_scan_args() -> EngineOptions {
    EngineOptions {
        skip_mining: true,
        skip_mining_dict: true,
        skip_mining_dom: true,
        skip_discovery: true,
        skip_reflection_header: true,
        skip_reflection_cookie: true,
        skip_reflection_path: true,
        timeout: 1,
        silence: true,
        workers: 1,
        max_concurrent_targets: 1,
        encoders: vec![
            "url".to_string(),
            "html".to_string(),
            "2url".to_string(),
            "base64".to_string(),
        ],
        ..Default::default()
    }
}

fn probe_target() -> crate::target_parser::Target {
    let mut target = parse_target("http://127.0.0.1:0/a/b?x=1").unwrap();
    target.method = "POST".to_string();
    target.data = Some("foo=bar&session=orig".to_string());
    target
        .headers
        .push(("X-Test".to_string(), "header-value".to_string()));
    target
        .cookies
        .push(("session".to_string(), "cookie-value".to_string()));
    target.user_agent = Some("DalfoxTest/1.0".to_string());
    target
}

fn probe_param(name: &str, location: Location) -> Param {
    Param::new(name.to_string(), "v".to_string(), location)
}

#[test]
fn test_classify_special_chars_and_encoded_variants() {
    let body = "/\\\\'{}<>\"()";
    let (valid, invalid) = classify_special_chars(body);
    assert!(valid.contains(&'/'));
    assert!(valid.contains(&'\\'));
    assert!(valid.contains(&'\''));
    assert!(valid.contains(&'<'));
    assert!(!invalid.is_empty());

    assert!(encoded_variants('<').contains(&"&lt;"));
    assert!(encoded_variants('"').contains(&"&quot;"));
    assert!(encoded_variants('x').is_empty());
}

#[test]
fn test_extract_reflected_segment_finds_marker_bounds() {
    let body = format!(
        "aaa{}middle{}bbb",
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker()
    );
    let seg = extract_reflected_segment(&body).expect("segment should exist");
    assert_eq!(seg, "middle");
}

/// An escaped `<title>` echo ahead of a raw body echo: the fingerprint read
/// only the first copy and reported `<` / `>` as encoded on a page the
/// finding then exploited raw.
#[test]
fn filter_fingerprint_reads_every_reflection() {
    let (o, c) = (
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker(),
    );
    let body = format!("<title>{o}&lt;&gt;{c}</title><div>{o}<>{c}</div>");
    let f = FilterFingerprint::from_segment(&joined_reflected_segments(&body), &['<', '>']);
    assert_eq!(f.allowed, vec!['<', '>'], "{f:?}");
    assert!(f.encoded.is_empty(), "{f:?}");

    // NUL join: a copy ending in `&` must not pair with the next copy's
    // `lt;` into an `&lt;` that reads as an encoded `<`.
    let body = format!("{o}&{c}{o}lt;{c}");
    let f = FilterFingerprint::from_segment(&joined_reflected_segments(&body), &['<']);
    assert_eq!(f.blocked, vec!['<'], "{f:?}");

    // A truncated copy (no CLOSE) must not drag the markup up to the next
    // copy's CLOSE into the verdict: every copy here is encoded.
    let body = format!("<meta content=\"{o}&lt;\"><p>{o}&lt;&gt;{c}</p>");
    let f = FilterFingerprint::from_segment(&joined_reflected_segments(&body), &['<', '>', '"']);
    assert!(f.allowed.is_empty(), "{f:?}");
}

#[tokio::test]
async fn test_active_probe_param_query_path_failure_paths() {
    let target = probe_target();
    let semaphore = Arc::new(Semaphore::new(8));

    let query_res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        semaphore.clone(),
    )
    .await;
    assert!(query_res.valid_specials.as_ref().is_some());
    // A probe that never got a response is not a filter verdict (#1515).
    assert_eq!(query_res.filter, None);
    assert!(
        query_res
            .invalid_specials
            .as_ref()
            .expect("invalid set")
            .len()
            >= SPECIAL_PROBE_CHARS.len()
    );

    let path_res = active_probe_param(
        &target,
        probe_param("path_segment_1", Location::Path),
        semaphore,
    )
    .await;
    assert!(path_res.valid_specials.as_ref().is_some());
    assert!(
        path_res
            .invalid_specials
            .as_ref()
            .expect("invalid set")
            .len()
            >= SPECIAL_PROBE_CHARS.len()
    );
}

#[tokio::test]
async fn test_active_probe_param_body_header_json_failure_paths() {
    let mut target = probe_target();
    target.data = Some("{\"json_key\":\"v\"}".to_string());
    let semaphore = Arc::new(Semaphore::new(8));

    let body_res = active_probe_param(
        &target,
        probe_param("foo", Location::Body),
        semaphore.clone(),
    )
    .await;
    assert!(body_res.valid_specials.as_ref().is_some());
    assert!(
        body_res
            .invalid_specials
            .as_ref()
            .expect("invalid set")
            .len()
            >= SPECIAL_PROBE_CHARS.len()
    );

    let header_cookie_res = active_probe_param(
        &target,
        probe_param("session", Location::Header),
        semaphore.clone(),
    )
    .await;
    assert!(header_cookie_res.valid_specials.as_ref().is_some());
    assert!(
        header_cookie_res
            .invalid_specials
            .as_ref()
            .expect("invalid set")
            .len()
            >= SPECIAL_PROBE_CHARS.len()
    );

    let header_plain_res = active_probe_param(
        &target,
        probe_param("X-Test", Location::Header),
        semaphore.clone(),
    )
    .await;
    assert!(header_plain_res.valid_specials.as_ref().is_some());
    assert!(
        header_plain_res
            .invalid_specials
            .as_ref()
            .expect("invalid set")
            .len()
            >= SPECIAL_PROBE_CHARS.len()
    );

    let json_res = active_probe_param(
        &target,
        probe_param("json_key", Location::JsonBody),
        semaphore,
    )
    .await;
    assert!(json_res.valid_specials.as_ref().is_some());
    assert!(
        json_res
            .invalid_specials
            .as_ref()
            .expect("invalid set")
            .len()
            >= SPECIAL_PROBE_CHARS.len()
    );
}

#[tokio::test]
async fn test_analyze_parameters_with_skip_flags_finishes_cleanly() {
    let mut target = parse_target("http://127.0.0.1:0").unwrap();
    target.workers = 1;
    let args = default_scan_args();

    analyze_parameters(&mut target, &args, None).await;
    assert!(target.reflection_params.is_empty());
}

// Pure char-classification helpers (cases not covered above)

#[test]
fn test_extract_reflected_segment_none_without_markers() {
    // The no-marker branch (early `?` returns) wasn't exercised before.
    assert_eq!(extract_reflected_segment("no markers here"), None);
}

#[test]
fn test_char_reflected_in_segment_detects_raw_encoded_and_percent() {
    // Raw character.
    assert!(char_reflected_in_segment("abc<def", '<'));
    // HTML-entity variant.
    assert!(char_reflected_in_segment("abc&lt;def", '<'));
    // Percent-encoded (case-insensitive): '<' == 0x3C. Both `%3c` and `%3C`
    // must match (the allocation-free CI scan replaced a per-char uppercase
    // copy of the whole segment).
    assert!(char_reflected_in_segment("abc%3cdef", '<'));
    assert!(char_reflected_in_segment("abc%3Cdef", '<'));
    // Absent entirely.
    assert!(!char_reflected_in_segment("abcdef", '<'));
}

#[test]
fn test_find_ascii_ci() {
    assert_eq!(find_ascii_ci("abc%3Cdef", "%3c"), Some(3));
    assert_eq!(find_ascii_ci("abc%3cdef", "%3C"), Some(3));
    assert_eq!(find_ascii_ci("ab", "abc"), None); // needle longer than haystack
    assert_eq!(find_ascii_ci("abcdef", "%3c"), None);
    // Boundary match at the very end.
    assert_eq!(find_ascii_ci("xy%3C", "%3c"), Some(2));
}

// Issue #1072: quote-escape classification

/// Build the reflected segment of an escape probe: `A <dq> B <sq> C <bs> D`,
/// optionally wrapped in surrounding noise to prove the slice extraction is
/// robust. `bs` is the region for the lone backslash (`\` raw, `\\` doubled).
fn esc_segment(dq: &str, sq: &str, bs: &str, prefix: &str, suffix: &str) -> String {
    format!("{prefix}{ESC_SENT_A}{dq}{ESC_SENT_B}{sq}{ESC_SENT_C}{bs}{ESC_SENT_D}{suffix}")
}

#[test]
fn classify_escaped_quotes_intact_is_empty() {
    // No escaping: quotes raw, backslash raw.
    let seg = esc_segment("\"", "'", "\\", "", "");
    assert!(classify_escaped_quotes(&seg).is_empty());
}

#[test]
fn classify_escaped_quotes_detects_both() {
    // Classic JS-string-escaping server: `\"` and `\'`, backslash passes raw.
    let seg = esc_segment("\\\"", "\\'", "\\", "", "");
    let r = classify_escaped_quotes(&seg);
    assert!(r.contains(&'"'), "expected \" escaped, got {r:?}");
    assert!(r.contains(&'\''), "expected ' escaped, got {r:?}");
}

#[test]
fn classify_escaped_quotes_detects_only_double() {
    // Only the double quote is escaped (single reflected raw).
    let seg = esc_segment("\\\"", "'", "\\", "<div id=out>", "</div>");
    assert_eq!(classify_escaped_quotes(&seg), vec!['"']);
}

#[test]
fn classify_escaped_quotes_rejects_doubled_backslash_server() {
    // A server that ALSO escapes backslashes (`\` -> `\\`) would re-escape our
    // injected `\`, neutralising the `\";…` bypass — so even though the quotes
    // come back `\"`/`\'`, we must NOT report them escaped.
    let seg = esc_segment("\\\"", "\\'", "\\\\", "", "");
    assert!(
        classify_escaped_quotes(&seg).is_empty(),
        "must not flag escaped when backslash is doubled"
    );
}

#[test]
fn classify_escaped_quotes_even_backslash_run_is_a_real_quote() {
    // `\\"` is a literal backslash followed by a *real* closing quote (even run),
    // not an escaped quote — must not be flagged.
    let seg = esc_segment("\\\\\"", "'", "\\", "", "");
    assert!(!classify_escaped_quotes(&seg).contains(&'"'));
}

#[test]
fn classify_escaped_quotes_missing_sentinels_is_empty() {
    // If the segment doesn't contain the sentinels (probe not reflected), no
    // false positives.
    assert!(classify_escaped_quotes("nothing here").is_empty());
}

#[test]
fn escape_probe_value_has_sentinels_and_quotes() {
    let p = escape_probe_value();
    assert!(p.contains(ESC_SENT_A) && p.contains(ESC_SENT_D));
    assert!(p.contains('"') && p.contains('\'') && p.contains('\\'));
}

#[test]
fn escaped_quotes_from_response_extracts_classifies_and_filters() {
    use crate::scanning::markers::{close_marker, open_marker};
    // A full response with the escape probe reflected inside a JS string, both
    // quotes server-escaped (`\"`, `\'`) and the lone backslash passing raw.
    let body = format!(
        "<html><script>var x=\"{}{}\\\"{}\\'{}\\{}{}\";</script></html>",
        open_marker(),
        ESC_SENT_A,
        ESC_SENT_B,
        ESC_SENT_C,
        ESC_SENT_D,
        close_marker()
    );
    // Both quotes valid → both reported escaped.
    let both = escaped_quotes_from_response(&body, &['"', '\'']).unwrap();
    assert!(both.contains(&'"') && both.contains(&'\''), "got {both:?}");
    // Filtered to the valid set: only `"`.
    assert_eq!(
        escaped_quotes_from_response(&body, &['"']).unwrap(),
        vec!['"']
    );
    // No probe reflected at all → None (distinct from an empty vec).
    assert!(escaped_quotes_from_response("<html>nothing</html>", &['"']).is_none());
}

#[test]
fn quote_is_backslash_escaped_counts_odd_run() {
    assert!(quote_is_backslash_escaped("\\\"", '"')); // \"  -> escaped (1)
    assert!(!quote_is_backslash_escaped("\"", '"')); // "    -> raw (0)
    assert!(!quote_is_backslash_escaped("\\\\\"", '"')); // \\" -> real quote (2)
    assert!(quote_is_backslash_escaped("\\\\\\\"", '"')); // \\\" -> escaped (3)
}

#[test]
fn slice_between_extracts_region() {
    assert_eq!(slice_between("aXXbYYc", "XX", "YY"), Some("b"));
    assert_eq!(slice_between("aXXbYYc", "ZZ", "YY"), None);
    assert_eq!(slice_between("aXXb", "XX", "YY"), None);
}

/// Integration: an AWS-WAF-style inspection-window facade. Only the first 100
/// bytes of the value are inspected; a `<`/`>` there blocks the whole request
/// (403, no reflection), but the full value reflects raw — so a vector pushed
/// past the window slips through (xssmaze `waf-facade/level2`). `active_probe_param`
/// must detect this via the window-overflow probe: reclassify the angle
/// The race that produced an intermittent `[V]` on a JSON API in CI: the
/// batched probe loses (a timeout, a 5xx, an empty body), the window-overflow
/// probe then succeeds against the same `application/json` endpoint, and the
/// echo it saw gets recorded — skipping the Stage-0 probe, and with it the
/// inert-data suppression that is the only thing keeping that case clean.
/// `window_overflow_probe` reports no content-type, so this branch must never
/// record an echo.
#[tokio::test]
async fn active_probe_does_not_record_an_echo_when_only_the_window_probe_answered() {
    use axum::{Router, extract::Query, http::StatusCode, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::{Duration, sleep};

    let seen = Arc::new(AtomicUsize::new(0));
    let seen_h = seen.clone();
    let handler = move |Query(p): Query<HashMap<String, String>>| {
        let seen = seen_h.clone();
        async move {
            let v = p.get("x").cloned().unwrap_or_default();
            if seen.fetch_add(1, Ordering::SeqCst) == 0 {
                // First request — the batched probe — answers nothing.
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    [("content-type", "")],
                    String::new(),
                );
            }
            (
                StatusCode::OK,
                [("content-type", "application/json")],
                format!("{{\"q\":\"{v}\"}}"),
            )
        }
    };

    let app = Router::new().route("/api", get(handler));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/api?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    assert!(
        seen.load(Ordering::SeqCst) >= 2,
        "the window-overflow probe should have run after the batched probe answered nothing"
    );
    assert!(
        !res.marker_echoed,
        "an echo only the window-overflow probe saw must not skip the Stage-0 probe"
    );
}

/// #1662: a block page on `<` (no marker in the response) used to mark every
/// probe char invalid, pruning the quote breakout the endpoint accepts. The
/// per-char fallback must keep `"` valid and only `<` invalid.
#[tokio::test]
async fn active_probe_block_page_classifies_per_char() {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn block_lt(Query(p): Query<HashMap<String, String>>) -> Html<String> {
        let v = p.get("x").cloned().unwrap_or_default();
        if v.contains('<') {
            return Html("<html><body>bad input</body></html>".to_string());
        }
        Html(format!("<html><body><input value=\"{v}\"></body></html>"))
    }

    let app = Router::new().route("/b", get(block_lt));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/b?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    let valid = res.valid_specials.expect("valid set");
    let invalid = res.invalid_specials.expect("invalid set");
    assert!(valid.contains(&'"'), "valid={valid:?}");
    assert!(valid.contains(&'>'), "valid={valid:?}");
    assert!(invalid.contains(&'<'), "invalid={invalid:?}");
    assert!(!invalid.contains(&'"'), "invalid={invalid:?}");
}

/// The characters are asked for in groups, and one by one where a group is refused.
#[test]
fn characters_are_asked_for_in_groups() {
    let all: Vec<char> = SPECIAL_PROBE_CHARS.to_vec();
    let groups = probe_groups(&all, false);
    assert!(groups.len() < 9, "{groups:?}");
    let mut grouped: Vec<char> = groups.concat();
    grouped.sort_unstable();
    let mut expected = all.clone();
    expected.sort_unstable();
    expected.dedup();
    assert_eq!(grouped, expected, "none is left out");
    // What a filter refuses first stands alone.
    for sign in ['>', '"', '\''] {
        assert!(groups.contains(&vec![sign]), "{sign}: {groups:?}");
    }
    assert!(groups.contains(&vec!['<', '/']), "{groups:?}");
    // `;(` is no call, so a filter that looks for one would let it through.
    let call = groups.iter().find(|group| group.contains(&'(')).unwrap();
    assert_eq!(call[0], '(');
    // A filter may take out a pair in one piece, and `/` is escaped with a `;`.
    let as_sent: Vec<String> = groups.iter().map(|group| group.iter().collect()).collect();
    for (first, second) in [('(', ')'), ('[', ']'), ('{', '}'), ('/', ';')] {
        let is_pair = |group: &&String| match (group.find(first), group.find(second)) {
            (Some(first), Some(second)) => first < second,
            _ => false,
        };
        assert_eq!(as_sent.iter().find(is_pair), None, "{first}{second}");
    }
    assert_eq!(probe_groups(&['=', '<'], false), [vec!['<'], vec!['=']]);
    assert!(probe_groups(&[], false).is_empty());
    // It takes all of the end to get out of a comment.
    let groups = probe_groups(&all, true);
    assert_eq!(groups[0], ['-', '>', '<', '/']);
    let mut grouped = groups.concat();
    grouped.sort_unstable();
    assert_eq!(grouped, expected);
}

/// The requests that the probe of a page costs that answers with `page(value)`, and what it
/// knows after them.
async fn probe_signs(page: fn(&str) -> Option<String>) -> (usize, Vec<char>, Vec<char>) {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let app = Router::new().route(
        "/",
        get(
            move |Query(p): Query<std::collections::HashMap<String, String>>| {
                count.fetch_add(1, Ordering::SeqCst);
                let value = p.get("x").cloned().unwrap_or_default();
                let shown = page(&value).unwrap_or_else(|| "bad input".to_string());
                async move { Html(format!("<html><body><p>{shown}</p></body></html>")) }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    crate::spawn_test_server(listener, app);
    let target = parse_target(&format!("http://{addr}/?x=1")).unwrap();
    let param = probe_param("x", Location::Query);
    let param = active_probe_param(&target, param, Arc::new(Semaphore::new(8))).await;
    let (valid, invalid) = (param.valid_specials, param.invalid_specials);
    let hits = hits.load(Ordering::SeqCst);
    (hits, valid.unwrap_or_default(), invalid.unwrap_or_default())
}

#[tokio::test]
async fn a_refused_sign_costs_few_questions() {
    let refuses = |v: &str| (!v.contains('<')).then(|| v.to_string());
    let (few, valid, invalid) = probe_signs(refuses).await;
    assert_eq!(invalid, ['<']);
    for sign in SPECIAL_PROBE_CHARS.iter().filter(|c| **c != '<') {
        assert!(valid.contains(sign), "{sign}: {valid:?}");
    }
    // Of a group that is refused, each is asked for: only one of them is the reason.
    let refuses = |v: &str| (!v.contains(['<', ';'])).then(|| v.to_string());
    let (more, valid, invalid) = probe_signs(refuses).await;
    assert!(
        invalid.contains(&'<') && invalid.contains(&';'),
        "{invalid:?}"
    );
    assert!(valid.contains(&'\\'), "{valid:?}");
    assert!(
        few < more && more < SPECIAL_PROBE_CHARS.len(),
        "{few}, {more}"
    );
}

/// What the probe of `/?x=1` finds out on a page that shows `page(value)`, and refuses the
/// others.
async fn probed(page: fn(&str) -> Option<String>, is_stored: bool) -> Param {
    use axum::{Router, extract::Query, http::StatusCode, response::Html, routing::get};
    let answer = move |Query(p): Query<std::collections::HashMap<String, String>>| async move {
        let value = p.get("x").cloned().unwrap_or_default();
        match page(&value) {
            Some(page) => (StatusCode::OK, Html(page)),
            None => (StatusCode::FORBIDDEN, Html("<h1>Forbidden</h1>".into())),
        }
    };
    let app = Router::new().route("/", get(answer));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let target = Arc::new(parse_target(&format!("http://{addr}/?x=1")).unwrap());
    // As one that the operator named: nothing is known of it.
    let param = Param::new("x", "1", Location::Query);
    active_probe_param_shared(
        &target,
        param,
        Arc::new(Semaphore::new(8)),
        (false, is_stored),
    )
    .await
}

/// `--skip-discovery -p x`: the probe is the first to see the page.
#[tokio::test]
async fn the_probe_finds_the_place_of_a_parameter_that_was_only_named() {
    let quoted = Some(DelimiterType::DoubleQuote);
    let attribute = InjectionContext::Attribute(quoted.clone());
    let page = |v: &str| Some(format!("<html><body><input value=\"{v}\"></body></html>"));
    assert_eq!(
        probed(page, false).await.injection_context,
        Some(attribute.clone())
    );
    // A filter that refuses the whole probe takes the markers alone.
    let behind = |v: &str| {
        let page = format!("<html><body><input value=\"{v}\"></body></html>");
        (!v.contains("<")).then_some(page)
    };
    assert_eq!(
        probed(behind, false).await.injection_context,
        Some(attribute)
    );
    let script = |v: &str| Some(format!("<html><script>var a = \"{v}\";</script></html>"));
    let script = probed(script, false).await;
    assert_eq!(
        script.injection_context,
        Some(InjectionContext::Javascript(quoted))
    );
    // The page that shows a stored value is another one.
    assert_eq!(probed(page, true).await.injection_context, None);
    // Few payloads run in the other place.
    let address = Some(InjectionContext::AttributeUrl(Some(
        DelimiterType::DoubleQuote,
    )));
    let style = |v: &str| {
        Some(format!(
            "<a href=\"{v}\">a</a><style>.a{{color:{v}}}</style>"
        ))
    };
    assert_eq!(probed(style, false).await.injection_context, address);
    let comment = |v: &str| {
        let escaped = v.replace('<', "&lt;").replace('"', "&quot;");
        let script = format!("<script>/* {escaped} */var x = 1;</script>");
        Some(format!("<iframe src=\"{v}\"></iframe>{script}"))
    };
    assert_eq!(probed(comment, false).await.injection_context, address);
}

/// Something in front of the page refuses all signs at once, but the page escapes some.
#[tokio::test]
async fn what_the_page_escapes_is_known_behind_a_filter() {
    let escapes = |v: &str| {
        let shown = v.replace('<', "&lt;").replace('"', "&quot;");
        (!v.contains('[')).then(|| format!("<html><body><p>{shown}</p></body></html>"))
    };
    let filter = probed(escapes, false).await.filter.expect("a filter");
    for sign in ['<', '"'] {
        assert!(filter.encoded.contains(&sign), "{filter:?}");
    }
    for sign in ['>', '\'', '('] {
        assert!(filter.allowed.contains(&sign), "{filter:?}");
    }
    // The one that was refused was not changed.
    assert!(!filter.summary().contains('['), "{filter:?}");
    let as_is =
        |v: &str| (!v.contains('[')).then(|| format!("<html><body><p>{v}</p></body></html>"));
    assert_eq!(probed(as_is, false).await.filter, None);
}

/// The #1662 per-char fallback is for a param that echoes but blocked the
/// dense probe. One that never echoes (`-p`, a `--sxss` write page) must keep
/// the all-invalid verdict without a ~22-request fan-out.
#[tokio::test]
async fn active_probe_never_echoing_param_skips_per_char_fallback() {
    use axum::{Router, response::Html, routing::get};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::{Duration, sleep};

    let seen = Arc::new(AtomicUsize::new(0));
    let seen_h = seen.clone();
    let app = Router::new().route(
        "/s",
        get(move || {
            seen_h.fetch_add(1, Ordering::SeqCst);
            async { Html("<html><body>saved</body></html>") }
        }),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/s?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    let invalid = res.invalid_specials.expect("invalid set");
    assert!(invalid.len() >= SPECIAL_PROBE_CHARS.len(), "{invalid:?}");
    // batched + window-overflow + bare-marker; the `<`-invalid multi-decode
    // probes may add a few more, but never one per probe char.
    let n = seen.load(Ordering::SeqCst);
    assert!(n < SPECIAL_PROBE_CHARS.len(), "sent {n} requests");
}

/// `Param::marker_echoed` is what lets the scan worker's Stage-0 probe skip its
/// own request, so it may only be set when this probe saw the markers come back
/// in a response the scan phases would act on.
#[tokio::test]
async fn active_probe_records_the_marker_echo_for_an_html_response() {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn echo(Query(p): Query<HashMap<String, String>>) -> Html<String> {
        let v = p.get("x").cloned().unwrap_or_default();
        Html(format!("<html><body><div>{v}</div></body></html>"))
    }

    let app = Router::new().route("/e", get(echo));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/e?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    assert!(
        res.marker_echoed,
        "an HTML echo of the probe markers must be recorded for Stage 0"
    );
}

/// Counter-case that cost a real false positive while this was being built: a
/// JSON API echoes the markers, but `injection_response_suppressed` drops
/// reflections on inert-data content-types — which is a judgement the scan
/// worker's Stage-0 probe makes on its own response. Recording the echo here
/// would skip that probe and let the DOM phase "verify" a marker inside a JSON
/// body.
#[tokio::test]
async fn active_probe_does_not_record_an_echo_from_an_inert_content_type() {
    use axum::{Router, extract::Query, http::StatusCode, response::IntoResponse, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn json_echo(Query(p): Query<HashMap<String, String>>) -> impl IntoResponse {
        let v = p.get("x").cloned().unwrap_or_default();
        (
            StatusCode::OK,
            [("content-type", "application/json")],
            format!("{{\"q\":\"{v}\"}}"),
        )
    }

    let app = Router::new().route("/api", get(json_echo));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/api?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    assert!(
        !res.marker_echoed,
        "a marker echoed into a JSON body is not evidence Stage 0 can be skipped"
    );
}

#[tokio::test]
async fn active_probe_marks_reflected_unnamespaced_xml_for_small_namespace_family() {
    use axum::{Router, extract::Query, response::IntoResponse, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn xml_echo(Query(p): Query<HashMap<String, String>>) -> impl IntoResponse {
        let value = p.get("x").cloned().unwrap_or_default();
        (
            [("content-type", "text/xml; charset=utf-8")],
            format!("<root>{value}</root>"),
        )
    }

    async fn cdata_echo(Query(p): Query<HashMap<String, String>>) -> impl IntoResponse {
        let value = p.get("x").cloned().unwrap_or_default();
        (
            [("content-type", "text/xml")],
            format!("<root><![CDATA[{value}]]></root>"),
        )
    }

    async fn feed_echo(Query(p): Query<HashMap<String, String>>) -> impl IntoResponse {
        let value = p.get("x").cloned().unwrap_or_default();
        (
            [("content-type", "application/rss+xml")],
            format!("<rss>{value}</rss>"),
        )
    }

    let app = Router::new()
        .route("/xml", get(xml_echo))
        .route("/cdata", get(cdata_echo))
        .route("/feed", get(feed_echo));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/xml?x=1")).unwrap();
    let mut param = probe_param("x", Location::Query);
    param.injection_context = Some(InjectionContext::Html(None));
    let res = active_probe_param(&target, param, Arc::new(Semaphore::new(8))).await;

    assert!(
        !res.marker_echoed,
        "an unnamespaced XML echo is not yet an executable markup document"
    );
    assert_eq!(
        res.xml_namespace_candidate.as_deref(),
        Some("text/xml; charset=utf-8"),
        "retain the echoed parameter for the small namespace-activating payload family"
    );
    assert!(!res.in_cdata);

    let target = parse_target(&format!("http://{addr}/cdata?x=1")).unwrap();
    let mut param = probe_param("x", Location::Query);
    param.injection_context = Some(InjectionContext::Html(Some(DelimiterType::Comment)));
    let res = active_probe_param(&target, param, Arc::new(Semaphore::new(8))).await;
    assert!(res.in_cdata);
    assert!(res.xml_namespace_candidate.is_some());

    // A browser shows a feed as text.
    let target = parse_target(&format!("http://{addr}/feed?x=1")).unwrap();
    let param = probe_param("x", Location::Query);
    let res = active_probe_param(&target, param, Arc::new(Semaphore::new(8))).await;
    assert!(res.xml_namespace_candidate.is_none());
}

/// Path parameters keep their Stage-0 probe: the path suppressions
/// (`should_suppress_path_reflection_with_body`, the non-2xx error-page rule)
/// need the body, which this cheap content-type check cannot stand in for.
#[tokio::test]
async fn active_probe_does_not_record_an_echo_for_a_path_param() {
    use axum::{Router, response::Html, routing::get};
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    let app = Router::new().route(
        "/{seg}",
        get(
            |axum::extract::Path(seg): axum::extract::Path<String>| async move {
                Html(format!("<html><body><div>{seg}</div></body></html>"))
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/seg1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("path_segment_1", Location::Path),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    assert!(
        !res.marker_echoed,
        "path params must keep the Stage-0 probe that judges their body"
    );
}

/// brackets as valid and record the `wafpad` pre-encoding so payloads are sent
/// past the window.
#[tokio::test]
async fn active_probe_detects_inspection_window_waf_and_sets_wafpad() {
    use axum::{Router, extract::Query, http::StatusCode, response::IntoResponse, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn window_waf(Query(p): Query<HashMap<String, String>>) -> impl IntoResponse {
        let v = p.get("x").cloned().unwrap_or_default();
        let window: String = v.chars().take(100).collect();
        if window.contains('<') || window.contains('>') {
            // Branded block page — note it does NOT echo the value.
            (
                StatusCode::FORBIDDEN,
                "<h1>403 ERROR</h1> Request blocked by AWS WAF".to_string(),
            )
        } else {
            // Reflects the full value raw (markers + specials intact).
            (
                StatusCode::OK,
                format!("<html><body><div class='results'>{v}</div></body></html>"),
            )
        }
    }

    let app = Router::new().route("/cat", get(window_waf));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/cat?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    assert_eq!(
        res.pre_encoding.as_deref(),
        Some("wafpad"),
        "size-limited inspection window should set the window-pad pre-encoding"
    );
    let valid = res.valid_specials.clone().unwrap_or_default();
    assert!(
        valid.contains(&'<') && valid.contains(&'>'),
        "angle brackets must be reclassified valid once pushed past the window; got {valid:?}"
    );
    assert!(
        !res.marker_echoed,
        "the window-overflow probe reports no content-type, so it must leave the \
         Stage-0 probe to judge its own response"
    );
}

/// Counter-case: a WAF that blocks `<`/`>` *anywhere* in the value (no size
/// window) must NOT be mistaken for an inspection-window WAF. The batched probe
/// is blocked (None arm), the window-overflow probe is *also* blocked (padding
/// can't help), so `window_overflow_probe` returns `None` and no `wafpad` is
/// set — guarding against a false bypass.
#[tokio::test]
async fn active_probe_does_not_set_wafpad_for_position_independent_block() {
    use axum::{Router, extract::Query, http::StatusCode, response::IntoResponse, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn block_anywhere(Query(p): Query<HashMap<String, String>>) -> impl IntoResponse {
        let v = p.get("x").cloned().unwrap_or_default();
        // Inspect the WHOLE value, not a leading window — padding never helps.
        if v.contains('<') || v.contains('>') {
            (StatusCode::FORBIDDEN, "<h1>403</h1> blocked".to_string())
        } else {
            (
                StatusCode::OK,
                format!("<html><body><div class='results'>{v}</div></body></html>"),
            )
        }
    }

    let app = Router::new().route("/cat", get(block_anywhere));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/cat?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    assert_ne!(
        res.pre_encoding.as_deref(),
        Some("wafpad"),
        "genuine filtering (stripping past any window) must not be treated as window-limited"
    );
}

/// Counter-case: a server that strips a fixed PREFIX (first 4 chars) and echoes
/// the rest. The batched probe's open-marker prefix is eaten, so the segment
/// isn't found (None arm) — but this is *partial reflection*, not a block: the
/// close marker survives. The genuine-block guard must skip the window-overflow
/// probe here, so no `wafpad` is set (a benign pad would otherwise be absorbed
/// by the strip and falsely look like a window bypass).
#[tokio::test]
async fn active_probe_does_not_set_wafpad_for_prefix_strip() {
    use axum::{Router, extract::Query, response::IntoResponse, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn strip_prefix4(Query(p): Query<HashMap<String, String>>) -> impl IntoResponse {
        let v = p.get("x").cloned().unwrap_or_default();
        // Drop the first 4 chars, echo the rest raw — partial reflection.
        let echoed: String = v.chars().skip(4).collect();
        format!("<html><body><div class='results'>{echoed}</div></body></html>")
    }

    let app = Router::new().route("/cat", get(strip_prefix4));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/cat?x=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    assert_ne!(
        res.pre_encoding.as_deref(),
        Some("wafpad"),
        "a fixed-prefix-stripping server (partial reflection) must not be mistaken for a window WAF"
    );
}

/// Path regression: the dense batched special-char probe injected into a URL
/// path segment fails to reflect on a perfectly permissive server, because the
/// `/` (and other path-structural chars) in the concatenated payload reshape
/// the request into a different/non-existent route. The probe must NOT conclude
/// "all specials invalid" from that artifact — it must fall back to per-char
/// probing, which round-trips cleanly through percent-encoding, so that
/// genuinely-surviving characters (`<`, `>`, `(`, `)` …) are correctly marked
/// valid. Without this, no angle/paren-bearing payload is ever synthesized for
/// path params and exploitable path reflections (e.g. inside an HTML comment)
/// are missed.
#[tokio::test]
async fn active_probe_path_falls_back_to_per_char_when_batched_breaks_routing() {
    use axum::{Router, extract::Path as AxPath, response::Html, routing::get};
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    // Single-segment route: reflects the segment raw inside a <div>. A payload
    // containing `/` produces extra segments and misses this route (404), which
    // is exactly what happens to the concatenated batched probe.
    async fn reflect_seg(AxPath(seg): AxPath<String>) -> Html<String> {
        Html(format!("<html><body><div id=out>{seg}</div></body></html>"))
    }

    let app = Router::new().route("/p/{seg}", get(reflect_seg));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    // path_segment_1 == the `seed` segment in /p/seed.
    let target = parse_target(&format!("http://{addr}/p/seed")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("path_segment_1", Location::Path),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    let valid = res.valid_specials.clone().unwrap_or_default();
    // Per-char probing must have run and reclassified the single-segment-safe
    // structural chars as valid (they survive a lone path-segment injection).
    for c in ['<', '>', '(', ')'] {
        assert!(
            valid.contains(&c),
            "per-char path fallback should mark '{c}' valid (got valid={valid:?})"
        );
    }
    // `/` cannot live inside one path segment — it must stay invalid.
    let invalid = res.invalid_specials.clone().unwrap_or_default();
    assert!(
        invalid.contains(&'/'),
        "'/' reshapes the path and must remain invalid (got invalid={invalid:?})"
    );
}

#[test]
fn test_param_type_label_covers_every_location() {
    fn param_at(name: &str, location: Location) -> Param {
        Param::new(name.to_string(), String::new(), location)
    }

    let mut target = parse_target("https://example.com").unwrap();
    target.cookies = vec![("session".to_string(), "abc".to_string())];

    assert_eq!(
        param_type_label(&param_at("q", Location::Query), &target),
        "query"
    );
    assert_eq!(
        param_type_label(&param_at("b", Location::Body), &target),
        "body"
    );
    assert_eq!(
        param_type_label(&param_at("j", Location::JsonBody), &target),
        "json"
    );
    assert_eq!(
        param_type_label(&param_at("m", Location::MultipartBody), &target),
        "multipart"
    );
    assert_eq!(
        param_type_label(&param_at("p", Location::Path), &target),
        "path"
    );
    assert_eq!(
        param_type_label(&param_at("f", Location::Fragment), &target),
        "fragment"
    );
    assert_eq!(
        param_type_label(&param_at("g", Location::GraphqlBody), &target),
        "graphql"
    );
    assert_eq!(
        param_type_label(&param_at("x", Location::XmlBody), &target),
        "xml"
    );
    // A Header-located param whose name matches a configured cookie is a
    // cookie; any other Header param is a plain header.
    assert_eq!(
        param_type_label(&param_at("session", Location::Header), &target),
        "cookie"
    );
    assert_eq!(
        param_type_label(&param_at("X-Forwarded-For", Location::Header), &target),
        "header"
    );

    // PARAM_TYPE_VALUES in cmd::scan must match every label returned by param_type_label
    let labels = [
        param_type_label(&param_at("q", Location::Query), &target),
        param_type_label(&param_at("b", Location::Body), &target),
        param_type_label(&param_at("j", Location::JsonBody), &target),
        param_type_label(&param_at("m", Location::MultipartBody), &target),
        param_type_label(&param_at("g", Location::GraphqlBody), &target),
        param_type_label(&param_at("x", Location::XmlBody), &target),
        param_type_label(&param_at("p", Location::Path), &target),
        param_type_label(&param_at("f", Location::Fragment), &target),
        param_type_label(&param_at("X-Forwarded-For", Location::Header), &target),
        param_type_label(&param_at("session", Location::Header), &target),
    ];
    for label in crate::cmd::scan::PARAM_TYPE_VALUES {
        assert!(
            labels.contains(label),
            "PARAM_TYPE_VALUES contains '{label}' which has no corresponding param_type_label"
        );
    }
    assert_eq!(crate::cmd::scan::PARAM_TYPE_VALUES.len(), labels.len());
}

#[test]
fn test_encoded_variants_maps_every_known_special() {
    // Each arm of the lookup table contributes at least one canonical
    // encoding; the existing test only exercised `<` and `"`, leaving the
    // bulk of the table unverified.
    let expected: &[(char, &str)] = &[
        ('<', "&lt;"),
        ('>', "&gt;"),
        ('"', "&quot;"),
        ('\'', "&#39;"),
        ('(', "&#40;"),
        (')', "&#41;"),
        ('{', "&#123;"),
        ('}', "&#125;"),
        ('[', "&#91;"),
        (']', "&#93;"),
        ('`', "&#96;"),
        ('/', "&#47;"),
        ('\\', "&#92;"),
        (';', "&#59;"),
        ('=', "&#61;"),
        ('|', "&#124;"),
        ('+', "&#43;"),
        (',', "&#44;"),
        ('$', "&#36;"),
        ('-', "&#45;"),
        ('.', "&#46;"),
        (':', "&#58;"),
    ];
    for (c, enc) in expected {
        let variants = encoded_variants(*c);
        assert!(
            variants.contains(enc),
            "encoded_variants({c:?}) should include {enc:?}, got {variants:?}"
        );
    }
    // Characters with no special HTML meaning return an empty set.
    assert!(encoded_variants('a').is_empty());
    assert!(encoded_variants('0').is_empty());
}

// `effective_wire_name` selects which parameter key gets fuzzed: the parent
// HTTP param when this is a nested-field virtual param (`wire_name: Some(..)`),
// otherwise the param's own `name`. Both branches are asserted here (issue
// #1204) since production fixtures only ever build the `None` branch.
#[test]
fn test_effective_wire_name() {
    // wire_name set: returns the parent HTTP param key, not `name`.
    let nested = Param {
        wire_name: Some("parent".to_string()),
        ..Param::new("child".to_string(), String::new(), Location::Query)
    };
    assert_eq!(nested.effective_wire_name(), "parent");

    // wire_name None: falls back to the param's own `name`.
    let plain = Param {
        name: "q".to_string(),
        wire_name: None,
        ..nested.clone()
    };
    assert_eq!(plain.effective_wire_name(), "q");
}

// `send_probe_request_for_param` — request-shape coverage for the body
// locations that only had unreachable-endpoint (failure-path) tests.
//
// These arms decide what actually goes on the wire for the special-character
// probe. When the probe request carries no payload, every special classifies
// as invalid and the param's `<`/`>` payloads get pruned — a silent false
// negative rather than an error (see the multipart absent-param fix, #1260 /
// #1261). Asserting the response text is not enough for that class of bug;
// these tests assert the request the server actually received.

/// Echoes the raw request body back inside an HTML shell so the probe's
/// marker/special extraction sees exactly what was sent, and records each body
/// for direct assertions on the request shape.
async fn start_body_echo_server(
    seen: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
) -> std::net::SocketAddr {
    use axum::{Router, extract::State, response::Html};
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn echo(
        State(seen): State<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
        body: String,
    ) -> Html<String> {
        seen.lock().expect("record body").push(body.clone());
        Html(format!("<div>{}</div>", body))
    }

    let app = Router::new()
        .route("/echo", axum::routing::post(echo))
        .with_state(seen);
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;
    addr
}

/// The scanned multipart param is absent from the captured body: the exact-match
/// loop never places it, so the `!placed` fallback must append it. Without that
/// fallback the probe carries no payload and the param's angle-bracket payloads
/// are pruned as "invalid".
#[tokio::test]
async fn active_probe_multipart_appends_param_absent_from_captured_body() {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let addr = start_body_echo_server(seen.clone()).await;
    let mut target = parse_target(&format!("http://{addr}/echo")).unwrap();
    target.method = "POST".to_string();
    target.data = Some("other=seed".to_string());

    let res = active_probe_param(
        &target,
        probe_param("q", Location::MultipartBody),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    let bodies = seen.lock().expect("bodies").clone();
    assert!(!bodies.is_empty(), "the probe must have reached the server");
    let first = &bodies[0];
    assert!(
        first.contains("name=\"q\""),
        "the absent param must be appended as a multipart field, got: {first}"
    );
    assert!(
        first.contains("name=\"other\""),
        "the captured field must be preserved, got: {first}"
    );
    let valid = res.valid_specials.clone().unwrap_or_default();
    assert!(
        valid.contains(&'<') && valid.contains(&'>'),
        "the echoed payload must classify angle brackets as valid; got {valid:?}"
    );
}

/// The scanned param *is* in the captured body: it must be replaced with the
/// payload (the `placed` arm) while every sibling field keeps its captured
/// value (the `else` arm).
#[tokio::test]
async fn active_probe_multipart_replaces_present_param_and_keeps_siblings() {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let addr = start_body_echo_server(seen.clone()).await;
    let mut target = parse_target(&format!("http://{addr}/echo")).unwrap();
    target.method = "POST".to_string();
    target.data = Some("q=seed&other=keepme".to_string());

    let _ = active_probe_param(
        &target,
        probe_param("q", Location::MultipartBody),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    let bodies = seen.lock().expect("bodies").clone();
    let first = bodies.first().cloned().unwrap_or_default();
    assert!(
        first.contains("keepme"),
        "sibling field values must be preserved verbatim, got: {first}"
    );
    assert!(
        !first.contains("seed"),
        "the scanned param's captured value must be replaced by the payload, got: {first}"
    );
    // Exactly one `q` field — the fallback must not double-append it.
    assert_eq!(
        first.matches("name=\"q\"").count(),
        1,
        "the replaced param must not also be appended, got: {first}"
    );
}

/// A JSON body whose root is not an object (an array, here) is sent to the
/// probe **exactly as the real injection would send it**: the canonical
/// `json_body` builder only inserts into object roots, so an array root goes
/// out unchanged. The active probe used to hand-roll a fresh `{q: payload}`
/// object instead — a request shape the real injection never produces, so any
/// "valid special" it found there could not be reproduced (a false positive).
/// Now the probe routes through `url_inject::build_inject_request`, so probe
/// and injection agree.
#[tokio::test]
async fn active_probe_json_body_array_root_matches_the_real_injection() {
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let addr = start_body_echo_server(seen.clone()).await;
    let mut target = parse_target(&format!("http://{addr}/echo")).unwrap();
    target.method = "POST".to_string();
    target.data = Some("[1,2,3]".to_string());

    let _ = active_probe_param(
        &target,
        probe_param("q", Location::JsonBody),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    let bodies = seen.lock().expect("bodies").clone();
    assert!(!bodies.is_empty(), "the probe must still send a request");
    for body in &bodies {
        assert_eq!(
            body, "[1,2,3]",
            "an array-root JSON body must go out unchanged (matching the real \
             injection), not be rewritten into an object: got {body}"
        );
    }
}

// Cookie params must not be probed with a character that ends the cookie.

fn probe_test_target(cookies: &[(&str, &str)]) -> Target {
    let mut target = crate::target_parser::parse_target("http://example.test/").expect("target");
    target.cookies = cookies
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect();
    target
}

fn probe_test_param(location: Location, name: &str) -> Param {
    Param::new(name, "", location)
}

#[test]
fn test_probe_chars_drop_semicolon_for_cookie_params_only() {
    let target = probe_test_target(&[("session", "abc")]);

    // A `;` in the batched probe terminates the cookie value at the server, so
    // the probe's CLOSE marker never comes back, the reflected segment cannot
    // be extracted, and the parameter is classified as "nothing survives" —
    // muting the payload generators for every cookie parameter.
    let cookie_chars = probe_chars_for(&target, &probe_test_param(Location::Header, "session"));
    assert!(
        !cookie_chars.contains(&';'),
        "the cookie probe must not contain the cookie delimiter"
    );
    // Everything else is still probed.
    for c in SPECIAL_PROBE_CHARS.iter().filter(|c| **c != ';') {
        assert!(cookie_chars.contains(c), "{c} should still be probed");
    }

    // Plain headers and query params keep the full set — `;` is meaningful
    // there and its absence would be a real filtering signal.
    for param in [
        probe_test_param(Location::Header, "X-Forwarded-For"),
        probe_test_param(Location::Query, "session"),
    ] {
        assert_eq!(
            probe_chars_for(&target, &param),
            SPECIAL_PROBE_CHARS.to_vec()
        );
    }
}

#[test]
fn test_transport_invalid_chars_marks_semicolon_for_cookies() {
    let target = probe_test_target(&[("session", "abc")]);
    assert_eq!(
        transport_invalid_chars(&target, &probe_test_param(Location::Header, "session")),
        vec![';']
    );
    assert!(
        transport_invalid_chars(&target, &probe_test_param(Location::Query, "session")).is_empty()
    );
}

/// The stage-3 probe is the highest-volume request a scan makes, and it read
/// `target.user_agent` raw. `Some("")` is the "no override" sentinel every
/// entry point normalizes to when the operator supplied none, so every probe
/// went out carrying a literal blank `User-Agent:` — a fingerprint no ordinary
/// client sends, on the requests meant to look ordinary. Reached here through
/// a reflecting param so the probe actually runs; the REST regression test for
/// the same sentinel uses a non-reflecting target and never gets this far.
#[tokio::test]
async fn active_probe_omits_user_agent_for_the_no_override_sentinel() {
    use axum::{Router, extract::State, http::HeaderMap, response::Html};
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    type Seen = std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>;

    async fn echo(State(seen): State<Seen>, headers: HeaderMap) -> Html<String> {
        seen.lock().expect("record ua").push(
            headers
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        );
        Html("<div>ok</div>".to_string())
    }

    let seen: Seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/probe", axum::routing::get(echo))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let mut target = parse_target(&format!("http://{addr}/probe?q=seed")).unwrap();
    target.user_agent = Some(String::new());

    let _ = active_probe_param(
        &target,
        probe_param("q", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    let uas = seen.lock().expect("uas").clone();
    assert!(!uas.is_empty(), "the probe must have reached the server");
    assert!(
        !uas.iter().any(|ua| ua.as_deref() == Some("")),
        "the empty sentinel must not become a blank User-Agent header; saw {uas:?}"
    );
}

/// The active probe routes through the canonical injection builder, so a
/// user-supplied `-H` header (`Authorization`, here) reaches every probe
/// location. The hand-rolled matrix this replaced applied only User-Agent and
/// Cookie on non-Header locations and never iterated `target.headers`, so an
/// authed endpoint's `Authorization` header silently dropped off every
/// Body/Query special-char probe — a false negative against anything behind
/// auth. Reached through a reflecting query param so the probe actually runs.
#[tokio::test]
async fn active_probe_forwards_user_headers_on_a_query_probe() {
    use axum::{Router, extract::State, http::HeaderMap, response::Html};
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    type Seen = std::sync::Arc<std::sync::Mutex<Vec<Option<String>>>>;

    async fn echo(State(seen): State<Seen>, headers: HeaderMap) -> Html<String> {
        seen.lock().expect("record auth").push(
            headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .map(str::to_string),
        );
        Html("<div>ok</div>".to_string())
    }

    let seen: Seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/probe", axum::routing::get(echo))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let mut target = parse_target(&format!("http://{addr}/probe?q=seed")).unwrap();
    target.headers = vec![("Authorization".to_string(), "Bearer secret".to_string())];

    let _ = active_probe_param(
        &target,
        probe_param("q", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    let auths = seen.lock().expect("auths").clone();
    assert!(!auths.is_empty(), "the probe must have reached the server");
    assert!(
        auths.iter().all(|a| a.as_deref() == Some("Bearer secret")),
        "the user's Authorization header must ride along on every probe; saw {auths:?}"
    );
}

// --- Reflection-analysis builders -----------------------------------------
//
// Every discovery and mining probe funnels through these three methods, so the
// contract they pin is "which fields does a reflecting probe fill in" — the
// question each of the ~19 former hand-written copies answered on its own.

/// A body that reflects the marker inside a nested inline-`<script>` literal,
/// so all four analysis fields come back populated — `js_breakout` in
/// particular, which stays `None` for a reflection in plain HTML and would
/// make an equality assertion against it vacuous.
fn script_reflection_body() -> String {
    format!(
        r#"<html><body><script>render({{ opts: [ "{marker}" ] }})</script></body></html>"#,
        marker = crate::scanning::markers::bracketed_marker()
    )
}

/// A body that reflects the marker inside a Vue `v-html` attribute — an
/// innerHTML-style framework sink. The marker must not appear anywhere else:
/// `detect_framework_html_sink` bails to `None` as soon as one occurrence
/// lives outside a recognised attribute.
fn framework_sink_body() -> String {
    format!(
        r#"<html><body><div v-html="{marker}"></div></body></html>"#,
        marker = crate::scanning::markers::bracketed_marker()
    )
}

#[test]
fn with_reflection_analysis_fills_every_probe_derived_field() {
    let body = script_reflection_body();
    let p = Param::new("q", "v", Location::Query).with_reflection_analysis(&body);

    // The four fields every probe derives from the body it reflected in. Each
    // must actually carry a value here, or the equality checks below would
    // pass just as happily against a method that sets nothing.
    let (valid, invalid) = classify_special_chars(&body);
    assert!(!valid.is_empty(), "fixture must exercise valid specials");
    assert!(
        !invalid.is_empty(),
        "fixture must exercise invalid specials"
    );
    assert_eq!(p.injection_context, Some(detect_injection_context(&body)));
    assert_eq!(p.valid_specials, Some(valid));
    assert_eq!(p.invalid_specials, Some(invalid));
    assert_eq!(
        p.js_breakout,
        Some("\"]})".to_string()),
        "js_breakout must carry the observed closer"
    );

    // Nothing else moves: the identifying fields and every stage-specific
    // field stay exactly as the caller left them.
    assert_eq!(p.name, "q");
    assert_eq!(p.value, "v");
    assert_eq!(p.location, Location::Query);
    assert_eq!(p.framework_sink, None, "framework sink is opt-in");
    assert_eq!(p.pre_encoding, None);
    assert_eq!(p.pre_encoding_pipeline, None);
    assert_eq!(p.wire_name, None);
    assert_eq!(p.form_action_url, None);
    assert_eq!(p.form_origin_url, None);
    assert_eq!(p.escaped_specials, None);
}

#[test]
fn with_reflection_analysis_preserves_caller_set_fields() {
    let p = Param {
        form_action_url: Some("http://h/post".to_string()),
        form_origin_url: Some("http://h/".to_string()),
        wire_name: Some("qs".to_string()),
        ..Param::new("field", "value", Location::Body)
    }
    .with_reflection_analysis(&script_reflection_body());

    assert_eq!(p.form_action_url.as_deref(), Some("http://h/post"));
    assert_eq!(p.form_origin_url.as_deref(), Some("http://h/"));
    assert_eq!(p.wire_name.as_deref(), Some("qs"));
    assert!(p.valid_specials.is_some());
}

#[test]
fn with_reflection_analysis_detects_in_js_exec_sink() {
    let body = format!(
        r#"<html><head><script>setTimeout("{marker}", 100);</script></head></html>"#,
        marker = crate::scanning::markers::bracketed_marker()
    );
    let p = Param::new("q", "v", Location::Query).with_reflection_analysis(&body);
    assert!(
        p.in_js_exec_sink,
        "must detect in_js_exec_sink when marker reflects in setTimeout string"
    );
}

#[test]
fn with_reflection_context_leaves_the_special_split_unset() {
    // The pre-encoded query probes rely on this: a `None` split tells payload
    // synthesis to try every type instead of adaptively dropping the ones a
    // raw-reflection probe ruled out. Setting them here would silently narrow
    // base64/nested-pipeline payload coverage.
    let body = script_reflection_body();
    let p = Param::new("q", "v", Location::Query).with_reflection_context(&body);

    assert_eq!(p.injection_context, Some(detect_injection_context(&body)));
    assert_eq!(p.js_breakout, Some("\"]})".to_string()));
    assert_eq!(p.valid_specials, None, "special split must stay unset");
    assert_eq!(p.invalid_specials, None, "special split must stay unset");
}

#[test]
fn with_framework_sink_records_the_innerhtml_sink() {
    let p = Param::new("q", "v", Location::Query).with_framework_sink(&framework_sink_body());
    assert_eq!(p.framework_sink.as_deref(), Some("v-html"));

    // A body with no framework attribute leaves it unset rather than guessing.
    let q = Param::new("q", "v", Location::Query).with_framework_sink(&script_reflection_body());
    assert_eq!(q.framework_sink, None);
}

#[test]
fn one_analysis_applies_identically_to_many_params() {
    // The JSON-form probe posts every field in one request and attributes the
    // same body to each field, so `with_analysis` must be indistinguishable
    // from calling `with_reflection_analysis` per param — only cheaper.
    let body = script_reflection_body();
    let analysis = ReflectionAnalysis::of(&body);

    for name in ["a", "b", "c"] {
        let shared = Param::new(name, "v", Location::JsonBody).with_analysis(&analysis);
        let per_param = Param::new(name, "v", Location::JsonBody).with_reflection_analysis(&body);
        assert_eq!(
            shared.injection_context, per_param.injection_context,
            "{name}"
        );
        assert_eq!(shared.valid_specials, per_param.valid_specials, "{name}");
        assert_eq!(
            shared.invalid_specials, per_param.invalid_specials,
            "{name}"
        );
        assert_eq!(shared.js_breakout, per_param.js_breakout, "{name}");
        assert!(
            shared.js_breakout.is_some(),
            "fixture must exercise js_breakout"
        );
    }
}

#[test]
fn marker_specific_analysis_keeps_batched_contexts_separate() {
    let body = r#"<script>const js = 'mfirst';</script><div>msecond</div>"#;
    let js = ReflectionAnalysis::of_with_marker(body, "mfirst");
    let html = ReflectionAnalysis::of_with_marker(body, "msecond");

    assert_eq!(
        js.injection_context,
        InjectionContext::Javascript(Some(DelimiterType::SingleQuote))
    );
    assert_eq!(html.injection_context, InjectionContext::Html(None));
}

/// A server that case-normalizes the reflection (Rails-style `titleize`,
/// `upcase`, `downcase` template filters) still echoes every special character
/// raw. Matching the probe markers case-sensitively made
/// `extract_reflected_segment` return `None`, which `active_probe_param` reads
/// as "the whole probe was filtered" and classifies every `SPECIAL_PROBE_CHARS`
/// entry as invalid — muting the entire angle/quote-bearing payload set for a
/// completely unfiltered sink (xssmaze `/casemanip/level2`, `/casemanip/level3`,
/// `/casemanip/level6`, `/obfuscation/level2`).
#[test]
fn test_extract_reflected_segment_matches_case_folded_markers() {
    let open = crate::scanning::markers::open_marker();
    let close = crate::scanning::markers::close_marker();

    // Whole reflection upper-cased.
    let upper = format!(
        "<html><body>{}{}{}</body></html>",
        open.to_ascii_uppercase(),
        "'\"<>();",
        close.to_ascii_uppercase()
    );
    assert_eq!(
        extract_reflected_segment(&upper),
        Some("'\"<>();"),
        "an upper-cased marker must still bound the reflected segment"
    );

    // First letter capitalized only (`titleize`-style filters).
    let mut titled_open = open.to_string();
    titled_open.replace_range(..1, &open[..1].to_ascii_uppercase());
    let titled = format!(
        "<html><body>{}{}{}</body></html>",
        titled_open, "'<>", close
    );
    assert_eq!(extract_reflected_segment(&titled), Some("'<>"));
}

/// Case-folded markers must also count as "the probe came back", so the
/// window-overflow probe is not spent on a server that reflected fine.
#[test]
fn test_body_has_probe_marker_is_case_insensitive() {
    let open = crate::scanning::markers::open_marker();
    assert!(body_has_probe_marker(&open.to_ascii_uppercase()));
    assert!(!body_has_probe_marker("nothing reflected here"));
}

/// When the probe echoes, the slots holding its marker ride on the `Param`:
/// Stage 0 is then skipped, and the attack response the AST pass analyses
/// instead has usually broken out of the very attribute it would need to
/// prove. Only pages with script get it — there is nothing to read it back.
#[tokio::test]
async fn active_probe_carries_the_reflected_markup_slots() {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    async fn with_script(Query(p): Query<HashMap<String, String>>) -> Html<String> {
        let v = p
            .get("x")
            .cloned()
            .unwrap_or_default()
            .replace('"', "&quot;");
        Html(format!(
            r#"<div id="t" data-content="{v}"></div><script>t.innerHTML = t.dataset.content;</script>"#
        ))
    }
    async fn no_script(Query(p): Query<HashMap<String, String>>) -> Html<String> {
        let v = p
            .get("x")
            .cloned()
            .unwrap_or_default()
            .replace('"', "&quot;");
        Html(format!(r#"<div id="t" data-content="{v}"></div>"#))
    }

    let app = Router::new()
        .route("/s", get(with_script))
        .route("/n", get(no_script));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let probe = |path: &str| {
        let target = parse_target(&format!("http://{addr}{path}?x=1")).unwrap();
        async move {
            active_probe_param(
                &target,
                probe_param("x", Location::Query),
                Arc::new(Semaphore::new(8)),
            )
            .await
        }
    };
    let res = probe("/s").await;
    assert!(res.marker_echoed);
    let markup = res
        .reflected_markup
        .expect("the proven slot rides on the param");
    assert!(markup.attrs["t"].contains("data-content"));

    let res = probe("/n").await;
    assert!(res.marker_echoed);
    assert!(
        res.reflected_markup.is_none(),
        "no script, nothing to carry"
    );
}

/// Part of `--sxss` support: when the write endpoint does not echo the probe
/// (the common "saved" / redirect / JSON-ack stored sink), the active probe
/// records every special character as filtered. The adaptive prune would then
/// drop every `<`/`>`/quote payload before the retrieval URL is ever checked.
/// Under `--sxss` that verdict — derived from a page that never rendered the
/// value — is discarded so the full payload set still runs.
#[tokio::test]
async fn sxss_discards_the_no_echo_special_char_verdict() {
    use axum::{Router, routing::post};
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    // A write endpoint that never echoes the submitted value.
    let app = Router::new().route("/save", post(|| async { "saved" }));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let mut target = parse_target(&format!("http://{addr}/save")).unwrap();
    target.method = "POST".to_string();
    target.data = Some("c=seed".to_string());
    target.workers = 1;
    let mut param = probe_param("c", Location::Body);
    param.injection_context = Some(InjectionContext::Html(None));
    target.reflection_params.push(param);

    let mut args = default_scan_args();
    args.sxss = true;
    args.sxss_url = vec![format!("http://{addr}/save")];

    analyze_parameters(&mut target, &args, None).await;

    let c = target
        .reflection_params
        .iter()
        .find(|p| p.name == "c")
        .expect("param c survives analysis");
    // The all-invalid verdict from the non-echoing write is cleared, not kept.
    assert!(
        c.invalid_specials.as_ref().is_none_or(|v| v.is_empty()),
        "no-echo special-char verdict must be discarded under --sxss, got {:?}",
        c.invalid_specials
    );
}

#[test]
fn with_query_param_replaces_every_match_or_appends() {
    let base = url::Url::parse("http://x/?a=1&b=2&a=3").unwrap();
    assert_eq!(
        with_query_param(&base, "a", "<v>").as_str(),
        "http://x/?a=%3Cv%3E&b=2&a=%3Cv%3E"
    );
    assert_eq!(
        with_query_param(&base, "c", "z").as_str(),
        "http://x/?a=1&b=2&a=3&c=z"
    );
}

/// #1515: the probe's verdict is what an operator would read off the echo —
/// entity-encoded chars are `encoded`, not `allowed`, and stripped chars are
/// `blocked` — even though `valid_specials` counts the encoded echo as valid.
#[tokio::test]
async fn test_active_probe_param_records_filter_verdict() {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, SocketAddr};

    async fn handler(Query(params): Query<HashMap<String, String>>) -> Html<String> {
        // htmlspecialchars(ENT_QUOTES) + strip parens.
        let q = params.get("q").cloned().unwrap_or_default();
        let out: String = q
            .chars()
            .filter(|c| *c != '(' && *c != ')')
            .map(|c| match c {
                '<' => "&lt;".to_string(),
                '>' => "&gt;".to_string(),
                '"' => "&quot;".to_string(),
                '\'' => "&#039;".to_string(),
                c => c.to_string(),
            })
            .collect();
        Html(format!("<div>{}</div>", out))
    }
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr: SocketAddr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        axum::serve(listener, Router::new().route("/", get(handler)))
            .await
            .expect("serve");
    });

    let target = parse_target(&format!("http://{}/?q=1", addr)).unwrap();
    let param = active_probe_param(
        &target,
        probe_param("q", Location::Query),
        Arc::new(Semaphore::new(4)),
    )
    .await;
    let filter = param.filter.expect("probe reflected, so a verdict exists");
    assert_eq!(filter.encoded, vec!['"', '\'', '<', '>']);
    assert!(filter.blocked.contains(&'(') && filter.blocked.contains(&')'));
    assert!(!filter.allowed.contains(&'<') && filter.allowed.contains(&'/'));
    // The recall-tuned set disagrees on purpose: the encoded `<` stays valid.
    assert!(param.valid_specials.unwrap().contains(&'<'));
}

/// The 2url/3url pre-encoding probe must go to the same URL the real injection
/// does. For a GET-form field that is the form's action, not the page hosting
/// the `<form>`: probing the host page never reflected, so the double-decode
/// bypass was never detected for form fields.
#[tokio::test]
async fn active_probe_detects_double_decode_at_the_form_action() {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::collections::HashMap;
    use std::net::Ipv4Addr;
    use tokio::time::{Duration, sleep};

    // Strips `<`/`>`, then URL-decodes the value a second time before echoing.
    async fn search(Query(p): Query<HashMap<String, String>>) -> Html<String> {
        let q = p
            .get("q")
            .cloned()
            .unwrap_or_default()
            .replace(['<', '>'], "");
        let q = urlencoding::decode(&q).map(|c| c.into_owned()).unwrap_or(q);
        Html(format!("<html><body><div>{q}</div></body></html>"))
    }

    let app = Router::new()
        .route(
            "/",
            get(|| async { Html("<html><body>form host</body></html>") }),
        )
        .route("/search", get(search));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/?q=1")).unwrap();
    let mut param = probe_param("q", Location::Query);
    param.form_action_url = Some(format!("http://{addr}/search"));
    let res = active_probe_param(&target, param, Arc::new(Semaphore::new(8))).await;
    assert_eq!(res.pre_encoding.as_deref(), Some("2url"));
}

/// A fragment is never sent to the server, so probing a `Location::Fragment`
/// param could only waste requests (~2 per fragment key) and return a verdict
/// that cannot be informative. It must come back untouched with zero requests.
#[tokio::test]
async fn active_probe_sends_nothing_for_a_fragment_param() {
    use axum::{Router, routing::get};
    use std::net::Ipv4Addr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::time::{Duration, sleep};

    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new().route(
        "/f",
        get(move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                "static"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/f#p0=1")).unwrap();
    let res = active_probe_param(
        &target,
        probe_param("p0", Location::Fragment),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    assert_eq!(res.valid_specials, None);
}

/// `--delay` paces every request a target receives; discovery and mining sleep
/// it after each probe. Active probing (Stage 3) is the same kind of request
/// and must too, or `--delay` is silently void for a whole stage that can send
/// a dozen probes per parameter.
#[tokio::test]
async fn active_probe_honors_target_delay() {
    use axum::{Router, routing::get};
    use std::net::Ipv4Addr;
    use std::time::Instant;

    let hits: Arc<std::sync::Mutex<Vec<Instant>>> = Arc::default();
    let log = hits.clone();
    // Never echoes: the batched probe reads as a block, which sends the
    // window-overflow probe as a second request.
    let app = Router::new().route(
        "/p",
        get(move || {
            let log = log.clone();
            async move {
                log.lock().unwrap().push(Instant::now());
                "static"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    crate::spawn_test_server(listener, app);

    let mut target = parse_target(&format!("http://{addr}/p?q=1")).unwrap();
    target.delay = 400;
    active_probe_param(
        &target,
        probe_param("q", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await;

    let hits = hits.lock().unwrap().clone();
    assert!(hits.len() >= 2, "expected two probes, got {}", hits.len());
    let gap = hits[1].duration_since(hits[0]);
    assert!(
        gap >= std::time::Duration::from_millis(300),
        "probes must be spaced by --delay, gap was {gap:?}"
    );
}

#[test]
fn sxss_seeds_multipart_parts_and_upload_filenames() {
    let target = parse_target("https://example.com/upload").unwrap();
    let mut args = default_scan_args();
    args.sxss = true;
    args.data = Some(
        "--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n\
         --b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n\r\nX\r\n--b--\r\n"
            .to_string(),
    );
    let mut params: Vec<Param> = vec![];
    ensure_sxss_candidate_params(&mut params, &target, &args);
    let got: Vec<(&str, &Location)> = params
        .iter()
        .map(|p| (p.name.as_str(), &p.location))
        .collect();
    for name in ["title", "file", "file[filename]"] {
        assert!(
            got.contains(&(name, &Location::MultipartBody)),
            "{name} missing: {got:?}"
        );
    }
}

#[test]
fn sxss_filename_slot_respects_ignore_param_on_base_field() {
    let target = parse_target("https://example.com/upload").unwrap();
    let mut args = default_scan_args();
    args.sxss = true;
    args.ignore_param = vec!["file".to_string()];
    args.data = Some(
        "--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\r\n\r\nX\r\n--b--\r\n"
            .to_string(),
    );
    let mut params: Vec<Param> = vec![];
    ensure_sxss_candidate_params(&mut params, &target, &args);
    assert!(
        !params
            .iter()
            .any(|p| p.name == "file" || p.name == "file[filename]"),
        "ignoring `file` must drop both its content and filename slots: {:?}",
        params.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
}

/// Form discovery, DOM mining and the dictionary miner's first baseline sample
/// each used to send the target's untouched request. Inside
/// `analyze_parameters` the base page is fetched once and shared; the miners'
/// stability samples still repeat it, and DOM mining takes fresh baseline
/// samples when it has candidates (the shared copy predates the dictionary
/// run).
#[tokio::test]
async fn analyze_parameters_fetches_the_base_page_once() {
    use axum::{
        Router,
        http::{HeaderMap, Uri},
        response::Html,
        routing::get,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    let untouched = Arc::new(AtomicUsize::new(0));
    let counted = |body: &'static str| {
        let count = untouched.clone();
        get(move |uri: Uri, headers: HeaderMap| {
            let count = count.clone();
            async move {
                let probe_header = headers
                    .values()
                    .any(|v| v.to_str().is_ok_and(|s| s.contains("dlx")));
                if uri.query().is_none() && !probe_header {
                    count.fetch_add(1, Ordering::Relaxed);
                }
                Html(body)
            }
        })
    };
    let app = Router::new()
        .route("/plain", counted("<html><body>static</body></html>"))
        // `foo` is a DOM-mining candidate, so that miner calibrates too.
        .route(
            "/dom",
            counted("<html><body><input name=foo></body></html>"),
        )
        // Form discovery submits `c`, which could change this very page (a
        // stored comment), so the copy it fetched is not reused afterwards.
        .route(
            "/form",
            counted("<html><body><form><input name=c></form></body></html>"),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let run = async |path: &str| {
        untouched.store(0, Ordering::Relaxed);
        let mut target = parse_target(&format!("http://{addr}{path}")).unwrap();
        target.workers = 1;
        let args = EngineOptions {
            skip_mining: false,
            skip_mining_dict: false,
            skip_mining_dom: false,
            skip_discovery: false,
            ..default_scan_args()
        };
        analyze_parameters(&mut target, &args, None).await;
        untouched.load(Ordering::Relaxed)
    };
    // Shared base page + the dictionary miner's stability sample (was 4).
    assert_eq!(run("/plain").await, 2);
    // + DOM mining's two fresh baseline samples (was 5).
    assert_eq!(run("/dom").await, 4);
    // Probes sent after the base fetch clear the copy: same as before (was 5).
    assert_eq!(run("/form").await, 5);
    server.abort();
}

/// Whatever stage found a parameter, `--ignore-param` has the last word. The
/// upload slot of a file goes with its field.
#[tokio::test]
async fn ignored_params_are_dropped_after_discovery() {
    type Fields = axum::extract::Query<std::collections::BTreeMap<String, String>>;
    let echo = |query: Fields, body: String| async move {
        let values: String = query.0.into_values().collect();
        axum::response::Html(format!("<p>{values}</p>{body}"))
    };
    let app = axum::Router::new().fallback(echo);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    crate::spawn_test_server(listener, app);

    let analyze = async |ignored: &[&str]| {
        let mut target = parse_target(&format!("http://{addr}/?csrf=1&q=1")).unwrap();
        target.method = "POST".to_string();
        target.workers = 1;
        let file = |name| {
            format!(
                "--B\r\nContent-Disposition: form-data; name=\"{name}\"; \
                 filename=\"a.txt\"\r\n\r\nold\r\n"
            )
        };
        target.data = Some(file("up") + &file("doc") + "--B--\r\n");
        target.multipart = true;
        let args = EngineOptions {
            skip_discovery: false,
            skip_mining: false,
            data: target.data.clone(),
            ignore_param: ignored.iter().map(|name| name.to_string()).collect(),
            ..default_scan_args()
        };
        analyze_parameters(&mut target, &args, None).await;
        let found = target.reflection_params.iter();
        let mut names: Vec<_> = found.map(|p| p.name.clone()).collect();
        names.sort();
        names
    };
    let all = ["csrf", "doc", "doc[filename]", "q", "up", "up[filename]"];
    assert_eq!(analyze(&[]).await, all);
    assert_eq!(
        analyze(&["csrf", "up"]).await,
        ["doc", "doc[filename]", "q"]
    );
}

/// A failed base fetch is not stored, so a later stage can still try.
#[tokio::test]
async fn failed_base_fetch_is_not_shared() {
    // A port that was just bound and released: refused at once on every OS.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .expect("bind");
    let target = parse_target(&format!("http://{closed}/")).unwrap();
    BASE_RESPONSE
        .scope(SharedBase::default(), async {
            assert!(base_response(&target).await.is_none());
            assert!(cached_base_response().is_none());
        })
        .await;
}

/// Probe a page that shows `edit(value)` in a paragraph.
async fn probe_edited(edit: fn(&str) -> String) -> Param {
    use axum::{Router, extract::Query, response::Html, routing::get};
    use std::collections::HashMap;
    let page = move |Query(p): Query<HashMap<String, String>>| async move {
        let v = edit(p.get("x").map(String::as_str).unwrap_or_default());
        Html(format!("<html><body><p>{v}</p></body></html>"))
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = Router::new().route("/", get(page));
    crate::spawn_test_server(listener, app);
    active_probe_param(
        &parse_target(&format!("http://{addr}/?x=1")).unwrap(),
        probe_param("x", Location::Query),
        Arc::new(Semaphore::new(8)),
    )
    .await
}

/// The probe with one tag for each allowed element is longer than most limits.
#[tokio::test]
async fn an_allowed_tag_is_found_behind_a_length_limit() {
    /// Removes the tags but one, after the cut. A tag without an end goes as well.
    fn strip(v: &str, chars: usize) -> String {
        let tags = regex::Regex::new(r"<[^>]*>?").unwrap();
        let kept: String = v.chars().take(chars).collect();
        let keep = |tag: &regex::Captures| match tag[0].starts_with("<textarea ") {
            true if tag[0].ends_with('>') => tag[0].to_string(),
            _ => String::new(),
        };
        tags.replace_all(&kept, keep).into_owned()
    }
    let limit = |chars| Some(LengthLimit { chars, cuts: true });
    let p = probe_edited(|v| strip(v, 80)).await;
    assert_eq!(
        (p.allowed_tag, p.length_limit),
        (Some("textarea"), limit(80))
    );
    let p = probe_edited(|v| strip(v, 255)).await;
    assert_eq!(
        (p.allowed_tag, p.length_limit),
        (Some("textarea"), limit(255))
    );
    // No limit: with the first tag goes all that follows.
    let p = probe_edited(|v| v.split('<').next().unwrap_or_default().to_string()).await;
    assert_eq!((p.allowed_tag, p.length_limit), (None, None));
}

/// A value cut to 30 characters loses the close marker. That used to read as
/// "every special character is filtered" and dropped all tag payloads.
#[tokio::test]
async fn active_probe_reads_a_cut_off_echo() {
    let cut = |v: &str| v.chars().take(30).collect::<String>();
    let p = probe_edited(cut).await;
    assert!(p.length_limited);
    assert_eq!(p.invalid_specials.as_deref(), Some(&[][..]));

    let p = probe_edited(|v| {
        v.replace('<', "")
            .replace('"', "&quot;")
            .chars()
            .take(30)
            .collect()
    })
    .await;
    assert!(p.length_limited);
    assert_eq!(p.invalid_specials.as_deref(), Some(&['<'][..]));

    // Cut off first, and encoded then.
    let p = probe_edited(|v| urlencoding::encode(&v[..30.min(v.len())]).into_owned()).await;
    assert_eq!(p.length_limit.map(|limit| limit.chars), Some(30));
    let invalid = p.invalid_specials.unwrap_or_default();
    assert!(['<', '>', '"', '\''].iter().all(|c| invalid.contains(c)));

    // Refused above 40 characters: the bare markers still pass.
    let p = probe_edited(|v| if v.len() > 40 { "no".into() } else { v.into() }).await;
    assert!(p.length_limited);
    assert_eq!(p.invalid_specials.as_deref(), Some(&[][..]));

    let p = probe_edited(|v| v.to_string()).await;
    assert!(!p.length_limited);
}

#[tokio::test]
async fn active_probe_sees_letters_change_case() {
    assert!(probe_edited(|v| v.to_uppercase()).await.case_folded);
    // Payloads are lower case already, and so is the rest of a capitalized word.
    assert!(!probe_edited(|v| v.to_lowercase()).await.case_folded);
    let capitalize = |v: &str| {
        let mut v = v.to_lowercase();
        if let Some(first) = v.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        v
    };
    assert!(!probe_edited(capitalize).await.case_folded);
}

#[test]
fn a_probe_in_a_cdata_section_is_seen() {
    let open = crate::scanning::markers::open_marker();
    for (body, expected) in [
        (format!("<r><![CDATA[for {open}]]></r>"), true),
        (
            format!("<r><t>{open}</t><![CDATA[a]]><d><![CDATA[{open}]]></d></r>"),
            true,
        ),
        // The server upper-cases what it reflects.
        (format!("<r><![CDATA[{}]]></r>", open.to_uppercase()), true),
        (format!("<r><![CDATA[a]]>{open}<![CDATA[b]]></r>"), false),
        (format!("<r>{open}</r>"), false),
    ] {
        assert_eq!(in_cdata(&body), expected, "{body}");
    }
}

/// The answer to the probe and the one to a plain value are the same script, which only
/// the quote of the string leads out of.
#[tokio::test]
async fn a_script_is_compared_with_the_script_of_a_plain_value() {
    use axum::{Router, extract::Query, routing::get};
    use std::collections::HashMap;

    let script = |q: &str| format!("cb({{\"q\":\"{}\"}});", q.replace('"', "\\\""));
    let app = Router::new().route(
        "/",
        get(
            move |Query(params): Query<HashMap<String, String>>| async move {
                let q = params.get("q").cloned().unwrap_or_default();
                ([("content-type", "application/javascript")], script(&q))
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = crate::spawn_test_server(listener, app);
    let target = parse_target(&format!("http://{addr}/?q=a")).unwrap();
    let plain = script(crate::scanning::markers::bracketed_marker());
    let param = Param::new("q", "a", Location::Query).with_reflection_analysis(&plain);
    let param = active_probe_param(&target, param, Arc::new(Semaphore::new(4))).await;
    server.abort();
    let ways = param.ways_out.expect("a string has one way out");
    assert!(ways.is_tried_by("\"-alert(1)-\""));
    assert!(!ways.is_tried_by("<svg onload=alert(1)>"));
}

#[test]
fn a_page_is_kept_small() {
    let marker = crate::scanning::markers::open_marker();
    let value = format!("<input id=q value={marker}><script src=/a.js></script>\u{e9}");
    let page = |filler: &str| PlainPage::of(&format!("{filler}{value}"), marker, &[]);
    let text = "<p class=a>some text</p>".repeat(40_000);
    let kept = page(&text).unwrap();
    assert_eq!(kept.text(), format!("{text}{value}"));
    assert!(kept.packed.len() * 20 < text.len());
    assert!(page(&"x".repeat(PlainPage::MAX)).is_none());
    // One that does not get smaller.
    let mut seed = 1_u32;
    let noise: String = (0..PlainPage::MAX / 2)
        .map(|_| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            char::from(b'0' + (seed >> 16) as u8 % 64)
        })
        .collect();
    assert!(page(&noise.replace(['<', '>'], "x")).is_none());
}
