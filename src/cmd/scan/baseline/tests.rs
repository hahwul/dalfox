use super::*;
use crate::cmd::scan::args::BASELINE_MODE_FILTER;
use crate::cmd::scan::output::apply_baseline;
use crate::scanning::result::{FindingMethod, FindingType, Result};

#[test]
fn utf8_bom_is_accepted_in_json_and_jsonl() {
    for raw in [
        "\u{feff}{\"findings\": [{\"data\": \"https://example.test/\"}]}",
        "\u{feff}{\"meta\": {}}\n{\"data\": \"https://example.test/\"}\n",
    ] {
        let (_, findings) = parse_report(raw).unwrap();
        assert_eq!(findings[0]["data"], "https://example.test/");
    }
}

#[test]
fn duplicate_jsonl_metadata_is_rejected() {
    let raw = "{\"meta\": {\"mode\": \"only_discovery\"}}\n\n{\"meta\": {}}\n";
    assert_eq!(
        parse_report(raw).unwrap_err(),
        "line 3: duplicate metadata record"
    );
}

fn tmp(name: &str, body: &str) -> std::path::PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("dalfox-baseline-{}-{}", std::process::id(), name));
    std::fs::write(&p, body).expect("write temp baseline");
    p
}

fn finding(tier: FindingType, url: &str, param: &str) -> Result {
    Result::builder(tier)
        .inject_type("inHTML-none(1)")
        .method("GET")
        .data(url.to_string())
        .param(param.to_string())
        .payload("<svg onload=alert(1)>")
        .evidence("reflected in body")
        .cwe("CWE-79")
        .severity("High")
        .message_id(606)
        .message_str("msg")
        .build()
}

/// Serialize findings the way `--format json --output` does, so the tests
/// diff against the exact bytes an operator would hand back as a baseline.
fn report(findings: &[Result]) -> String {
    let values: Vec<serde_json::Value> = findings
        .iter()
        .map(|r| r.to_json_value(false, false))
        .collect();
    serde_json::json!({
        "meta": {
            "dalfox_version": env!("CARGO_PKG_VERSION"),
            "findings_count": findings.len(),
        },
        "findings": values,
    })
    .to_string()
}

// ---------------------------------------------------------------- key identity

/// The identity key is derived on two independent paths — from a live `Result`
/// and from a `BaselineFinding` parsed back out of a written report — and the
/// two structs declare their fields in different orders. If either mapping is
/// transposed, a saved baseline stops matching the run that produced it: every
/// finding reads as new under `report` mode, and under `filter` mode a
/// collision suppresses a real finding as already-known.
///
/// Every identity field is given a *distinct* value here, so swapping any two
/// of them changes the key and fails this test. That is the whole point — the
/// old positional `finding_key` took nine consecutive `&str`s, so no swap was
/// a compile error.
#[test]
fn baseline_roundtrip_key_matches_the_live_finding_key() {
    let mut f = finding(FindingType::Verified, "https://example.test/a?q=1", "q");
    f.location = "Header".to_string();
    f.detection_method = FindingMethod::DomVerification;
    f.inject_type = "inJS-double(2)".to_string();
    f.cwe = "CWE-80".to_string();
    f.evidence = "Source: location.hash , Sink: innerHTML".to_string();

    let live = key_for_result(&f);

    // Round-trip through the exact bytes `--format json --output` writes.
    let path = tmp("roundtrip-identity", &report(std::slice::from_ref(&f)));
    let loaded = load(path.to_str().expect("utf-8 path"), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(
        loaded.warning.is_none(),
        "baseline should load cleanly, got: {:?}",
        loaded.warning
    );
    assert!(
        loaded.keys.contains(&live),
        "a finding must match itself through a saved baseline;\n  live key: {}\n  loaded:   {:?}",
        live,
        loaded.keys
    );
    assert_eq!(loaded.keys.len(), 1);
}

#[test]
fn baseline_distinguishes_delimiters_in_adjacent_fields() {
    let known = Result::builder(FindingType::Informational)
        .data("https://example.test/accounts|history")
        .param("name")
        .build();
    let distinct = Result::builder(FindingType::Informational)
        .data("https://example.test/accounts")
        .param("history|name")
        .build();
    let path = tmp("key-delimiters.json", &report(std::slice::from_ref(&known)));
    let loaded = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(loaded.is_active());
    assert!(!loaded.is_new(&known));
    assert!(loaded.is_new(&distinct));
}

#[test]
fn baseline_does_not_hide_findings_from_another_http_method() {
    let get = Result::builder(FindingType::Informational)
        .data("https://example.test/items?q=example")
        .param("q")
        .method("GET")
        .build();
    let mut post = get.clone();
    post.method = "POST".to_string();
    let path = tmp("http-method.json", &report(std::slice::from_ref(&get)));
    let baseline = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    std::fs::remove_file(path).unwrap();
    let mut results = vec![get, post];

    let meta = apply_baseline(&mut results, Some(&baseline)).unwrap();

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].method, "POST");
    assert_eq!(meta["new"], 1);
    assert_eq!(meta["known"], 1);
}

#[test]
fn baseline_normalizes_only_the_indexed_path_segment() {
    let mut known = Result::builder(FindingType::Informational)
        .data("https://example.test/api//value-a/orders/?q=1")
        .param("path_segment_1")
        .method("GET")
        .build();
    known.location = "Path".to_string();
    let mut variant = known.clone();
    variant.data = "https://example.test/api//value-b/orders/?q=2".to_string();
    let mut other_route = known.clone();
    other_route.data = "https://example.test/api//value-a/users/?q=1".to_string();
    let path = tmp("indexed-path.json", &report(std::slice::from_ref(&known)));
    let baseline = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    std::fs::remove_file(path).unwrap();

    assert!(!baseline.is_new(&variant));
    assert!(baseline.is_new(&other_route));
}

#[test]
fn baseline_keeps_endpoint_text_that_happens_to_contain_a_captured_value() {
    let mut known = Result::builder(FindingType::Informational)
        .data("https://example.test/api/orders")
        .param("example")
        .payload("order")
        .build();
    known.location = "Header".to_string();
    let mut other = known.clone();
    other.data = "https://example.test/api/reorders".to_string();

    assert_ne!(key_for_result(&known), key_for_result(&other));
}

#[test]
fn key_ignores_the_payload_in_the_url() {
    // Two runs of the same scan embed different payloads in `data`. That is
    // the single most common source of scan-to-scan variation, and it must
    // not read as a new finding.
    let a = finding(FindingType::Verified, "https://h/s?q=%3Csvg%3E", "q");
    let b = finding(FindingType::Verified, "https://h/s?q=%22onload%3D1", "q");
    assert_eq!(key_for_result(&a), key_for_result(&b));
}

#[test]
fn key_ignores_request_response_and_payload_fields() {
    let a = finding(FindingType::Verified, "https://h/s?q=1", "q");
    let mut b = finding(FindingType::Verified, "https://h/s?q=1", "q");
    b.payload = "<img src=x onerror=alert(1)>".to_string();
    b.request = Some("GET /s?q=1 HTTP/1.1".to_string());
    b.response = Some("<html>…</html>".to_string());
    b.severity = "Medium".to_string();
    assert_eq!(key_for_result(&a), key_for_result(&b));
}

#[test]
fn key_separates_path_param_location_and_tier() {
    let base = finding(FindingType::Verified, "https://h/s?q=1", "q");
    let base_key = key_for_result(&base);

    let other_path = finding(FindingType::Verified, "https://h/other?q=1", "q");
    let other_param = finding(FindingType::Verified, "https://h/s?q=1", "id");
    // Same tier promotion is the point: an R that becomes a V is new.
    let other_tier = finding(FindingType::Reflected, "https://h/s?q=1", "q");
    let mut other_location = finding(FindingType::Verified, "https://h/s?q=1", "q");
    other_location.location = "Header".to_string();

    for other in [other_path, other_param, other_tier, other_location] {
        assert_ne!(base_key, key_for_result(&other));
    }
}

#[test]
fn ast_key_uses_source_sink_not_line_numbers() {
    // AST evidence carries `url:line:col`, which moves whenever the page's
    // JavaScript is re-bundled. The source→sink pair is the real identity.
    let mut a = finding(FindingType::AstDetected, "https://h/app", "location.search");
    a.inject_type = "DOM-XSS".to_string();
    a.detection_method = FindingMethod::Ast;
    a.evidence = "https://h/app.js:12:4 - flow (Source: location.search, Sink: innerHTML)".into();

    let mut moved = a.clone();
    moved.evidence =
        "https://h/app.b91f.js:998:31 - flow (Source: location.search, Sink: innerHTML)".into();
    assert_eq!(key_for_result(&a), key_for_result(&moved));

    let mut other_sink = a.clone();
    other_sink.evidence =
        "https://h/app.js:12:4 - flow (Source: location.search, Sink: document.write)".into();
    assert_ne!(key_for_result(&a), key_for_result(&other_sink));
}

#[test]
fn evidence_family_keeps_a_parenthesized_sink_intact() {
    let family = evidence_family(
        "u.js:1:1 - f (Source: location.hash, Sink: document.write())",
        "ast",
    );
    assert_eq!(family, "src=location.hash;sink=document.write()");
}

#[test]
fn ast_evidence_family_ignores_the_external_script_url() {
    let evidence = |bundle| {
        format!(
            "u.js:1:1 - f (Source: location.hash, Sink: document.write()) [script: https://example.test/{bundle}]"
        )
    };
    assert_eq!(
        evidence_family(&evidence("main-build-1.js"), "ast"),
        "src=location.hash;sink=document.write()"
    );
    assert_eq!(
        evidence_family(&evidence("main-build-1.js"), "ast"),
        evidence_family(&evidence("main-build-2.js"), "ast")
    );
}

#[test]
fn non_ast_findings_ignore_source_and_sink_text() {
    let mut reflected = Result::builder(FindingType::Verified)
        .data("https://example.test/items")
        .param("q")
        .method("GET")
        .evidence("Page text (Source: example, Sink: text)")
        .build();
    let verified = reflected.clone();
    reflected.detection_method = FindingMethod::Reflection;

    assert_ne!(key_for_result(&reflected), key_for_result(&verified));
}

// ------------------------------------------------------------------- loading

#[test]
fn loads_a_json_report_and_matches_its_own_findings() {
    let known = finding(FindingType::Verified, "https://h/s?q=%3Csvg%3E", "q");
    let path = tmp("json-roundtrip.json", &report(std::slice::from_ref(&known)));
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(bl.is_active(), "warning: {:?}", bl.warning);
    assert_eq!(bl.keys.len(), 1);
    // Same finding, different payload in the URL — still known.
    assert!(!bl.is_new(&finding(
        FindingType::Verified,
        "https://h/s?q=%22%3E%3Cimg%3E",
        "q"
    )));
    assert!(bl.is_new(&finding(FindingType::Verified, "https://h/s?q=1", "id")));
}

#[test]
fn loads_a_jsonl_report() {
    let known = finding(FindingType::Reflected, "https://h/s?q=1", "q");
    let body = format!(
        "{{\"meta\":{{\"dalfox_version\":\"{}\"}}}}\n{}\n",
        env!("CARGO_PKG_VERSION"),
        serde_json::to_string(&known.to_json_value(false, false)).unwrap()
    );
    let path = tmp("roundtrip.jsonl", &body);
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(bl.is_active(), "warning: {:?}", bl.warning);
    assert!(!bl.is_new(&known));
}

#[test]
fn loads_a_bare_findings_array() {
    let known = finding(FindingType::Verified, "https://h/s?q=1", "q");
    let body = serde_json::to_string(&vec![known.to_json_value(false, false)]).unwrap();
    let path = tmp("bare-array.json", &body);
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(bl.is_active(), "warning: {:?}", bl.warning);
    assert!(!bl.is_new(&known));
}

#[test]
fn an_empty_findings_array_is_a_valid_zero_finding_baseline() {
    let path = tmp("empty.json", &report(&[]));
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(bl.is_active(), "warning: {:?}", bl.warning);
    assert_eq!(bl.keys.len(), 0);
    assert!(bl.is_new(&finding(FindingType::Verified, "https://h/s?q=1", "q")));
}

#[test]
fn a_missing_file_disables_the_diff_instead_of_failing() {
    let bl = load("/nonexistent/dalfox-baseline.json", BASELINE_MODE_FILTER);
    assert!(!bl.is_active());
    assert!(bl.warning.as_deref().unwrap().contains("could not be read"));
    assert!(bl.keys.is_empty());
}

#[test]
fn a_malformed_report_disables_the_diff() {
    for (name, body) in [
        ("garbage.json", "not json at all {{{"),
        ("empty-file.json", "   \n  "),
        ("no-findings.json", "{\"scanned\":true,\"targets\":[]}"),
        ("null-findings.json", "{\"meta\":{},\"findings\":null}"),
        // A --dry-run envelope carries a `meta` but describes a plan, not
        // findings; reading it as an empty backlog would be wrong.
        (
            "dry-run.json",
            "{\"dry_run\":true,\"meta\":{},\"targets\":[]}",
        ),
        ("wrong-shape.json", "[{\"unrelated\":1},{\"also\":2}]"),
    ] {
        let path = tmp(name, body);
        let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
        let _ = std::fs::remove_file(&path);
        assert!(!bl.is_active(), "{} should have been rejected", name);
        assert!(bl.keys.is_empty());
    }
}

#[test]
fn baseline_rejects_a_findings_count_that_disagrees_with_the_rows() {
    let row = r#"{"type":"I","data":"https://example.test/","param":"component"}"#;
    for (name, body) in [
        (
            "missing-all.jsonl",
            r#"{"meta":{"findings_count":1}}"#.to_string(),
        ),
        (
            "missing-last.jsonl",
            format!("{{\"meta\":{{\"findings_count\":2}}}}\n{row}\n"),
        ),
        (
            "extra-row.json",
            format!("{{\"meta\":{{\"findings_count\":0}},\"findings\":[{row}]}}"),
        ),
        (
            "invalid-count.json",
            format!("{{\"meta\":{{\"findings_count\":\"1\"}},\"findings\":[{row}]}}"),
        ),
    ] {
        let path = tmp(name, &body);
        let baseline = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
        std::fs::remove_file(path).unwrap();

        assert!(
            baseline
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("findings_count")),
            "{name}: {:?}",
            baseline.warning
        );
        assert!(baseline.keys.is_empty(), "{name}");
    }
}

#[test]
fn baseline_rejects_invalid_rows_even_when_it_has_a_valid_finding() {
    let row = r#"{"type":"I","data":"https://example.test/","param":"component"}"#;
    for (name, body) in [
        (
            "mixed.json",
            format!("{{\"meta\":{{\"findings_count\":2}},\"findings\":[{row},{{}}]}}"),
        ),
        (
            "mixed.jsonl",
            format!("{{\"meta\":{{\"findings_count\":2}}}}\n{row}\n{{\"data\":42}}\n"),
        ),
    ] {
        let path = tmp(name, &body);
        let baseline = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
        std::fs::remove_file(path).unwrap();

        assert!(
            baseline
                .warning
                .as_deref()
                .is_some_and(|w| w.contains("finding entry 2")),
            "{name}: {:?}",
            baseline.warning
        );
        assert!(baseline.keys.is_empty(), "{name}");
    }
}

#[test]
fn baseline_rejects_malformed_metadata_records() {
    let row = r#"{"type":"I","data":"https://example.test/","param":"component"}"#;
    for (name, body, reason) in [
        (
            "bad-envelope.json",
            format!(r#"{{"meta":null,"findings":[{row}]}}"#),
            "metadata must be a JSON object",
        ),
        (
            "bad-meta.jsonl",
            format!("{{\"meta\":[]}}\n{row}\n"),
            "metadata must be a JSON object",
        ),
        (
            "mixed-meta.jsonl",
            format!("{{\"meta\":{{}},\"param\":\"other\"}}\n{row}\n"),
            "metadata record has unexpected fields",
        ),
    ] {
        let path = tmp(name, &body);
        let baseline = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
        std::fs::remove_file(path).unwrap();

        assert!(
            baseline
                .warning
                .as_deref()
                .is_some_and(|w| w.contains(reason))
        );
        assert!(baseline.keys.is_empty());
    }
}

#[test]
fn discovery_jsonl_is_rejected_as_a_baseline() {
    let meta = r#"{"meta":{"mode":"only_discovery"}}"#;
    let param =
        r#"{"url":"https://example.test","method":"GET","param":"name","location":"Query"}"#;
    for (name, body) in [
        ("discovery-empty.jsonl", meta.to_string()),
        ("discovery-params.jsonl", format!("{meta}\n{param}\n")),
    ] {
        let path = tmp(name, &body);
        let baseline = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
        let _ = std::fs::remove_file(&path);

        assert!(
            baseline
                .warning
                .as_deref()
                .unwrap()
                .contains("only-discovery"),
            "unexpected warning for {name}: {:?}",
            baseline.warning
        );
        assert!(baseline.keys.is_empty());
    }
}

#[test]
fn a_foreign_major_version_disables_the_diff() {
    let body = serde_json::json!({
        "meta": { "dalfox_version": "2.9.1" },
        "findings": [finding(FindingType::Verified, "https://h/s?q=1", "q")
            .to_json_value(false, false)],
    })
    .to_string();
    let path = tmp("v2.json", &body);
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(!bl.is_active());
    assert!(bl.warning.as_deref().unwrap().contains("2.9.1"));
}

#[test]
fn a_newer_patch_or_minor_version_still_diffs() {
    let known = finding(FindingType::Verified, "https://h/s?q=1", "q");
    let major = env!("CARGO_PKG_VERSION").split('.').next().unwrap();
    let body = serde_json::json!({
        "meta": { "dalfox_version": format!("{}.0.0", major) },
        "findings": [known.to_json_value(false, false)],
    })
    .to_string();
    let path = tmp("older-patch.json", &body);
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(bl.is_active(), "warning: {:?}", bl.warning);
    assert!(!bl.is_new(&known));
}

// --------------------------------------------------------------- apply modes

fn active_baseline(keys: &[&Result], mode: &str) -> Baseline {
    Baseline {
        path: "baseline.json".to_string(),
        mode: mode.to_string(),
        keys: keys.iter().map(|r| key_for_result(r)).collect(),
        entries: keys.len(),
        warning: None,
    }
}

#[test]
fn filter_mode_drops_known_findings_and_reports_counts() {
    let known = finding(FindingType::Verified, "https://h/s?q=1", "q");
    let fresh = finding(FindingType::Verified, "https://h/s?q=1", "id");
    let bl = active_baseline(&[&known], BASELINE_MODE_FILTER);

    let mut results = vec![known.clone(), fresh.clone()];
    let meta = apply_baseline(&mut results, Some(&bl)).expect("baseline block");

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].param, "id");
    // Nothing is annotated under filter — every reported finding is new by
    // construction, so a `new: true` on each would be noise.
    assert_eq!(results[0].new_since_baseline, None);
    assert_eq!(meta["enabled"], serde_json::json!(true));
    assert_eq!(meta["new"], serde_json::json!(1));
    assert_eq!(meta["known"], serde_json::json!(1));
    assert_eq!(meta["baseline_findings"], serde_json::json!(1));
}

#[test]
fn filter_mode_keeps_findings_aligned_when_dropping_from_the_middle() {
    // The retain pass walks a precomputed flag list; an off-by-one here would
    // silently drop the wrong findings.
    let a = finding(FindingType::Verified, "https://h/a?q=1", "q");
    let b = finding(FindingType::Verified, "https://h/b?q=1", "q");
    let c = finding(FindingType::Verified, "https://h/c?q=1", "q");
    let bl = active_baseline(&[&b], BASELINE_MODE_FILTER);

    let mut results = vec![a.clone(), b.clone(), c.clone()];
    apply_baseline(&mut results, Some(&bl));

    assert_eq!(results.len(), 2);
    assert!(results[0].data.contains("/a"));
    assert!(results[1].data.contains("/c"));
}

#[test]
fn annotate_mode_keeps_everything_and_tags_each_finding() {
    let known = finding(FindingType::Verified, "https://h/s?q=1", "q");
    let fresh = finding(FindingType::Verified, "https://h/s?q=1", "id");
    let bl = active_baseline(&[&known], BASELINE_MODE_ANNOTATE);

    let mut results = vec![known.clone(), fresh.clone()];
    let meta = apply_baseline(&mut results, Some(&bl)).expect("baseline block");

    assert_eq!(results.len(), 2);
    assert_eq!(results[0].new_since_baseline, Some(false));
    assert_eq!(results[1].new_since_baseline, Some(true));
    assert_eq!(meta["new"], serde_json::json!(1));
    assert_eq!(meta["known"], serde_json::json!(1));

    // The tag reaches structured output as `new`.
    let json = results[1].to_json_value(false, false);
    assert_eq!(json["new"], serde_json::json!(true));
    assert_eq!(
        results[0].to_json_value(false, false)["new"],
        serde_json::json!(false)
    );
}

#[test]
fn a_finding_carries_no_new_field_without_a_baseline() {
    let mut results = vec![finding(FindingType::Verified, "https://h/s?q=1", "q")];
    assert!(apply_baseline(&mut results, None).is_none());
    assert_eq!(results.len(), 1);
    assert!(results[0].to_json_value(false, false).get("new").is_none());
}

#[test]
fn a_disabled_baseline_changes_nothing_but_still_reports_itself() {
    // "Nothing new" and "the diff never ran" must be distinguishable by a
    // pipeline reading the envelope.
    let bl = Baseline {
        path: "gone.json".to_string(),
        mode: BASELINE_MODE_FILTER.to_string(),
        keys: Default::default(),
        entries: 0,
        warning: Some("could not be read".to_string()),
    };
    let mut results = vec![finding(FindingType::Verified, "https://h/s?q=1", "q")];
    let meta = apply_baseline(&mut results, Some(&bl)).expect("baseline block");

    assert_eq!(results.len(), 1);
    assert_eq!(results[0].new_since_baseline, None);
    assert_eq!(meta["enabled"], serde_json::json!(false));
    assert!(
        meta["warning"]
            .as_str()
            .unwrap()
            .contains("could not be read")
    );
}

// ------------------------------------------------------- review regressions

#[test]
fn sibling_endpoints_without_a_query_stay_distinct() {
    // Retaining the full route lets the gate surface findings on sibling endpoints.
    for location in ["Header", "Cookie", "Body", "JsonBody", "Fragment", ""] {
        let mut a = finding(FindingType::Verified, "https://h/api/v1/users", "X-Fwd");
        a.location = location.to_string();
        let mut b = finding(FindingType::Verified, "https://h/api/v1/orders", "X-Fwd");
        b.location = location.to_string();
        assert_ne!(
            key_for_result(&a),
            key_for_result(&b),
            "sibling endpoints collapsed at location={:?}",
            location
        );
    }
}

#[test]
fn path_injection_findings_still_ignore_the_injected_segment() {
    // A legacy Path record without an index uses the trailing segment.
    let mut a = finding(FindingType::Verified, "https://h/p/level1/%3Cimg%3E", "seg");
    a.location = "Path".to_string();
    let mut b = finding(FindingType::Verified, "https://h/p/level1/%3Csvg%3E", "seg");
    b.location = "Path".to_string();
    assert_eq!(key_for_result(&a), key_for_result(&b));

    // …but a different parent path is still a different finding.
    let mut other = finding(FindingType::Verified, "https://h/q/level1/%3Cimg%3E", "seg");
    other.location = "Path".to_string();
    assert_ne!(key_for_result(&a), key_for_result(&other));
}

#[test]
fn dom_poc_url_carrying_the_payload_on_the_path_ignores_that_segment() {
    // `build_dom_xss_poc_url` pushes the payload onto the path for a
    // `location.pathname` source, percent-encoded and with no `location` set.
    // Recognising it by content keeps those findings stable across runs.
    let payload = "<img src=x onerror=alert(1) class=dlx1>";
    let encoded = urlencoding::encode(payload).into_owned();
    let mut a = finding(
        FindingType::AstDetected,
        "https://h/app/",
        "location.pathname",
    );
    a.data = format!("https://h/app/{}", encoded);
    a.payload = payload.to_string();

    let mut b = a.clone();
    let other_payload = "<svg onload=alert(1) class=dlx2>";
    b.data = format!("https://h/app/{}", urlencoding::encode(other_payload));
    b.payload = other_payload.to_string();

    assert_eq!(key_for_result(&a), key_for_result(&b));
}

#[test]
fn a_meta_only_jsonl_baseline_is_a_valid_empty_baseline() {
    // A clean first `--format jsonl` run writes exactly one line — the meta
    // envelope. Whole-file JSON parsing accepts it as an object with no
    // `findings`, and rejecting that broke "record once, diff every run after"
    // for any repo whose first scan is clean.
    let body = format!(
        "{{\"meta\":{{\"dalfox_version\":\"{}\",\"findings_count\":0}}}}\n",
        env!("CARGO_PKG_VERSION")
    );
    let path = tmp("meta-only.jsonl", &body);
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(bl.is_active(), "warning: {:?}", bl.warning);
    assert_eq!(bl.keys.len(), 0);
    assert_eq!(bl.entries, 0);
    assert!(bl.is_new(&finding(FindingType::Verified, "https://h/s?q=1", "q")));
}

#[test]
fn baseline_entries_counts_report_rows_not_deduplicated_keys() {
    // Two findings, one shared identity (an `R` that a `V` supersedes would
    // look like this). `entries` must still say 2 so it lines up with the
    // baseline file's own `findings_count`.
    let a = finding(FindingType::Verified, "https://h/s?q=1", "q");
    let b = finding(FindingType::Verified, "https://h/s?q=2", "q");
    let path = tmp("dup-identity.json", &report(&[a.clone(), b]));
    let bl = load(path.to_str().unwrap(), BASELINE_MODE_FILTER);
    let _ = std::fs::remove_file(&path);

    assert!(bl.is_active(), "warning: {:?}", bl.warning);
    assert_eq!(bl.keys.len(), 1, "both rows share one identity");
    assert_eq!(bl.entries, 2, "but the report held two rows");
}
