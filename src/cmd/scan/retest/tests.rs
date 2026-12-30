use super::*;

const PAYLOAD: &str = "<img src=x>";

fn finding(entry: serde_json::Value) -> SavedFinding {
    let mut full = serde_json::json!({
        "type": "V",
        "method": "GET",
        "param": "q",
        "payload": PAYLOAD,
        "location": "Query",
        "detection_method": "reflection",
    });
    full.as_object_mut()
        .unwrap()
        .extend(entry.as_object().unwrap().clone());
    serde_json::from_value(full).unwrap()
}

fn pages(list: &[(&str, &str)]) -> Vec<Scanned> {
    list.iter()
        .map(|(method, url)| Scanned {
            url: Url::parse(url).unwrap(),
            method: method.to_string(),
        })
        .collect()
}

fn urls(finding: &SavedFinding, scanned: &[Scanned]) -> std::result::Result<Vec<String>, String> {
    requests_for(finding, scanned, &ScanArgs::default()).map(|targets| {
        targets
            .iter()
            .map(|t| format!("{} {}", t.method, t.url))
            .collect()
    })
}

#[test]
fn the_payload_is_taken_out_of_the_url() {
    for (entry, page) in [
        (
            serde_json::json!({"data": "https://a.test/s?q=%3Cimg+src%3Dx%3E&lang=en"}),
            "https://a.test/s?q=1&lang=en",
        ),
        (
            serde_json::json!({
                "data": "https://a.test/u/%3Cimg%20src=x%3E/x?t=2",
                "param": "path_segment_1", "location": "Path",
            }),
            "https://a.test/u/1/x?t=2",
        ),
        (
            serde_json::json!({
                "data": "https://a.test/#q=%3Cimg%20src=x%3E", "location": "Fragment",
            }),
            "https://a.test/#q=1",
        ),
        (
            serde_json::json!({
                "data": "https://a.test/p?preview=1#%3Cimg%20src=x%3E",
                "param": "location.hash", "location": "", "detection_method": "ast",
            }),
            "https://a.test/p?preview=1",
        ),
        (
            serde_json::json!({
                "data": "https://a.test/app/%3Cimg%20src=x%3E",
                "param": "location.pathname", "location": "", "detection_method": "ast",
            }),
            "https://a.test/app/",
        ),
    ] {
        let finding = finding(entry);
        assert_eq!(finding.page().unwrap().as_str(), page, "{}", finding.data);
    }
}

/// The report's list of scanned targets has the original values; the finding
/// has the payload in their place.
#[test]
fn the_scanned_url_is_preferred_to_a_rebuilt_one() {
    let q = finding(serde_json::json!({"data": "https://a.test/s?q=%3Cimg+src%3Dx%3E&id=2"}));
    let scanned = pages(&[
        ("GET", "https://a.test/s?q=shoes&id=1"),
        ("GET", "https://a.test/s?q=hats&id=2"),
        ("GET", "https://a.test/other?q=hats&id=2"),
        ("GET", "https://b.test/s?q=hats&id=2"),
    ]);
    assert_eq!(
        urls(&q, &scanned).unwrap(),
        ["GET https://a.test/s?q=hats&id=2"]
    );
    assert_eq!(urls(&q, &[]).unwrap(), ["GET https://a.test/s?q=1&id=2"]);

    // A mined parameter is not in the URL that was scanned.
    assert_eq!(
        urls(&q, &pages(&[("GET", "https://a.test/s?id=2")])).unwrap(),
        ["GET https://a.test/s?id=2&q=1"]
    );

    let path = finding(serde_json::json!({
        "data": "https://a.test/u/%3Cimg%20src=x%3E", "param": "path_segment_1", "location": "Path",
    }));
    assert_eq!(
        urls(&path, &pages(&[("GET", "https://a.test/u/bob")])).unwrap(),
        ["GET https://a.test/u/bob"]
    );
    assert!(urls(&path, &[]).unwrap_err().contains("URL"));
}

#[test]
fn a_form_field_is_tested_through_the_page_of_its_form() {
    let field = finding(serde_json::json!({
        "data": "https://a.test/send", "method": "POST", "location": "Body",
    }));
    assert_eq!(
        urls(&field, &pages(&[("GET", "https://a.test/contact")])).unwrap(),
        ["GET https://a.test/contact"]
    );
    let many: Vec<Scanned> = (0..=MAX_FORM_PAGES)
        .flat_map(|i| pages(&[("GET", &format!("https://a.test/{i}"))]))
        .collect();
    assert!(urls(&field, &many).unwrap_err().contains("which page"));
    assert!(
        urls(&field, &pages(&[("POST", "https://a.test/send")]))
            .unwrap_err()
            .contains("request body")
    );
}

#[test]
fn a_recorded_body_is_sent_again_without_its_payload() {
    let body = |location: &str, kind: &str, body: &str| {
        let request = format!(
            "POST /s HTTP/1.1\r\nHost: a.test\r\nAuthorization: Bearer old\r\nContent-Type: {kind}\r\n\r\n{body}"
        );
        let finding = finding(serde_json::json!({
            "data": "https://a.test/s", "method": "POST", "location": location, "request": request,
        }));
        let scanned = pages(&[("POST", "https://a.test/s")]);
        let mut targets = requests_for(&finding, &scanned, &ScanArgs::default()).unwrap();
        assert_eq!(targets.len(), 1);
        let target = targets.remove(0);
        // An old login would hide that the operator gave none.
        assert!(
            target
                .headers
                .iter()
                .all(|(name, _)| name == "Content-Type")
        );
        target.data.unwrap()
    };
    assert_eq!(
        body(
            "Body",
            "application/x-www-form-urlencoded",
            "a=x+y&q=enc%26oded"
        ),
        "a=x+y&q=1"
    );
    assert_eq!(
        body(
            "JsonBody",
            "application/json",
            r#"{"a":[{"q":"z<img src=x>"}],"b":2}"#
        ),
        r#"{"a":[{"q":"1"}],"b":2}"#
    );
    assert_eq!(
        body("XmlBody", "text/xml", "<r><q>&lt;img src=x&gt;</q></r>"),
        "<r><q>1</q></r>"
    );
    let multipart =
        "--B\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n<img src=x>\r\n--B--\r\n";
    assert!(
        body(
            "MultipartBody",
            "multipart/form-data; boundary=B",
            multipart
        )
        .contains("name=\"q\"\r\n\r\n1\r\n--B--")
    );
}

#[test]
fn what_a_scan_cannot_show_again_says_why() {
    for (entry, reason) in [
        (
            serde_json::json!({"data": "file:///tmp/app.js"}),
            "dalfox analyze",
        ),
        (serde_json::json!({"detection_method": "oob"}), "callback"),
        (
            serde_json::json!({"stored_on": "https://a.test/list"}),
            "--sxss",
        ),
        (serde_json::json!({"param": "a:b"}), "`:`"),
        (serde_json::json!({"data": "not a url"}), "no usable URL"),
    ] {
        let mut full = serde_json::json!({"data": "https://a.test/?q=1"});
        full.as_object_mut()
            .unwrap()
            .extend(entry.as_object().unwrap().clone());
        let why = urls(&finding(full), &[]).unwrap_err();
        assert!(why.contains(reason), "{why}");
    }
}

/// Another payload, context or tier is the same finding; another parameter or
/// flow is not.
#[test]
fn a_place_outlives_its_payload() {
    let key = |entry: serde_json::Value| baseline::place_key(&finding(entry).identity());
    let first = key(serde_json::json!({"data": "https://a.test/s?q=%3Cimg%3E"}));
    assert_eq!(
        first,
        key(serde_json::json!({
            "data": "https://a.test/s?q=%27-alert%281%29", "type": "R", "inject_type": "inJS",
            "detection_method": "dom-verification",
        }))
    );
    for other in [
        serde_json::json!({"data": "https://a.test/s", "param": "p"}),
        serde_json::json!({"data": "https://a.test/s", "location": "Header"}),
        serde_json::json!({"data": "https://a.test/s", "method": "POST"}),
        serde_json::json!({"data": "https://a.test/t"}),
    ] {
        assert_ne!(first, key(other));
    }

    let flow = |sink: &str, line: u32| {
        key(serde_json::json!({
            "data": "https://a.test/s#x", "detection_method": "ast", "location": "",
            "evidence": format!("https://a.test/s:{line}:1 - d (Source: location.hash, Sink: {sink})"),
        }))
    };
    assert_eq!(flow("innerHTML", 1), flow("innerHTML", 90));
    assert_ne!(flow("innerHTML", 1), flow("eval", 1));

    let library = |version: &str| {
        key(serde_json::json!({
            "data": "https://a.test/s", "param": "", "location": "", "detection_method": "library",
            "evidence": format!("jQuery {version} is known-vulnerable (CVE-1); upgrade to >= 3.5.0"),
        }))
    };
    assert_eq!(library("1.12.4"), library("3.4.0"));
}

#[test]
fn a_field_is_found_by_its_whole_name() {
    let shows = |text: &str| {
        Page {
            posted: false,
            login: false,
            text: text.to_string(),
        }
        .has_field("q")
    };
    for form in [
        "<input name=\"q\">",
        "<input name='q' value=1>",
        "<input name=q>",
        "<input name=q value=1>",
        "<input name=query><input name=q/>",
    ] {
        assert!(shows(form), "{form}");
    }
    for form in ["<input name=\"query\">", "<input name=query>", "<p>q</p>"] {
        assert!(!shows(form), "{form}");
    }
}

#[test]
fn a_flag_that_turns_the_test_off_is_named() {
    let ast = serde_json::json!({
        "data": "https://a.test/#x", "param": "location.hash", "location": "",
        "detection_method": "ast",
    });
    let path = serde_json::json!({
        "data": "https://a.test/u/x", "param": "path_segment_1", "location": "Path",
    });
    let query = serde_json::json!({"data": "https://a.test/?q=x"});
    type Set = fn(&mut ScanArgs);
    let cases: [(&serde_json::Value, Set, &str); 4] = [
        (&ast, |a| a.skip_ast_analysis = true, "--skip-ast-analysis"),
        (&path, |a| a.skip_discovery = true, "path discovery"),
        (&path, |a| a.skip_reflection_path = true, "path discovery"),
        (
            &query,
            |a| a.skip_xss_scanning = true,
            "--skip-xss-scanning",
        ),
    ];
    for (entry, set, reason) in cases {
        let finding = finding(entry.clone());
        let mut args = ScanArgs::default();
        assert_eq!(finding.out_of_reach(&args), None);
        set(&mut args);
        assert!(finding.out_of_reach(&args).unwrap().contains(reason));
    }
}

#[test]
fn a_parameter_is_tested_where_it_was_found() {
    for (location, specs) in [
        ("Query", &["q:query"][..]),
        ("Body", &["q:body"]),
        ("JsonBody", &["q:json"]),
        ("MultipartBody", &["q:multipart"]),
        ("GraphqlBody", &["q:graphql"]),
        ("XmlBody", &["q:xml"]),
        ("Path", &["q:path"]),
        ("Fragment", &["q:fragment"]),
        ("Header", &["q:header", "q:cookie"]),
        // An old report without the location.
        ("", &["q"]),
    ] {
        let finding = finding(serde_json::json!({"data": "https://a.test/", "location": location}));
        assert_eq!(finding.specs(), specs, "{location}");
    }
    let flow = finding(serde_json::json!({
        "data": "https://a.test/", "location": "", "detection_method": "ast",
    }));
    assert_eq!(flow.specs(), [""; 0]);
}

/// Load a report with `findings`, as `--retest` does.
fn load(findings: serde_json::Value) -> std::result::Result<Retest, ScanOutcome> {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), findings.to_string()).unwrap();
    let args = ScanArgs {
        retest: Some(file.path().to_string_lossy().into_owned()),
        silence: true,
        ..Default::default()
    };
    Retest::load(&args).map(|retest| retest.expect("--retest is set"))
}

fn saved(entry: serde_json::Value) -> serde_json::Value {
    let mut full = serde_json::json!({
        "type": "V", "method": "GET", "param": "q", "payload": PAYLOAD, "location": "Query",
        "inject_type": "inHTML", "cwe": "CWE-79", "severity": "High", "evidence": "",
        "detection_method": "reflection", "data": "https://a.test/?q=x",
    });
    full.as_object_mut()
        .unwrap()
        .extend(entry.as_object().unwrap().clone());
    full
}

#[test]
fn a_place_found_twice_is_one_finding_of_the_better_tier() {
    let retest = load(serde_json::json!([
        saved(serde_json::json!({"type": "R"})),
        saved(serde_json::json!({"type": "V", "payload": "'-alert(1)-'"})),
        saved(serde_json::json!({"type": "I"})),
    ]))
    .unwrap();
    assert_eq!(retest.places.len(), 1);
    assert_eq!(retest.places[0].finding.tier, "V");
}

#[test]
fn a_report_that_is_not_there_ends_the_run() {
    let args = ScanArgs {
        retest: Some("/nonexistent/report.json".into()),
        silence: true,
        ..Default::default()
    };
    assert!(matches!(Retest::load(&args), Err(ScanOutcome::Error)));
    assert!(matches!(Retest::load(&ScanArgs::default()), Ok(None)));
}

/// Every way for a scan to end early keeps a missing finding from reading as
/// fixed.
#[tokio::test]
async fn a_scan_that_stopped_early_is_not_an_answer() {
    use crate::cmd::error_codes;

    type Stop = fn(&ScanState, String);
    let cases: [(Stop, &str); 5] = [
        (
            |s, key| {
                let mut skipped = s.skipped_targets.try_lock().unwrap();
                skipped.insert(key, error_codes::CONNECTION_FAILED);
            },
            "skipped: CONNECTION_FAILED",
        ),
        (
            |s, key| {
                let mut lost = s.session_lost.try_lock().unwrap();
                lost.insert(key, "redirected to /login".into());
            },
            "SESSION_LOST",
        ),
        (
            |s, key| {
                let mut stopped = s.interrupted_targets.try_lock().unwrap();
                stopped.insert(key, Some(error_codes::SCAN_TIMEOUT));
            },
            "SCAN_TIMEOUT",
        ),
        (
            |s, key| {
                let mut stopped = s.interrupted_targets.try_lock().unwrap();
                stopped.insert(key, None);
            },
            "the scan stopped early",
        ),
        (
            |s, key| {
                let mut skips = s.ast_skipped.try_lock().unwrap();
                skips.entry(key).or_default().size = 1;
            },
            "a script of the page was not analyzed",
        ),
    ];
    let flow = || {
        load(serde_json::json!([saved(serde_json::json!({
            "type": "A", "param": "location.hash", "location": "", "detection_method": "ast",
            "data": "https://a.test/#x",
        }))]))
        .unwrap()
    };
    let quiet = RequestTally { sent: 9, failed: 0 };
    for (stop, reason) in cases {
        let retest = flow();
        let targets: Vec<TargetRef> = retest.targets.iter().map(TargetRef::from).collect();
        let state = ScanState::with_results(Vec::new());
        stop(&state, targets[0].key.clone());
        let verdict = retest.judge(&[], &state, &targets, quiet).await;
        assert_eq!(verdict.rows[0].found, None);
        assert_eq!(verdict.rows[0].reason, reason);
        assert!(retest.is_incomplete());
    }

    let state = ScanState::with_results(Vec::new());
    let retest = flow();
    let verdict = retest.judge(&[], &state, &[], quiet).await;
    assert_eq!(verdict.rows[0].reason, "left out of this run");

    let retest = flow();
    let targets: Vec<TargetRef> = retest.targets.iter().map(TargetRef::from).collect();
    let lossy = RequestTally { sent: 9, failed: 9 };
    let verdict = retest.judge(&[], &state, &targets, lossy).await;
    assert_eq!(verdict.rows[0].reason, "too many requests failed");
}

#[test]
fn the_plain_table_has_a_line_for_each_finding() {
    let row = |found, was: &str, param: &str, location: &str, reason: &str| Row {
        found,
        was: was.into(),
        now: None,
        reason: reason.into(),
        method: "GET".into(),
        url: "https://a.test/s?q=%3Cimg%3E#x".into(),
        param: param.into(),
        location: location.into(),
    };
    let mut better = row(Some(true), "R", "q", "Query", "");
    better.now = Some(Finding::builder(crate::scanning::result::FindingType::Verified).build());
    let verdict = Verdict {
        path: "old.json".into(),
        rows: vec![
            better,
            row(Some(false), "V", "p", "", ""),
            // A report is a file from elsewhere: no terminal codes from it.
            row(None, "A", "", "", "the page answered\x1b[2J 500"),
        ],
    };
    let plain = verdict.to_plain();
    let lines: Vec<&str> = plain.lines().collect();
    assert_eq!(
        lines[..3],
        [
            "[RETEST] old.json: 1 found, 1 not found, 1 not tested",
            "  ├── \x1b[31mfound     \x1b[0m [R -> V] GET https://a.test/s q (Query)",
            "  ├── \x1b[32mnot found \x1b[0m [V] GET https://a.test/s p",
        ]
    );
    assert!(
        lines[3].starts_with("  └── \x1b[33mnot tested\x1b[0m [A] GET https://a.test/s: the page"),
        "{plain}"
    );
    assert!(!plain.contains("\x1b[2J"), "{plain}");
}

#[test]
fn a_value_keeps_what_the_payload_needed_around_it() {
    let payload = "<svg onload=alert(1)>";
    let encoded = urlencoding::encode(payload).into_owned();
    for (value, expected) in [
        (payload.to_string(), PLACEHOLDER.to_string()),
        (format!("12{payload}"), format!("12{PLACEHOLDER}")),
        (
            format!("https://site.example/?a={encoded}&b=1"),
            format!("https://site.example/?a={PLACEHOLDER}&b=1"),
        ),
        // The payload is not in it as it was reported.
        ("%3Csvg".to_string(), PLACEHOLDER.to_string()),
    ] {
        assert_eq!(without_payload(&value, payload), expected, "{value}");
    }
    let payload = "\"><svg onload=alert(1)>";
    let json = serde_json::json!({ "id": 7, "name": payload }).to_string();
    let harmless = serde_json::json!({ "id": 7, "name": PLACEHOLDER }).to_string();
    assert_eq!(without_payload(&json, payload), harmless);
    // Nothing to look for.
    assert_eq!(without_payload("abc", ""), PLACEHOLDER);
}
