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
