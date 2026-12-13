/// Integration test for SARIF output format
use dalfox::scanning::result::Result as ScanResult;
use dalfox::scanning::result::{Confidence, FindingType};

#[test]
fn sarif_dom_xss_evidence_follows_the_ast_method_across_tiers() {
    let evidence = "https://example.invalid/:3:9 - flow (Source: title, Sink: label)";
    let mut ast = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .data("https://example.invalid/")
        .cwe("CWE-79")
        .severity("Medium")
        .message_str("Example flow")
        .evidence(evidence)
        .build();
    ast.request = Some("private request".into());
    ast.response = Some("private response".into());
    let mut rows = vec![ast.clone()];
    for (tier, grade, severity) in [
        (FindingType::Verified, Confidence::High, "High"),
        (FindingType::Reflected, Confidence::Low, "Info"),
    ] {
        let mut row = ast.clone();
        row.result_type = tier;
        row.severity = severity.into();
        row.confidence = Some(grade);
        row.confidence_reason = "example reason".into();
        rows.push(row);
    }
    let sarif = ScanResult::results_to_sarif(&rows, false, false);
    assert!(!sarif.contains("private"));
    let doc: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let results = &doc["runs"][0]["results"];
    for (idx, level) in ["warning", "error", "note"].iter().enumerate() {
        let row = &results[idx];
        let text = row["message"]["text"].as_str().unwrap();
        assert!(text.starts_with("Static DOM XSS analysis (AST)"));
        assert!(text.contains("did not observe browser execution"));
        assert!(text.contains("Example flow"));
        assert!(text.contains(evidence));
        assert_eq!(row["properties"]["evidence"], evidence);
        assert_eq!(
            row["properties"]["dom_xss"],
            serde_json::json!({
                "source": "title", "sink": "label", "line": 3, "column": 9,
            })
        );
        assert_eq!(row["level"], *level);
        assert_eq!(
            row["partialFingerprints"],
            results[0]["partialFingerprints"]
        );
        assert_eq!(row["ruleId"], "dalfox/cwe-79");
        assert!(
            row["locations"][0]["physicalLocation"]
                .get("region")
                .is_none()
        );
    }
    for (idx, label) in ["high", "low"].iter().enumerate() {
        let text = results[idx + 1]["message"]["text"].as_str().unwrap();
        assert!(text.contains(&format!("{label} confidence (example reason)")));
    }
    assert!(
        !results[0]["message"]["text"]
            .as_str()
            .unwrap()
            .contains("confidence")
    );
}

#[test]
fn sarif_keeps_free_text_and_ignores_ast_like_evidence_from_other_methods() {
    let ast = ScanResult::builder(FindingType::AstDetected)
        .evidence("legacy evidence")
        .build();
    let other = ScanResult::builder(FindingType::Verified)
        .inject_type("DOM-XSS")
        .message_str("Other method")
        .evidence("page:1:2 - flow (Source: title, Sink: label)")
        .build();
    let empty = ScanResult::builder(FindingType::AstDetected).build();
    let sarif = ScanResult::results_to_sarif(&[ast, other, empty], false, false);
    let doc: serde_json::Value = serde_json::from_str(&sarif).unwrap();
    let rows = &doc["runs"][0]["results"];
    assert_eq!(rows[0]["properties"]["evidence"], "legacy evidence");
    assert_eq!(
        rows[1]["message"]["text"],
        "Other method. Evidence: page:1:2 - flow (Source: title, Sink: label)"
    );
    assert!(rows[1]["properties"].get("evidence").is_none());
    assert!(rows[2]["properties"].get("evidence").is_none());
    for row in rows.as_array().unwrap() {
        assert!(row["properties"].get("dom_xss").is_none());
    }
}

#[test]
fn test_sarif_output_basic_structure() {
    let result = ScanResult::builder(dalfox::scanning::result::FindingType::Verified)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com?q=test")
        .param("q")
        .payload("<script>alert(1)</script>")
        .evidence("XSS script tag found")
        .cwe("CWE-79")
        .severity("High")
        .message_id(606)
        .message_str("XSS vulnerability detected")
        .build();

    let results = vec![result];
    let sarif = ScanResult::results_to_sarif(&results, false, false);

    // Parse as JSON to verify structure
    let json: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF should be valid JSON");

    // Verify SARIF version and schema
    assert_eq!(json["version"], "2.1.0");
    assert_eq!(
        json["$schema"],
        "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
    );

    // Verify runs array
    assert!(json["runs"].is_array());
    let runs = json["runs"].as_array().unwrap();
    assert_eq!(runs.len(), 1);

    // Verify tool information
    let run = &runs[0];
    assert_eq!(run["tool"]["driver"]["name"], "Dalfox");
    assert!(
        run["tool"]["driver"]["informationUri"]
            .as_str()
            .unwrap()
            .contains("github.com/hahwul/dalfox")
    );

    // Verify rules
    assert!(run["tool"]["driver"]["rules"].is_array());
    let rules = run["tool"]["driver"]["rules"].as_array().unwrap();
    assert!(!rules.is_empty());
    assert_eq!(rules[0]["id"], "dalfox/cwe-79");
    assert_eq!(rules[0]["name"], "CrossSiteScripting");

    // Verify results
    assert!(run["results"].is_array());
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 1);

    let result = &results[0];
    assert_eq!(result["ruleId"], "dalfox/cwe-79");
    assert_eq!(result["level"], "error"); // High severity maps to error
    assert!(
        result["message"]["text"]
            .as_str()
            .unwrap()
            .contains("XSS vulnerability detected")
    );
}

#[test]
fn test_sarif_output_multiple_results() {
    let result1 = ScanResult::builder(dalfox::scanning::result::FindingType::Verified)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com?q=test1")
        .param("q")
        .payload("<img src=x onerror=alert(1)>")
        .evidence("XSS in image tag")
        .cwe("CWE-79")
        .severity("High")
        .message_id(606)
        .message_str("XSS detected")
        .build();

    let result2 = ScanResult::builder(dalfox::scanning::result::FindingType::Reflected)
        .inject_type("inJS")
        .method("POST")
        .data("https://example.com/api")
        .param("callback")
        .payload("alert(2)")
        .evidence("Reflection in JavaScript")
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(200)
        .message_str("Reflection found")
        .build();

    let results = vec![result1, result2];
    let sarif = ScanResult::results_to_sarif(&results, false, false);

    let json: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF should be valid JSON");

    // Verify we have 2 results
    let run_results = json["runs"][0]["results"].as_array().unwrap();
    assert_eq!(run_results.len(), 2);

    // Verify first result
    assert_eq!(run_results[0]["level"], "error"); // High
    assert!(
        run_results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .contains("q=test1")
    );

    // Verify second result
    assert_eq!(run_results[1]["level"], "warning"); // Medium
    assert!(
        run_results[1]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap()
            .contains("/api")
    );
}

#[test]
fn test_sarif_output_with_request_response() {
    let mut result = ScanResult::builder(dalfox::scanning::result::FindingType::Verified)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com?test=xss")
        .param("test")
        .payload("<x>")
        .evidence("test evidence")
        .cwe("CWE-79")
        .severity("High")
        .message_id(606)
        .message_str("XSS")
        .build();

    result.request =
        Some("GET /?test=%3Cx%3E HTTP/1.1\nHost: example.com\nUser-Agent: Dalfox".to_string());
    result.response = Some(
        "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html><body><x></body></html>".to_string(),
    );

    let results = vec![result];
    let sarif = ScanResult::results_to_sarif(&results, true, true);

    let json: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF should be valid JSON");

    // Verify request and response are in properties
    let result = &json["runs"][0]["results"][0];
    assert!(
        result["properties"]["request"]
            .as_str()
            .unwrap()
            .contains("GET /?test=%3Cx%3E HTTP/1.1")
    );
    assert!(
        result["properties"]["response"]
            .as_str()
            .unwrap()
            .contains("<html><body><x></body></html>")
    );

    // Message should indicate that request/response are included
    assert!(
        result["message"]["text"]
            .as_str()
            .unwrap()
            .contains("HTTP request included")
    );
    assert!(
        result["message"]["text"]
            .as_str()
            .unwrap()
            .contains("HTTP response included")
    );
}

#[test]
fn test_sarif_output_locations() {
    let result = ScanResult::builder(dalfox::scanning::result::FindingType::Verified)
        .inject_type("inHTML")
        .method("GET")
        .data("https://example.com/path?param=value")
        .param("param")
        .payload("<script>alert(1)</script>")
        .evidence("Evidence text")
        .cwe("CWE-79")
        .severity("High")
        .message_id(606)
        .message_str("XSS found")
        .build();

    let results = vec![result];
    let sarif = ScanResult::results_to_sarif(&results, false, false);

    let json: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF should be valid JSON");

    let result = &json["runs"][0]["results"][0];

    // Verify locations array
    assert!(result["locations"].is_array());
    let locations = result["locations"].as_array().unwrap();
    assert_eq!(locations.len(), 1);

    // Verify physical location
    let location = &locations[0]["physicalLocation"];
    assert_eq!(
        location["artifactLocation"]["uri"],
        "https://example.com/path?param=value"
    );

    // A snippet without a start line or offset fails the SARIF 2.1.0 schema.
    assert!(location.get("region").is_none());
    assert_eq!(result["properties"]["payload"], "<script>alert(1)</script>");
}

#[test]
fn test_sarif_output_properties() {
    let mut result = ScanResult::builder(dalfox::scanning::result::FindingType::Verified)
        .inject_type("inJS")
        .method("POST")
        .data("https://example.com")
        .param("data")
        .payload("alert(1)")
        .evidence("Test evidence")
        .cwe("CWE-79")
        .severity("Medium")
        .message_id(200)
        .message_str("Test message")
        .build();
    result.location = "body".to_string();

    let results = vec![result];
    let sarif = ScanResult::results_to_sarif(&results, false, false);

    let json: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF should be valid JSON");

    let result = &json["runs"][0]["results"][0];
    let props = &result["properties"];

    // Verify all custom properties are present
    assert_eq!(props["type"], "V");
    assert_eq!(props["inject_type"], "inJS");
    assert_eq!(props["method"], "POST");
    assert_eq!(props["param"], "data");
    assert_eq!(props["location"], "body");
    assert_eq!(props["payload"], "alert(1)");
    assert_eq!(props["severity"], "Medium");
}

#[test]
fn test_sarif_empty_results() {
    let results: Vec<ScanResult> = vec![];
    let sarif = ScanResult::results_to_sarif(&results, false, false);

    let json: serde_json::Value = serde_json::from_str(&sarif).expect("SARIF should be valid JSON");

    // Should still have valid SARIF structure
    assert_eq!(json["version"], "2.1.0");
    assert!(json["runs"].is_array());

    // Results should be empty array
    let run_results = json["runs"][0]["results"].as_array().unwrap();
    assert_eq!(run_results.len(), 0);
}

#[test]
fn test_sarif_severity_mappings() {
    // Test all severity levels map correctly to SARIF levels
    let test_cases = vec![
        ("High", "error"),
        ("Critical", "error"),
        ("Medium", "warning"),
        ("Low", "note"),
        ("Info", "note"),
    ];

    for (severity, expected_level) in test_cases {
        let result = ScanResult::builder(dalfox::scanning::result::FindingType::Verified)
            .inject_type("inHTML")
            .method("GET")
            .data("https://example.com")
            .param("param")
            .payload("payload")
            .evidence("")
            .cwe("CWE-79")
            .severity(severity.to_string())
            .message_id(1)
            .message_str(format!("{} severity test", severity))
            .build();

        let results = vec![result];
        let sarif = ScanResult::results_to_sarif(&results, false, false);

        let json: serde_json::Value =
            serde_json::from_str(&sarif).expect("SARIF should be valid JSON");

        let result_level = json["runs"][0]["results"][0]["level"]
            .as_str()
            .expect("Level should be a string");

        assert_eq!(
            result_level, expected_level,
            "Severity {} should map to level {}",
            severity, expected_level
        );
    }
}
