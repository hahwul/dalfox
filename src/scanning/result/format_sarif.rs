//! `format_sarif` output serialization for [`Result`].
//!
//! One `impl Result` block per output format keeps format-specific work
//! isolated; the shared model and helpers live in the parent module.

use super::*;
use sha2::{Digest, Sha256};
use std::borrow::Cow;

/// Script offsets belong to the analyzed JavaScript, not to the URL in
/// physicalLocation. Keep them in properties and preserve the original evidence
/// even if an older or ambiguous record cannot be split into fields.
fn dom_xss_evidence(evidence: &str) -> Option<serde_json::Value> {
    use serde_json::json;

    let (position, detail) = evidence.split_once(" - ")?;
    let (prefix, column) = position.rsplit_once(':')?;
    let (_, line) = prefix.rsplit_once(':')?;
    let (detail, script) = match detail.split_once(" [script: ") {
        Some((detail, suffix)) => {
            let url = suffix.strip_suffix(']')?;
            if url.is_empty() || url.contains(char::is_whitespace) {
                return None;
            }
            (detail, Some(url))
        }
        None => (detail, None),
    };
    let (_, pair) = detail.strip_suffix(')')?.split_once(" (Source: ")?;
    let (source, sink) = pair.split_once(", Sink: ")?;
    if source.trim().is_empty()
        || sink.trim().is_empty()
        || pair.contains(" (Source: ")
        || sink.contains(", Sink: ")
    {
        return None;
    }
    let mut fields = json!({
        "source": source,
        "sink": sink,
        "line": line.parse::<u32>().ok()?,
        "column": column.parse::<u32>().ok()?,
    });
    if let Some(url) = script {
        fields["script_url"] = json!(url);
    }
    Some(fields)
}

fn ast_summary(result: &Result) -> String {
    let mut summary = String::from("Static DOM XSS analysis (AST)");
    if let Some(grade) = result.confidence {
        use std::fmt::Write;
        let _ = write!(summary, ", {grade} confidence");
        if !result.confidence_reason.is_empty() {
            let _ = write!(summary, " ({})", result.confidence_reason);
        }
    }
    summary.push_str(". Dalfox did not observe browser execution.");
    summary
}

impl Result {
    /// Serialize a slice of Result into SARIF v2.1.0 format string.
    /// SARIF (Static Analysis Results Interchange Format) is a standard format for static analysis tools.
    ///
    /// For backward compatibility (public API surface under `dalfox::scanning::result`),
    /// the 3-argument form omits the scan metadata envelope. Use the `_with_meta` variant
    /// to populate `run.properties` + `tool.driver.properties` (recommended for CI/code-scanning).
    pub fn results_to_sarif(
        results: &[Result],
        include_request: bool,
        include_response: bool,
    ) -> String {
        Self::results_to_sarif_with_meta(results, include_request, include_response, None)
    }

    /// Serialize ... with optional scan metadata (see `results_to_sarif`).
    pub(crate) fn results_to_sarif_with_meta(
        results: &[Result],
        include_request: bool,
        include_response: bool,
        meta: Option<&ScanMetadata>,
    ) -> String {
        use serde_json::json;

        // Convert severity to SARIF level
        let severity_to_level = |severity: &str| -> &str {
            if severity.eq_ignore_ascii_case("high") || severity.eq_ignore_ascii_case("critical") {
                "error"
            } else if severity.eq_ignore_ascii_case("low") || severity.eq_ignore_ascii_case("info")
            {
                "note"
            } else {
                "warning"
            }
        };

        // SARIF requires that a result's `ruleId` reference a rule defined in
        // `driver.rules`, and that a present `ruleIndex` point at THAT rule.
        // Findings carry different CWEs (XSS is CWE-79; outdated-library
        // findings are CWE-1104), so a single hardcoded rule + `ruleIndex: 0`
        // emitted an id with no matching rule and an inconsistent index, which
        // GitHub code scanning rejects. Build the rule table from the distinct
        // CWEs actually present, in first-seen order, and index each result
        // into it.
        let mut rule_ids: Vec<String> = Vec::new();
        for r in results {
            let id = sarif_rule_id(&r.cwe);
            if !rule_ids.contains(&id) {
                rule_ids.push(id);
            }
        }
        // Never emit an empty `rules` array — keep the XSS rule as the default
        // so an empty result set still describes the tool's primary rule.
        if rule_ids.is_empty() {
            rule_ids.push(sarif_rule_id("CWE-79"));
        }
        let rules: Vec<serde_json::Value> =
            rule_ids.iter().map(|id| sarif_rule_for_id(id)).collect();

        // Convert results to SARIF result objects
        let sarif_results: Vec<serde_json::Value> = results
            .iter()
            .map(|r| {
                // Build message with additional context
                let is_ast = r.detection_method == FindingMethod::Ast;
                let mut full_message =
                    String::with_capacity(r.message_str.len() + r.evidence.len() + 128);
                let separator = if is_ast { "\n" } else { ". " };
                let mut first = true;
                let mut append = |prefix: &str, value: &str| {
                    if !first {
                        full_message.push_str(separator);
                    }
                    first = false;
                    full_message.push_str(prefix);
                    full_message.push_str(value);
                };
                if is_ast {
                    append("", &ast_summary(r));
                }
                if !is_ast || !r.message_str.is_empty() {
                    append("", &r.message_str);
                }
                if !r.evidence.is_empty() {
                    append("Evidence: ", &r.evidence);
                }
                if include_request && r.request.is_some() {
                    append("", "HTTP request included in properties");
                }
                if include_response && r.response.is_some() {
                    append("", "HTTP response included in properties");
                }

                // Build properties bag
                let mut properties = json!({
                    "type": r.result_type,
                    "type_description": r.result_type.long_description(),
                    "inject_type": r.inject_type,
                    "method": r.method,
                    "param": r.param,
                    "payload": r.payload,
                    "severity": r.severity,
                    "detection_method": r.detection_method.as_str(),
                    "dalfoxMessageId": r.message_id.to_string(),
                });
                if !r.location.is_empty() {
                    properties["location"] = json!(r.location);
                }
                if is_ast && !r.evidence.is_empty() {
                    properties["evidence"] = json!(r.evidence);
                    if let Some(fields) = dom_xss_evidence(&r.evidence) {
                        properties["dom_xss"] = fields;
                    }
                }
                if let Some(grade) = r.confidence {
                    properties["confidence"] = json!(grade.as_str());
                    if !r.confidence_reason.is_empty() {
                        properties["confidence_reason"] = json!(r.confidence_reason);
                    }
                }

                if let Some(page) = &r.stored_on {
                    properties["stored_on"] = json!(page);
                }

                if let Some(filter) = &r.filter {
                    properties["filter"] = json!(filter);
                }

                if let Some(is_new) = r.new_since_baseline {
                    properties["new"] = json!(is_new);
                }

                if include_request && let Some(req) = &r.request {
                    properties["request"] = json!(req);
                }
                if include_response && let Some(resp) = &r.response {
                    properties["response"] = json!(resp);
                }

                let stable_fp = finding_fingerprint(r);
                let rule_id = sarif_rule_id(&r.cwe);
                let rule_index = rule_ids.iter().position(|id| *id == rule_id).unwrap_or(0);
                json!({
                    "ruleId": rule_id,
                    "ruleIndex": rule_index,
                    "level": severity_to_level(&r.severity),
                    "message": {
                        "text": full_message
                    },
                    "locations": [{ "physicalLocation": physical_location(r) }],
                    "partialFingerprints": {
                        // SARIF §3.27.17 requires versioned names and values
                        // that contribute to the stable identity of a result.
                        "vulnIdentity/v2": stable_fp,
                    },
                    "properties": properties
                })
            })
            .collect();

        // Build driver, optionally with scan meta under its properties (per issue #1093)
        let mut driver = json!({
            "name": "Dalfox",
            "informationUri": "https://github.com/hahwul/dalfox",
            "version": env!("CARGO_PKG_VERSION"),
            "rules": rules,
        });
        if let Some(m) = meta {
            driver["properties"] = Self::make_scan_meta_value(m);
        }

        // Build run object, optionally with scan meta under run.properties
        let mut run = json!({
            "tool": {
                "driver": driver
            },
            "results": sarif_results
        });
        if let Some(m) = meta {
            run["properties"] = Self::make_scan_meta_value(m);
        }

        // Build SARIF document
        let sarif = json!({
            "version": "2.1.0",
            "$schema": "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json",
            "runs": [run]
        });

        serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".to_string())
    }
}

/// Where a viewer opens the finding. A SARIF region requires a start line or
/// offset in the artifact, and a finding from a scan has a URL and a payload,
/// not a file range; one from `dalfox analyze` has both.
fn physical_location(finding: &Result) -> serde_json::Value {
    use serde_json::json;

    let Some(file) = &finding.file else {
        return json!({ "artifactLocation": { "uri": finding.data } });
    };
    json!({
        "artifactLocation": { "uri": file_uri(&file.path) },
        "region": { "startLine": file.line, "startColumn": file.column },
    })
}

/// A path as a SARIF artifact URI: a relative one stays relative, which is how
/// a code host maps it to the repository.
fn file_uri(path: &str) -> String {
    if let Ok(url) = url::Url::from_file_path(path) {
        return url.into();
    }
    let mut out = String::with_capacity(path.len());
    for (index, segment) in path
        .split(std::path::is_separator)
        .filter(|segment| *segment != ".")
        .enumerate()
    {
        if index > 0 {
            out.push('/');
        }
        urlencoding::Encoded(segment).append_to(&mut out);
    }
    out
}

/// Fingerprint the endpoint and finding fields that survive across scans.
fn finding_fingerprint(finding: &Result) -> String {
    let endpoint = finding_endpoint(finding);
    let mut hasher = Sha256::new();
    for field in [
        endpoint.as_ref(),
        &finding.method,
        &finding.location,
        &finding.param,
        &finding.inject_type,
        &finding.cwe,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field);
    }
    hex::encode(&hasher.finalize()[..8])
}

fn finding_endpoint(finding: &Result) -> Cow<'_, str> {
    if let Some(file) = &finding.file {
        return Cow::Borrowed(&file.path);
    }
    let endpoint = finding.data.split(['?', '#']).next().unwrap_or_default();
    let path_index = if matches!(finding.location.as_str(), "Path" | "") {
        finding
            .param
            .strip_prefix("path_segment_")
            .and_then(|index| index.parse::<usize>().ok())
    } else {
        None
    };
    if (path_index.is_some() || finding.detection_method == FindingMethod::Ast)
        && let Ok(url) = url::Url::parse(endpoint)
    {
        let path = url.path();
        let origin = &url[..url::Position::BeforePath];
        // DOM pathname findings can append the captured value to the page URL.
        if finding.detection_method == FindingMethod::Ast
            && (finding.poc_url_complete || path_index.is_none())
            && !finding.payload.is_empty()
            && let Some((parent, last)) = path.rsplit_once('/')
            && urlencoding::decode(last).is_ok_and(|value| value == finding.payload)
        {
            return Cow::Owned(format!("{origin}{parent}/"));
        }
        // Preserve every other segment, including an empty segment or trailing slash.
        if let Some(index) = path_index
            && let Some(path) =
                crate::scanning::url_inject::replace_nonempty_path_segment(path, index, "*")
        {
            return Cow::Owned(format!("{origin}{path}"));
        }
    }
    Cow::Borrowed(endpoint)
}

/// SARIF `ruleId` / `driver.rules[].id` for a finding's CWE. Empty CWEs fall
/// back to the XSS rule so the id is always a well-formed `dalfox/cwe-<n>`
/// rather than a bare `dalfox/`; any other CWE is trimmed and lowercased.
fn sarif_rule_id(cwe: &str) -> String {
    let trimmed = cwe.trim();
    if trimmed.is_empty() {
        return "dalfox/cwe-79".to_string();
    }
    let mut id = String::with_capacity(7 + trimmed.len());
    id.push_str("dalfox/");
    id.push_str(trimmed);
    id.make_ascii_lowercase();
    id
}

/// Build a `driver.rules[]` entry for a `dalfox/cwe-<n>` rule id. CWE-79 (the
/// scanner's primary finding class) keeps its rich description; other CWEs get
/// a minimal-but-valid rule so every emitted `ruleId` resolves to a defined
/// rule (SARIF requirement for GitHub code scanning ingestion).
fn sarif_rule_for_id(id: &str) -> serde_json::Value {
    use serde_json::json;
    match id {
        "dalfox/cwe-1104" => json!({
            "id": id,
            "name": "UseOfUnmaintainedThirdPartyComponents",
            "shortDescription": {
                "text": "Use of a component with known vulnerabilities (CWE-1104)"
            },
            "fullDescription": {
                "text": "The application loads a third-party JavaScript component whose version is known to be outdated or vulnerable."
            },
            "help": {
                "text": "Upgrade the flagged component to a maintained, non-vulnerable release and track dependency advisories."
            },
            "defaultConfiguration": { "level": "warning" },
            "properties": { "tags": ["security", "dependencies"], "precision": "high" }
        }),
        "dalfox/cwe-79" => json!({
            "id": id,
            "name": "CrossSiteScripting",
            "shortDescription": {
                "text": "Cross-site Scripting (XSS)"
            },
            "fullDescription": {
                "text": "The application reflects user input in HTML responses without proper encoding, allowing attackers to inject malicious scripts."
            },
            "help": {
                "text": "Ensure all user input is properly encoded before being rendered in HTML context. Use context-aware output encoding based on where the data is placed (HTML body, attributes, JavaScript, CSS, or URL)."
            },
            "defaultConfiguration": {
                "level": "error"
            },
            "properties": {
                "tags": ["security", "xss", "injection"],
                "precision": "high"
            }
        }),
        // Any other CWE: emit a valid, generic rule so the id resolves.
        other => json!({
            "id": other,
            "name": "SecurityFinding",
            "shortDescription": { "text": format!("Security finding ({})", other) },
            "defaultConfiguration": { "level": "warning" },
            "properties": { "tags": ["security"] }
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{dom_xss_evidence, sarif_rule_id};

    #[test]
    fn sarif_ast_evidence_preserves_parentheses_and_script_url() {
        let evidence = "https://example.invalid:8443/:7:0 - flow (Source: read(title), Sink: render()) [script: https://example.invalid/a.js?v=2]";
        assert_eq!(
            dom_xss_evidence(evidence),
            Some(serde_json::json!({
                "source": "read(title)", "sink": "render()", "line": 7, "column": 0,
                "script_url": "https://example.invalid/a.js?v=2",
            }))
        );
    }

    #[test]
    fn sarif_ast_evidence_rejects_incomplete_or_ambiguous_fields() {
        for evidence in [
            "older free text",
            "page:1:x - flow (Source: name, Sink: render)",
            "page:1:2 - flow (Source: name, Sink: )",
            "page:1:2 - flow (Source: name, Sink: x, Sink: y)",
            "page:1:2 - flow (Source: name, Sink: render) [script: missing-end",
            "page:1:2 - flow (Source: name, Sink: render) [script: ]",
        ] {
            assert_eq!(dom_xss_evidence(evidence), None, "{evidence}");
        }
    }

    #[test]
    fn sarif_rule_id_empty_falls_back_to_xss() {
        assert_eq!(sarif_rule_id(""), "dalfox/cwe-79");
        assert_eq!(sarif_rule_id("   "), "dalfox/cwe-79");
    }

    #[test]
    fn sarif_rule_id_trims_and_lowercases() {
        assert_eq!(sarif_rule_id(" CWE-79 "), "dalfox/cwe-79");
        assert_eq!(sarif_rule_id("CWE-1104"), "dalfox/cwe-1104");
    }
}
