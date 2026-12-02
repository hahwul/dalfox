use super::{
    KNOWN_SELECTORS, OutputFormat, PayloadArgs, awesome_alert_payloads, closest_selector,
    fetch_and_write_remote, functions_payloads, levenshtein_distance, normalize_selector,
    render_lines, special_chars_payloads, static_selector_counts, static_selector_groups,
    summary_block, summary_json, tips_block, uri_scheme_payloads, write_lines, write_payload,
    write_summary,
};
use crate::cmd::scan::ScanOutcome;

const NETWORK_SELECTORS: [&str; 2] = ["payloadbox", "portswigger"];
/// Selectors that print other selectors instead of a list of their own.
const AGGREGATE_SELECTORS: [&str; 1] = ["all"];

async fn run_payload_to_sink(args: PayloadArgs) -> ScanOutcome {
    write_payload(&mut std::io::sink(), args, None, false)
        .await
        .unwrap()
}

#[test]
fn test_uri_scheme_payloads_shape() {
    let payloads = uri_scheme_payloads();
    assert_eq!(payloads.len(), 11);
    assert!(payloads.iter().any(|p| p.starts_with("javascript:")));
    assert!(payloads.iter().all(|p| !p.is_empty()));
}

#[test]
fn test_curated_selector_lists_have_no_duplicates() {
    for (name, list) in [
        ("uri-scheme", uri_scheme_payloads()),
        ("special-chars", special_chars_payloads()),
    ] {
        let mut seen = std::collections::HashSet::new();
        for entry in list {
            assert!(
                seen.insert(*entry),
                "{} has a duplicate entry: {:?}",
                name,
                entry
            );
        }
    }
}

#[test]
fn test_curated_selector_lists_are_nonempty_and_clean() {
    for list in [
        special_chars_payloads(),
        functions_payloads(),
        awesome_alert_payloads(),
    ] {
        assert!(!list.is_empty());
        assert!(list.iter().all(|p| !p.is_empty()));
        // One entry per line: no embedded newlines.
        assert!(list.iter().all(|p| !p.contains('\n')));
    }
    // Sanity: the confirmable-sink list surfaces the canonical alert sink and a
    // filter-surviving variant; the PoC list renders the host.
    assert!(functions_payloads().contains(&"alert(1)"));
    assert!(functions_payloads().contains(&"window['alert'](1)"));
    assert!(awesome_alert_payloads().contains(&"alert(document.domain)"));
}

#[tokio::test]
async fn test_run_payload_known_selectors_return_clean() {
    for selector in [
        "javascript",
        "event-handlers",
        "useful-tags",
        "uri-scheme",
        "special-chars",
        "functions",
        "awesome-alert",
        "dom-clobbering",
        "mxss",
        "blind",
    ] {
        let outcome = run_payload_to_sink(PayloadArgs {
            selector: Some(selector.to_string()),
            json: false,
        })
        .await;
        assert_eq!(
            outcome,
            ScanOutcome::Clean,
            "selector {} should return Clean",
            selector
        );
    }
}

#[tokio::test]
async fn test_run_payload_unknown_selector_returns_error() {
    let outcome = run_payload_to_sink(PayloadArgs {
        selector: Some("not-a-selector".to_string()),
        json: false,
    })
    .await;
    assert_eq!(outcome, ScanOutcome::Error);
}

#[test]
fn test_normalize_selector_ignores_case_and_surrounding_whitespace() {
    assert_eq!(normalize_selector("PortSwigger"), "portswigger");
    assert_eq!(normalize_selector("JavaScript"), "javascript");
    assert_eq!(normalize_selector(" all "), "all");
    assert_eq!(normalize_selector("event-handlers"), "event-handlers");
}

#[tokio::test]
async fn test_run_payload_selectors_match_case_insensitively() {
    for selector in ["JavaScript", "EVENT-HANDLERS", " all ", " Useful-Tags "] {
        let outcome = run_payload_to_sink(PayloadArgs {
            selector: Some(selector.to_string()),
            json: false,
        })
        .await;
        assert_eq!(
            outcome,
            ScanOutcome::Clean,
            "selector {selector:?} should return Clean"
        );
    }
    // Normalizing the case does not make an unknown selector known.
    let outcome = run_payload_to_sink(PayloadArgs {
        selector: Some("Not-A-Selector".to_string()),
        json: false,
    })
    .await;
    assert_eq!(outcome, ScanOutcome::Error);
}

#[test]
fn test_closest_selector_suggests_only_near_matches() {
    assert_eq!(closest_selector("event-handler"), Some("event-handlers"));
    assert_eq!(closest_selector("not-a-selector"), None);
}

#[test]
fn test_levenshtein_distance_empty_and_classic() {
    assert_eq!(levenshtein_distance("", ""), 0);
    assert_eq!(levenshtein_distance("", "abc"), 3);
    assert_eq!(levenshtein_distance("abc", ""), 3);
    assert_eq!(levenshtein_distance("kitten", "sitting"), 3);
}

#[test]
fn test_levenshtein_distance_is_symmetric() {
    for (a, b) in [
        ("kitten", "sitting"),
        ("", "abc"),
        ("event-handler", "event-handlers"),
        ("mxss", "blind"),
    ] {
        assert_eq!(
            levenshtein_distance(a, b),
            levenshtein_distance(b, a),
            "{a:?} vs {b:?}"
        );
    }
}

#[test]
fn test_levenshtein_distance_counts_chars_not_bytes() {
    assert_eq!(levenshtein_distance("é", "e"), 1);
    assert_eq!(levenshtein_distance("한글", "한국"), 1);
}

#[test]
fn test_closest_selector_one_edit_away() {
    assert_eq!(closest_selector("javascrip"), Some("javascript"));
    assert_eq!(closest_selector("uri-schme"), Some("uri-scheme"));
}

#[test]
fn test_closest_selector_cutoff_is_two_edits() {
    assert_eq!(closest_selector("javascri"), Some("javascript"));
    assert_eq!(closest_selector("javascr"), None);
}

#[test]
fn test_closest_selector_is_case_sensitive() {
    assert_eq!(closest_selector("JAVASCRIPT"), None);
}

#[tokio::test]
async fn test_run_payload_none_returns_clean() {
    let outcome = run_payload_to_sink(PayloadArgs {
        selector: None,
        json: false,
    })
    .await;
    assert_eq!(outcome, ScanOutcome::Clean);
}

#[tokio::test]
async fn test_run_payload_debug_paths_do_not_panic() {
    let prev = crate::DEBUG.load(std::sync::atomic::Ordering::Relaxed);
    crate::DEBUG.store(true, std::sync::atomic::Ordering::Relaxed);

    let _ = run_payload_to_sink(PayloadArgs {
        selector: Some("event-handlers".to_string()),
        json: false,
    })
    .await;
    let _ = run_payload_to_sink(PayloadArgs {
        selector: Some("useful-tags".to_string()),
        json: false,
    })
    .await;
    let _ = run_payload_to_sink(PayloadArgs {
        selector: Some("uri-scheme".to_string()),
        json: false,
    })
    .await;

    crate::DEBUG.store(prev, std::sync::atomic::Ordering::Relaxed);
}

#[tokio::test]
async fn test_remote_listing_uses_the_requested_provider_with_multiple_cached() {
    let app = axum::Router::new()
        .route("/first", axum::routing::get(|| async { "alpha\n" }))
        .route("/second", axum::routing::get(|| async { "beta\n" }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let first = "payload-listing-first-test";
    let second = "payload-listing-second-test";
    crate::payload::register_payload_provider(first, vec![format!("http://{address}/first")]);
    crate::payload::register_payload_provider(second, vec![format!("http://{address}/second")]);

    for (provider, expected) in [(first, "alpha"), (second, "beta"), (first, "alpha")] {
        let mut output = Vec::new();
        let outcome = fetch_and_write_remote(&mut output, provider, OutputFormat::Json)
            .await
            .unwrap();
        assert_eq!(outcome, ScanOutcome::Clean, "{provider}");
        let list: Vec<String> = serde_json::from_slice(&output).unwrap();
        assert_eq!(list, [expected], "{provider}");
    }

    server.abort();
}

#[tokio::test]
async fn test_fetch_and_write_remote_unknown_provider_no_network_path() {
    let mut output = Vec::new();
    let outcome = fetch_and_write_remote(&mut output, "__unknown_provider__", OutputFormat::Json)
        .await
        .unwrap();
    assert_eq!(outcome, ScanOutcome::Clean);
    assert_eq!(output, b"[]\n");
}

#[test]
fn test_write_summary_executes() {
    write_summary(&mut std::io::sink()).unwrap();
}

#[test]
fn test_summary_json_lists_every_selector_in_declared_order() {
    let doc = summary_json();
    let selectors: Vec<&str> = doc["selectors"]
        .as_array()
        .expect("selectors array")
        .iter()
        .map(|s| s.as_str().expect("selector string"))
        .collect();
    assert_eq!(selectors, KNOWN_SELECTORS);
    for remote in NETWORK_SELECTORS.iter().chain(&AGGREGATE_SELECTORS) {
        assert!(
            doc["counts"].get(*remote).is_none(),
            "{remote} has no static count"
        );
    }
}

#[test]
fn test_static_selector_counts_cover_every_local_selector() {
    let named: Vec<&str> = static_selector_counts().iter().map(|(s, _)| *s).collect();

    for selector in KNOWN_SELECTORS {
        if NETWORK_SELECTORS.contains(selector) {
            assert!(
                !named.contains(selector),
                "{} needs a fetch and must not be counted",
                selector
            );
        } else if AGGREGATE_SELECTORS.contains(selector) {
            assert!(
                !named.contains(selector),
                "{} prints other selectors and is not a list of its own",
                selector
            );
        } else {
            assert!(named.contains(selector), "{} is missing a count", selector);
        }
    }
    assert_eq!(
        named.len(),
        KNOWN_SELECTORS.len() - NETWORK_SELECTORS.len() - AGGREGATE_SELECTORS.len()
    );
}

#[test]
fn test_static_selector_counts_match_the_lists_they_describe() {
    let counts = static_selector_counts();
    let count_of = |selector: &str| -> usize {
        counts
            .iter()
            .find(|(s, _)| *s == selector)
            .unwrap_or_else(|| panic!("no count for {}", selector))
            .1
    };

    assert_eq!(
        count_of("javascript"),
        crate::payload::XSS_JAVASCRIPT_PAYLOADS.len()
    );
    assert_eq!(
        count_of("event-handlers"),
        crate::payload::xss_event::common_event_handler_names().len()
    );
    assert_eq!(
        count_of("useful-tags"),
        crate::payload::xss_html::useful_html_tag_names().len()
    );
    assert_eq!(count_of("uri-scheme"), uri_scheme_payloads().len());
    assert_eq!(count_of("special-chars"), special_chars_payloads().len());
    assert_eq!(count_of("functions"), functions_payloads().len());
    assert_eq!(count_of("awesome-alert"), awesome_alert_payloads().len());
    assert_eq!(
        count_of("dom-clobbering"),
        crate::payload::get_dom_clobbering_payloads().len()
    );
    assert_eq!(count_of("mxss"), crate::payload::get_mxss_payloads().len());
    assert_eq!(count_of("blind"), crate::payload::XSS_BLIND_PAYLOADS.len());

    // Distinct lists, so a copy-pasted accessor would collapse two counts.
    assert_ne!(count_of("special-chars"), count_of("functions"));
    assert!(counts.iter().all(|(_, n)| *n > 0));
}

#[test]
fn test_summary_block_renders_a_line_per_static_selector() {
    let rendered = summary_block();

    assert!(rendered.starts_with("Summary:\n"));
    // The canonical JavaScript payloads are now a first-class `javascript`
    // selector, so they render through the shared static-selector loop below
    // rather than a bespoke line.
    assert!(rendered.contains(&format!(
        "- javascript: {}\n",
        crate::payload::XSS_JAVASCRIPT_PAYLOADS.len()
    )));
    for (selector, count) in static_selector_counts() {
        assert!(
            rendered.contains(&format!("- {}: {}\n", selector, count)),
            "summary is missing the {} count",
            selector
        );
    }
    for selector in NETWORK_SELECTORS {
        assert!(
            !rendered.contains(selector),
            "{} must not appear in the summary counts",
            selector
        );
    }
}

#[tokio::test]
async fn test_run_payload_all_selector_returns_clean() {
    let outcome = run_payload_to_sink(PayloadArgs {
        selector: Some("all".to_string()),
        json: false,
    })
    .await;
    assert_eq!(outcome, ScanOutcome::Clean);
}

#[test]
fn test_render_lines_json_is_an_array() {
    let payloads = uri_scheme_payloads();
    let rendered = render_lines(payloads, OutputFormat::Json).expect("payload strings serialize");
    let parsed: Vec<String> = serde_json::from_str(&rendered).expect("valid JSON array");

    assert_eq!(parsed, payloads);
}

#[test]
fn test_render_lines_plain_remains_one_item_per_line() {
    let rendered =
        render_lines(&["first", "second"], OutputFormat::Plain).expect("plain rendering succeeds");

    assert_eq!(rendered, "first\nsecond");
}

#[test]
fn test_list_output_escapes_terminal_controls_and_preserves_exported_values() {
    let items = ["한글\ttext\u{1b}\u{07}\r\n\u{7f}\u{9b}", "second"];
    let mut output = Vec::new();

    write_lines(&mut output, "example", &items, OutputFormat::Terminal).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&output),
        "한글\ttext\\x1b\\x07\\r\\n\\x7f\\u{9b}\nsecond\n"
    );

    output.clear();
    write_lines(&mut output, "example", &items, OutputFormat::Plain).unwrap();
    assert_eq!(String::from_utf8_lossy(&output), items.join("\n") + "\n");

    output.clear();
    write_lines(&mut output, "example", &items, OutputFormat::Json).unwrap();
    let json = std::str::from_utf8(&output).unwrap();
    assert!(json.contains("\\u007f\\u009b"));
    assert!(!json.contains(['\u{1b}', '\u{07}', '\r', '\u{7f}', '\u{9b}']));
    let parsed: Vec<String> = serde_json::from_str(json).unwrap();
    assert_eq!(parsed, items);
}

#[test]
fn test_all_selector_included_in_known_selectors() {
    assert!(KNOWN_SELECTORS.contains(&"all"));
}

#[test]
fn test_all_selector_groups_cover_every_static_selector_in_order() {
    let groups: Vec<&str> = static_selector_groups()
        .iter()
        .map(|(selector, _)| *selector)
        .collect();
    let counted: Vec<&str> = static_selector_counts().iter().map(|(s, _)| *s).collect();

    // `all` dumps exactly what the summary counts — one list, one order.
    assert_eq!(groups, counted);
    assert!(
        static_selector_groups()
            .iter()
            .all(|(_, lines)| !lines.is_empty()),
        "an empty group would print a header with nothing under it"
    );
}

/// `--help` lists the selectors by hand (`-h` only points at it). Pin the list
/// to `KNOWN_SELECTORS` so adding or removing a selector cannot leave it stale.
#[test]
fn test_help_lists_every_known_selector() {
    use clap::Args;
    let mut cmd = PayloadArgs::augment_args(clap::Command::new("payload"));
    let long_help = cmd.render_long_help().to_string();
    for selector in KNOWN_SELECTORS {
        // Match the list bullet, not the bare word: "all" appears in prose too.
        let bullet = format!("- {selector}:");
        assert!(
            long_help.contains(&bullet),
            "selector {selector} missing from long help"
        );
    }
}

#[test]
fn test_tips_block_lists_every_encoder() {
    let tips = tips_block();
    let encoders = crate::cmd::scan::ENCODER_VALUES.join(",");
    assert!(
        tips.contains(&format!("-e {encoders}")),
        "encoder tip drifted from ENCODER_VALUES: {tips}"
    );
}
