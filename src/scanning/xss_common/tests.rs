use super::*;

#[test]
fn test_generate_dynamic_payloads_comment() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Html(Some(DelimiterType::Comment)));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("-->")));
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(payloads.iter().any(|p| {
        p.to_lowercase()
            .contains(&format!("<svg onload=alert(1) class={}>", cls))
    }));
}

#[test]
fn test_generate_dynamic_payloads_string_double() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(Some(
        DelimiterType::DoubleQuote,
    )));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("\"")));
    assert!(
        payloads
            .iter()
            .any(|p| p.starts_with("\"") && p.ends_with("\""))
    );
}

#[test]
fn test_generate_dynamic_payloads_attribute() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(None));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.contains("onerror=alert(1)")));
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(payloads.iter().any(|p| {
        p.to_lowercase()
            .contains(&format!("<img src=x onerror=alert(1) class={}>", cls))
    }));
}

#[test]
fn test_generate_dynamic_payloads_attribute_none_has_autotriggers() {
    // The unquoted-attribute branch must include marker-carrying self-
    // triggering handlers (`autofocus`, …) so reflections in
    // the "free attribute slot" position (e.g. `<div id='x' MARKER>`)
    // promote to V instead of stalling at R — `onabort=alert(1)` never
    // fires on a static div.
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(None));
    let id = crate::scanning::markers::id_marker();
    assert!(
        payloads
            .iter()
            .any(|p| p.contains("autofocus") && p.contains(&format!("id={}", id))),
        "expected an `autofocus`-carrying marker payload, got: {:?}",
        &payloads[..payloads.len().min(8)]
    );
    // A user fires these on any element, and nothing on a page does the others.
    let has = |event: &str| payloads.contains(&format!("{event}=alert(1) id={id}"));
    for (event, expected) in [
        ("onwheel", true),
        ("onauxclick", true),
        ("oncopy", true),
        ("onsecuritypolicyviolation", false),
        ("onformdata", false),
        ("onslotchange", false),
    ] {
        assert_eq!(has(event), expected, "{event}");
    }
    assert!(!payloads.iter().any(|p| p.contains("popover")));
    // Modern auto-firing handler (shared `AUTOFIRING_EVENTS*` consts): fires on
    // the initial layout pass of off-screen content, no interaction needed.
    assert!(
        payloads
            .iter()
            .any(|p| p.contains("oncontentvisibilityautostatechange")
                && p.contains("content-visibility:auto")),
        "expected the content-visibility auto-firing handler (shipped with its \
         arming `style=content-visibility:auto`)"
    );
}

#[test]
fn test_name_slot_arm_derives_from_autofiring_events() {
    // The attribute-name-slot arm filters `AUTOFIRING_EVENTS` instead of a
    // hand-kept copy: a handler added there reaches it, minus `onmouseover`.
    let id = crate::scanning::markers::id_marker();
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(None));
    assert!(
        payloads
            .iter()
            .any(|p| p.starts_with("oncontentvisibilityautostatechange=")),
        "name-slot arm lost the content-visibility handler"
    );
    assert!(
        !payloads.contains(&format!("onmouseover=alert(1) id={id}")),
        "name-slot arm must not carry the marker-bearing bare onmouseover"
    );
}

#[test]
fn test_tab_variants_replace_every_space() {
    // The tab variant exists for filters that strip spaces; a multi-word
    // fragment (`onfocus=… autofocus`, `… style=content-visibility:auto`) must
    // not keep an inner space, or its arming attribute is lost on exactly
    // that filter.
    for delim in [DelimiterType::DoubleQuote, DelimiterType::SingleQuote] {
        let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(Some(delim)));
        let tab = payloads
            .iter()
            .find(|p| p.contains("\toncontentvisibilityautostatechange=alert(1)"))
            .expect("tab variant of the content-visibility fragment");
        assert!(!tab.contains(' '), "tab variant kept a space: {tab:?}");
    }
}

#[test]
fn test_generate_dynamic_payloads_attribute_single_quote() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(Some(
        DelimiterType::SingleQuote,
    )));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("'")));
}

#[test]
fn test_generate_dynamic_payloads_attribute_double_quote() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Attribute(Some(
        DelimiterType::DoubleQuote,
    )));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("\"")));
}

#[test]
fn test_generate_dynamic_payloads_url_attribute_prioritizes_protocols() {
    let payloads = generate_dynamic_payloads(&InjectionContext::AttributeUrl(Some(
        DelimiterType::DoubleQuote,
    )));
    assert!(!payloads.is_empty());
    assert!(
        payloads[0].starts_with("javascript:")
            || payloads[0].starts_with("Javascript:")
            || payloads[0].starts_with("jAvAsCrIpT:")
            || payloads[0].starts_with("data:text/html,"),
        "expected URL-bearing attribute payloads to start with protocol vectors, got {}",
        payloads[0]
    );
}

#[test]
fn test_generate_dynamic_payloads_javascript() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Javascript(None));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p == "alert(1)"));
    assert!(
        payloads
            .iter()
            .any(|p| p == "</scRipt><script>alert(1)</script>")
    );
}

#[test]
fn test_generate_dynamic_payloads_javascript_single_quote() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Javascript(Some(
        DelimiterType::SingleQuote,
    )));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("'")));
}

#[test]
fn test_generate_dynamic_payloads_javascript_double_quote() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Javascript(Some(
        DelimiterType::DoubleQuote,
    )));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("\"")));
}

#[test]
fn test_generate_dynamic_payloads_javascript_comment() {
    let payloads =
        generate_dynamic_payloads(&InjectionContext::Javascript(Some(DelimiterType::Comment)));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("*/")));
    assert!(payloads.iter().any(|p| p.starts_with("\n")));
}

#[test]
fn test_generate_dynamic_payloads_javascript_backtick() {
    // Backtick (JS template literal) context must emit `${…}` expression-
    // injection payloads — `'`/`"` escapes don't work inside template
    // literals, so we'd silently miss reflections that land in `` `…` ``.
    let payloads =
        generate_dynamic_payloads(&InjectionContext::Javascript(Some(DelimiterType::Backtick)));
    assert!(!payloads.is_empty());
    assert!(
        payloads
            .iter()
            .any(|p| p.starts_with("${") && p.ends_with('}')),
        "expected at least one `${{…}}` template-expression payload, got: {:?}",
        &payloads[..payloads.len().min(5)]
    );
}

#[test]
fn test_generate_dynamic_payloads_comment_single_quote() {
    // With the new representation, comment context is represented via Html(Some(Comment))
    let payloads = generate_dynamic_payloads(&InjectionContext::Html(Some(DelimiterType::Comment)));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("-->")));
}

#[test]
fn test_generate_dynamic_payloads_comment_double_quote() {
    // With the new representation, comment context is represented via Html(Some(Comment))
    let payloads = generate_dynamic_payloads(&InjectionContext::Html(Some(DelimiterType::Comment)));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("-->")));
}

#[test]
fn test_generate_dynamic_payloads_html() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Html(None));
    assert!(!payloads.is_empty());
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(
        payloads
            .iter()
            .any(|p| { p.to_lowercase() == format!("<img src=x onerror=alert(1) class={}>", cls) })
    );
}

#[test]
fn test_get_dynamic_payloads_basic() {
    let context = InjectionContext::Html(None);
    // Overrides base_args()'s `encoders: ["none"]` — this test asserts the
    // url/html encoded variants are emitted.
    let args = EngineOptions {
        encoders: vec!["url".to_string(), "html".to_string()],
        ..base_args()
    };

    let payloads =
        get_dynamic_payloads(&context, &args, &crate::encoding::Selection::all()).unwrap();
    assert!(!payloads.is_empty());
    // Check that original payloads are included
    let cls = crate::scanning::markers::class_marker().to_lowercase();
    assert!(
        payloads
            .iter()
            .any(|p| { p.to_lowercase() == format!("<img src=x onerror=alert(1) class={}>", cls) })
    );
    // Check encoded versions
    assert!(payloads.iter().any(|p| p.contains("%3C")));
    assert!(payloads.iter().any(|p| p.contains("&#x")));
    // Check that safe-tag breakout payloads are included
    assert!(
        payloads.iter().any(|p| p.contains("</tiTle>")),
        "should contain title breakout payloads"
    );
    assert!(
        payloads.iter().any(|p| p.contains("</texTarea>")),
        "should contain textarea breakout payloads"
    );
}

#[test]
fn protocol_scheme_survives_builtin_safety_cap_in_attribute_context() {
    // Regression for the xssmaze recall drop: the protocol/URL scheme family used
    // to be appended *after* the large html + attribute breakout block, pushing
    // `javascript:` thousands of payloads in. The built-in per-parameter safety
    // cap (issue #1155, DEFAULT_PAYLOAD_SAFETY_CAP) truncates this catalog, so on
    // contexts whose only verifier is a scheme reflected in a quoted attribute
    // value (e.g. a `<meta http-equiv=refresh content="0;url=…">` echo) the cap
    // evicted the scheme and the finding was lost. Front-loading the family keeps
    // it inside the cap. Cover both quote styles and the unquoted form.
    let cap = crate::cmd::scan::DEFAULT_PAYLOAD_SAFETY_CAP;
    for delim in [
        Some(DelimiterType::DoubleQuote),
        Some(DelimiterType::SingleQuote),
        None,
    ] {
        let label = format!("{delim:?}");
        let context = InjectionContext::Attribute(delim);
        let args = base_args();
        let payloads =
            get_dynamic_payloads(&context, &args, &crate::encoding::Selection::all()).unwrap();
        let pos = payloads
            .iter()
            .position(|p| p.contains("javascript:"))
            .unwrap_or_else(|| {
                panic!("attribute catalog ({label}) must include a javascript: scheme")
            });
        assert!(
            pos < cap,
            "javascript: scheme at index {pos} must survive the built-in safety cap {cap} ({label})"
        );
    }
}

#[test]
fn dynamic_payloads_carry_the_tag_filter_shapes_early_and_raw() {
    let context = InjectionContext::Html(None);
    let args = EngineOptions {
        encoders: vec!["url".to_string(), "html".to_string()],
        ..base_args()
    };
    let shapes = crate::payload::synthesis::tag_filter_payloads(&context);
    let payloads =
        get_dynamic_payloads(&context, &args, &crate::encoding::Selection::all()).unwrap();
    // Behind the first plain payload, inside every early-exit budget.
    assert_eq!(payloads[1..=shapes.len()], shapes);
    for shape in &shapes {
        let encoded = crate::encoding::url_encode(shape);
        assert!(!payloads.contains(&encoded), "{shape}");
    }
}

#[test]
fn test_get_dynamic_payloads_only_custom() {
    let context = InjectionContext::Html(None);
    let args = EngineOptions {
        custom_payload: Some("test_payloads.txt".to_string()),
        only_custom_payload: true,
        ..base_args()
    };

    // This will fail if file doesn't exist, but for test structure it's fine
    let result = get_dynamic_payloads(&context, &args, &crate::encoding::Selection::all());
    // In real test, we'd create a temp file
    assert!(result.is_err()); // Since file doesn't exist
}

#[test]
fn test_get_dynamic_payloads_no_encoders() {
    let context = InjectionContext::Html(None);
    // base_args() already sets encoders to ["none"].
    let args = base_args();

    let payloads =
        get_dynamic_payloads(&context, &args, &crate::encoding::Selection::all()).unwrap();
    assert!(!payloads.is_empty());
    // Should only have original payloads, no encoded ones
    assert!(
        payloads
            .iter()
            .all(|p| !p.contains("%3C") && !p.contains("&#x"))
    );
}

// --- CSS injection context ---

#[test]
fn test_generate_dynamic_payloads_css_unquoted() {
    let payloads = generate_dynamic_payloads(&InjectionContext::Css(None));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.contains("</stYle>")));
    assert!(payloads.iter().any(|p| p.contains("onerror=alert(1)")));
}

#[test]
fn test_generate_dynamic_payloads_css_single_quote() {
    let payloads =
        generate_dynamic_payloads(&InjectionContext::Css(Some(DelimiterType::SingleQuote)));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("');")));
    assert!(payloads.iter().any(|p| p.contains("</stYle>")));
}

#[test]
fn test_generate_dynamic_payloads_css_double_quote() {
    let payloads =
        generate_dynamic_payloads(&InjectionContext::Css(Some(DelimiterType::DoubleQuote)));
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.starts_with("\");")));
    assert!(payloads.iter().any(|p| p.contains("</stYle>")));
}

#[test]
fn test_generate_dynamic_payloads_url_attribute_single_quote() {
    let payloads = generate_dynamic_payloads(&InjectionContext::AttributeUrl(Some(
        DelimiterType::SingleQuote,
    )));
    assert!(!payloads.is_empty());
    assert!(
        payloads[0].to_lowercase().starts_with("javascript:")
            || payloads[0].starts_with("data:text/html,"),
        "expected URL attribute payloads to lead with protocol vectors, got {}",
        payloads[0]
    );
}

// --- Adaptive payload generation ---

#[test]
fn test_generate_adaptive_payloads_filters_angle_brackets_in_attribute() {
    // When < and > are blocked in an attribute context, angle-bracket
    // payloads are dropped and self-triggering event handlers are added.
    let payloads = generate_adaptive_payloads(
        &InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        &['<', '>'],
        &[],
        false,
        &crate::encoding::Selection::all(),
    );
    assert!(!payloads.is_empty());
    assert!(
        payloads.iter().any(|p| p.contains("autofocus")),
        "expected an autofocus event-handler payload"
    );
}

#[test]
fn test_generate_adaptive_payloads_no_specials_keeps_base() {
    let payloads = generate_adaptive_payloads(
        &InjectionContext::Html(None),
        &[],
        &[],
        false,
        &crate::encoding::Selection::all(),
    );
    assert!(!payloads.is_empty());
    assert!(payloads.iter().any(|p| p.contains("onerror=alert(1)")));
}

#[test]
fn test_generate_adaptive_payloads_raw_only_drops_encoded_variants() {
    // `--encoders none`: no url / entity / adaptive-encoded variants, only the
    // raw payloads, while the default keeps them.
    let ctx = InjectionContext::Attribute(Some(DelimiterType::DoubleQuote));
    let blocked = ['<', '>', '"', '\''];
    let raw = generate_adaptive_payloads(
        &ctx,
        &blocked,
        &[],
        true,
        &crate::encoding::Selection::all(),
    );
    let full = generate_adaptive_payloads(
        &ctx,
        &blocked,
        &[],
        false,
        &crate::encoding::Selection::all(),
    );
    assert!(!raw.is_empty());
    assert!(
        raw.iter().all(|p| !p.contains('%')),
        "raw_only must emit no url-encoded variants: {:?}",
        raw.iter().find(|p| p.contains('%'))
    );
    assert!(raw.len() < full.len());
    assert!(full.iter().any(|p| p.contains('%')));
}

// --- load_custom_payloads ---

fn tmp_payload_file(name: &str, content: &str) -> std::path::PathBuf {
    // A counter, not the clock: `SystemTime` ticks once a microsecond, and
    // tests that start together and pass the same name shared one file.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "dalfox-custom-payload-{}-{}-{}.txt",
        std::process::id(),
        seq,
        name
    ));
    std::fs::write(&p, content).expect("write temp payload file");
    p
}

#[test]
fn test_load_custom_payloads_skips_comments_and_blanks() {
    let p = tmp_payload_file("ok", "payload-alpha\n# a comment\n\npayload-beta\n");
    let result = load_custom_payloads(p.to_str().unwrap()).unwrap();
    assert_eq!(
        result,
        vec!["payload-alpha".to_string(), "payload-beta".to_string()]
    );
    let _ = std::fs::remove_file(&p);
}

#[test]
fn test_load_custom_payloads_strips_crlf() {
    let p = tmp_payload_file("crlf", "a\r\nb\r\n");
    let result = load_custom_payloads(p.to_str().unwrap()).unwrap();
    assert_eq!(result, vec!["a".to_string(), "b".to_string()]);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn test_load_custom_payloads_empty_after_strip_errors() {
    let p = tmp_payload_file("empty", "# only a comment\n\n");
    let err = load_custom_payloads(p.to_str().unwrap()).unwrap_err();
    assert!(err.to_string().contains("no usable lines"), "got: {}", err);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn test_load_custom_payloads_skips_whitespace_only_lines() {
    let p = tmp_payload_file("whitespace", "   \n\t\n  \t  \n");
    let err = load_custom_payloads(p.to_str().unwrap()).unwrap_err();
    assert!(err.to_string().contains("no usable lines"), "got: {}", err);
    let _ = std::fs::remove_file(&p);
}

#[test]
fn test_load_custom_payloads_with_utf8_bom() {
    let content =
        "\u{feff}  # indented comment after bom\npayload-one\n   \n autofocus onfocus=alert(1)\n";
    let p = tmp_payload_file("bom", content);
    let result = load_custom_payloads(p.to_str().unwrap()).unwrap();
    assert_eq!(
        result,
        vec![
            "payload-one".to_string(),
            " autofocus onfocus=alert(1)".to_string()
        ]
    );
    let _ = std::fs::remove_file(&p);
}

#[test]
fn test_load_custom_payloads_caches_by_path() {
    let p = tmp_payload_file("cache", "only-one\n");
    let path = p.to_str().unwrap().to_string();
    let first = load_custom_payloads(&path).unwrap();
    // Remove the file; a second call must hit the cache, not the disk.
    let _ = std::fs::remove_file(&p);
    let second = load_custom_payloads(&path).unwrap();
    assert_eq!(first, second);
    assert_eq!(second, vec!["only-one".to_string()]);
}

// --- custom alert value substitution in get_dynamic_payloads ---

fn base_args() -> EngineOptions {
    EngineOptions {
        workers: 10,
        max_concurrent_targets: 10,
        encoders: vec!["none".to_string()],
        ..Default::default()
    }
}

#[test]
fn test_get_dynamic_payloads_custom_numeric_alert_value() {
    let args = EngineOptions {
        custom_alert_value: "9999".to_string(),
        ..base_args()
    };
    let payloads = get_dynamic_payloads(
        &InjectionContext::Html(None),
        &args,
        &crate::encoding::Selection::all(),
    )
    .unwrap();
    assert!(
        payloads.iter().any(|p| p.contains("alert(9999)")),
        "custom numeric alert value must be substituted into payloads"
    );
}

#[test]
fn test_get_dynamic_payloads_custom_string_alert_value() {
    let args = EngineOptions {
        custom_alert_type: "str".to_string(),
        custom_alert_value: "xss".to_string(),
        ..base_args()
    };
    let payloads = get_dynamic_payloads(
        &InjectionContext::Html(None),
        &args,
        &crate::encoding::Selection::all(),
    )
    .unwrap();
    assert!(
        payloads.iter().any(|p| p.contains("alert('xss')")),
        "string alert type must wrap the value in quotes"
    );
}

#[test]
fn generate_dynamic_payloads_is_memoized_and_stable() {
    // The per-context catalog is memoized (process-stable markers), so repeated
    // calls return identical payloads. The returned Vec is an independent clone,
    // so mutating it must not corrupt the cache for a later call.
    let ctx = InjectionContext::Attribute(Some(DelimiterType::DoubleQuote));
    let first = generate_dynamic_payloads(&ctx);
    let mut second = generate_dynamic_payloads(&ctx);
    assert!(!first.is_empty(), "attribute context should yield payloads");
    assert_eq!(first, second, "memoized catalog must be stable per context");
    second.clear();
    let third = generate_dynamic_payloads(&ctx);
    assert_eq!(
        first, third,
        "mutating a returned clone must not corrupt the cache"
    );
}

#[test]
fn test_apply_custom_alert_substitution_all_patterns() {
    let args = EngineOptions {
        custom_alert_value: "test()".to_string(),
        custom_alert_type: "none".to_string(),
        ..base_args()
    };
    let input = vec![
        "alert(1)".to_string(),
        "confirm(1)".to_string(),
        "prompt(1)".to_string(),
        "alert`1`".to_string(),
        "(0,alert)(1)".to_string(),
        "alert?.(1)".to_string(),
    ];
    let output = apply_custom_alert_substitution(input, &args);
    assert_eq!(
        output,
        vec![
            "alert(test())".to_string(),
            "confirm(test())".to_string(),
            "prompt(test())".to_string(),
            "alert`test()`".to_string(),
            "(0,alert)(test())".to_string(),
            "alert?.(test())".to_string(),
        ]
    );
}

#[test]
fn test_adaptive_tab_variants_replace_every_space() {
    // `generate_adaptive_payloads` builds its own tab variants when angles are
    // blocked; they must not keep a fragment's inner space either.
    let payloads = generate_adaptive_payloads(
        &InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        &['<', '>'],
        &[],
        true,
        &crate::encoding::Selection::all(),
    );
    let tab = payloads
        .iter()
        .find(|p| p.starts_with("\"\toncontentvisibilityautostatechange="))
        .expect("adaptive tab variant of the content-visibility fragment");
    assert!(
        !tab.contains(' '),
        "adaptive tab variant kept a space: {tab:?}"
    );
}
