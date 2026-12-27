use super::*;

#[test]
fn detects_breakout_in_classic_script_with_sloppy_only_syntax() {
    // Inline `<script>` is a classic script. `<!--` comments and `with` are
    // module parse errors, so a module-only parse read the block as inert.
    let payload = "\"-alert(1)-\"";
    for body in [
        format!("<!--\nvar c = \"{payload}\";\n//-->"),
        format!("with (document) {{ var c = \"{payload}\"; }}"),
    ] {
        let html = format!("<html><body><script>{body}</script></body></html>");
        assert!(has_js_context_evidence(payload, &html), "{html}");
    }
}

#[test]
fn a_name_may_be_made_of_regular_expressions() {
    for (payload, runs) in [
        ("self[/al/.source+/ert/.source](1)", true),
        ("self[/al/.flags+/ert/.source](1)", false),
        ("self[/al/.source](1)", false),
    ] {
        let html = format!("<script>var a = ''-{payload}-'';</script>");
        assert_eq!(has_js_context_evidence(payload, &html), runs, "{payload}");
    }
}

#[test]
fn detects_alert_breakout_in_double_quoted_js_string() {
    // Mirrors brutelogic c2 case: var c2 = "<INJECT>"
    let payload = "\"-alert(1)-\"";
    let html = format!(
        "<html><body><script>var c2 = \"{}\";</script></body></html>",
        payload
    );
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_alert_breakout_in_single_quoted_js_string() {
    let payload = "'-alert(1)-'";
    let html = format!(
        "<html><body><script>var c1 = '{}';</script></body></html>",
        payload
    );
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_plus_concat_breakout() {
    let payload = "\"+alert(1)+\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_tagged_template_payload() {
    let payload = "alert`1`";
    let html = format!("<script>var x = {};</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn rejects_html_entity_encoded_reflection_in_script() {
    // Server entity-encoded the reflection, so the JS source contains
    // literal `&#x27;` text — `alert(1)` is never produced as a real call.
    let payload = "'-alert(1)-'";
    let html = "<script>var c5 = '&#x27;-alert(1)-&#x27;';</script>";
    // The literal payload string is not the actual reflected text.
    assert!(!has_js_context_evidence(payload, html));
}

#[test]
fn rejects_when_payload_breaks_syntax() {
    let payload = "</script><h1>";
    let html = "<script>var x = \"</script><h1>\";</script>";
    // After breakout, parser sees `var x = "` which is a syntax error;
    // and there's no sink call anyway. Should not return true here.
    assert!(!has_js_context_evidence(payload, html));
}

#[test]
fn rejects_payload_kept_inside_outer_string_literal() {
    // The payload string `'-alert(1)-'` lands intact inside a double-quoted
    // string literal — single quotes do not close a double-quoted string,
    // so `alert(1)` parses as content of the outer string, not as a call.
    // Without the string-literal containment guard the sink-span check
    // would still fire (the AST sink span happens to overlap the payload
    // range only because the source bytes line up), even though the
    // surrounding string keeps it inert.
    let payload = "'-alert(1)-'";
    let html = format!(
        "<script>var x = decodeURIComponent(\"prefix {} suffix\");</script>",
        payload
    );
    assert!(
        !has_js_context_evidence(payload, &html),
        "payload kept entirely inside a string literal must not be verified"
    );
}

#[test]
fn detects_payload_that_breaks_out_of_outer_string_literal() {
    // Reflection into the middle of a single-argument string slot. The
    // payload's outer quotes merge with the surrounding quotes to form
    // two empty strings on either side of `-alert(1)-`, producing a real
    // `alert(1)` CallExpression *outside* any string literal. Without the
    // payload, the slot would just be `foo("")` — a harmless empty call.
    // The containment guard must allow this case through.
    let payload = "\"-alert(1)-\"";
    let html = format!("<script>foo(\"{}\");</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn ignores_pre_existing_alert_outside_payload_range() {
    let payload = "\"-foo-\"";
    let html = format!("<script>alert(1); var x = \"{}\";</script>", payload);
    // `alert(1)` exists but it's not inside the payload's byte range.
    assert!(!has_js_context_evidence(payload, &html));
}

#[test]
fn detects_set_timeout_string_payload() {
    let payload = "\";setTimeout('alert(1)');\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn no_evidence_when_payload_not_in_script_block() {
    let payload = "\"-alert(1)-\"";
    let html = "<html><body>\"-alert(1)-\"</body></html>";
    // Reflected outside any <script>; this module should not claim V.
    assert!(!has_js_context_evidence(payload, html));
}

#[test]
fn payload_quick_filter_rejects_non_sink_payload() {
    assert!(!payload_carries_js_sink("<svg/onload=foo>"));
    assert!(payload_carries_js_sink("\"-alert(1)-\""));
    assert!(payload_carries_js_sink("prompt`1`"));
}

#[test]
fn cached_parsed_spans_returns_same_result_for_identical_blocks() {
    // Two distinct calls on the same script source must yield the same
    // span set; the second call should hit the cache rather than re-parse.
    let block = "var c2 = \"\"-alert(1)-\"\"; var x = 5; window.foo = 1;";
    let first = cached_parsed_spans(block, SourceType::default()).expect("parses cleanly");
    let second =
        cached_parsed_spans(block, SourceType::default()).expect("parses cleanly (cache hit)");
    assert_eq!(first, second);
    assert!(
        !first.sinks.is_empty(),
        "should record at least one sink span"
    );
}

#[test]
fn detects_comma_operator_bypass() {
    let payload = "\";(0,alert)(1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_underscore_comma_bypass() {
    let payload = "\";(_,alert)(1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_array_index_bypass() {
    let payload = "\";[alert][0](1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_string_keyed_dispatch_bypass() {
    let payload = "\";window[\"alert\"](1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_document_write_payload() {
    let payload = "\";document.write(1);\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_inner_html_assignment_payload() {
    let payload = "\";document.body.innerHTML='<img onerror=alert(1)>';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_outer_html_computed_assignment_payload() {
    let payload = "\";el[\"outerHTML\"]='X';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_srcdoc_assignment_payload() {
    let payload = "\";frame.srcdoc='<img onerror=alert(1)>';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_bare_location_assignment_payload() {
    // `location = '…'` is shorthand for window.location and triggers
    // navigation. With a `javascript:` URL it executes inline.
    let payload = "\";location='javascript:alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_location_href_assignment_payload() {
    let payload = "\";location.href='javascript:alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_window_location_member_assignment_payload() {
    let payload = "\";window.location='javascript:alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(has_js_context_evidence(payload, &html));
}

#[test]
fn detects_jsonp_callback_alert_payload() {
    // Pure-JS body (e.g. JSONP response). Payload becomes the callable
    // identifier in `alert(1);foo({…})` — alert executes immediately.
    let payload = "alert(1);foo";
    let body = format!("{payload}({{\"data\":\"x\"}})");
    assert!(
        has_js_context_evidence(payload, &body),
        "JSONP-style body with reflected callee should yield JS evidence"
    );
}

#[test]
fn javascript_body_evidence_accepts_only_a_payload_introduced_sink_call() {
    let payload = "alert(1);foo";
    assert!(has_javascript_body_evidence(
        payload,
        "alert(1);foo({\"data\":1})"
    ));
    assert!(!has_javascript_body_evidence(
        payload,
        "const q = \"alert(1);foo\";"
    ));
    assert!(!has_javascript_body_evidence(
        "harmless",
        "alert(1);foo({})"
    ));
}

#[test]
fn jsonp_fallback_skipped_when_script_block_present() {
    // A real `<script>` block is present, so the JSONP fallback shouldn't
    // run. Prevents accidental escalation when an HTML page has
    // pre-existing `alert(1)` outside any reflected payload range.
    let payload = "harmless";
    let body = "<html><body><script>alert(1)</script></body></html>";
    assert!(
        !has_js_context_evidence(payload, body),
        "fallback must not run when script blocks exist"
    );
}

#[test]
fn jsonp_fallback_respects_payload_range() {
    let payload = "harmless";
    let body = "alert(1);foo({\"data\":1})";
    // The payload `harmless` is not reflected at all → no evidence.
    assert!(!has_js_context_evidence(payload, body));
}

#[test]
fn does_not_flag_navigation_assignment_with_safe_url() {
    // location.href = '/about' is a normal redirect, not XSS — must not
    // trigger the navigation-sink rule.
    let payload = "\";location.href='/about';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(
        !has_js_context_evidence(payload, &html),
        "navigation to a relative URL should not be flagged"
    );
}

#[test]
fn does_not_flag_assignment_to_innocuous_property() {
    // Assigning to .textContent is safe (no HTML parse, no execution).
    // The payload contains "alert" via quick-filter but the AST should
    // produce no sink spans inside the payload's range.
    let payload = "\";el.textContent='alert(1)';\"";
    let html = format!("<script>var x = \"{}\";</script>", payload);
    assert!(
        !has_js_context_evidence(payload, &html),
        "textContent is not an HTML-parsing sink"
    );
}

#[test]
fn cached_parsed_spans_distinct_for_different_blocks() {
    let a = "var c1 = ''-alert(1)-'';";
    let b = "var c2 = \"-prompt(1)-\";";
    let sa = cached_parsed_spans(a, SourceType::default()).expect("a parses");
    let sb = cached_parsed_spans(b, SourceType::default()).expect("b parses");
    assert_ne!(sa, sb);
}

#[test]
fn redirect_location_wrapper_does_not_trigger_js_context() {
    // Regression for xssmaze /redirect/level1: when a 3xx Location header
    // is wrapped as `<html><body>javascript:alert(1)</body></html>` so it
    // reaches the reflection path, the JS-context AST verifier must NOT
    // upgrade to V. Browsers never execute the Location's URL scheme on
    // a 3xx redirect, so any V upgrade here is a false positive.
    let payload = "javascript:alert(1)";
    let body = format!("<html><body>{}</body></html>", payload);
    assert!(
        !has_js_context_evidence(payload, &body),
        "wrapped Location body must not produce JS-context evidence"
    );
}

#[test]
fn detects_js_sinks_inside_loops() {
    // Test for ForStatement, WhileStatement, DoWhileStatement
    let payload1 = "for(let i=0;i<1;i++){alert(1)}";
    let html1 = format!("<script>{}</script>", payload1);
    assert!(has_js_context_evidence(payload1, &html1));

    let payload2 = "while(true){alert(1)}";
    let html2 = format!("<script>{}</script>", payload2);
    assert!(has_js_context_evidence(payload2, &html2));

    let payload3 = "do{alert(1)}while(false)";
    let html3 = format!("<script>{}</script>", payload3);
    assert!(has_js_context_evidence(payload3, &html3));
}

#[test]
fn detects_js_sinks_inside_conditionals() {
    // Test for IfStatement, SwitchStatement, ConditionalExpression
    let payload1 = "if(true){alert(1)}else{print()}";
    let html1 = format!("<script>{}</script>", payload1);
    assert!(has_js_context_evidence(payload1, &html1));

    let payload2 = "switch(1){case 1:alert(1);break;}";
    let html2 = format!("<script>{}</script>", payload2);
    assert!(has_js_context_evidence(payload2, &html2));

    let payload3 = "true?alert(1):0";
    let html3 = format!("<script>var x = {};</script>", payload3);
    assert!(has_js_context_evidence(payload3, &html3));
}

#[test]
fn detects_js_sinks_inside_error_handling() {
    // Test for TryStatement, ThrowStatement
    let payload1 = "try{throw 1}catch(e){alert(1)}finally{print()}";
    let html1 = format!("<script>{}</script>", payload1);
    assert!(has_js_context_evidence(payload1, &html1));
}

#[test]
fn detects_js_sinks_in_advanced_expressions() {
    // Test for ArrowFunctionExpression, FunctionExpression, LabeledStatement, ObjectExpression, TemplateLiteral, NewExpression, LogicalExpression, ComputedMemberExpression, ChainExpression
    let payload_arrow = "(()=>{alert(1)})()";
    let html_arrow = format!("<script>{}</script>", payload_arrow);
    assert!(has_js_context_evidence(payload_arrow, &html_arrow));

    let payload_func = "(function(){alert(1)})()";
    let html_func = format!("<script>{}</script>", payload_func);
    assert!(has_js_context_evidence(payload_func, &html_func));

    let payload_label = "lbl:alert(1)";
    let html_label = format!("<script>{}</script>", payload_label);
    assert!(has_js_context_evidence(payload_label, &html_label));

    let payload_obj = "var o={x:alert(1)}";
    let html_obj = format!("<script>{}</script>", payload_obj);
    assert!(has_js_context_evidence(payload_obj, &html_obj));

    let payload_template = "alert(`${1}`)";
    let html_template = format!("<script>{}</script>", payload_template);
    assert!(has_js_context_evidence(payload_template, &html_template));

    let payload_new = "new Function('alert(1)')()";
    let html_new = format!("<script>{}</script>", payload_new);
    assert!(has_js_context_evidence(payload_new, &html_new));

    let payload_logical = "true&&alert(1)";
    let html_logical = format!("<script>{}</script>", payload_logical);
    assert!(has_js_context_evidence(payload_logical, &html_logical));

    let payload_chain = "window?.alert(1)";
    let html_chain = format!("<script>{}</script>", payload_chain);
    assert!(has_js_context_evidence(payload_chain, &html_chain));
}

#[test]
fn deeply_nested_script_is_inert_and_does_not_crash() {
    // A malicious/compromised target can serve a `<script>` body with thousands
    // of nested brackets; oxc's recursive-descent parser has no depth guard and
    // would stack-overflow-SIGABRT the whole process when parsing it. The shared
    // pre-parse guard must skip such a block (treated as inert) so this returns
    // false WITHOUT crashing the test process. (A regression here aborts the run
    // rather than failing the assert — that itself is the signal.)
    let payload = "alert(1)";
    let depth = 5000;
    let nested = format!("{}{}{}", "(".repeat(depth), payload, ")".repeat(depth));
    let html = format!("<script>var x = {};</script>", nested);
    assert!(
        !has_js_context_evidence(payload, &html),
        "over-nested script must be skipped as inert, not parsed"
    );
}

#[test]
fn deeply_nested_script_does_not_crash_exec_sink_marker_detection() {
    // Same hostile shapes as above, through the parameter-analysis entry point
    // (`detect_js_exec_sink*`), which runs its own parse. A regression aborts
    // the run rather than failing an assert. Every nest that deep trips the
    // pre-parse guard and is inert; the depth of the deepest real scripts
    // must still find the real `setTimeout` sink.
    let marker = "dalfoxmarker";
    for (open, close, depth, detected) in [
        ("(", ")", 50_000, false),
        ("[", "]", 50_000, false),
        ("c?", ":0", 50_000, false),
        ("x=", "", 50_000, false),
        ("(", ")", 400, true),
        ("[", "]", 400, true),
        ("c?", ":0", 400, true),
        ("x=", "", 400, true),
    ] {
        let nested = format!("{}s{}", open.repeat(depth), close.repeat(depth));
        let html = format!(
            "<script>var s = \"{marker}\"; var sink = {nested}; setTimeout(\"{marker}\");</script>"
        );
        assert_eq!(
            detect_js_exec_sink_with_marker(&html, marker),
            detected,
            "shape {open:?} x {depth}"
        );
    }
}

#[test]
fn large_script_above_inline_cap_runs_on_large_stack_without_crashing() {
    // A guard-approved but large script (above the inline parse cap) must
    // parse on the dedicated big-stack thread and still verify a genuine sink.
    let payload = "\"-alert(1)-\"";
    let filler = "var pad = 1;\n".repeat(400); // ~5 KiB, over the 2 KiB inline cap
    let html = format!("<script>{}var c2 = \"{}\";</script>", filler, payload);
    assert!(
        has_js_context_evidence(payload, &html),
        "large-but-valid script should still verify the breakout sink"
    );
}

// JS-context payload × transform matrix (issue #1124)
//
// Extends the #1118/#1123 matrix pattern to the JS-context evidence kind. Each
// row states how a server transformed the reflected payload (via the shared
// `reflect` helper) and the verdict that transform should yield, instead of
// hand-writing the script body per case.
#[test]
fn test_js_context_evidence_matrix() {
    use crate::scanning::dom_evidence_fixtures::{Transform, reflect};

    // Payload breaks out of a double-quoted JS string and calls a sink.
    let payload = "\"-alert(1)-\"";
    let script_sink = r#"<script>var x = "{PAYLOAD}";</script>"#;
    // Reflection that never reaches a <script> block.
    let html_text_sink = "<html><body>{PAYLOAD}</body></html>";

    // (label, transform, sink, expected_evidence)
    let cases: &[(&str, Transform, &str, bool)] = &[
        (
            "full reflect into JS string slot",
            Transform::Full,
            script_sink,
            true,
        ),
        // Server entity-encodes the breakout quote; inside <script> the JS
        // parser does NOT decode `&quot;`, so the payload stays in the string.
        (
            "entity-encoded quote in script",
            Transform::EntityEncoded,
            script_sink,
            false,
        ),
        // Percent escapes likewise stay literal in JS source → inert.
        (
            "percent-encoded in script",
            Transform::PercentEncoded,
            script_sink,
            false,
        ),
        // `ALERT` is a distinct, undefined identifier under case-sensitive JS.
        (
            "case-folded in script",
            Transform::CaseFolded,
            script_sink,
            false,
        ),
        // Truncated before the sink call → no `alert(` survives.
        (
            "truncated before sink",
            Transform::TruncatedAt("alert"),
            script_sink,
            false,
        ),
        // Same payload reflected as HTML text, outside any <script> block.
        (
            "reflected outside any script",
            Transform::Full,
            html_text_sink,
            false,
        ),
    ];

    for (label, transform, sink, expected) in cases {
        let body = reflect(payload, *transform, sink);
        assert_eq!(
            has_js_context_evidence(payload, &body),
            *expected,
            "js-context matrix row `{label}` mismatched on body: {body}"
        );
    }
}

#[test]
fn checks_every_payload_occurrence_not_just_the_first() {
    // A benign in-string reflection of the payload precedes the executable
    // breakout occurrence in the same <script> block. find()'s first-match-only
    // tested the inert in-string occurrence and missed the real sink; all
    // occurrences must be checked.
    let payload = "alert(1)";
    let html = r#"<script>var s = "alert(1)"; alert(1);</script>"#;
    assert!(
        has_js_context_evidence(payload, html),
        "the executable second occurrence must be detected"
    );
}

/// The sink-span cache guard covers nothing but a map get/insert, so a panic
/// elsewhere that happens to poison it must not take the rest of the scan with
/// it. Before this, both lock sites used `.expect(...)`, so one poisoning turned
/// every subsequent JS-context check — for every target, in every concurrent
/// server/MCP job — into a panic.
#[test]
fn poisoned_sink_cache_still_serves_lookups() {
    let payload = "alert(1)";
    let html = r#"<script>alert(1);</script>"#;
    // Prime the cache so the read path has an entry to return.
    assert!(has_js_context_evidence(payload, html));

    // Poison the process-wide cache mutex from a panicking thread.
    let poisoned = std::thread::spawn(|| {
        let _guard = super::sink_cache().lock().expect("uncontended lock");
        panic!("deliberate poisoning");
    })
    .join();
    assert!(poisoned.is_err(), "the helper thread must have panicked");
    assert!(
        super::sink_cache().lock().is_err(),
        "the cache mutex must actually be poisoned for this test to mean anything"
    );

    // Both the cached-hit path and the parse-and-insert path must still work.
    assert!(
        has_js_context_evidence(payload, html),
        "a poisoned cache must not break the cached-hit path"
    );
    assert!(
        has_js_context_evidence(payload, r#"<script>var q=1; alert(1);</script>"#),
        "a poisoned cache must not break the parse-and-insert path"
    );
}

/// The cache outlives every scan of a server process, and a page that echoes
/// each payload into a 512 KiB script adds 2 MB of spans per response.
#[test]
fn sink_cache_is_bounded_in_bytes_and_entries() {
    let large = Some(Arc::new(SpanIndex::new(Vec::new(), vec![(0, 1); 170_000])));
    let size = |cache: &SinkCache| -> usize {
        cache
            .spans
            .values()
            .flatten()
            .map(|spans| spans.heap_bytes())
            .sum()
    };
    let mut cache = SinkCache::default();
    for key in 0..200 {
        cache.insert(key, large.clone());
        assert!(cache.bytes <= SINK_CACHE_MAX_BYTES);
        assert!(cache.spans.contains_key(&key), "the new entry is kept");
    }
    assert!(cache.spans.len() > 10, "still a cache");
    // The same key again is one entry, not two.
    cache.insert(199, large);
    assert_eq!(cache.bytes, size(&cache));

    for key in 0..3 * SINK_CACHE_CAPACITY as u64 {
        cache.insert(key, None);
        assert!(cache.spans.len() <= SINK_CACHE_CAPACITY);
    }
    assert_eq!(cache.bytes, size(&cache));
}

#[test]
fn non_executable_script_types_are_not_js_context_evidence() {
    // Data blocks the browser never runs: a breakout inside them is inert.
    let payload = "';alert(1)//";
    for open in [
        "<script type='text/template'>",
        "<script type=\"application/json\">",
        "<script type=\"application/ld+json\">",
        "<script TYPE=\" text/x-template \">",
        "<script language=\"vbscript\">",
    ] {
        let html = format!("<html>{open}var a='{payload}';</script></html>");
        assert!(
            !has_js_context_evidence(payload, &html),
            "`{open}` never executes but was verified"
        );
    }
    let payload = "\"];alert(1)//";
    let html = format!("<script type=\"application/json\">[\"{payload}\"]</script>");
    assert!(!has_js_context_evidence(payload, &html));
}

#[test]
fn executable_script_types_stay_js_context_evidence() {
    let payload = "';alert(1)//";
    for open in [
        "<script>",
        "<script type=\"\">",
        "<script type=\"module\">",
        "<script type=\"text/javascript\">",
        "<script type=\"Application/JavaScript\" nonce=\"x\">",
        "<script language=\"javascript\">",
        "<script type=\"text/babel\">",
        "<script defer src=\"/a.js\" data-x=\"y\">",
    ] {
        let html = format!("<html>{open}var a='{payload}';</script></html>");
        assert!(
            has_js_context_evidence(payload, &html),
            "`{open}` executes but was not verified"
        );
    }
}

#[test]
fn handler_payload_hits_sink_requires_string_breakout() {
    assert!(handler_payload_hits_sink(
        "startTimer(''-alert(1)-'')",
        "'-alert(1)-'"
    ));
    assert!(handler_payload_hits_sink(
        "return go(''-alert(1)-'')",
        "'-alert(1)-'"
    ));
    // Inside the template's string: inert.
    assert!(!handler_payload_hits_sink(
        "startTimer('\"-alert(1)-\"')",
        "\"-alert(1)-\""
    ));
    assert!(!handler_payload_hits_sink(
        "startTimer('<svg onload=alert(1)>')",
        "<svg onload=alert(1)>"
    ));
    assert!(!handler_payload_hits_sink("startTimer('x')", ""));
}

#[test]
fn handler_breakout_found_in_every_evaluated_position() {
    // Handler templates where `'-alert(1)-'` (entity-decoded by the attribute
    // parser) really fires in a browser; each nests the reflection somewhere
    // the sink walker must descend into.
    let p = "'-alert(1)-'";
    for tmpl in [
        "document.getElementById('Q').style.display='none'",
        "window['Q']=1",
        "(async()=>{await load('Q')})()",
        "with(document){foo('Q')}",
        "for (const k of ['Q']) go(k)",
        "for (const k in {a:'Q'}) go(k)",
        "go(...['Q'])",
        "go([...['Q']])",
        "new Go(...['Q'])",
        "go({...{a:'Q'}})",
        "go({['Q']:1})",
        // Sloppy-script-only syntax: a module parse rejects the legacy
        // HTML-like comment outright.
        "<!-- legacy\ngo('Q')",
    ] {
        let handler = tmpl.replacen("'Q'", &format!("'{p}'"), 1);
        assert!(
            handler_payload_hits_sink(&handler, p),
            "breakout in `{tmpl}` not found: {handler}"
        );
    }
}

#[test]
fn handler_breakout_joiner_forms_hit_sink() {
    for (handler, p) in [
        ("startTimer(''+alert(1)+'')", "'+alert(1)+'"),
        ("startTimer(''*alert(1)*'')", "'*alert(1)*'"),
        ("startTimer('');alert(1)//')", "');alert(1)//"),
        ("go({'':alert(1),'':1})", "':alert(1),'"),
        ("go({\"\":alert(1),\"\":1})", "\":alert(1),\""),
    ] {
        assert!(
            handler_payload_hits_sink(handler, p),
            "`{p}` in `{handler}`"
        );
    }
}

/// A `>` inside a quoted attribute of the `<script>` open tag does not end the
/// tag. The block regex used to stop there, so the body began with `b">` and
/// never parsed — a real breakout read as no JS evidence (silent clean).
#[test]
fn script_open_tag_with_quoted_gt_keeps_the_body_intact() {
    let payload = "\";alert(1)//";
    let html = format!(r#"<script data-x="a>b">var q="{payload}";</script>"#);
    assert!(has_js_context_evidence(payload, &html));
    // …and the attributes after the quoted `>` still decide the script type:
    // a data block never runs.
    let html = format!(r#"<script data-x="a>b" type="text/template">var q="{payload}";</script>"#);
    assert!(!has_js_context_evidence(payload, &html));
}

#[test]
fn span_index_matches_linear_containment_rules() {
    // The indexed lookup must agree with the original linear rules, including
    // nested string spans (a literal inside a template `${…}`).
    let naive = |sinks: &[(u32, u32)], strings: &[(u32, u32)], ps: u32, pe: u32| {
        !strings.iter().any(|&(s, e)| ps > s && pe < e)
            && sinks.iter().any(|&(s, e)| s >= ps && e <= pe)
    };
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |m: u32| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % u64::from(m)) as u32
    };
    for _ in 0..2_000 {
        let span = |next: &mut dyn FnMut(u32) -> u32| {
            let s = next(60);
            (s, s + next(30))
        };
        let sinks: Vec<_> = (0..next(6)).map(|_| span(&mut next)).collect();
        let strings: Vec<_> = (0..next(6)).map(|_| span(&mut next)).collect();
        let index = SpanIndex::new(sinks.clone(), strings.clone());
        let ps = next(70);
        let pe = ps + next(30);
        assert_eq!(
            index.payload_range_hits_sink(ps, pe),
            naive(&sinks, &strings, ps, pe),
            "sinks={sinks:?} strings={strings:?} range=({ps},{pe})"
        );
    }
}

#[test]
fn many_in_string_echoes_stay_linear() {
    // Each echo used to re-hash the whole block and scan every span.
    let payload = "'-alert(1)-'";
    let mut html = String::from("<html><script>\n");
    for i in 0..20_000 {
        html.push_str(&format!("var a{i}=\"x'-alert(1)-'y\";\n"));
    }
    html.push_str("</script></html>");
    let _ = has_inline_script_context_evidence(payload, &html); // warm the parse cache
    let start = std::time::Instant::now();
    assert!(!has_inline_script_context_evidence(payload, &html));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "took {:?}",
        start.elapsed()
    );
}

/// The positional block scan yields exactly what the capturing regex did.
#[test]
fn script_blocks_match_the_regex_form() {
    for html in [
        "<script>a()</script>",
        "<SCRIPT type=\"text/javascript\">a()</SCRIPT >b<script>c</script\n>",
        "<script data-x=\"a>b\">x</script>",
        "<scripts>no</scripts><script-x>no</script-x><script>yes</script>",
        "<script>a</scripty>b</script>",
        "<script>never closed",
        "<script a=b",
        "<script>one</script><script>two",
        "<p><script\n>multi\nline</script\t></p>",
    ] {
        let regex: Vec<(&str, &str)> = script_block_re()
            .captures_iter(html)
            .map(|c| (c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str()))
            .collect();
        let positional: Vec<(&str, &str)> = script_blocks(html).collect();
        assert_eq!(positional, regex, "{html}");
    }
}

/// A page inlining a multi-MiB bundle (or SSR hydration data) paid a
/// capturing lazy-regex pass over the whole script on every payload response —
/// ~30 ms each on a 3.5 MiB page in release, tens of seconds per scan.
#[test]
fn large_inline_script_scan_stays_cheap() {
    let bundle = "var a=function(b){return b+1};".repeat(140_000); // ~4 MiB
    let html =
        format!("<html><head><script>{bundle}</script></head><body><p>alert(1)</p></body></html>");
    let pass = || {
        let start = crate::utils::thread_time();
        assert!(!has_inline_script_context_evidence("alert(1)", &html));
        crate::utils::thread_time() - start
    };
    // One quick pass will do. In a coverage build, tests that run the same code
    // beside this one share its counters and slow it down several times over.
    let mut fastest = pass();
    for _ in 0..50 {
        if fastest < std::time::Duration::from_millis(300) {
            return;
        }
        fastest = fastest.min(pass());
    }
    panic!("took {fastest:?}");
}

#[test]
fn detects_alert_in_set_timeout_string_without_breakout() {
    let payload = "alert(1)";
    let html = format!("<script>setTimeout(\"{}\", 100);</script>", payload);
    assert!(
        has_js_context_evidence(payload, &html),
        "setTimeout with string literal containing alert(1) must be verified without breakout"
    );
}

#[test]
fn detects_alert_in_set_interval_string_without_breakout() {
    let payload = "alert(1)";
    let html = format!("<script>setInterval(\"{}\", 500);</script>", payload);
    assert!(
        has_js_context_evidence(payload, &html),
        "setInterval with string literal containing alert(1) must be verified without breakout"
    );
}

#[test]
fn detects_alert_in_eval_string_without_breakout() {
    let payload = "alert(1)";
    let html = format!("<script>eval(\"{}\");</script>", payload);
    assert!(
        has_js_context_evidence(payload, &html),
        "eval with string literal containing alert(1) must be verified without breakout"
    );
}

#[test]
fn detects_alert_in_function_constructor_without_breakout() {
    let payload = "alert(1)";
    let html1 = format!("<script>Function(\"{}\")();</script>", payload);
    assert!(
        has_js_context_evidence(payload, &html1),
        "Function() with string literal containing alert(1) must be verified without breakout"
    );

    let html2 = format!("<script>new Function(\"a\", \"{}\")();</script>", payload);
    assert!(
        has_js_context_evidence(payload, &html2),
        "new Function() with string literal containing alert(1) must be verified without breakout"
    );
}

#[test]
fn detects_alert_in_location_javascript_url_concatenation() {
    let payload = "alert(1)";
    let html1 = format!(
        "<script>location = \"javascript:\" + \"{}\";</script>",
        payload
    );
    assert!(
        has_js_context_evidence(payload, &html1),
        "location = 'javascript:' + 'alert(1)' must be verified without breakout"
    );

    let html2 = format!(
        "<script>location.href = \"javascript:{}\";</script>",
        payload
    );
    assert!(
        has_js_context_evidence(payload, &html2),
        "location.href = 'javascript:alert(1)' must be verified without breakout"
    );

    let html3 = format!(
        "<script>window.location = \"javascript:\" + \"{}\";</script>",
        payload
    );
    assert!(
        has_js_context_evidence(payload, &html3),
        "window.location = 'javascript:' + 'alert(1)' must be verified without breakout"
    );
}

#[test]
fn detects_alert_in_href_assignment_javascript_url() {
    let payload = "alert(1)";
    let html = format!(
        "<script>a.href = \"javascript:\" + \"{}\";</script>",
        payload
    );
    assert!(
        has_js_context_evidence(payload, &html),
        "a.href = 'javascript:' + 'alert(1)' must be verified without breakout"
    );
}

#[test]
fn detects_alert_in_location_navigation_methods_javascript_url() {
    let payload = "alert(1)";
    let html_assign = format!(
        "<script>location.assign(\"javascript:\" + \"{}\");</script>",
        payload
    );
    assert!(
        has_js_context_evidence(payload, &html_assign),
        "location.assign('javascript:' + 'alert(1)') must be verified"
    );

    let html_replace = format!(
        "<script>location.replace(\"javascript:{}\");</script>",
        payload
    );
    assert!(
        has_js_context_evidence(payload, &html_replace),
        "location.replace('javascript:alert(1)') must be verified"
    );
}

#[test]
fn rejects_alert_in_javascript_url_with_unclosed_quote_in_prefix() {
    // If the prefix leaves an unclosed quote, e.g. javascript:foo('...'),
    // then the reflected string is data within a call, not executable code without quote breakout!
    let payload = "alert(1)";
    let html = format!(
        "<script>location = \"javascript:foo('\" + \"{}\" + \"')\";</script>",
        payload
    );
    assert!(
        !has_js_context_evidence(payload, &html),
        "javascript: URL with unclosed quote in prefix must NOT be verified without breakout"
    );
}

#[test]
fn rejects_alert_in_safe_var_string() {
    let payload = "alert(1)";
    let html = format!("<script>var safe = \"{}\";</script>", payload);
    assert!(
        !has_js_context_evidence(payload, &html),
        "alert(1) in a normal string assignment must NOT be verified"
    );
}

#[test]
fn rejects_alert_in_console_log_string() {
    let payload = "alert(1)";
    let html = format!("<script>console.log(\"{}\");</script>", payload);
    assert!(
        !has_js_context_evidence(payload, &html),
        "alert(1) in console.log string argument must NOT be verified"
    );
}

#[test]
fn rejects_alert_in_decode_uri_component_string() {
    let payload = "alert(1)";
    let html = format!(
        "<script>var x = decodeURIComponent(\"{}\");</script>",
        payload
    );
    assert!(
        !has_js_context_evidence(payload, &html),
        "alert(1) in decodeURIComponent string argument must NOT be verified"
    );
}

#[test]
fn detect_js_exec_sink_identifies_marker_in_exec_sinks_and_rejects_non_sinks() {
    let marker = crate::scanning::markers::inner_marker();

    // Sinks:
    let html_timeout = format!("<script>setTimeout(\"{}\", 100);</script>", marker);
    assert!(detect_js_exec_sink(&html_timeout));

    let html_interval = format!("<script>setInterval(\"{}\", 100);</script>", marker);
    assert!(detect_js_exec_sink(&html_interval));

    let html_eval = format!("<script>eval(\"{}\");</script>", marker);
    assert!(detect_js_exec_sink(&html_eval));

    let html_func = format!("<script>Function(\"{}\");</script>", marker);
    assert!(detect_js_exec_sink(&html_func));

    let html_loc = format!(
        "<script>location = \"javascript:\" + \"{}\";</script>",
        marker
    );
    assert!(detect_js_exec_sink(&html_loc));

    let html_href = format!(
        "<script>a.href = \"javascript:\" + \"{}\";</script>",
        marker
    );
    assert!(detect_js_exec_sink(&html_href));

    // Non-sinks / safe contexts:
    let html_safe_var = format!("<script>var safe = \"{}\";</script>", marker);
    assert!(!detect_js_exec_sink(&html_safe_var));

    let html_console = format!("<script>console.log(\"{}\");</script>", marker);
    assert!(!detect_js_exec_sink(&html_console));

    let html_unclosed_quote = format!(
        "<script>location = \"javascript:foo('\" + \"{}\" + \"')\";</script>",
        marker
    );
    assert!(!detect_js_exec_sink(&html_unclosed_quote));
}

#[test]
fn exec_sink_inner_code_requires_global_receiver_and_code_prefix() {
    let p = "alert(1)";
    // The global, bare or via a global object, runs its string argument.
    assert!(has_js_context_evidence(
        p,
        "<script>window.setTimeout(\"alert(1)\");</script>"
    ));
    assert!(has_js_context_evidence(
        p,
        "<script>eval(\"x=1;\" + \"alert(1)\");</script>"
    ));
    // Chains of globals are the global too.
    for src in [
        "<script>window.top.eval(\"alert(1)\");</script>",
        "<script>document.defaultView.setTimeout(\"alert(1)\");</script>",
    ] {
        assert!(has_js_context_evidence(p, src), "{src}");
    }
    assert!(!has_js_context_evidence(
        p,
        "<script>calc.top.eval(\"alert(1)\");</script>"
    ));
    // A library method that happens to be named `eval` does not.
    assert!(!has_js_context_evidence(
        p,
        "<script>var r = calc.eval(\"alert(1)\");</script>"
    ));
    // A preceding literal that opens a comment leaves the payload commented out.
    assert!(!has_js_context_evidence(
        p,
        "<script>eval(\"/*\" + \"alert(1)\" + \"*/\");</script>"
    ));
    // A closed comment, or `//` inside an earlier string, leaves code.
    assert!(has_js_context_evidence(
        p,
        "<script>eval(\"var u='http://x';\" + \"alert(1)\");</script>"
    ));
    assert!(has_js_context_evidence(
        p,
        "<script>eval(\"/* c */ x=1;\" + \"alert(1)\");</script>"
    ));
}

#[test]
fn detect_js_exec_sink_descends_into_function_bodies() {
    let m = "dlxfnbody01";
    for src in [
        format!("<script>$(function(){{ setTimeout(\"x={m}\") }})</script>"),
        format!("<script>addEventListener('load', () => {{ eval(\"x={m}\") }})</script>"),
    ] {
        assert!(detect_js_exec_sink_with_marker(&src, m), "{src}");
    }
}

#[test]
fn echo_is_string_data_requires_every_occurrence_inside_a_string() {
    assert!(echo_is_string_data(
        r#"var a = "x alert(1) y";"#,
        "alert(1)",
        |_| false
    ));
    assert!(echo_is_string_data(
        r#"console.log("alert(1)"); var b = 'alert(1)';"#,
        "alert(1)",
        |_| false
    ));
    assert!(echo_is_string_data(
        "let a;\na = 'alert(1)';\nconst b\t=\n\"alert(1)\";",
        "alert(1)",
        |_| false
    ));
    // One occurrence outside a string literal is enough to refuse.
    assert!(!echo_is_string_data(
        "var a = \"alert(1)\"; // alert(1)\n",
        "alert(1)",
        |_| false
    ));
    assert!(!echo_is_string_data(
        "var a = alert(1);",
        "alert(1)",
        |_| false
    ));
    // The payload consumed a quote: not strictly inside.
    assert!(!echo_is_string_data(r#"var a = "x";"#, r#""x""#, |_| false));
}

#[test]
fn echo_is_string_data_refuses_what_it_cannot_read_as_a_string() {
    // Does not parse.
    assert!(!echo_is_string_data(
        "var a = 'alert(1)",
        "alert(1)",
        |_| false
    ));
    // Template literals are not recorded as strings.
    assert!(!echo_is_string_data(
        "var a = `alert(1)`;",
        "alert(1)",
        |_| false
    ));
    // Absent, or empty.
    assert!(!echo_is_string_data(r#"var a = "x";"#, "alert(1)", |_| {
        false
    }));
    assert!(!echo_is_string_data(r#"var a = "x";"#, "", |_| false));
}

#[test]
fn echo_is_string_data_refuses_a_literal_something_consumes() {
    for script in [
        // Evaluators, in the shapes the sink walk models and the ones it
        // does not.
        r#"eval("alert(1)");"#,
        r#"setTimeout("alert(1)", 1);"#,
        r#"setTimeout("go(\"x\", alert(1))", 0);"#,
        r#"var f = new Function("return alert(1)"); f();"#,
        r#"var f = Function("return alert(1)"); f();"#,
        r#"eval("go('" + a + "', alert(1))");"#,
        r#"$.globalEval("x = alert(1)");"#,
        r#"window.execScript("x = alert(1)");"#,
        r#"setTimeout.call(window, "x = alert(1)", 0);"#,
        r#"(0, eval)("x = alert(1)");"#,
        r#"eval?.("x = alert(1)");"#,
        r#"setTimeout(c ? "x = alert(1)" : "", 0);"#,
        // Markup and attribute sinks.
        r#"document.write("Results for alert(1)");"#,
        r#"document.getElementById('o').innerHTML = "Results for alert(1)";"#,
        r#"el.setAttribute("onclick", "x = alert(1)");"#,
        r#"s.text = "x = alert(1)";"#,
        r#"location.href = "javascript:go(alert(1))";"#,
        r#"location = "javascript:go(alert(1))";"#,
        // Positions that are not "kept": a property, a return, a comparison,
        // a concatenation, an argument of an ordinary call.
        r#"var o = {q: "alert(1)"};"#,
        r#"function f() { return "alert(1)"; }"#,
        r#"if (q == "alert(1)") {}"#,
        r#"var a = "x" + "alert(1)";"#,
        r#"render("alert(1)");"#,
        r#"window.console.log("alert(1)");"#,
        r#"a.b = "alert(1)";"#,
        r#"a["b"] = "alert(1)";"#,
        r#"q += "alert(1)";"#,
    ] {
        assert!(
            !echo_is_string_data(script, "alert(1)", |_| false),
            "{script}"
        );
    }
}

/// An uncaught exception reaches the window's error handler. In an `on*`
/// attribute a bare `onerror` names the element's own.
#[test]
fn a_throw_into_the_error_handler_is_a_call() {
    let page = |code: &str| format!("<script>var a='{code}';</script>");
    for (payload, runs) in [
        ("';throw onerror=alert,1//", true),
        ("';throw window.onerror=alert,1//", true),
        ("';throw (self.onerror=confirm,1)//", true),
        ("';throw onerror=init,1//", false),
        ("';throw onclick=alert,1//", false),
        ("';throw box.onerror=alert,1//", false),
        ("';throw alert,1//", false),
    ] {
        assert_eq!(
            has_inline_script_context_evidence(payload, &page(payload)),
            runs,
            "{payload}"
        );
    }
    for (handler, runs) in [
        ("throw window.onerror=alert,1", true),
        ("window.onerror=alert;throw 1", true),
        ("throw onerror=alert,1", false),
        ("onerror=alert;throw 1", false),
        ("if(this.onerror==alert)alert(1)", true),
    ] {
        assert_eq!(handler_runs(handler, [handler]), runs, "{handler}");
    }
}

/// Checked in Chrome 159: `alert(1)` runs in the first two pages.
#[test]
fn a_cdata_section_is_unwrapped_in_an_svg_script_only() {
    for (html, expected) in [
        ("<svg><script><![CDATA[alert(1)]]></script></svg>", true),
        (
            "<SVG><g><script>\n<![CDATA[ alert(1) ]]>\n</script></g></SVG>",
            true,
        ),
        ("<script><![CDATA[alert(1)]]></script>", false),
        ("<svg></svg><script><![CDATA[alert(1)]]></script>", false),
        (
            "<svg><script><![CDATA[a]]>alert(1)<![CDATA[]]></script></svg>",
            false,
        ),
    ] {
        assert_eq!(
            has_inline_script_context_evidence("alert(1)", html),
            expected,
            "{html}"
        );
    }
}

/// The search for an open `<svg` does not start over for every script.
#[test]
fn many_cdata_scripts_are_read_in_linear_time() {
    let html = "<script><![CDATA[a]]></script>".repeat(100_000);
    let start = std::time::Instant::now();
    assert_eq!(script_blocks(&html).count(), 100_000);
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
    let html = "<svg><script><![CDATA[a]]></script><script><![CDATA[b]]></script></svg>\
                <script><![CDATA[c]]></script>";
    let bodies: Vec<_> = script_blocks(html).map(|(_, body)| body).collect();
    assert_eq!(bodies, ["a", "b", "<![CDATA[c]]>"]);
}

#[test]
fn unterminated_script_tags_open_no_block() {
    // Everything after the first one is inside it.
    assert_eq!(script_blocks(&"<script ".repeat(50_000)).count(), 0);
    let html = "<script>a</script><script x=\"> <script>b</script>\" ";
    let blocks: Vec<_> = script_blocks(html).map(|(_, body)| body).collect();
    assert_eq!(blocks, ["a"]);
}

#[test]
fn long_literal_concatenation_stops_rereading_its_prefix() {
    // Within the budget each literal is still read as code…
    let sink = |literals: usize| {
        format!(
            "<script>eval({}\"alert(1)\")</script>",
            "\"a;\"+".repeat(literals)
        )
    };
    assert!(has_js_context_evidence("alert(1)", &sink(20)));
    // …and past it the literal is taken for a plain string.
    let start = std::time::Instant::now();
    assert!(!has_js_context_evidence("alert(1)", &sink(40_000)));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "took {:?}",
        start.elapsed()
    );
}

/// The scan before the parse skips strings, so the code in one is checked on
/// its own: neither one string nor many may keep the parser busy.
#[test]
fn code_in_a_string_is_checked_before_it_is_parsed() {
    let evidence = |code: &str| {
        let html = format!("<script>eval(\"{code}\");</script>");
        has_js_context_evidence("alert(1)", &html)
    };
    assert!(evidence("x=(a=(b=1));alert(1)"));
    let nest = |open: &str, close: &str, n| format!("x={}a{}", open.repeat(n), close.repeat(n));
    let start = std::time::Instant::now();
    for slow in [
        nest("a satisfies (b|typeof import(({[", "]}))", 40),
        nest("(", ")", 100_000),
        nest("(a=", ")", 300),
    ] {
        assert!(!evidence(&format!("{slow};alert(1)")), "{}", &slow[..20]);
    }
    let many = format!("eval('{}');", nest("(a=", ")", 300)).repeat(300);
    let html = format!("<script>{many}eval('alert(1)')</script>");
    assert!(has_js_context_evidence("alert(1)", &html));
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "took {:?}",
        start.elapsed()
    );
}

#[test]
fn a_string_that_a_sink_of_the_page_gets_is_no_data() {
    let block = "var q = \"\\u003csvg onload=alert(1)>\";";
    let payload = ["<svg onload=alert(1)>".to_string()];
    let is_data = |other: &'static str| {
        let sinks = PageSinks::of([block, other].into_iter());
        echo_is_escaped_string_data(block, "onload", &payload, |name| {
            sinks.have(name, Harm::of(&payload))
        })
    };
    for harmless in [
        "",
        "track(q);",
        "el.innerHTML = 'q';",
        "el.innerHTML = page.q;",
        "el.innerHTML = '<b>' + escapeHtml(q) + '</b>';",
        "el.innerHTML = htmlencode(q) + encodeURIComponent(q) + HTMLEscape(q);",
        "alert(q);",
        "setTimeout(function () { track(q); }, 10);",
    ] {
        assert!(is_data(harmless), "{harmless}");
    }
    for live in [
        "el.innerHTML = 'Results for ' + q;",
        "el.innerHTML = window.q;",
        "$('#r').html(q);",
        "document.write(`<b>${q}</b>`);",
        "document.getElementById('function-list').innerHTML = q;",
        "el.innerHTML = unescape(q);",
        "el.innerHTML = describe(q);",
        "el.innerHTML = [1].map(x => '<b>' + q + '</b>').join('');",
        "var m = '<b>' + q + '</b>'; el.innerHTML = m;",
        "setTimeout(function () { el.innerHTML = q; }, 10);",
        "$(q).appendTo('#r');",
        "setTimeout(q, 10);",
    ] {
        assert!(!is_data(live), "{live}");
    }
}

/// The literal is read once, not once for each copy of the payload in it.
#[test]
fn many_copies_in_one_string_take_linear_time() {
    let block = format!(
        "var q = \"{}\";",
        "\\u003csvg onload=alert(1)> ".repeat(15_000)
    );
    let payload = ["<svg onload=alert(1)>".to_string()];
    let start = std::time::Instant::now();
    assert!(echo_is_escaped_string_data(
        &block,
        "onload",
        &payload,
        |_| false
    ));
    assert!(start.elapsed().as_secs() < 5);
}

/// Text without a tag does nothing where a sink parses it as HTML, and only a URL
/// with a script scheme does something where one is loaded.
#[test]
fn a_sink_has_to_fit_the_value() {
    let has = |script, value: &str| {
        PageSinks::of([script].into_iter()).have("q", Harm::of(&[value.to_string()]))
    };
    let (text, tag, url) = (
        "x/-alert(1)-/x",
        "<svg onload=alert(1)>",
        "javascript:alert(1)",
    );
    for script in [
        "el.innerHTML = q;",
        "document.write('<p>' + q);",
        "$('#r').append(q);",
    ] {
        assert!(has(script, tag), "{script}");
        assert!(!has(script, text) && !has(script, url), "{script}");
    }
    for script in [
        "location.href = q;",
        "window.location=q",
        "location.replace(q);",
        "f.src = q;",
        "window.open(q)",
    ] {
        assert!(has(script, url), "{script}");
        assert!(!has(script, text) && !has(script, tag), "{script}");
    }
    for script in [
        "location.href = '/s?q=' + q;",
        "if (location == q) {}",
        "f.src = page.q;",
    ] {
        assert!(!has(script, url), "{script}");
    }
    for script in [
        "eval(q);",
        "setTimeout(q, 10);",
        "new Function(q)();",
        "document.write(eval(q));",
    ] {
        assert!(has(script, text), "{script}");
    }
}

/// Sinks in sinks are read once, and a script once per scan.
#[test]
fn nested_sinks_take_linear_time() {
    let nested = |depth: usize| {
        let sink = "document.write(".repeat(depth) + "a" + &")".repeat(depth) + ";";
        sink.repeat(400_000 / sink.len())
    };
    let chained = ".write(a)".repeat(400);
    let start = std::time::Instant::now();
    for script in [
        nested(80),
        nested(200),
        format!("document{chained};").repeat(100),
    ] {
        for _ in 0..200 {
            let sinks = PageSinks::of([script.as_str()].into_iter());
            assert!(sinks.have("a", Harm::of(&["<b>".to_string()])));
        }
    }
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_name_made_of_literals_is_the_name() {
    let evidence = |payload: &str| {
        let html = format!("<script>var c = \"{payload}\";</script>");
        has_js_context_evidence(payload, &html)
    };
    for call in [
        "self[`al`+`ert`](1)",
        "self[('al'+'er' + 't')](1)",
        "self[`alert`](1)",
    ] {
        assert!(evidence(&format!("\"-{call}-\"")), "{call}");
    }
    for call in [
        "self[`al`+`arm`](1)",
        "self[`al`-`ert`](1)",
        "self[`${x}alert`](1)",
    ] {
        assert!(!evidence(&format!("\"-{call}-\"")), "{call}");
    }
}

#[test]
fn a_dialog_that_an_array_calls_is_a_sink() {
    for code in [
        "[1].find(alert)",
        "['a'].map(confirm)",
        "[1,2].forEach(print)",
    ] {
        assert!(script_payload_hits_sink(code, code), "{code}");
    }
    // Nothing to call it for, or a method that does not, or no array.
    for code in [
        "[].find(alert)",
        "[1].push(alert)",
        "[1].concat(alert)",
        "a.find(alert)",
    ] {
        assert!(!script_payload_hits_sink(code, code), "{code}");
    }
}

#[test]
fn a_name_with_escapes_in_it_is_looked_at() {
    for payload in [
        r"\u0061lert(1)",
        r"\u{61}lert(1)",
        r"self['\x61lert'](1)",
        r"top['al'+'\ert'](1)",
    ] {
        assert!(payload_carries_js_sink(payload), "{payload}");
    }
    assert!(!payload_carries_js_sink(r"\u{62}lert(1)"));
    // Too large, or none at all.
    for text in [r"\u{110000}", r"\u00", r"\xg1", r"\"] {
        assert_eq!(without_escapes(text), text);
    }
}
