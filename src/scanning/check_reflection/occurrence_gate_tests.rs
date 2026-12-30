//! `reflection_inert_at_every_occurrence`: the per-occurrence report gate.

use super::*;

fn marker() -> &'static str {
    crate::scanning::markers::class_marker()
}

/// The attribute-injection payload the scanner sends, quotes and all.
fn attr_payload() -> String {
    format!("' onerror=alert(1) class={} src=x '", marker())
}

fn inert(html: &str, payload: &str) -> bool {
    reflection_inert_at_every_occurrence(&Echo::new(html, payload))
}

fn reflection_is_inert(html: &str, payload: &str, html_document: bool) -> bool {
    super::reflection_is_inert(&Echo::new(html, payload), html_document)
}

fn attr_echo(
    element: &str,
    name: &str,
    raw_value: &str,
    variants: &[String],
    raw_hit: bool,
) -> AttrEcho {
    let sent = Sent {
        echo: &Echo::new("", ""),
        is_quoted: true,
        variants,
        anchor: "alert",
        read_back_is_live: true,
    };
    super::attr_echo(element, name, raw_value, &sent, raw_hit)
}

// the echoes this gate exists to stop reporting

#[test]
fn text_attribute_and_js_string_together_are_inert() {
    // The search-page shape: one value printed into an input, a heading and a
    // script string. No earlier gate owns all three contexts.
    let html = r#"<!DOCTYPE html><html><head><title>Search</title></head><body>
<form><input type="text" name="q" value="alert(1)"></form>
<p>Search results for: alert(1)</p>
<div>No results found for "alert(1)"</div>
<script>
  var searchTerm = "alert(1)";
  console.log("Search: " + searchTerm);
</script></body></html>"#;
    assert!(inert(html, "alert(1)"));
    assert!(reflection_is_inert(html, "alert(1)", true));
}

#[test]
fn text_and_js_string_together_are_inert() {
    let html = r#"<div class="error-message">Error: alert(1)</div>
<pre>at handleRequest(alert(1))</pre>
<script>console.log("Error page loaded: alert(1)");</script>"#;
    assert!(inert(html, "alert(1)"));
}

#[test]
fn a_quote_bearing_payload_in_element_text_is_inert() {
    // `raw_reflection_inert_in_text` refuses this payload for its quotes.
    let p = attr_payload();
    let html = format!("<html><body><div class=\"editor\">{p}</div></body></html>");
    assert!(!raw_reflection_inert_in_text(&html, &p));
    assert!(inert(&html, &p));
    assert!(reflection_is_inert(&html, &p, true));
}

#[test]
fn text_after_a_tag_whose_attribute_holds_a_gt_is_still_text() {
    let p = attr_payload();
    let html = format!("<p title=\"a > b\">{p}</p>");
    assert!(inert(&html, &p));
}

#[test]
fn display_only_raw_text_elements_are_inert() {
    let p = attr_payload();
    for element in ["textarea", "title", "xmp", "noscript"] {
        let html = format!("<p>{p}</p><{element}>{p}</{element}>");
        assert!(inert(&html, &p), "{element}");
    }
}

#[test]
fn a_quoted_display_attribute_is_inert() {
    let p = format!("x onmouseover=alert(1) class={} ", marker());
    for attr in ["value", "title", "alt", "placeholder", "data-q", "class"] {
        let html = format!("<p>{p}</p><input {attr}=\"{p}\">");
        assert!(inert(&html, &p), "{attr}");
    }
}

#[test]
fn the_middle_of_an_ordinary_url_is_inert() {
    let html = r#"<p>alert(1)</p><a href="/search?q=alert(1)&page=2">next</a>"#;
    assert!(inert(html, "alert(1)"));
    let html = r#"<p>alert(1)</p><meta name="description" content="Results for alert(1)">"#;
    assert!(inert(html, "alert(1)"));
}

#[test]
fn text_inside_an_svg_integration_point_is_text() {
    let html = "<svg><title>alert(1)</title><path d=\"M0 0\"/></svg><p>alert(1)</p>";
    assert!(inert(html, "alert(1)"));
}

// echoes that keep the finding

#[test]
fn a_single_quoted_attribute_the_payload_closes_is_live() {
    // What a backward walk reads as text: the `>` is inside the value, and the
    // payload's quote ends that value.
    let p = attr_payload();
    let html = format!("<img title='a > {p}'>");
    assert!(!inert(&html, &p));
    assert!(!reflection_is_inert(&html, &p, true));
}

#[test]
fn one_live_occurrence_outweighs_any_number_of_inert_ones() {
    let p = attr_payload();
    let html = format!("<p>{p}</p><p>{p}</p><img alt='{p}'>");
    assert!(!inert(&html, &p));
}

#[test]
fn an_unquoted_attribute_value_the_payload_leaves_is_live() {
    let p = format!("x onmouseover=alert(1) class={} ", marker());
    let html = format!("<p>{p}</p><input value={p}>");
    assert!(!inert(&html, &p));
}

#[test]
fn a_payload_that_opens_a_tag_is_live() {
    let p = format!("<svg onload=alert(1) class={}>", marker());
    let html = format!("<div>{p}</div>");
    assert!(!inert(&html, &p));
    // Inside a display-only element it is text again.
    let html = format!("<textarea>{p}</textarea>");
    assert!(inert(&html, &p));
}

#[test]
fn script_code_is_live() {
    let html = "<p>alert(1)</p><script>var x = alert(1);</script>";
    assert!(!inert(html, "alert(1)"));
    // A string handed to an evaluator is code.
    let html = r#"<p>alert(1)</p><script>setTimeout("alert(1)", 0);</script>"#;
    assert!(!inert(html, "alert(1)"));
    let html = r#"<p>alert(1)</p><script>eval("alert(1)");</script>"#;
    assert!(!inert(html, "alert(1)"));
}

#[test]
fn script_positions_that_are_not_plain_string_literals_keep_the_finding() {
    for script in [
        "// alert(1)",
        "var t = `alert(1)`;",
        "var x = 'alert(1)",             // does not parse
        "var x = {{name: 'alert(1)'}};", // does not parse
    ] {
        let html = format!("<p>alert(1)</p><script>{script}</script>");
        assert!(!inert(&html, "alert(1)"), "{script}");
    }
    // Not JavaScript to the browser: a data block a framework may render.
    let html = r#"<p>alert(1)</p><script type="text/template">var q = "alert(1)";</script>"#;
    assert!(!inert(html, "alert(1)"));
    // Never closed.
    let html = r#"<p>alert(1)</p><script>var q = "alert(1)";"#;
    assert!(!inert(html, "alert(1)"));
}

#[test]
fn a_payload_a_js_string_would_decode_is_live() {
    let p = format!(r"\x3csvg onload=alert(1) class={}\x3e", marker());
    let html = format!("<p>{p}</p><script>var s = \"{p}\"; document.title = s;</script>");
    assert!(!inert(&html, &p));
    // As text alone it is inert.
    let html = format!("<p>{p}</p>");
    assert!(inert(&html, &p));
}

#[test]
fn attributes_a_browser_acts_on_are_live() {
    for (attr, value) in [
        ("onclick", "alert(1)"),
        ("ONMOUSEOVER", "x = alert(1)"),
        ("srcdoc", "alert(1)"),
        ("style", "x:alert(1)"),
        ("ng-click", "alert(1)"),
        ("v-on:click", "alert(1)"),
        ("@click", "alert(1)"),
        (":title", "alert(1)"),
        ("x-data", "alert(1)"),
        ("data-bind", "html: alert(1)"),
    ] {
        let html = format!("<p>alert(1)</p><a {attr}=\"{value}\">x</a>");
        assert!(!inert(&html, "alert(1)"), "{attr}");
    }
}

#[test]
fn an_encoded_echo_in_an_event_handler_is_live() {
    // Raw in text, entity-encoded in the handler: the browser decodes the
    // attribute before running it.
    let p = format!("'-alert(1)-' class={}", marker());
    let encoded = p.replace('\'', "&#39;");
    let html = format!("<p>{p}</p><a onclick=\"go('{encoded}')\">x</a>");
    assert!(!inert(&html, &p));
    // An encoding this gate does not decode is found through the anchor.
    let odd = p.replace('\'', "&apos").replace('(', "&lpar;");
    let html = format!("<p>{p}</p><a onclick=\"go('{odd}')\">x</a>");
    assert!(!inert(&html, &p));
    // The same encoded echo in a display attribute changes nothing.
    let html = format!("<p>{p}</p><input value=\"{encoded}\">");
    assert!(inert(&html, &p));
}

#[test]
fn url_positions_that_execute_or_are_read_back_are_live() {
    for tag in [
        // The echo is the whole URL.
        r#"<a href="alert(1)">x</a>"#,
        r#"<a href="  alert(1)">x</a>"#,
        r#"<form action=alert(1)>"#,
        // The value already runs as script.
        r#"<a href="javascript:void('alert(1)')">x</a>"#,
        r#"<iframe src="data:text/html,alert(1)"></iframe>"#,
        // The page can read these URLs back.
        r#"<script src="/boot.js?msg=alert(1)"></script>"#,
        r#"<iframe src="/frame?msg=alert(1)"></iframe>"#,
    ] {
        let html = format!("<p>alert(1)</p>{tag}");
        assert!(!inert(&html, "alert(1)"), "{tag}");
    }
}

#[test]
fn a_percent_encoded_echo_in_a_url_is_judged_by_position() {
    let p = attr_payload();
    let encoded = urlencoding::encode(&p).into_owned();
    let html = format!("<p>{p}</p><a href=\"/search?q={encoded}\">again</a>");
    assert!(inert(&html, &p));
    let html = format!("<p>{p}</p><a href=\"{encoded}\">again</a>");
    assert!(!inert(&html, &p));
    // A form submission spells the space as `+`.
    let form = encoded.replace("%20", "+");
    let html = format!("<p>{p}</p><a href=\"/search?q={form}&amp;page=2\">next</a>");
    assert!(inert(&html, &p));
    let html = format!("<p>{p}</p><a href=\"{form}\">next</a>");
    assert!(!inert(&html, &p));
}

#[test]
fn a_url_echo_in_an_encoding_the_gate_cannot_undo_is_live() {
    // `&lpar;` is not in the decoder's entity set, so the payload never
    // surfaces whole in the value and its position in the URL is unknown.
    let p = format!("'-alert(1)-' class={}", marker());
    let odd = p.replace('(', "&lpar;").replace(')', "&rpar;");
    let html = format!("<p>{p}</p><a href=\"{odd}\">x</a>");
    assert!(!inert(&html, &p));
}

#[test]
fn every_script_occurrence_has_to_be_string_data() {
    let html = r#"<p>alert(1)</p><script>var a = "alert(1)"; // alert(1)
</script>"#;
    assert!(!inert(html, "alert(1)"));
    let html = r#"<p>alert(1)</p><script>var a = "alert(1)"; var b = "alert(1)";</script>"#;
    assert!(inert(html, "alert(1)"));
}

#[test]
fn a_comment_is_inert_unless_the_payload_ends_it() {
    let p = attr_payload();
    let html = format!("<p>{p}</p><!-- rendered for q={p} -->");
    assert!(inert(&html, &p));
    // The payload carries the terminator: what follows it is markup.
    let closing = format!("--><svg onload=alert(1) class={}>", marker());
    let html = format!("<!-- rendered for q={closing} -->");
    assert!(!inert(&html, &closing));
    let closing = format!("--!><svg onload=alert(1) class={}>", marker());
    let html = format!("<!-- rendered for q={closing} -->");
    assert!(!inert(&html, &closing));
    // Old Internet Explorer parsed the body of a conditional comment.
    let html = format!("<p>{p}</p><!--[if lt IE 9]><p title='{p}'></p><![endif]-->");
    assert!(!inert(&html, &p));
    // A bogus comment is markup structure, not comment text.
    let html = format!("<p>{p}</p><!x {p}>");
    assert!(!inert(&html, &p));
}

#[test]
fn markup_structure_and_css_are_live() {
    for html in [
        "<p>alert(1)</p><style>.a{content:'alert(1)'}</style>",
        "<p>alert(1)</p><div alert(1)>x</div>",
        "<p>alert(1)</p><alert(1)>",
        "<p>alert(1)</p><iframe>alert(1)</iframe>",
    ] {
        assert!(!inert(html, "alert(1)"), "{html}");
    }
}

#[test]
fn a_trace_of_the_payload_after_the_segmenter_stops_is_live() {
    for html in [
        "<svg><script>var x = 1;</script></svg><p>alert(1)</p>",
        "<p>alert(1)</p><svg><style>a{}</style><text>alert(1)</text></svg>",
        "<p>alert(1)</p><select><xmp>alert(1)</xmp></select>",
        // Not the whole payload, but its anchor: an encoding the gate cannot
        // undo, in a part of the page it cannot place.
        "<p>alert(1)</p><svg><style>a{}</style><a onclick=\"alert&lpar;1&rpar;\">x</a></svg>",
    ] {
        assert!(!inert(html, "alert(1)"), "{html}");
    }
    // Nothing of the payload in the part the segmenter gave up on.
    let html = "<p>alert(1)</p><svg><style>a{}</style><path d=\"M0 0\"/></svg>";
    assert!(inert(html, "alert(1)"));
}

#[test]
fn an_echo_in_a_tag_the_input_ends_inside_is_live() {
    let html = "<p>alert(1)</p><input value=\"alert(1)";
    assert!(!inert(html, "alert(1)"));
}

#[test]
fn a_script_string_something_consumes_is_live() {
    for script in [
        r#"setTimeout("go(\"x\", alert(1))", 0);"#,
        r#"var f = Function("return alert(1)"); f();"#,
        r#"$.globalEval("x = alert(1)");"#,
        r#"s.text = "x = alert(1)";"#,
        r#"el.setAttribute("onclick", "x = alert(1)");"#,
        r#"document.write("Results for alert(1)");"#,
        r#"document.getElementById('o').innerHTML = "Results for alert(1)";"#,
        r#"render({q: "alert(1)"});"#,
    ] {
        let html = format!("<p>alert(1)</p><script>{script}</script>");
        assert!(!inert(&html, "alert(1)"), "{script}");
    }
}

#[test]
fn an_attribute_the_gate_does_not_know_is_live() {
    for attr in [
        "ng:click",
        "ng_click",
        "data-ng:click",
        "script",
        "data-script",
        "up-on-loaded",
        "data-ajax-success",
        "data-dojo-props",
        "data-main",
        "data-action",
        "http-equiv",
        "made-up",
    ] {
        let html = format!("<p>alert(1)</p><button {attr}=\"go(alert(1))\">x</button>");
        assert!(!inert(&html, "alert(1)"), "{attr}");
    }
    // An unknown attribute that does not hold the payload is no obstacle.
    let html = "<p>alert(1)</p><button made-up=\"go()\" ng-click=\"save()\">x</button>";
    assert!(inert(html, "alert(1)"));
}

#[test]
fn a_scheme_the_decoder_cannot_spell_out_is_live() {
    let p = format!("'-alert(1)-' class={}", marker());
    for head in [
        "javascript&colon;",
        "java&Tab;script:",
        "java&#9;script:",
        "&#106avascript:",
        "javascript&#58",
        // More leading blanks than the scheme window is long.
        &format!("\n{}javascript:", " ".repeat(70)),
    ] {
        let html = format!("<p>{p}</p><a href=\"{head}go('{p}')\">x</a>");
        assert!(!inert(&html, &p), "{head:?}");
    }
    // SVG animation can set an `href` to the value it carries.
    let html = format!("<p>{p}</p><svg><a><animate values=\"javascript:go('{p}')\"/></a></svg>");
    assert!(!inert(&html, &p));
}

#[test]
fn every_copy_of_the_scan_marker_has_to_be_placed() {
    // The same payload came back twice: verbatim as text, and with its quotes
    // stripped where that makes it two attributes.
    let p = format!("' onmouseover=alert(1) class={} x='", marker());
    let stripped = p.replace('\'', "");
    let html = format!("<p>{p}</p><input value=x{stripped}>");
    assert!(!inert(&html, &p));
    // Right after `value=` the tokenizer skips the blank and reads
    // `onmouseover=alert(1)` as the value: nothing became a handler, but the
    // payload's `class=` did become an attribute, which is as much as this
    // gate can see.
    let html = format!("<p>{p}</p><input value={stripped}>");
    assert!(!inert(&html, &p));
    // A transformed copy inside a script is not judged either.
    let html = format!("<p>{p}</p><script>go({});</script>", stripped.trim());
    assert!(!inert(&html, &p));
    // A transformed copy that is text or a display attribute is data.
    let html = format!("<p>{p}</p><p>{stripped}</p><input value=\"{stripped}\">");
    assert!(inert(&html, &p));
    // So is a verbatim copy that happens to be a whole `class` value.
    let quote_free = format!("x onmouseover=alert(1) class={} ", marker());
    let html = format!("<p>{quote_free}</p><b class=\"{quote_free}\">x</b>");
    assert!(inert(&html, &quote_free));
}

#[test]
fn a_comment_a_library_reads_is_live() {
    let p = attr_payload();
    let html = format!("<p>{p}</p><!-- ko text: '{p}' --><!-- /ko -->");
    assert!(!inert(&html, &p));
}

#[test]
fn only_an_html_document_is_segmented() {
    let html = "<p>alert(1)</p>";
    assert!(reflection_is_inert(html, "alert(1)", true));
    // Served as JavaScript, as XML, or a redirect's `Location:` line.
    assert!(!reflection_is_inert(html, "alert(1)", false));
    let location = "HTTP 302 Location: /next?q='-alert(1)-'";
    assert!(!reflection_is_inert(location, "'-alert(1)-'", false));
    // The earlier gates do not depend on it.
    let html = "<textarea><svg onload=alert(1)></textarea>";
    assert!(reflection_is_inert(html, "<svg onload=alert(1)>", false));
}

#[test]
fn title_is_an_ordinary_element_in_xml() {
    let script = r#"<script xmlns="http://www.w3.org/1999/xhtml">alert(1)</script>"#;
    let kind = |body: &str, xml: bool| reportable_kind_as(&Echo::new(body, script), !xml, xml);
    let feed = format!("<r><title>Search: {script}</title></r>");
    assert!(kind(&feed, true).is_some());
    assert!(kind(&feed, false).is_none());
    // Still text, also to an XML parser.
    let quoted = format!("<r><title><![CDATA[{script}]]></title></r>");
    assert!(kind(&quoted, true).is_none());
}

// scope

#[test]
fn reflection_probes_are_never_suppressed() {
    let probe = crate::scanning::markers::bracketed_marker();
    let html = format!("<p>{probe}</p>");
    assert!(!inert(&html, probe));
    let html = format!("<p>{NUMERIC_PROBE_MARKER}</p>");
    assert!(!inert(&html, NUMERIC_PROBE_MARKER));
    assert!(!inert("<p>hello world</p>", "hello world"));
}

/// A template that escapes quotes in the field and `<` in the script.
#[test]
fn a_copy_that_a_script_keeps_escaped_is_inert() {
    let marker = crate::scanning::markers::class_marker();
    let p = format!("</script><svg onload=alert(1) class={marker}>");
    let field = format!("<input value=\"{p}\">");
    let page = |script: &str| format!("{field}<script>{script}</script>");
    let (unicode, slash) = (p.replace('<', "\\u003c"), p.replace("</", "<\\/"));
    for script in [
        format!("var q = \"{unicode}\";"),
        format!("var a = 1, q = '{slash}';"),
    ] {
        assert!(inert(&page(&script), &p), "{script}");
    }
    for script in [
        // The payload is not whole: what is missing may have run.
        format!("var q = \"</b><svg onload=alert(1) class={marker}>\";"),
        // Not a string.
        format!("/* {unicode} */"),
        format!("var q = {marker};"),
        // The script writes it to the page, or may do so.
        format!("load('{unicode}', 1);"),
        format!("window.__STATE__ = {{\"q\": \"{slash}\"}};"),
        format!("box.innerHTML = \"{unicode}\";"),
        format!("document.write(\"{slash}\");"),
        // It does not parse.
        format!("var q = \"{unicode}\" x y;"),
    ] {
        assert!(!inert(&page(&script), &p), "{script}");
    }
}

#[test]
fn every_call_the_scan_sends_is_judged() {
    for call in js_calls() {
        let quote = if call.contains('"') { '\'' } else { '"' };
        let p = format!("{quote}-{call}-{quote}");
        let kept = p
            .replace('\\', "\\\\")
            .replace(quote, &format!("\\{quote}"));
        let page = format!("<h1>{p}</h1><script>var a={quote}{kept}{quote};</script>");
        // A tag in the heading is live.
        let judged = !p.contains('<') && !TEMPLATE_DELIMITERS.iter().any(|d| p.contains(d));
        assert_eq!(inert(&page, &p), judged, "{page}");
        for live in [
            format!("<h1>{p}</h1><script>var a={quote}{p}{quote};</script>"),
            // Without its quotes.
            format!(
                "<h1>{p}</h1><b onclick='go({})'>x</b>",
                call.replace('\'', "")
            ),
        ] {
            assert!(!inert(&live, &p), "{live}");
        }
    }
}

#[test]
fn an_upper_cased_echo_is_a_report_unless_it_is_text() {
    let marker = crate::scanning::markers::class_marker();
    let p = format!("<img class={marker} src=x onerror=alert(1)><p class={marker}>");
    let (raw, escaped) = (p.to_uppercase(), p.replace('<', "&lt;").to_uppercase());
    let kind = |html: String| reportable_kind(&Echo::new(&html, &p), true);
    assert_eq!(kind(format!("<p>{escaped}</p><b>{escaped}</b>")), None);
    let quoted = format!("' onerror=alert(1) class={marker} src=x '");
    let page = format!("<p>{}</p>", quoted.to_uppercase());
    assert_eq!(reportable_kind(&Echo::new(&page, &quoted), true), None);
    // Decoded by the server.
    let encoded = urlencoding::encode(&p).into_owned();
    let page = format!("<p>{escaped}</p>");
    assert_eq!(reportable_kind(&Echo::new(&page, &encoded), true), None);
    let page = format!("<input value='{}'>", quoted.to_uppercase());
    assert!(reportable_kind(&Echo::new(&page, &quoted), true).is_some());
    for live in [
        format!("<p>{raw}</p>"),
        format!("<p>{escaped}</p><p>{raw}</p>"),
        // One copy without its `<`, in a tag.
        format!("<p>{escaped}</p><b {}>", raw.replace(['<', '>'], "")),
        format!("<iframe srcdoc='{escaped}'></iframe>"),
        format!("<iframe srcdoc='&lt;p&gt;{escaped}&lt;/p&gt;'></iframe>"),
    ] {
        assert!(kind(live.clone()).is_some(), "{live}");
    }
}

#[test]
fn templates_and_short_payloads_are_out_of_scope() {
    assert!(!inert("<p>{{alert(1)}}</p>", "{{alert(1)}}"));
    assert!(!inert("<p>${alert(1)}</p>", "${alert(1)}"));
    assert!(!inert("<p>alert()</p>", "alert()"));
}

#[test]
fn a_url_payload_is_live_where_a_browser_goes_to_it() {
    for (payload, live) in [
        (
            "javascript:alert(1)",
            ["<a href=\"@\">x</a>", "<script>var next = \"@\";</script>"],
        ),
        (
            "data:text/html,<script>alert(1)</script>",
            ["<iframe src=\"@\"></iframe>", "<p>@</p>"],
        ),
    ] {
        for page in live {
            let html = page.replace('@', payload);
            assert!(!inert(&html, payload), "{html}");
        }
        for page in [
            "<input value=\"@\">",
            "<div data-props='{\"q\":\"@\"}'></div>",
            "<a href=\"/s?q=@\">x</a>",
            "<link rel=canonical href=\"https://a.test/?q=@\">",
            // Browsers refuse both schemes here.
            "<meta http-equiv=refresh content=\"0;url=@\">",
            "<!-- @ -->",
        ] {
            let html = page.replace('@', payload);
            assert!(inert(&html, payload), "{html}");
        }
    }
}

#[test]
fn a_payload_that_is_not_in_the_body_is_not_inert() {
    assert!(!inert("<p>nothing here</p>", "alert(1)"));
    // Present only percent-encoded: `is_escaped_echo` owns that.
    assert!(!inert("<p>alert%281%29</p>", "alert(1)"));
}

#[test]
fn an_xml_document_is_out_of_scope() {
    let html = "<?xml version=\"1.0\"?><root><title>alert(1)</title></root>";
    assert!(!inert(html, "alert(1)"));
}

#[test]
fn a_javascript_body_that_runs_the_payload_is_live() {
    // No `<script>` block: a JSONP-style body is parsed as JavaScript.
    assert!(!inert("alert(1);cb({\"a\":1})", "alert(1)"));
    // A JSON body is data.
    assert!(inert("{\"q\":\"alert(1)\"}", "alert(1)"));
}

#[test]
fn too_many_occurrences_keep_the_finding() {
    let html = "<p>alert(1)</p>".repeat(MAX_PAYLOAD_OCCURRENCES + 1);
    assert!(!inert(&html, "alert(1)"));
    let html = "<p>alert(1)</p>".repeat(MAX_PAYLOAD_OCCURRENCES);
    assert!(inert(&html, "alert(1)"));
}

#[test]
fn decoded_variants_are_vetted_too() {
    // The payload was sent percent-encoded and the server decoded it.
    let p = attr_payload();
    let sent = urlencoding::encode(&p).into_owned();
    let html = format!("<div>{p}</div>");
    assert!(inert(&html, &sent));
    let html = format!("<img alt='{p}'>");
    assert!(!inert(&html, &sent));
}

// helpers

fn anchor_of(payload: &str) -> String {
    payload_anchor(&payload_variants(payload)).to_string()
}

#[test]
fn payload_anchor_prefers_the_scan_marker() {
    assert_eq!(anchor_of(&attr_payload()), marker());
    assert_eq!(anchor_of("alert(1)"), "alert");
    assert_eq!(anchor_of("x=1;confirm`1`"), "confirm");
    assert_eq!(anchor_of("'\"()"), "");
    // An encoder variant spells the marker only once decoded.
    let encoded = urlencoding::encode(&attr_payload()).into_owned();
    assert_eq!(anchor_of(&encoded), marker());
    assert_eq!(
        anchor_of("&#x61;&#x6c;&#x65;&#x72;&#x74;&#x28;1&#x29;"),
        "alert"
    );
}

#[test]
fn encoder_variants_of_an_attack_payload_are_in_scope() {
    // Sent entity-encoded, echoed as sent: in text it is the characters
    // `' onerror=…`, displayed.
    let p: String = attr_payload()
        .chars()
        .map(|c| format!("&#x{:04x};", c as u32))
        .collect();
    let html = format!("<div>{p}</div>");
    assert!(inert(&html, &p));
    let html = format!("<div>{p}</div><input value='{p}'>");
    assert!(inert(&html, &p));
    // An event handler decodes it before running it.
    let html = format!("<div>{p}</div><a onclick='x={p}'>x</a>");
    assert!(!inert(&html, &p));
    // The server decoded it: the live form is in the page.
    let html = format!("<div>{p}</div><img alt='{}'>", attr_payload());
    assert!(!inert(&html, &p));
}

#[test]
fn attr_echo_reports_absence_without_an_echo() {
    let variants = vec!["alert(1)".to_string()];
    for (element, name, value) in [
        ("a", "onclick", "track('click')"),
        ("a", "href", "/home"),
        ("meta", "content", "0;url=/home"),
        ("input", "value", "something"),
    ] {
        assert_eq!(
            attr_echo(element, name, value, &variants, false),
            AttrEcho::Absent,
            "{name}"
        );
    }
}

#[test]
fn attr_echo_takes_no_scheme_after_a_character_that_none_has() {
    let payload = "><script>x.call(new(Set)([alert]),alert)&&alert(1)</script>";
    let echo = |value: &str, payload: &str| {
        let variants = vec![payload.to_string()];
        attr_echo("img", "src", value, &variants, true)
    };
    assert_eq!(echo(&format!("/{payload}"), payload), AttrEcho::Inert);
    assert_eq!(echo(&format!("a>{payload}"), payload), AttrEcho::Inert);
    // This decoder does not know the reference, but a browser does.
    let value = "java&Tab;script&colon;alert(1)";
    assert_eq!(echo(value, "alert(1)"), AttrEcho::Live);
}

#[test]
fn attr_echo_names_are_case_insensitive() {
    let variants = vec!["alert(1)".to_string()];
    assert_eq!(
        attr_echo("A", "HREF", "alert(1)", &variants, true),
        AttrEcho::Live
    );
    assert_eq!(
        attr_echo("SCRIPT", "SRC", "/a.js?x=alert(1)", &variants, true),
        AttrEcho::Live
    );
    assert_eq!(
        attr_echo("META", "Content", "0; URL=/a?x=alert(1)", &variants, true),
        AttrEcho::Inert
    );
    assert_eq!(
        attr_echo("a", "xlink:href", "/a?x=alert(1)", &variants, true),
        AttrEcho::Inert
    );
}

#[test]
fn a_payload_whose_quotes_are_those_of_the_page_is_data() {
    let page = |v: &str| {
        format!("<h1>{v}</h1><input value=\"{v}\"><script>var q=\"{v}\"; track(q);</script>")
    };
    // The server removed the quotes, and the page has the same ones around the value.
    let html = page("-alert(1)-");
    assert_eq!(
        reportable_kind(&Echo::new(&html, "\"-alert(1)-\""), true),
        None
    );
    let call = "self[`al`+`ert`](1)";
    let html = page(call);
    assert_eq!(reportable_kind(&Echo::new(&html, call), true), None);
    // One of its own ends the string.
    let html = page("\"-alert(1)-\"");
    assert!(reportable_kind(&Echo::new(&html, "\"-alert(1)-\""), true).is_some());
}

#[test]
fn an_end_tag_with_nothing_behind_it_leaves_a_data_script_to_nothing() {
    let data = |shown: &str| {
        format!(
            "<!DOCTYPE html><html><body><script type=\"application/ld+json\">{{\"q\":\"{shown}\"}}</script></body></html>"
        )
    };
    let script = format!("<script class={}>alert(1)</script>", marker());
    let out = format!("</script>{script}");
    assert!(reflection_is_inert(&data(&script), &script, true));
    assert!(!reflection_is_inert(&data(&out), &out, true));
    // Another copy is in the open.
    let page = data(&script).replace("<body>", &format!("<body>{script}"));
    assert!(!reflection_is_inert(&page, &script, true));
    // Here the code in front of the end tag may run.
    let page = data(&script).replace("application/ld+json", "text/javascript");
    assert!(!reflection_is_inert(&page, &script, true));
}

#[test]
fn a_value_in_a_string_of_an_attribute_is_data() {
    let call = ";alert(1)//";
    let image = "<img src=x onerror=alert(1)>";
    for (html, payload, expected) in [
        (
            "<script>function go(x){console.log(x)}</script><b onclick=\"go('$')\">",
            call,
            true,
        ),
        ("<b x-data=\"{ q: '$' }\">", call, true),
        ("<b x-data='{&quot;q&quot;:&quot;$&quot;}'>", call, true),
        ("<b data-bind=\"text: '$'\">", call, true),
        ("<b x-data=\"{ q: '$' }\"><p x-html=q>", call, true),
        ("<b x-data=\"{ q: '$' }\">", image, true),
        ("<b onclick=\"return confirm('Delete $?')\">", image, true),
        ("<b onclick=\"location.href='/x?q=$'\">", call, true),
        ("<b onclick=\"this.title='$'\">", image, true),
        ("<b onclick=\"gtag('event', '$')\">", image, true),
        // The rest of the page has sinks for other things.
        (
            "<script>function go(x){console.log(x)}setTimeout(init,100);a.innerHTML='';\
             function init(){a.innerHTML='<i>'+Date.now()+'</i>'}</script>\
             <b onclick=\"go('$')\">",
            image,
            true,
        ),
        (
            "<script>var rows=[];a.innerHTML=rows.join('')</script><b x-data=\"{ q: '$' }\">",
            image,
            true,
        ),
        // A name that no script of the page defines, or one that hands it on.
        (
            "<script src=/a.js></script><b onclick=\"go('$')\">",
            call,
            false,
        ),
        ("<b onclick=\"App.go('$')\">", call, false),
        (
            "<script>function go(x){App.go(x)}</script><b onclick=\"go('$')\">",
            call,
            false,
        ),
        // Another value would do something: the address is all of it.
        (
            "<script>function go(x){location.href=fmt(x)}</script><b onclick=\"go('$')\">",
            call,
            false,
        ),
        (
            "<script>function go(x){a.setAttribute('href',x)}</script><b onclick=\"go('$')\">",
            call,
            false,
        ),
        ("<b x-data=\"{ q: '$' }\"><a :href=q>", call, false),
        (
            "<b x-data=\"{ q: '$' }\" @click=\"location.href = q\">",
            call,
            false,
        ),
        (
            "<b x-data=\"{ q: '$' }\"><a :href=\"'/u/' + q\">",
            call,
            true,
        ),
        (
            "<script>function go(x){Object.assign(a,{innerHTML:x})}</script>\
             <b onclick=\"go('$')\">",
            image,
            false,
        ),
        (
            "<script>function go(x){a.setAttribute('onclick',x)}</script><b onclick=\"go('$')\">",
            call,
            false,
        ),
        (
            "<script>function go(x){document.execCommand('insertHTML',false,x)}</script>\
             <b onclick=\"go('$')\">",
            image,
            false,
        ),
        (
            "<b x-data=\"{ q: '$' }\" x-init=\"$el.insertAdjacentHTML('beforeend', q)\">",
            image,
            false,
        ),
        // The template of a component may be anywhere.
        (
            "<script src=/a.js></script><card :body=\"'$'\">",
            image,
            false,
        ),
        ("<card :body=\"'$'\">", image, true),
        ("<script src=/a.js></script><p :title=\"'$'\">", image, true),
        // It is code, or a string that is run.
        ("<b onclick=\"go($)\">", "alert(1)", false),
        ("<b onclick=\"eval('$')\">", call, false),
        ("<b onclick=\"setTimeout('$')\">", call, false),
        ("<b onclick='go(`$`)'>", call, false),
        // Something writes it as HTML.
        ("<b x-data=\"{ q: '$' }\"><p x-html=q>", image, false),
        ("<b onclick=\"$(this).html('$')\">", image, false),
        (
            "<script>function go(x){a.innerHTML=x}</script><b onclick=\"go('$')\">",
            image,
            false,
        ),
        (
            "<script>function go(x){document.write(x)}</script><b onclick=\"go('$')\">",
            image,
            false,
        ),
        (
            "<b onclick=\"location.href='$'\">",
            "javascript:alert(1)",
            false,
        ),
        (
            "<b x-data=\"{ q: '$' }\"><a :href=q>",
            "javascript:alert(1)",
            false,
        ),
    ] {
        // The last `$`: jQuery has one of its own.
        let (before, behind) = html.rsplit_once('$').unwrap();
        let html = format!("{before}{payload}{behind}</b>");
        assert_eq!(inert(&html, payload), expected, "{html}");
    }
}

/// Checked in a browser: `go` gets the references of the payload as they are.
#[test]
fn references_that_are_escaped_do_not_get_out_of_a_handler() {
    let payload = "&#34;-alert(1)-&#34;";
    let kind = |value: &str| {
        let html = format!(
            "<script>function go(x){{a.textContent=x}}</script>\
             <button onclick=\"go(&quot;{value}&quot;)\">x</button>"
        );
        reportable_kind(&Echo::new(&html, payload), true)
    };
    assert_eq!(kind(&payload.replace('&', "&amp;")), None);
    // The server left them, so the browser makes quotes of them.
    assert!(kind(payload).is_some());
}

#[test]
fn a_space_ends_a_handler_without_quotes() {
    let page = |quote: &str| {
        format!(
            "<script>function go(x){{console.log(x)}}</script>\
             <b onclick={quote}go(';alert(1)//'){quote}>x</b>"
        )
    };
    assert!(inert(&page("\""), ";alert(1)//"));
    assert!(!inert(&page(""), ";alert(1)//"));
}

#[test]
fn many_attributes_with_the_value_cost_no_more_than_a_few() {
    let payload = "<img src=x onerror=alert(1)>";
    let row = |i: usize| format!("<tr x-data=\"{{q:'{payload}',i:{i}}}\"></tr>");
    let page = |count| format!("<table>{}</table>", (0..count).map(row).collect::<String>());
    assert!(inert(&page(50), payload));
    let start = std::time::Instant::now();
    assert!(!inert(&page(20_000), payload));
    assert!(start.elapsed().as_secs() < 20);
}

#[test]
fn a_value_that_something_else_may_take_is_no_data() {
    let image = "<img src=x onerror=alert(1)>";
    let address = "javascript:alert(1)//";
    let call = ";alert(1)//";
    let go = |code: &str| {
        format!("<p id=out></p><script>function go(q){{{code}}}</script><b onclick=\"go('@@')\">")
    };
    let alpine = |rest: &str| format!("<b x-data=\"{{ q: '@@' }}\" {rest}");
    for (page, payload) in [
        // The element may be there by then.
        (go("$('.link').attr('href',q)"), address),
        (go("document.querySelector('iframe').src=q"), address),
        (
            go("document.getElementsByClassName('l')[0].href=q"),
            address,
        ),
        ("<button onclick=\"this.formAction='@@'\">".into(), address),
        // A plugin writes the title as HTML.
        (go("$('#out').attr('title',q).tooltip({html:true})"), image),
        (
            go("out.title=q") + "<script>$('#out').tooltip({html:true})</script>",
            image,
        ),
        (
            go("history.pushState({q:q},'','/x')")
                + "<script>onpopstate=function(e){out.innerHTML=e.state.q}</script>",
            image,
        ),
        // What another attribute does with the variable.
        (alpine("x-init=$el.innerHTML=q>"), image),
        (alpine("x-init=\"setTimeout(q)\">"), call),
        (alpine("x-init=\"eval(q)\">"), call),
        (alpine("@click=\"$store.m.show(q)\">"), image),
        (alpine("><a :href=\"`${q}`\">"), address),
        (alpine("><a :href=\"!q ? '/' : q\">"), address),
        (alpine("><script :src=q></script>"), address),
        (
            alpine("x-raw=q>") + "<script>Alpine.directive('raw', raw)</script>",
            image,
        ),
        ("<p :inner-html.prop=\"'@@'\">".into(), image),
    ] {
        let html = page.replace("@@", payload);
        assert!(!inert(&html, payload), "{html}");
    }
    // The same page with nothing of that.
    for (page, payload) in [
        (go("$('.link').text(q)"), image),
        (go("out.title=q"), image),
        (go("history.pushState({q:q},'','/x')"), image),
        (alpine("@click=\"fetch('/s?q=' + q)\">"), image),
        (alpine("x-show=\"rows.includes(q)\">"), call),
        (alpine("x-init=\"setTimeout(close, 100)\">"), call),
    ] {
        let html = page.replace("@@", payload);
        assert!(inert(&html, payload), "{html}");
    }
}
