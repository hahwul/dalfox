use super::*;

const SENT: &str = "/\\'{`<>\"();=|}[.:]+,$-";

fn probe(value: &str) -> String {
    use crate::scanning::markers::{close_marker, open_marker};
    format!("{}{value}{}", open_marker(), close_marker())
}

fn html_escaped() -> String {
    probe(
        &SENT
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;"),
    )
}

/// `json_encode` with `<` as `\u003c`.
fn json() -> String {
    probe(
        &SENT
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('<', "\\u003c")
            .replace('>', "\\u003e"),
    )
}

fn best(body: &str, current: InjectionContext) -> Option<InjectionContext> {
    best_copy(body, &current).map(|copy| copy.context)
}

#[test]
fn a_dead_copy_gives_way_to_a_live_one() {
    use DelimiterType::{Comment, DoubleQuote, SingleQuote};
    use InjectionContext::{Attribute, AttributeUrl, Css, Html, Javascript};
    let (raw, esc, json) = (probe(SENT), html_escaped(), json());
    let script = || Javascript(Some(DoubleQuote));
    for (body, live) in [
        (
            format!("<script>var q=\"{json}\"</script><input value=\"{raw}\">"),
            Some(Attribute(Some(DoubleQuote))),
        ),
        (
            format!("<script>var q=\"{json}\"</script><p>{raw}</p>"),
            Some(Html(None)),
        ),
        (
            format!("<script>var q=\"{json}\"</script><!-- {raw} -->"),
            Some(Html(Some(Comment))),
        ),
        (
            format!("<script>var q=\"{json}\"</script><a href='{raw}'>x</a>"),
            Some(AttributeUrl(Some(SingleQuote))),
        ),
        // `javascript:` needs no way out.
        (
            format!("<script>var q=\"{json}\"</script><a href=\"{esc}\">x</a>"),
            Some(AttributeUrl(Some(DoubleQuote))),
        ),
        (
            format!("<script>var q=\"{json}\"</script><style>a{{b:{raw}}}</style>"),
            Some(Css(None)),
        ),
        (
            format!("<p>{esc}</p><script>var q='{raw}'</script>"),
            Some(Javascript(Some(SingleQuote))),
        ),
        // Data, whatever its quotes do.
        (
            format!(
                "<script type=application/json>{{\"q\":\"{}\"}}</script><p>{raw}</p>",
                probe("/\\'{`\"();")
            ),
            Some(Html(None)),
        ),
        // The handler is decoded first, so the escaped quote ends its string.
        (
            format!("<p>{esc}</p><b onclick=\"go('{esc}')\">x</b>"),
            Some(Javascript(Some(SingleQuote))),
        ),
        // The current one is as good as any.
        (
            format!("<script>var q=\"{raw}\"</script><p>{raw}</p>"),
            Some(script()),
        ),
        // Nothing gets out anywhere, or there is only one.
        (
            format!("<script>var q=\"{json}\"</script><p>{esc}</p><b title=\"{esc}\">x</b>"),
            None,
        ),
        (format!("<p>{raw}</p>"), None),
    ] {
        assert_eq!(best(&body, script()), live, "{body}");
    }
}

#[test]
fn the_segment_is_that_of_the_chosen_copy() {
    let body = format!("<title>{}</title><p>{}</p>", json(), probe(SENT));
    let copy = best_copy(&body, &InjectionContext::Html(None)).unwrap();
    assert_eq!(copy.segment, SENT);
}

#[test]
fn markers_in_other_letters_count() {
    let body = format!("<p>{}</p><p>{}</p>", html_escaped(), probe(SENT)).to_uppercase();
    assert!(best(&body, InjectionContext::Html(None)).is_some());
}

#[test]
fn a_new_script_context_brings_its_nesting() {
    let body = format!(
        "<p>{}</p><script>go({{a:[\"{}\"]}})</script>",
        html_escaped(),
        probe(SENT)
    );
    let copy = best_copy(&body, &InjectionContext::Html(None)).unwrap();
    assert_eq!(
        copy.context,
        InjectionContext::Javascript(Some(DelimiterType::DoubleQuote))
    );
    assert_eq!(copy.js_breakout.as_deref(), Some("\"]})"));
}

#[test]
fn a_string_ends_unless_quote_and_backslash_are_escaped() {
    for (segment, quote, ends) in [
        (r#"/\'{`<>"("#, '\'', true),
        (r#"/\'{`<>"("#, '"', true),
        // Only the quotes.
        (r#"/\\'{`<>\"("#, '\'', true),
        (r#"/\'{`<>\"("#, '"', true),
        // Both.
        (r#"/\\\'{`<>\"("#, '\'', false),
        (r#"/\\\'{`<>\"("#, '"', false),
        (r#"/\\'{`<>\"("#, '"', false),
        (r"/\{`<>(", '"', false),
    ] {
        assert_eq!(closes_js_string(segment, quote), ends, "{segment} {quote}");
    }
}

/// Lists repeat one value a thousand times.
#[test]
fn many_copies_stay_cheap() {
    let item = format!("<li>{}</li>", html_escaped());
    let body = item.repeat(20_000);
    let start = std::time::Instant::now();
    assert_eq!(best(&body, InjectionContext::Html(None)), None);
    assert!(start.elapsed().as_secs() < 2);
}

#[test]
fn sealed_needs_every_copy_to_be_dead() {
    let (raw, esc, json) = (probe(SENT), html_escaped(), json());
    let no_angles = probe(&SENT.replace(['<', '>'], ""));
    for page in [
        format!("<h1>{esc}</h1>"),
        format!("<h1>{no_angles}</h1>"),
        format!("<input value=\"{esc}\"><h1>{esc}</h1>"),
        format!("<script>q = \"{json}\";</script>"),
        format!("<script type=application/json>{{\"q\":\"{json}\"}}</script>"),
        format!("<a href=\"/?q={esc}\">next</a>"),
        // A quote that is not the one around the value.
        format!("<input value='{}'>", probe(&SENT.replace('\'', "&#39;"))),
        // White space ends it. The probe has none, but the payloads do.
        format!("<input value={esc}>"),
    ] {
        assert!(sealed_copies(&page).copies > 0, "{page}");
    }
    for page in [
        "<h1>nothing</h1>".to_string(),
        format!("<h1>{raw}</h1>"),
        format!("<h1>{esc}</h1><p>{raw}</p>"),
        format!("<h1>{esc}</h1><input value=\"{raw}\">"),
        // No quote to get out of.
        format!("<input value={}>", probe(&SENT.replace('<', "&lt;"))),
        format!("<a href=/x onclick={esc}>"),
        format!("<input value={esc}><a href=\"{esc}\">"),
        format!("<script>q = {json};</script>"),
        format!("<script>q = \"{esc}</script>"),
        // `${` runs without a quote.
        format!("<script>q = `{}`;</script>", json.replace('`', "\\`")),
        // The whole URL is the value.
        format!("<a href=\"{esc}\">next</a>"),
        // Cut off.
        format!("<h1>{}</h1>", &esc[..esc.len() - 3]),
        // Where an attribute has its name.
        format!("<h1>{esc}</h1><input {esc}>"),
    ] {
        assert_eq!(sealed_copies(&page).copies, 0, "{page}");
    }
    let page = format!("<h1>{esc}</h1><p>{esc}</p><title>{esc}</title>");
    assert_eq!(sealed_copies(&page).copies, 3);
}

#[test]
fn white_space_or_a_gt_leads_out_of_a_value_without_quotes() {
    let page = |value: &str| format!("<p class=a>x</p>\n<input value={value} name=s>");
    let outside = sealed_copies(&page(&html_escaped())).outside.unwrap();
    for inert in ["x", "javascript:alert(1)", "x&#32;onfocus=alert(1)", "\"x'"] {
        assert!(outside.is_all_of(&page(inert)), "{inert}");
    }
    for white in [' ', '\t', '\n', '\x0c', '\r'] {
        let out = format!("x{white}onfocus=alert(1)");
        assert!(!outside.is_all_of(&page(&out)), "{out:?}");
        assert!(outside.is_tested_by(&out), "{out:?}");
    }
    assert!(!outside.is_all_of(&page("x><svg")));
    assert!(!outside.is_tested_by("\"onfocus=alert(1)"));
}

#[test]
fn a_value_may_name_an_element() {
    let esc = html_escaped();
    for (page, names, copies) in [
        (format!("<{esc} class=t>Hi</{esc}>"), true, 2),
        (format!("<h{esc}>Hi</h{esc}><p>{esc}</p>"), true, 3),
        (format!("<p>{esc}</p><x-{esc}>"), true, 2),
        // `<` in there starts another tag.
        (format!("<{}>", probe(SENT)), true, 0),
        (format!("<p>{esc}</p>"), false, 1),
        (format!("<p>1 <2 {esc}</p>"), false, 1),
        (format!("<p {esc}>"), false, 0),
        (format!("<p title=\"<{esc}\">"), false, 1),
        (format!("<!--<{esc}-->"), false, 1),
    ] {
        assert_eq!(names_element(&page), names, "{page}");
        assert_eq!(sealed_copies(&page).copies, copies, "{page}");
    }
}

/// `<title>` shows the term raw and the input escaped: the page as a whole is no
/// reason to try without `</title>`.
#[test]
fn a_shut_copy_does_not_count_as_one_in_the_open() {
    let raw = probe(SENT);
    let escaped = html_escaped();
    let title = format!("<title>{raw}</title>");
    for (body, expected) in [
        (
            format!("{title}<input value=\"{escaped}\">"),
            Some("</title>"),
        ),
        (format!("{title}<p>{escaped}</p>"), Some("</title>")),
        (
            format!("<title>{escaped}</title><textarea>{raw}</textarea>"),
            Some("</textarea>"),
        ),
        (format!("{title}<p>{raw}</p>"), None),
        // It may be decoded once more.
        (format!("<title>{escaped}</title>"), Some("</title>")),
        (format!("<title>{escaped}</title><p>{escaped}</p>"), None),
        // Too many to look at each.
        (title.repeat(MAX_COPIES + 1), Some("</title>")),
        (title.repeat(MAX_COPIES) + &format!("<p>{raw}</p>"), None),
    ] {
        assert_eq!(inert_closer(&body).as_deref(), expected, "{body}");
    }
}

/// An escaped payload runs wherever the browser or a script decodes the value.
#[test]
fn a_page_shows_plain_text_only_if_every_copy_is() {
    for (body, expected) in [
        ("<p>M</p>", true),
        (
            "<title>M</title><!-- M --><input value=\"M\"><p>M</p>",
            true,
        ),
        ("<input value=M>", false),
        ("<input value='M'>", true),
        ("<svg><a><animate attributeName=href values=\"M\">", false),
        ("<input value=\"M\"><div v-html=\"M\">", false),
        ("<input value=\"M\"><div :title=\"M\">", false),
        ("<input value=\"M\"><a href=\"M\">", false),
        ("<input value=\"M\"><b onclick=\"f('M')\">", false),
        ("<input value=\"M\"><iframe srcdoc=\"M\">", false),
        ("<p>M</p><script>x='M'</script>", false),
        ("<p>M</p><div M>", false),
        ("<p>nothing</p>", false),
    ] {
        assert_eq!(are_plain_text(body, "M"), expected, "{body}");
    }
}

/// A payload in references (or percent escapes) stays what it is in most places.
#[test]
fn an_encoded_copy_does_nothing_where_no_one_decodes_it() {
    for (body, as_references, as_escapes) in [
        ("<p>M</p>", true, true),
        ("<input value=M>", true, true),
        ("<a href='M'>", true, true),
        ("<script>x='M'</script>", true, false),
        ("<svg M>", true, false),
        ("<M>", true, false),
        ("<b onclick='M'>", false, false),
        ("<iframe srcdoc='M'></iframe>", false, false),
        ("<div v-html='M'>", false, false),
        ("<p>M</p><b onclick='M'>", false, false),
        ("<p>nothing</p>", false, false),
    ] {
        assert_eq!(are_undecoded(body, "M", true), as_references, "{body}");
        assert_eq!(are_undecoded(body, "M", false), as_escapes, "{body}");
    }
    // The page may split it: a part of it is a name, another one a value.
    assert!(!are_undecoded("<svg a b=c>", "a b", true));
    assert!(are_undecoded("<p>a b</p>", "a b", true));
}

#[test]
fn only_the_value_of_an_attribute_has_its_references_decoded() {
    for (body, expected) in [
        ("<b onclick=\"f('M')\">", true),
        ("<p>M</p><input value=M>", true),
        ("<p>M</p>", false),
        ("<script>x='M'</script>", false),
        ("<b M=x>", false),
        ("<!-- <b title=M> -->", false),
    ] {
        assert_eq!(is_in_attribute(body, "M"), expected, "{body}");
    }
}

#[test]
fn a_page_goes_by_its_places_and_scripts() {
    let probe = format!(
        "{}'\"<>{}",
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker()
    );
    let traits = |page: &str| page_traits(&page.replace("{M}", &probe));
    let page = "<title>{M}</title><h1>Red: {M}</h1><input value=\"{M}\">\
                <script>var a = 'x1', t = 17; f(a)</script><script src=/a.js?v=1></script>";
    let base = traits(page);
    for alike in [
        page.replace("Red", "Rot"),
        page.replace("x1", "it\\'s").replace("17", "18"),
        page.replace("v=1", "v=2"),
        format!("{page}<p>12 more</p><h1>{{M}}</h1>"),
        page.replace("<title>{M}", "<title>Shop"),
    ] {
        assert!(traits(&alike).is_subset(&base), "{alike}");
    }
    for other in [
        page.replace("f(a)", "g(a)"),
        page.replace("a.js", "b.js"),
        page.replace("<h1>Red: {M}", "<h1><b>{M}"),
        page.replace("<h1>Red", "<textarea>Red"),
        page.replace("input value", "input name"),
        format!("{page}<!-- {{M}} -->"),
    ] {
        assert!(!traits(&other).is_subset(&base), "{other}");
    }
    // The rest of the page is not one more copy, wherever the echo was cut.
    let cut = format!("<p>{}'", crate::scanning::markers::open_marker());
    assert_eq!(page_traits(&cut.repeat(3)).len(), 1);
}

#[test]
fn the_end_of_a_comment_alone_is_harmless_without_a_tag() {
    let page = |value: &str| format!("<p>a</p><!-- {value} --><p>b</p>");
    let no_lt = probe(&SENT.replace('<', "&lt;"));
    let outside = sealed_copies(&page(&no_lt)).outside.unwrap();
    assert!(outside.is_all_of(&page("--> &lt;svg onload=alert(1)>")));
    assert!(!outside.is_all_of(&page("--><svg onload=alert(1)>")));
    // Where a `<` comes back it says nothing, but the end of the comment does.
    let no_gt = probe(&SENT.replace('>', "&gt;"));
    let outside = sealed_copies(&page(&no_gt)).outside.unwrap();
    assert!(outside.is_all_of(&page("--&gt;<svg onload=alert(1)&gt;")));
    assert!(!outside.is_all_of(&page("--><svg onload=alert(1)>")));
}

#[test]
fn the_end_tag_is_found_around_a_value_in_capitals() {
    let marker = crate::scanning::markers::open_marker();
    let page = |value: &str| format!("<html><head><title>{value}</title></head></html>");
    for value in [marker.to_string(), marker.to_ascii_uppercase()] {
        assert_eq!(inert_closer(&page(&value)).as_deref(), Some("</title>"));
    }
    let data = |kind: &str| format!("<script type=\"{kind}\">{{\"q\":\"{marker}\"}}</script>");
    let closer = inert_closer(&data("application/ld+json"));
    assert_eq!(closer.as_deref(), Some("</script>"));
    assert_eq!(inert_closer(&data("module")), None);
}

#[test]
fn a_value_in_code_needs_nothing_to_get_out() {
    let probe = format!(
        "{}();//{}",
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker()
    );
    let page = |a: &str| format!("<script>var a='{a}', b='{probe}';</script>");
    // The backslash takes the quote with it, so the next one ends the string.
    let in_code = page("1\\");
    assert_eq!(ways_out_of_all(&in_code), None);
    assert_eq!(sealed_copies(&in_code), Sealed::default());
    let in_string = page("1");
    assert!(ways_out_of_all(&in_string).is_some_and(|ways| {
        !ways.is_tried_by(";alert(1)//") && ways.is_tried_by("'-alert(1)-'")
    }));
    assert_eq!(sealed_copies(&in_string).copies, 1);
}

#[test]
fn a_script_of_its_own_is_left_by_a_quote_only() {
    let marker = crate::scanning::markers::open_marker();
    let ways = ways_out_of_strings(&format!("cb({{\"q\":\"{marker}\"}});")).unwrap();
    assert!(ways.is_tried_by("\"-alert(1)-\""));
    assert!(!ways.is_tried_by("<img src=x onerror=alert(1)>"));
    for script in ["@({});", "cb(`@`);", "/**/@ && @({\"q\":\"@\"});", "cb();"] {
        assert_eq!(ways_out_of_strings(&script.replace('@', marker)), None);
    }
}

#[test]
fn an_address_takes_a_scheme_and_code_in_one_takes_anything() {
    let marker = crate::scanning::markers::open_marker();
    let ways = |page: &str| ways_out_of_all(&page.replace('@', marker));
    let link = "javascript:alert(1)";
    for page in ["<a href=\"/list/@\">x</a>", "<form action='/@'></form>"] {
        assert!(ways(page).unwrap().is_replaced_by(link), "{page}");
    }
    // The scheme cannot come from what stands behind the path, or loads a picture.
    for page in [
        "<a href=\"/list?q=@\">x</a>",
        "<img src=\"/list/@\">",
        "<input value=\"@\">",
    ] {
        assert!(!ways(page).unwrap().is_replaced_by(link), "{page}");
    }
    for page in [
        "<a href=\"javascript:go('@')\">x</a>",
        "<a href=\"javascript&#58;go('@')\">x</a>",
        "<a href=\"@\">x</a>",
    ] {
        assert_eq!(ways(page), None, "{page}");
    }
}

/// The page of a refusal has the number of the incident on it.
#[test]
fn a_number_makes_no_other_page() {
    let page = |id: &str, text: &str| format!("<p>{text}</p><p>Incident ID: {id}</p>");
    let hash = |id: &str, text: &str| page_hash(&page(id, text));
    assert_eq!(hash("81f2-aa9c", "Blocked"), hash("7730-b2c1", "Blocked"));
    assert_ne!(hash("1", "Blocked"), hash("1", "Welcome"));
    // A marker is a word with digits as well.
    let marker = crate::scanning::markers::open_marker();
    assert_ne!(hash("1", ""), hash("1", marker));
}
/// The probe has a backtick, `$` and `{`, but only a template literal makes code of them.
#[test]
fn a_backtick_of_the_probe_opens_no_template() {
    let probe = "/\\\\\\'{`\\u003c\\u003e\\\"();=|}[.:]+,$-";
    let (open, close) = (
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker(),
    );
    let value = format!("{open}{probe}{close}");
    let quoted = value.replace('"', "&quot;");
    for (page, copies) in [
        (format!("<script>var a='{value}',b='{value}';</script>"), 2),
        (
            format!("<script>var a='{value}',b=\"{value}\";</script>"),
            2,
        ),
        (format!("<b onclick=\"go('{quoted}','{quoted}')\">x</b>"), 2),
        (format!("<script>var a='{value}',b=`{value}`;</script>"), 0),
        (format!("<script>var a='{value}',b={value};</script>"), 0),
    ] {
        assert_eq!(sealed_copies(&page).copies, copies, "{page}");
    }
}

/// Nothing gets out of the string, but `'` or white space out of the attribute.
#[test]
fn a_handler_may_keep_its_string_and_not_its_attribute() {
    let escaped = |c: char| match c {
        '"' => "\\&quot;".to_string(),
        '\'' => "\\'".to_string(),
        '\\' => "\\\\".to_string(),
        '<' => "&lt;".to_string(),
        '>' => "&gt;".to_string(),
        c => c.to_string(),
    };
    let value = probe(&SENT.chars().map(escaped).collect::<String>());
    let context = |page: String| {
        let current = mining::detect_injection_context(&page);
        best_copy(&page, &current).map(|copy| copy.context)
    };
    assert_eq!(
        context(format!("<b onclick='go(\"{value}\")'>x</b>")),
        Some(InjectionContext::Attribute(Some(
            DelimiterType::SingleQuote
        )))
    );
    assert_eq!(
        context(format!("<b onclick=go(\"{value}\")>x</b>")),
        Some(InjectionContext::Attribute(None))
    );
    // The string is open as well, or the attribute is not.
    assert_eq!(context(format!("<b onclick='go({value})'>x</b>")), None);
    let value = value.replace('\'', "&#39;");
    assert_eq!(context(format!("<b onclick='go(\"{value}\")'>x</b>")), None);
}

#[test]
fn a_string_in_the_code_of_an_attribute_is_told_from_other_places() {
    let marker = crate::scanning::markers::bracketed_marker();
    for (page, expected) in [
        (r#"<b onclick="go('@')">x</b>"#, true),
        (
            r#"<b onclick="go('@')">x</b><i onclick='to("@")'>y</i>"#,
            true,
        ),
        (r#"<b x-data="{q:&quot;@&quot;}">x</b>"#, true),
        (r#"<b @click="go('@')">x</b>"#, true),
        (r#"<a href="javascript:go('@')">x</a>"#, true),
        (r#"<b onclick="go(@)">x</b>"#, false),
        // A `${` is enough there.
        (r#"<b onclick="go(`@`)">x</b>"#, false),
        (r#"<b title="go('@')">x</b>"#, false),
        (r#"<a href="/go?to='@'">x</a>"#, false),
        // Markup, which may have code of its own.
        (r#"<iframe srcdoc="<b title='@'>"></iframe>"#, false),
        (r#"<b onclick="go('@')">x</b><p>@</p>"#, false),
        (
            r#"<b onclick="go('@')">x</b><script>var q='@'</script>"#,
            false,
        ),
        ("<p>x</p>", false),
    ] {
        let page_with_value = page.replace("@click", "v-on:click").replace('@', marker);
        assert_eq!(are_in_code_strings(&page_with_value), expected, "{page}");
    }
}

#[test]
fn no_scheme_runs_in_a_frame_without_scripts() {
    let marker = crate::scanning::markers::bracketed_marker();
    let takes_scheme = |page: &str| {
        let ways = ways_out_of_all(&page.replace('@', marker));
        // `None`: a payload may do without any sign.
        ways.is_none_or(|ways| ways.in_address)
    };
    for (page, expected) in [
        (r#"<iframe src="@"></iframe>"#, true),
        (
            r#"<iframe sandbox="allow-forms allow-scripts" src="@"></iframe>"#,
            true,
        ),
        (r#"<iframe sandbox src="@"></iframe>"#, false),
        (
            r#"<iframe src="@" class="a>b" sandbox="allow-forms"></iframe>"#,
            false,
        ),
        (r#"<iframe sandbox src="/go/@"></iframe>"#, false),
        // The flag is of another element.
        (
            r#"<iframe sandbox></iframe><iframe src="@"></iframe>"#,
            true,
        ),
        (
            r#"<iframe src="@"></iframe><iframe sandbox></iframe>"#,
            true,
        ),
        (r#"<a sandbox href="@">x</a>"#, true),
    ] {
        assert_eq!(takes_scheme(page), expected, "{page}");
    }
}

#[test]
fn a_string_of_a_handler_has_two_ends() {
    let ways = |page: &str| ways_out_of_handlers(page, "MARK");
    let page = "<a onclick=\"go(&quot;MARK&quot;)\">x</a>";
    let found = ways(page).expect("it is in a string");
    assert!(found.needs(WayOut::DoubleQuote) && found.needs(WayOut::StringDoubleQuote));
    assert!(!found.needs(WayOut::SingleQuote) && !found.needs(WayOut::StringSingleQuote));
    let mixed = ways("<a onclick='go(\"MARK\")' ONFOCUS=\"go('MARK')\">x</a>").unwrap();
    for way in [
        WayOut::DoubleQuote,
        WayOut::SingleQuote,
        WayOut::StringDoubleQuote,
        WayOut::StringSingleQuote,
    ] {
        assert!(mixed.needs(way), "{way:?}");
    }
    for page in [
        "<a onclick=go('MARK')>x</a>",
        "<a onclick=\"go(MARK)\">x</a>",
        "<a onclick=\"go(`MARK`)\">x</a>",
        "<a onclick=\"go('MARK')\">MARK</a>",
        "<a onclick=\"go('MARK')\" href=\"?q=MARK\">x</a>",
        "<a x=\"go('MARK')\">x</a>",
        "<p>x</p>",
    ] {
        assert!(ways(page).is_none(), "{page}");
    }
}

/// A server that escapes a value for the attribute only, or for the string only, lets it out.
#[test]
fn a_reference_to_a_quote_ends_a_string_of_a_handler() {
    use crate::parameter_analysis::Sealed;
    let page =
        |value: &str| format!("<p title=\"a &quot; b\"></p><a onclick=\"go('{value}')\">x</a>");
    let ways = ways_out_of_handlers(&page("MARK"), "MARK").unwrap();
    let sealed = Sealed::default().in_handlers(&page("MARK"), ways);
    let outside = sealed.outside.unwrap();
    for value in [
        "x",
        "&quot;",
        "\\&#39;",
        "\\u0027",
        "&amp;#39;",
        "\\\\\\&#39;",
        "<b>",
    ] {
        assert!(outside.is_all_of(&page(value)), "{value}");
    }
    for value in ["'", "\"", "&#39;", "&#x27;", "\\\\&#39;", "&apos;"] {
        assert!(!outside.is_all_of(&page(value)), "{value}");
    }
}
