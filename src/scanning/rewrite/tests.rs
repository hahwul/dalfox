use super::*;

/// The payload for `way` that `filter` lets through, and how many questions that takes. The
/// questions are those of [`ScanWorkerCtx::draft`], for a page with nothing but the value; a
/// filter that refuses it gives `None`.
fn draft(way: Way, filter: impl Fn(&str) -> Option<String>) -> (Option<(String, String)>, usize) {
    let mut draft = Draft::new(way, String::new());
    for round in 1..=ROUNDS {
        let Some((left, sent)) = draft.write() else {
            return (None, round);
        };
        let shown = filter(&sent);
        let copies: Vec<&str> = shown.as_deref().into_iter().collect();
        if let Some(left) = draft.arrived(&left, &copies, false) {
            return (Some((sent, left)), round);
        }
        if copies.iter().any(|copy| draft.learn(&left, copy)) {
            continue;
        }
        if !draft.refuse(None, Decodes::Nothing) {
            return (None, round);
        }
    }
    (None, ROUNDS)
}

fn without(pattern: &str) -> impl Fn(&str) -> String {
    let pattern = regex::Regex::new(pattern).unwrap();
    move |value| pattern.replace_all(value, "").into_owned()
}

#[test]
fn a_word_that_is_taken_out_is_written_into_itself() {
    for (word, twice) in [
        ("alert", "aalertlert"),
        ("onload=", "oonload=nload="),
        ("</script", "<</script/script"),
        // A filter for `on…=` finds a second one in the name.
        (
            "oncontentvisibilityautostatechange=",
            "oonx=ncoonx=ntentvisibilityautostatechange=",
        ),
    ] {
        assert_eq!(nested(word), twice);
        let left = match word.starts_with("on") {
            true => without(r"(?i)on\w+\s*=")(twice),
            false => twice.replacen(word, "", 1),
        };
        assert_eq!(left, word);
    }
}

#[test]
fn a_payload_is_written_for_what_the_filter_takes_out() {
    for (what, filter, way, most) in [
        ("nothing", r"\x00", Way::Element, 1),
        ("a call", "(?i)alert", Way::Element, 2),
        ("handlers", r"(?i)on\w+\s*=", Way::Element, 2),
        ("handlers and calls", r"(?i)on\w+=|alert", Way::Element, 3),
        ("white space", r"\s", Way::Element, 2),
        ("parentheses", "[()]", Way::Element, 2),
        ("whole tags", "<[^>]*>", Way::Element, 2),
        ("handlers in a tag", r"(?i)on\w+\s*=", Way::Handler('"'), 2),
        (
            "a call in a script",
            "(?i)alert",
            Way::Code("\"-", "-\""),
            2,
        ),
        ("a scheme", "(?i)javascript:", Way::Address, 2),
    ] {
        let (found, asked) = draft(way, |value| Some(without(filter)(value)));
        let (sent, left) = found.unwrap_or_else(|| panic!("{what}: nothing after {asked}"));
        assert!(asked <= most, "{what}: {asked} questions");
        assert_eq!(without(filter)(&sent), left, "{what}");
        assert!(left.contains("alert"), "{what}: {left}");
    }
}

#[test]
fn a_sign_that_is_changed_once_gets_another_one_in_front() {
    let first_quote = |value: &str| value.replacen('"', "&quot;", 1);
    let (found, asked) = draft(Way::Handler('"'), |value| Some(first_quote(value)));
    let (sent, left) = found.unwrap();
    assert!(sent.starts_with("\"\""), "{sent}");
    assert_eq!(first_quote(&sent), format!("&quot;{left}"));
    assert!(asked <= 3, "{asked} questions");
}

/// Where the letters come back in capitals, the code is spelled in references.
#[test]
fn code_that_loses_its_case_is_written_without_letters() {
    let (found, _) = draft(Way::Element, |value| Some(value.to_uppercase()));
    let (_, left) = found.expect("the rest runs in any case");
    assert!(left.contains("ONLOAD=&#"), "{left}");
    let mut draft = Draft::new(Way::Element, String::new());
    let (left, _) = draft.write().unwrap();
    assert!(draft.learn(&left, &left.to_uppercase()));
    let (left, _) = draft.write().unwrap();
    assert!(!left.contains("alert"), "{left}");
    assert!(left.contains("&#"), "{left}");
}

#[test]
fn a_filter_that_refuses_the_value_is_asked_with_other_spellings() {
    // It looks for an element, and takes line breaks out behind that.
    let refuses = regex::Regex::new(r"(?i)<svg|<script|onload=").unwrap();
    let cut = |value: &str| (!refuses.is_match(value)).then(|| value.replace(' ', ""));
    let (found, asked) = draft(Way::Element, cut);
    let (sent, left) = found.expect("a payload with the sign in every word");
    assert!(sent.contains("< s"), "{sent}");
    assert_eq!(cut(&sent), Some(left));
    assert!(asked <= 3, "{asked} questions");
}

#[test]
fn a_backslash_in_front_of_a_quote_ends_the_value_all_the_same() {
    let draft = Draft::new(Way::Handler('"'), String::new());
    let shown = "\\\" onclick=alert(1) x=\\\"";
    let wanted = "\" onclick=alert(1) x=\"";
    assert_eq!(
        draft.arrived(wanted, &[shown], false).as_deref(),
        Some(shown)
    );
    // In a script it escapes the quote.
    let draft = Draft::new(Way::Code("\"-", "-\""), String::new());
    assert!(
        draft
            .arrived("\"-alert(1)-\"", &["\\\"-alert(1)-\\\""], false)
            .is_none()
    );
    // The script of a handler is read with its references decoded, one in a page is not.
    let shown = "&quot;-alert(1)-&quot;";
    assert!(draft.arrived("\"-alert(1)-\"", &[shown], true).is_some());
    assert!(draft.arrived("\"-alert(1)-\"", &[shown], false).is_none());
}

#[test]
fn a_limit_is_kept() {
    for (way, chars) in [
        (Way::Element, 24),
        (Way::Handler('"'), 21),
        (Way::Address, 19),
        (Way::Code("\"-", "-\""), 13),
    ] {
        let mut draft = Draft {
            limit: Some(chars),
            bare: true,
            ..Draft::new(way, String::new())
        };
        let (_, sent) = draft.write().unwrap_or_else(|| panic!("{way:?}: nothing"));
        assert!(sent.len() <= chars, "{way:?}: {sent}");
        draft.limit = Some(6);
        assert!(draft.write().is_none(), "{way:?}");
    }
}

#[test]
fn the_ways_follow_the_place_of_the_value() {
    use DelimiterType::{Comment, DoubleQuote, SingleQuote};
    let of = |context| {
        ways(&Param {
            injection_context: context,
            ..Param::new("q", "a", crate::parameter_analysis::Location::Query)
        })
    };
    assert_eq!(of(None), [Way::Element]);
    let attribute = InjectionContext::Attribute(Some(SingleQuote));
    assert_eq!(of(Some(attribute)), [Way::Handler('\''), Way::Element]);
    let address = InjectionContext::AttributeUrl(None);
    assert_eq!(
        of(Some(address)),
        [Way::Address, Way::Handler(' '), Way::Element]
    );
    for (delimiter, code) in [
        (Some(DoubleQuote), Way::Code("\"-", "-\"")),
        (Some(Comment), Way::Code("*/", "/*")),
        (None, Way::Code("", "")),
    ] {
        let script = InjectionContext::Javascript(delimiter);
        assert_eq!(of(Some(script)), [code, Way::Element]);
    }
}

#[test]
fn the_copies_of_a_page_are_read_in_bounded_time() {
    let marks = ("zq7", "7qz");
    let page = "<p>ZQ7one7QZ</p><b title='zq7two7qz'>zq7lost<i>zq7three7qz";
    assert_eq!(shown_in(page, marks), ["one", "two", "three"]);
    let far = format!("zq7{}7qz zq7é7qz", "é".repeat(2000));
    assert_eq!(shown_in(&far, marks), ["é"]);

    let started = std::time::Instant::now();
    assert!(shown_in(&"zq7é".repeat(1_000_000), marks).is_empty());
    let page = format!("zq7{}7qz", "<s v g ".repeat(280)).repeat(4000);
    let copies = shown_in(&page, marks);
    let wanted = "<svg onload=alert(1) class=dlx01234567>";
    assert!(copies.iter().all(|copy| !changes(wanted, copy).is_empty()));
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

/// A browser drops a tab from an address, so the scheme may be sent with one in it.
#[test]
fn a_scheme_that_is_refused_is_sent_with_a_tab_in_it() {
    let scheme = |value: &str| value.to_lowercase().contains("javascript:");
    for kept in [&['\0'][..], &[' ', '\t']] {
        let filter = |value: &str| (!scheme(value)).then(|| value.replace(kept, ""));
        let (found, asked) = draft(Way::Address, filter);
        let (sent, left) = found.expect("an address");
        assert!(sent.contains("j\tavas\tcript:"), "{sent:?}");
        assert_eq!(left.replace('\t', ""), "javascript:alert(1)");
        assert!(asked <= 3, "{asked} questions");
    }
    // This one looks for words until none is left.
    let filter = |value: &str| {
        let mut left = value.to_string();
        while left != without("(?i)script|javascript")(&left) {
            left = without("(?i)script|javascript")(&left);
        }
        Some(left)
    };
    let (found, asked) = draft(Way::Address, filter);
    let (_, left) = found.expect("an address");
    assert_eq!(left.replace('\t', ""), "javascript:alert(1)");
    assert!(asked <= 5, "{asked} questions");
    // This one takes out spaces only, and refuses tabs.
    let filter = |value: &str| {
        let is_refused = scheme(value) || value.contains('\t');
        (!is_refused).then(|| value.replace(' ', ""))
    };
    let (sent, left) = draft(Way::Address, filter).0.expect("an address");
    assert!(sent.contains("j avas cript:"), "{sent:?}");
    assert_eq!(left, "javascript:alert(1)");
}

/// The hidden words come back with what hides them: the filter takes out one only.
#[test]
fn a_cloak_that_stays_becomes_bait() {
    let param = Param {
        filter: Some(crate::parameter_analysis::FilterFingerprint::from_segment(
            "<>\"",
            &['<', '>', '"', '\''],
        )),
        ..Param::new("q", "a", crate::parameter_analysis::Location::Query)
    };
    let mut draft = Draft {
        cloak: Some('\''),
        ..Draft::new(Way::Element, String::new())
    };
    let wanted = "<svg onload=alert(1)>";
    assert!(!draft.is_refused(wanted, wanted, &param));
    assert!(draft.is_refused(wanted, "<s'vg o'nload=a'lert(1)>", &param));
    assert_eq!((draft.cloak, draft.bait.as_str()), (None, "'"));
    // A `<` that the filter lets through elsewhere was escaped for what is behind it.
    let mut draft = Draft::new(Way::Element, String::new());
    assert!(draft.is_refused(wanted, "&lt;svg onload=alert(1)>", &param));
    assert!(!draft.is_refused(wanted, "<svg alert(1)>", &param));
}

/// Few lists of handlers have them all, and a tag needs no white space.
#[test]
fn common_handlers_and_spaces_are_done_without() {
    let common = regex::Regex::new("(?i)onclick|onerror|onload|onmouse").unwrap();
    let filter = |value: &str| {
        let is_refused = common.is_match(value);
        (!is_refused).then(|| value.replace(' ', "_"))
    };
    let (found, _) = draft(Way::Handler('"'), filter);
    let (_, left) = found.expect("one that fires on its own");
    assert!(
        left.contains("\"/style='content-visibility:auto'/on"),
        "{left}"
    );
    let (found, _) = draft(Way::Handler(' '), filter);
    assert_eq!(found.expect("a rare one").1, "onauxclick=alert(1)");
}

/// Nothing but a script runs without an `=`.
#[test]
fn a_filter_that_takes_out_every_equals_sign_gets_a_script() {
    let call = regex::Regex::new("(?i)(alert|confirm|prompt|print)[(`]").unwrap();
    let filter = |value: &str| (!call.is_match(value)).then(|| value.replace('=', ""));
    let (found, _) = draft(Way::Element, filter);
    let (_, left) = found.expect("a script");
    assert!(left.starts_with("<script>self["), "{left}");
}

/// The shortest call is another word, which the same filter may know: it is the last resort.
#[test]
fn a_limit_leaves_room_for_a_call_without_a_name() {
    let words = regex::Regex::new("alert|print").unwrap();
    for (chars, expected) in [(40, "onauxclick=self["), (20, "")] {
        let mut draft = Draft::new(Way::Handler(' '), String::new());
        draft.limit = Some(chars);
        let mut left = String::new();
        for _ in 0..ROUNDS {
            let Some((_, sent)) = draft.write() else {
                break;
            };
            assert!(sent.len() <= chars, "{sent}");
            if !words.is_match(&sent) && !sent.contains(' ') {
                left = sent;
                break;
            }
            if !draft.refuse(None, Decodes::Nothing) {
                break;
            }
        }
        assert!(
            left.starts_with(expected) && left.is_empty() == expected.is_empty(),
            "{left}"
        );
    }
}
