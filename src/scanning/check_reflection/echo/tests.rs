//! `Echo` and the decoders under it take shortcuts to keep the whole-body
//! passes per response few. Each test here compares them with the plain
//! spelling of the same rule, over generated bodies.

use super::super::*;
use regex::Regex;
use std::collections::HashMap;

/// Deterministic picks, so a failure can be replayed.
struct Picks(u64);

impl Picks {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize % n
    }

    fn pick<'a>(&mut self, from: &[&'a str]) -> &'a str {
        from[self.below(from.len())]
    }
}

fn structure(s: &str) -> usize {
    s.matches(['<', '>', '"', '\'']).count()
}

fn plain_entity_decode(input: &str) -> String {
    let numeric = Regex::new(r"&#([xX][0-9a-fA-F]{1,8}|[0-9]{1,8});").unwrap();
    let named =
        Regex::new(r"(?i)&(?:lt|gt|amp|quot|apos);|(?-i)&(?:lpar|rpar|grave|colon|Tab|NewLine);")
            .unwrap();
    let once = numeric.replace_all(input, |c: &regex::Captures| {
        let code = match c[1].strip_prefix(['x', 'X']) {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => c[1].parse(),
        };
        let decoded = code.ok().and_then(char::from_u32);
        decoded.map_or_else(|| c[0].to_string(), String::from)
    });
    let twice = named.replace_all(&once, |c: &regex::Captures| {
        match c[0].to_ascii_lowercase().as_str() {
            "&lpar;" => "(",
            "&rpar;" => ")",
            "&grave;" => "`",
            "&colon;" => ":",
            "&tab;" => "\t",
            "&newline;" => "\n",
            "&lt;" => "<",
            "&gt;" => ">",
            "&amp;" => "&",
            "&quot;" => "\"",
            "&apos;" => "'",
            _ => "",
        }
    });
    twice.into_owned()
}

fn plain_percent_decode(input: &str) -> Option<String> {
    let decoded = urlencoding::decode(input).ok()?;
    (decoded != input).then(|| decoded.into_owned())
}

fn plain_form_decode(input: &str) -> Option<String> {
    let decoded = urlencoding::decode(&input.replace('+', "%20"))
        .ok()?
        .into_owned();
    (decoded != input).then_some(decoded)
}

fn plain_handler_values(html: &str) -> Vec<&str> {
    Regex::new(r#"(?is)\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)"#)
        .unwrap()
        .captures_iter(html)
        .map(|c| {
            let raw = c.get(1).unwrap().as_str();
            match raw.as_bytes() {
                [b'"', .., b'"'] | [b'\'', .., b'\''] => &raw[1..raw.len() - 1],
                _ => raw,
            }
        })
        .collect()
}

#[test]
fn decoders_match_their_plain_spelling() {
    const PIECES: &[&str] = &[
        "&",
        "#",
        "x3c",
        ";",
        "&#",
        "&#x",
        "60",
        "&lt;",
        "&LT;",
        "&gt;",
        "&amp;",
        "&quot;",
        "&APOS;",
        "&lpar;",
        "&RPAR;",
        "&colon;",
        "&Tab;",
        "&tab;",
        "&apo\u{17f};",
        "&lt",
        "&#60;",
        "&#7;",
        "&#x3C;",
        "&#X3e;",
        "&#x0000003c;",
        "&#x00000003c;",
        "&#xD800;",
        "&#xffffffff;",
        "&#38;",
        "&amp;lt;",
        "%",
        "%2",
        "%3C",
        "%3e",
        "%25",
        "%2B",
        "+",
        "%C3%A9",
        "%C3",
        "%00",
        "\u{FFFD}",
        "é",
        "日",
        "\u{17f}",
        "\u{212a}",
        "\u{a0}",
        "\u{2028}",
        " ",
        "\t",
        "\n",
        "\x0b",
        "<",
        ">",
        "\"",
        "'",
        "=",
        "a",
        "on",
        " onclick=",
        " ON\u{212a}ey = \"",
        "\u{a0}onx='",
        " on=",
        "\"\"",
        "..............................",
    ];
    let (entity, named) = (Regex::new("&#x?[0-9a-fA-F]+;").unwrap(), "&lt;");
    let mut picks = Picks(1);
    let mut changed = 0;
    for _ in 0..4000 {
        let s: String = (0..picks.below(14)).map(|_| picks.pick(PIECES)).collect();
        let unescapes = |text: &str| structure(text) > structure(&s);

        let plain = plain_entity_decode(&s);
        assert_eq!(decode_html_entities(&s), plain, "{s:?}");
        let expected = (plain != s).then(|| (plain.clone(), unescapes(&plain)));
        assert_eq!(html_entities_decoded(&s), expected, "{s:?}");
        changed += usize::from(entity.is_match(&s) && s.contains(named));

        let expected = plain_percent_decode(&s).map(|t| (t.clone(), unescapes(&t)));
        assert_eq!(percent_decoded(&s, false), expected, "{s:?}");
        let expected = plain_form_decode(&s).map(|t| (t.clone(), unescapes(&t)));
        assert_eq!(percent_decoded(&s, true), expected, "{s:?}");

        let values: Vec<&str> = event_handler_values(&s).collect();
        assert_eq!(values, plain_handler_values(&s), "{s:?}");
    }
    assert!(changed > 50, "the pieces must keep forming references");
}

/// What [`Echo::kind`] and [`Echo::is_inert_when_escaped`] answer for a body
/// that does not hold the payload verbatim, with every view built and searched.
fn plain_verdicts(body: &str, payload: &str) -> (Option<ReflectionKind>, bool) {
    let variants = payload_variants(payload);
    let holds = |text: &str| variants.iter().any(|v| text.contains(v.as_str()));
    let held = |view: &Option<String>| view.as_deref().is_some_and(holds);

    let decoded = plain_entity_decode(body);
    let html = (decoded != body).then_some(decoded);
    let url = plain_percent_decode(body);
    let html_url = html.as_deref().and_then(plain_percent_decode);
    let form = plain_form_decode(body);
    let html_form = html.as_deref().and_then(plain_form_decode);
    let handlers: Vec<_> = plain_handler_values(body)
        .into_iter()
        .filter(|v| holds(v) || holds(&plain_entity_decode(v)))
        .map(plain_entity_decode)
        .collect();
    let in_handler = !handlers.is_empty();
    let runs_in_handler = in_handler && !is_data_in_handlers(&Echo::new(body, payload));
    let sink = crate::parameter_analysis::mining::detect_framework_html_sink;
    let tag_in_sink = payload.contains('<')
        && html.as_deref().is_some_and(|html| {
            variants
                .iter()
                .any(|v| v.contains('<') && sink(html, v).is_some())
        });

    let kind = if holds(body) {
        Some(ReflectionKind::UrlDecoded)
    } else if held(&html) && (in_handler || tag_in_sink) {
        Some(ReflectionKind::HtmlEntityDecoded)
    } else if held(&url) {
        Some(ReflectionKind::UrlDecoded)
    } else if held(&html_url) {
        Some(ReflectionKind::HtmlThenUrlDecoded)
    } else if held(&form) {
        Some(ReflectionKind::UrlDecoded)
    } else if held(&html_form) {
        Some(ReflectionKind::HtmlThenUrlDecoded)
    } else {
        marker_case_fold_reflected(body, payload).then_some(ReflectionKind::Raw)
    };

    let unescapes = |view: &String| structure(view) > structure(body);
    // Where each byte of a percent-decoded text comes from, and where the last ends.
    let sources = |text: &str| -> Vec<usize> {
        let (mut starts, mut at) = (Vec::new(), 0);
        while at < text.len() {
            starts.push(at);
            let hex = |i: usize| text.as_bytes().get(i).is_some_and(u8::is_ascii_hexdigit);
            let is_escape = text.as_bytes()[at] == b'%' && hex(at + 1) && hex(at + 2);
            at += if is_escape { 3 } else { 1 };
        }
        starts.push(at);
        starts
    };
    let one_word = |source: &Option<String>, at: usize, v: &str| {
        source.as_ref().is_some_and(|source| {
            let starts = sources(source);
            let sent = &source.as_bytes()[starts[at]..starts[at + v.len()]];
            sent.contains(&b'%')
                && sent
                    .iter()
                    .all(|b| !b.is_ascii_whitespace() && !b"\"'`<>=:".contains(b))
        })
    };
    let own = Some(body.to_string());
    let hits = |view: &str| -> Vec<(usize, String)> {
        let mut found = Vec::new();
        for v in &variants {
            let starts = |&at: &usize| view.as_bytes()[at..].starts_with(v.as_bytes());
            found.extend((0..view.len()).filter(starts).map(|at| (at, v.clone())));
        }
        found
    };
    // The first hit of a variant.
    let has_word = |view: &String| {
        variants.iter().any(|v| {
            let first = hits(view).into_iter().find(|(_, w)| w == v);
            first.is_some_and(|(at, v)| one_word(&own, at, &v))
        })
    };
    let words_only = |view: &String| !unescapes(view) && structure(payload) == 0 && has_word(view);
    let views: Vec<(String, Option<String>, bool)> =
        [(url, own.clone()), (html_url, html.clone()), (html, None)]
            .into_iter()
            .filter_map(|(view, source)| Some((view?, source, false)))
            .filter(|(view, ..)| structure(payload) == 0 || unescapes(view))
            .chain(
                form.filter(|view| unescapes(view) || words_only(view))
                    .map(|view| {
                        let words = words_only(&view);
                        (view, own.clone(), words)
                    }),
            )
            .collect();
    let mut surfaced = false;
    let mut live = holds(body) || runs_in_handler;
    for (view, source, words) in &views {
        live |= variants.iter().any(|v| sink(view, v).is_some());
        for (at, v) in hits(view) {
            surfaced = true;
            let word = one_word(source, at, &v);
            live |= *words && !word;
            live |= !escaped_occurrence_is_inert(view.as_bytes(), at, true, word);
        }
    }
    (kind, surfaced && !live)
}

/// `payload` the way a server might hand it back.
fn transformed(picks: &mut Picks, payload: &str) -> String {
    let escaped = payload
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;");
    let percent = urlencoding::encode(payload).into_owned();
    match picks.below(11) {
        0 | 1 => escaped,
        2 => percent,
        3 => percent.replace("%20", "+"),
        4 => urlencoding::encode(&percent).into_owned(),
        5 => urlencoding::encode(&escaped).into_owned(),
        6 => percent.replace('%', "&#37;"),
        7 => payload.replace(' ', "+"),
        8 => payload.to_uppercase(),
        9 => payload.replace(['<', '>', '"'], ""),
        _ => payload.to_string(),
    }
}

#[test]
fn echo_verdicts_match_their_plain_spelling() {
    const AROUND: &[(&str, &str)] = &[
        ("<p>", "</p>"),
        ("<textarea>", "</textarea>"),
        ("<script>var q=\"", "\";</script>"),
        ("<input value=\"", "\">"),
        ("<input value=", ">"),
        ("<a href=\"", "\">x</a>"),
        ("<a href=\"+", "\">x</a>"),
        ("<a href=\"/s?a=1&amp;q=", "\">x</a>"),
        ("<a href=\"data:text/html,", "\">x</a>"),
        ("<iframe srcdoc=\"", "\"></iframe>"),
        ("<script src=\"/b.js?m=", "\"></script>"),
        ("<b onclick=\"f('", "')\">"),
        ("<b ONCLICK = ", ">"),
        ("<div V-Html=\"", "\"></div>"),
        ("<div data-bind=\"text: x, html: ", "\"></div>"),
        ("<div v%2Dhtml=\"", "\"></div>"),
        ("", ""),
    ];
    const NOISE: &[&str] = &[
        "",
        "",
        "",
        "é",
        "+",
        "&amp;",
        "%41",
        "&#60;",
        "%E9",
        "1 + 2",
        "100% ",
        "<b onclick=\"g()\">",
    ];
    let marker = crate::scanning::markers::class_marker();
    let payloads = [
        format!("<svg onload=alert(1) class={marker}>"),
        format!("\" onmouseover=alert(1) class={marker} x=\""),
        format!("x onmouseover=alert(1) class={marker}"),
        format!("%3Csvg%20onload=alert(1)%20class={marker}%3E"),
        "<svg/onload=alert(1)>".to_string(),
        "&lt;svg/onload=alert(1)&gt;".to_string(),
        "';alert(1)//".to_string(),
        "\"+alert(1)+\"".to_string(),
        "javascript:alert(1)".to_string(),
        "java\nscript:alert(1)".to_string(),
        "alert(1)".to_string(),
        "'>".to_string(),
    ];
    let mut picks = Picks(2);
    let mut seen: HashMap<(Option<String>, bool), usize> = HashMap::new();
    for _ in 0..6000 {
        let payload = &payloads[picks.below(payloads.len())];
        let mut body = String::new();
        for _ in 0..=picks.below(3) {
            let (before, after) = AROUND[picks.below(AROUND.len())];
            body.push_str(picks.pick(NOISE));
            body.push_str(before);
            body.push_str(&transformed(&mut picks, payload));
            body.push_str(after);
        }
        body.push_str(picks.pick(NOISE));
        if body.contains(payload.as_str()) {
            continue;
        }

        let expected = plain_verdicts(&body, payload);
        let mut echo = Echo::new(&body, payload);
        assert_eq!(
            (echo.kind(), echo.is_inert_when_escaped()),
            expected,
            "{payload:?} in {body:?}"
        );
        // Neither the order of the questions nor freeing the views matters.
        echo.drop_views();
        let after_drop = reportable_kind(&echo, true);
        let fresh = Echo::new(&body, payload);
        assert_eq!(fresh.is_inert_when_escaped(), expected.1);
        assert_eq!(
            reportable_kind(&fresh, true),
            after_drop,
            "{payload:?} in {body:?}"
        );

        let kind = expected.0.map(|kind| format!("{kind:?}"));
        *seen.entry((kind, expected.1)).or_default() += 1;
    }
    for (kind, inert) in [
        (None, false),
        (None, true),
        (Some("Raw"), false),
        (Some("HtmlEntityDecoded"), false),
        (Some("UrlDecoded"), false),
        (Some("UrlDecoded"), true),
        (Some("HtmlThenUrlDecoded"), false),
        (Some("HtmlThenUrlDecoded"), true),
    ] {
        let count = seen.get(&(kind.map(String::from), inert));
        assert!(count.is_some_and(|&n| n > 20), "{kind:?} {inert}: {seen:?}");
    }
}

#[test]
fn a_view_without_the_payload_is_not_kept() {
    // Each view is a copy of a body of up to 16 MiB.
    let body = "<p>5 + 5 &lt; 11 %41 &amp;</p>";
    let echo = Echo::new(body, "<svg onload=alert(1)>");
    assert_eq!(echo.kind(), None);
    assert!(!echo.is_inert_when_escaped());
    assert!(echo.url().is_none() && echo.html_url().is_none() && echo.form().is_none());
}
