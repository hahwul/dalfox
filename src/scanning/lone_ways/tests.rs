use super::*;
use crate::scanning::markers::{close_marker, open_marker};
use crate::scanning::tests::shape_proof::{escape, scan_any};
use std::collections::HashMap;

fn ways_of(page: &str) -> WaysOut {
    let marked = format!("{}{}", open_marker(), close_marker());
    WaysOut::of(&page.replace('@', &marked)).expect("a place that is known")
}

#[test]
fn a_payload_takes_the_ways_out_that_a_filter_may_tell_apart() {
    let text = ways_of("<p>@</p>");
    let title = ways_of("<title>@</title>");
    let comment = ways_of("<!-- @ -->");
    let value = ways_of("<input value=\"@\">");
    let string = ways_of("<script>var q = \"@\";</script>");
    let listed = |end: &str| -> Vec<String> {
        let tags = LISTED.into_iter().chain(["<x"]);
        tags.map(|tag| format!("{end}{tag}")).collect()
    };
    let one = |way: &str| vec![vec![way.to_string()]];
    for (ways, payload, taken) in [
        (text, "<svg onload=alert(1)>", Some(vec![listed("")])),
        (text, "<sVg/onload=alert(1)//", Some(one("<x"))),
        (text, "<SVG/onload=alert(1)//", Some(one("<X"))),
        (text, "alert(1)", Some(vec![])),
        // A filter that takes out what stands behind the `<` makes a tag of it.
        (text, "<%00svg onload=alert(1)>", None),
        // The page may decode it.
        (text, "%3Csvg onload=alert(1)%3E", None),
        (
            title,
            "</title><svg/onload=alert(1)>",
            Some(one("</title>")),
        ),
        (
            title,
            "</tItle><svg/onload=alert(1)>",
            Some(one("</tItle>")),
        ),
        (comment, "--><svg/onload=alert(1)//", Some(one("--><x"))),
        (
            comment,
            "--!><svg/onload=alert(1)>",
            Some(vec![listed("--!>")]),
        ),
        (value, "\" onfocus=alert(1) x=", Some(one("\""))),
        // One that is not closed may be refused, and two of them not.
        (value, "\" onfocus=alert(1) x=\"", Some(one("\"zvqjw\""))),
        (value, "\" onfocus=alert(\"1\") x=", Some(one("\""))),
        (value, "<svg onload=alert(1)>", Some(vec![])),
        (
            string,
            "\\\"-alert(1)//",
            Some([one("\""), one("\\\"")].concat()),
        ),
    ] {
        let sorted = |groups: Option<Vec<Vec<String>>>| {
            groups.map(|mut groups| {
                groups.iter_mut().for_each(|group| group.sort_unstable());
                groups.sort_unstable();
                groups
            })
        };
        assert_eq!(sorted(ways_in(payload, ways)), sorted(taken), "{payload}");
    }
}

/// One tag may be refused for its name, and one that is not closed for that.
#[test]
fn a_payload_is_refused_only_if_every_tag_is() {
    use Answer::{GetsThrough, Harmless, Refused};
    let text = ways_of("<p>@</p>");
    let tags = ways_in("<svg onload=alert(1)>", text).unwrap();
    let open = ways_in("<svg/onload=alert(1)//", text).unwrap();
    let [b, a, p, others @ ..] = LISTED;
    for (answers, of_tags, of_open) in [
        ([Refused; 4], Told::Refused, Told::Refused),
        ([Harmless; 4], Told::Harmless, Told::Harmless),
        // `<a\b`
        (
            [Harmless, Harmless, Refused, Harmless],
            Told::Nothing,
            Told::Harmless,
        ),
        // As many `<` as `>`.
        (
            [Refused, Harmless, Harmless, Harmless],
            Told::Nothing,
            Told::Refused,
        ),
        // Only what is well-formed.
        (
            [Refused, Refused, Refused, Harmless],
            Told::Nothing,
            Told::Refused,
        ),
        (
            [Harmless, Harmless, GetsThrough, Harmless],
            Told::Nothing,
            Told::Harmless,
        ),
    ] {
        let mut known: HashMap<&str, Answer> = ["<x", b, a, p].into_iter().zip(answers).collect();
        known.extend(others.map(|tag| (tag, answers[1])));
        let answer_to = |way: &str| known.get(way);
        assert_eq!(told_by(&tags, answer_to), of_tags, "{answers:?}");
        assert_eq!(told_by(&open, answer_to), of_open, "{answers:?}");
    }
    assert_eq!(told_by(&tags, |_| None), Told::Nothing);
    assert_eq!(told_by(&[], |_| None), Told::Harmless);
}

#[test]
fn every_place_has_a_way_out_that_is_asked_for() {
    let asked = |page: &str| -> Vec<String> { all_ways(ways_of(page)).collect() };
    assert_eq!(asked("<p>@</p>"), ["<x", "<<x"]);
    assert_eq!(asked("<input value='@'>"), ["'"]);
    assert_eq!(asked("<!-- @ -->"), ["--><x", "<>--><x"]);
    assert_eq!(asked("<title>@</title>"), ["</title>", "<></title>"]);
    let both = asked("<title>@</title><input value=\"@\"><p>@</p>");
    assert_eq!(both, ["</title>", "<></title>", "<x", "<<x", "\""]);
    for page in ["<p>@</p>", "<!-- @ -->", "<title>@</title>"] {
        let ways = ways_of(page);
        for way in all_ways(ways) {
            assert!(ways.which_taken_by(&question(&way)) != 0, "{way} {page}");
        }
    }
}

#[test]
fn a_value_is_gone_if_nothing_is_left_of_it_behind_the_letters() {
    let [before, _, behind] = LETTERS;
    for page in [
        "<p>Bad request</p>".to_string(),
        format!("<p>{before}</p>"),
        format!("<input value=\"{before}\"><p>{}</p>", before.to_uppercase()),
    ] {
        assert!(is_gone(&page), "{page}");
    }
    for page in [
        format!("<p>{before}{behind}</p>"),
        format!("<p>{before}</p><p>{}</p>", behind.to_uppercase()),
        // Escaped, and cut off behind it.
        format!("<p>{before}&lt;b</p>"),
        format!("<p>{before}</p><script>\"{before}\\x3cb\"</script>"),
        format!("<a href=\"{before}%3Cb\">"),
    ] {
        assert!(!is_gone(&page), "{page}");
    }
}

/// The values sent to `page` with `render(q)` for `@`, and whether one was proven to run.
async fn scan(
    page: &'static str,
    render: impl Fn(&str) -> String + Clone + Send + Sync + 'static,
) -> (bool, Vec<String>) {
    let (_, found, sent) = scan_any(page, 1, render, |_| 200, |_| ()).await;
    let runs = |found: &crate::scanning::result::Result| {
        found.result_type == crate::scanning::result::FindingType::Verified
    };
    (found.iter().any(runs), sent)
}

fn has(value: &str, pattern: &str) -> bool {
    regex::Regex::new(pattern).unwrap().is_match(value)
}

const TEXT: &str = "<html><body><p>@</p></body></html>";
const VALUE: &str = "<html><body><input value=\"@\"></body></html>";
const TITLE: &str = "<html><head><title>@</title></head><body>x</body></html>";
const COMMENT: &str = "<html><body><!-- @ --><p>x</p></body></html>";

/// Each of them escapes the probe and most payloads for something that only these have.
#[tokio::test]
async fn a_page_that_escapes_a_value_only_for_some_things_is_no_proof() {
    type Filter = fn(&str) -> bool;
    let cases: [(&'static str, &str, Filter); 6] = [
        (TEXT, "for a number", |v| has(v, r"\d")),
        (TEXT, "for a tag with an end", |v| has(v, "<[^>]*>")),
        (VALUE, "for an odd number of quotes", |v| {
            v.matches('"').count() % 2 == 1
        }),
        (TITLE, "for a call", |v| has(v, r"\w\(")),
        (COMMENT, "for a call", |v| has(v, r"\w\(")),
        (COMMENT, "for a space", |v| v.contains(' ')),
    ];
    for (page, name, refuses) in cases {
        let render = move |v: &str| match refuses(v) {
            true => escape(v),
            false => v.to_string(),
        };
        let (runs, sent) = scan(page, render).await;
        assert!(runs, "{page} {name}, {} sent", sent.len());
    }
}

/// A filter that takes out the first `<` and no other.
#[tokio::test]
async fn the_second_sign_may_get_through() {
    for page in [TEXT, TITLE, COMMENT] {
        let render = |v: &str| match has(v, r"(?i)alert\(") {
            true => String::new(),
            false => v.replacen('<', "", 1),
        };
        let (runs, sent) = scan(page, render).await;
        assert!(runs, "{page}, {} sent", sent.len());
    }
}

#[tokio::test]
async fn a_page_that_escapes_everything_is_asked_for_its_ways_out() {
    for page in [TEXT, VALUE, TITLE, COMMENT] {
        let (runs, sent) = scan(page, escape).await;
        assert!(!runs, "{page}");
        assert!(sent.len() < 110, "{page}: {} sent", sent.len());
        let asked = |sent: &&String| sent.starts_with(LETTERS[0]);
        let asked = sent.iter().filter(asked).count();
        assert!((1..=MAX_QUESTIONS).contains(&asked), "{page}: {asked}");
    }
}

/// One that refuses a way out refuses every payload with it, so none is sent.
#[tokio::test]
async fn what_has_a_refused_way_out_is_not_sent() {
    let refusing = |v: &str| match has(v, "(?i)</title") {
        true => String::new(),
        false => v.to_string(),
    };
    let page = "<html><head><title>@</title></head><body>x</body></html>";
    let (runs, sent) = scan(page, refusing).await;
    assert!(!runs);
    let payloads = |sent: &&String| has(sent, r"(?i)</title.*alert\(");
    let payloads = sent.iter().filter(payloads).count();
    assert!(payloads < 70, "{payloads} of {}", sent.len());
}
