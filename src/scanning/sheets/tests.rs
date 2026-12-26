use super::*;
use crate::parameter_analysis::Location;
use std::sync::Arc;

fn list(payloads: &[&str]) -> Vec<Payload> {
    payloads.iter().map(|p| Arc::new(p.to_string())).collect()
}

/// Those of `payloads` that are sent on their own on `page`, after `known`.
fn alone_on<'a>(page: &str, known: &[&str], payloads: &[&'a str]) -> Vec<&'a str> {
    let param = Param {
        ways_out: WaysOut::of(page),
        ..Param::new("q", "a", Location::Query)
    };
    let of = |payload: &&str| Traits::of(payload, param.ways_out);
    let mut known: Vec<Traits> = known.iter().map(of).collect();
    let mut alone = vec![false; payloads.len()];
    let harmless = vec![false; payloads.len()];
    split(&param, &list(payloads), (&mut alone, &harmless), &mut known);
    let alone = payloads.iter().zip(alone).filter(|(_, alone)| *alone);
    alone.map(|(payload, _)| *payload).collect()
}

fn page(before: &str, after: &str) -> String {
    use crate::scanning::markers::{close_marker, open_marker};
    format!("{before}{}{}{after}", open_marker(), close_marker())
}

#[test]
fn a_payload_with_a_sign_of_its_own_is_sent_alone() {
    let text = page("<p>", "</p>");
    let known = ["<svg onload=alert(1)>"];
    let more = ["<svg onload=alert(1) class=dlx1>", "<svg/onload=alert(1)>"];
    assert_eq!(alone_on(&text, &known, &more), [more[1]]);
    // A shorter one may be within a limit that the others are not.
    let shorter = ["<a onload=alert(1)>", "<svg class=dlx1 onload=alert(1)>"];
    assert_eq!(alone_on(&text, &known, &shorter), [shorter[0]]);
    // What a filter does for a sign says nothing of a payload without it, and one sign
    // stands for all that are not ASCII.
    let known = ["<svg onload=alert\u{30a6}(1)>"];
    let others = [
        "<svg onload=alert(1) class=dlx1>",
        "<svg onload=alert\u{d558}(1) class=dlx1>",
    ];
    assert_eq!(alone_on(&text, &known, &others), [others[0]]);
}

#[test]
fn a_filter_sees_what_a_query_has_encoded() {
    let text = page("<p>", "</p>");
    let encoded = |payload| urlencoding::encode(payload).into_owned();
    let more = encoded("<svg onload=alert(1) class=dlx1>");
    assert_eq!(
        alone_on(&text, &["<svg onload=alert(1)>"], &[&more]),
        [""; 0]
    );
    // The shorter one has a sign that the other has not.
    let quoted = encoded("<svg onload=\"alert(1)\">");
    assert_eq!(alone_on(&text, &[], &[&more, &quoted]).len(), 2);
}

#[test]
fn a_payload_with_words_of_its_own_is_sent_alone() {
    let text = page("<p>", "</p>");
    let known = ["<svg onload=alert(1)>"];
    // Nothing is longer or has fewer signs, but a list of words may not know them.
    for (payload, is_alone) in [
        ("<svg onload=alert(1) class=dlx1234>", false),
        ("<svg onload=alert(1) onclick=confirm(1)>", false),
        ("<svg onbegin=top[8](1) class=dlx1234>", true),
        ("<details open ontoggle=alert(1) class=dlx1234>", true),
        ("<b title=1234567890 class=dlx1234 (1)>", false),
    ] {
        let alone = alone_on(&text, &known, &[payload]);
        assert_eq!(alone.len(), usize::from(is_alone), "{payload}");
    }
    // The one with the fewest words speaks for those with more.
    let more = [
        "<img src=x onerror=confirm(1) class=dlx1>",
        "<img src=x onfoo=1 onerror=(1) class=dlx1>",
    ];
    assert_eq!(alone_on(&text, &known, &more), [more[1]]);
}

#[test]
fn only_what_leads_out_of_the_same_place_speaks_for_a_payload() {
    let script = page("<script>var q=\"", "\";</script>");
    let in_string = "\"-(document.body.innerHTML='<img/src=x onerror=alert(1)>')-\"";
    let out = "</script><img/src=x onerror=alert(1) class=\"dlx1234567890()-.'\">";
    assert_eq!(alone_on(&script, &[in_string], &[out]), [out]);
    let shorter = "</script><img src=x onerror=alert(1)>";
    assert!(
        alone_on(&script, &[shorter], &[out]).contains(&out),
        "its signs"
    );
    // One that does not get out needs no request, and speaks for no other.
    let quoted = page("<input value='", "'>");
    let (inert, quote) = ("<svg onload=alert(1)>", "' onfocus=alert(1) autofocus x='");
    assert_eq!(alone_on(&quoted, &[], &[inert]), [""; 0]);
    assert_eq!(alone_on(&quoted, &["\"=(1)"], &[quote]), [quote]);
    // Once the server has decoded it, it does.
    let encoded = "&#x27; onfocus=alert(1) autofocus x=&#x27;";
    assert_eq!(alone_on(&quoted, &[], &[encoded]), [encoded]);
}

/// In a regex nothing is known of the ways out. What comes back as it was sent, and is
/// harmless there, says nothing of a payload that ends the script.
#[test]
fn a_value_that_ends_nothing_speaks_for_no_other() {
    let regex = page("<script>var q=/", "/;</script>");
    assert_eq!(WaysOut::of(&regex), None);
    let out = "</script><svg onload=alert`1`>";
    assert_eq!(alone_on(&regex, &["alert`1`"], &[out]), [out]);
    let same = "</script><svg id=dlx1 onload=alert`1`>";
    assert_eq!(alone_on(&regex, &[out], &[same]), [""; 0]);
}

#[test]
fn an_address_is_spoken_for_by_another_only() {
    let link = page("<a href=\"/list/", "\">x</a>");
    let quote = "\":(1)alert";
    let address = "javascript:alert(1)//\"";
    assert_eq!(alone_on(&link, &[quote], &[address]), [address]);
    assert_eq!(
        alone_on(&link, &["javascript:alert(1)//\""], &[address]),
        [""; 0]
    );
}

#[test]
fn sheets_hold_every_payload_once_and_no_more_than_a_query_takes() {
    let payloads: Vec<String> = (0..120)
        .map(|n| format!("<svg onload=alert({n}) class=dlx12345678>"))
        .chain(["<title>".to_string(), "\u{d558}".repeat(900)])
        .collect();
    let payloads = list(&payloads.iter().map(String::as_str).collect::<Vec<_>>());
    // A value may go out in an encoding that makes it longer.
    for encoding in [None, Some("2url".to_string()), Some("2base64".to_string())] {
        let param = Param {
            pre_encoding: encoding,
            ..Param::new("q", "a", Location::Query)
        };
        let sheets = sheets_of(&param, &payloads, false);
        let mut sent: Vec<usize> = Vec::new();
        for sheet in &sheets {
            let value = crate::encoding::pre_encoding::apply_pre_encoding(
                &sheet.value,
                &param.pre_encoding,
            );
            let length = urlencoding::encode(&value).len();
            assert!(
                length <= SHEET_LENGTH + 20 || sheet.payloads.len() == 1,
                "{length}"
            );
            let parts = sheet.payloads.iter().map(|&at| payloads[at].as_str());
            let parts: Vec<&str> = parts.collect();
            assert_eq!(sheet.value, parts.join(" "));
            sent.extend(&sheet.payloads);
        }
        assert_eq!(sent[121], 120, "nothing stands behind <title>");
        sent.sort_unstable();
        assert_eq!(sent, Vec::from_iter(0..payloads.len()));
    }
    let query = Param::new("q", "a", Location::Query);
    let sheets = sheets_of(&query, &payloads, false);
    assert!(sheets.len() < 8, "{}", sheets.len());
}

#[test]
fn what_hides_the_next_payload_is_known() {
    for payload in [
        "<svg onload=\"alert(1)>",
        "' onclick=alert(1) x=",
        "<img src=x onerror=alert(1)//",
        "<!--",
        "<title><p>",
        "</title><script>alert(1)",
        "<sTyle>",
    ] {
        assert!(hides_what_follows(payload), "{payload}");
    }
    for payload in [
        "<svg onload=alert(1)>",
        "</title><script>alert(1)</script>",
        "\"><p title=\"x'y'\" id=\"\">\"",
        "alert(1)",
        "",
    ] {
        assert!(!hides_what_follows(payload), "{payload}");
    }
}

#[test]
fn a_payload_is_judged_by_the_marks_around_it() {
    let payloads = list(&["<a>", "<b>", "<i title='", "<p>"]);
    let sheets = sheets_of(&Param::new("q", "a", Location::Query), &payloads, true);
    assert_eq!(sheets.len(), 1);
    let value = "zq00qz <a> zq01qz <b> zq02qz <p> zq03qz <i title=' zq04qz";
    assert_eq!(sheets[0].value, value);
    let harmless = |page: &str, copies| {
        let mut found = Vec::from_iter(sheets[0].between_marks(page, copies));
        found.sort_unstable();
        found
    };
    let page = |shown: &str| format!("<p>{shown}</p>");
    let without_tags = "zq00qz  zq01qz  zq02qz  zq03qz ";
    assert_eq!(harmless(&page(without_tags), 1), [0, 1, 3]);
    assert_eq!(harmless(&page(&without_tags.to_uppercase()), 1), [0, 1, 3]);
    // One copy may have less, or may not be there at all.
    let two = |other: &str| page(without_tags) + &page(other);
    assert_eq!(harmless(&two(without_tags), 2), [0, 1, 3]);
    assert_eq!(harmless(&two("zq00qz  zq01qz  zq03qz"), 2), [0]);
    assert_eq!(harmless(&two("zq00qz"), 2), [0; 0]);
    assert_eq!(harmless(&page(without_tags), 2), [0; 0]);
    // What stands before or behind a mark that is gone may be a part of the payload.
    assert_eq!(harmless(&page("zq00qz  zq02qz  zq03qz  zq04qz"), 1), [2, 3]);
    assert_eq!(harmless(&page("zq01qz  zq02qz"), 1), [0; 0]);
    assert_eq!(harmless("<p></p>", 1), [0; 0]);
}
