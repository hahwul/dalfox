use super::*;
use crate::parameter_analysis::Location;
use std::sync::Arc;

fn list(payloads: &[&str]) -> Vec<Payload> {
    payloads.iter().map(|p| Arc::new(p.to_string())).collect()
}

type Is = fn(&Payload) -> bool;

/// No payload is free to judge, and none is stale.
const NONE: (Is, Is) = (|_| false, |_| false);

#[test]
fn one_payload_of_each_shape_goes_first_and_the_rest_keeps_its_order() {
    let filler: Vec<String> = (0..FIRST_PAYLOADS)
        .map(|i| format!("<svg onload=alert({i})>"))
        .collect();
    let mut all: Vec<&str> = filler.iter().map(String::as_str).collect();
    all.extend([
        "<svg onload=confirm(1)>",
        "<img src=x title=long onerror=alert(1)>",
        "<img src=x onerror=alert(1)>",
        "\"><svg onload=alert(1)>",
        "<svg/onload=alert(1)>",
        "<svg onload=confirm(2)>",
        "javascript:alert(1)",
        "javascript:alert(2)",
        "java\tscript:alert(1)",
        "<svg onbegin=top[8](1)>",
        "%3Csvg%20onload=alert(1)%3E",
        "%22%3E%3Csvg%20onload=alert(1)%3E",
    ]);
    let mut payloads = list(&all);
    let mut proof = ShapeProof::plan(
        &mut payloads,
        Seen::default(),
        &ShapeCache::default(),
        NONE,
        false,
    );
    let after: Vec<&str> = payloads[FIRST_PAYLOADS..]
        .iter()
        .map(|p| p.as_str())
        .collect();
    assert_eq!(
        after,
        [
            "<svg onload=confirm(1)>",
            // The shorter one.
            "<img src=x onerror=alert(1)>",
            "\"><svg onload=alert(1)>",
            "<svg/onload=alert(1)>",
            "javascript:alert(1)",
            "java\tscript:alert(1)",
            "<svg onbegin=top[8](1)>",
            // Out of an attribute as well, once decoded.
            "%3Csvg%20onload=alert(1)%3E",
            "%22%3E%3Csvg%20onload=alert(1)%3E",
            "<img src=x title=long onerror=alert(1)>",
            "<svg onload=confirm(2)>",
            "javascript:alert(2)",
        ]
    );
    let end = FIRST_PAYLOADS + 9;
    (0..end).for_each(|_| proof.observe(Some(true)));
    assert_eq!(proof.batch_limit(0, payloads.len()), end);
    assert!(!proof.complete(end - 1));
    assert!(proof.complete(end));
}

#[test]
fn a_batch_ends_where_the_rest_may_go_into_sheets() {
    let mut payloads = list(&["<svg onload=alert(1)>"; FIRST_PAYLOADS]);
    let more = [
        "<b x=1>",
        "<i y=1>",
        "<p>",
        "<img src=x onerror=alert(1) class=dlx1>",
        "<a href=\"x\" onfocus='alert(1)'>",
        "<video src=x onerror=alert(1) class=dlx1>",
    ];
    payloads.extend(list(&more));
    let samples = payloads.len();
    payloads.extend(list(&["<img src=x onerror=alert(1) class=dlx2>"]));
    let mut proof = ShapeProof::plan(
        &mut payloads,
        Seen::default(),
        &ShapeCache::default(),
        NONE,
        false,
    );
    let before = payloads.clone();
    proof.split(&Param::new("q", "a", Location::Query), &mut payloads);
    // The shortest one, and those with a sign or a word that the others do not have.
    let alone = samples - 3;
    let sorted = [more[2], more[4], more[5], more[0], more[1], more[3]];
    assert_eq!(payloads[FIRST_PAYLOADS..samples], list(&sorted));
    assert_eq!(payloads[samples..], before[samples..]);
    assert_eq!(proof.batch_limit(0, payloads.len()), alone);
    assert_eq!(proof.take_for_sheets(alone - 1), None);
    proof.note_answer(true, true);
    assert_eq!(proof.take_for_sheets(alone), Some((alone..samples, true)));
    assert_eq!(proof.take_for_sheets(alone), None, "given once");
    assert_eq!(proof.batch_limit(alone, payloads.len()), samples);

    // Where something is taken out, the sheets need marks, and one that was refused speaks
    // for no other: then all of them are sent.
    for (took, limit, sheets) in [
        (true, alone, Some((alone..samples, false))),
        (false, samples, None),
    ] {
        let mut payloads = before.clone();
        let mut proof = ShapeProof::plan(
            &mut payloads,
            Seen::default(),
            &ShapeCache::default(),
            NONE,
            false,
        );
        proof.split(&Param::new("q", "a", Location::Query), &mut payloads);
        proof.note_answer(true, true);
        proof.note_answer(false, took);
        proof.note_answer(true, true);
        assert_eq!(proof.batch_limit(0, payloads.len()), limit);
        assert_eq!(proof.take_for_sheets(alone), sheets);
        assert_eq!(proof.take_for_questions(alone), None);
        assert_eq!(proof.batch_limit(alone, payloads.len()), samples);
    }
}

#[test]
fn one_live_answer_ends_the_proof_for_good() {
    let mut payloads = list(&["<svg onload=alert(1)>", "<img src=x>"]);
    let mut proof = ShapeProof::plan(
        &mut payloads,
        Seen::default(),
        &ShapeCache::default(),
        NONE,
        false,
    );
    proof.observe(Some(true));
    assert!(proof.holds);
    proof.observe(Some(false));
    proof.observe(Some(true));
    assert!(!proof.complete(2));
    assert_eq!(proof.batch_limit(0, 9), 9);
    assert!(!ShapeProof::default().complete(9));
}

#[test]
fn the_next_phase_sends_only_what_is_new() {
    let mut payloads = list(&["<svg onload=alert(1)>", "<img src=x>"]);
    let mut seen = ShapeProof::plan(
        &mut payloads,
        Seen::default(),
        &ShapeCache::default(),
        NONE,
        false,
    );
    assert!(
        ShapeProof::plan(
            &mut payloads,
            Seen::default(),
            &ShapeCache::default(),
            NONE,
            false,
        )
        .into_seen(1)
        .shapes
        .is_empty()
    );
    (0..2).for_each(|_| seen.observe(Some(true)));
    let seen = seen.into_seen(2);
    let mut next = list(&["<svg onload=alert(2)>", "<b>", "<img src=z>", "<img src=y>"]);
    let free = |p: &Payload| p.as_str() == "<img src=z>";
    let mut failed = next.clone();
    let proof = ShapeProof::plan(
        &mut next,
        seen.clone(),
        &ShapeCache::default(),
        (free, |_| false),
        false,
    );
    assert_eq!(proof.samples_end, 2);
    assert_eq!(next[0].as_str(), "<b>");
    assert_eq!(next[1].as_str(), "<img src=z>");
    // After a proof that failed, the free one stays where it was.
    let at = failed.iter().position(free);
    let proof = ShapeProof::plan(
        &mut failed,
        seen,
        &ShapeCache::default(),
        (free, |_| false),
        true,
    );
    assert!(!proof.holds);
    assert_eq!(proof.samples_end, 1);
    assert_eq!(failed[0].as_str(), "<b>");
    assert_eq!(failed.iter().position(free), at);
}

#[test]
fn a_sign_that_was_taken_out_is_told_from_an_escaped_one() {
    let payload = "\"><svg onload=alert(1)>";
    for body in [
        "<p>\"><svg onload=alert(1)></p>",
        "<p>&quot;&gt;&lt;svg onload=alert(1)&gt;</p>",
        r#"<script>q = "\x22\u003e\u003csvg onload=alert(1)\x3e"</script>"#,
        "<a href=\"?q=%22%3E%3Csvg%20onload%3Dalert(1)%3E\">",
    ] {
        assert!(is_all_there(body, payload), "{body}");
    }
    for body in [
        "",
        "<p>svg onload=alert(1)</p>",
        "<p>&quot;&gt;svg onload=alert(1)&gt;</p>",
    ] {
        assert!(!is_all_there(body, payload), "{body}");
    }
    let quoted = r#"<img title="a\b">"#;
    assert!(is_all_there(r#"cb({"q":"<img title=\"a\\b\">"})"#, quoted));
    assert!(!is_all_there(r#"cb({"q":"<img title=a\\b>"})"#, quoted));
    // The page may have decoded it, or escaped the `&` of an encoded one.
    assert!(is_all_there("<p>&quot; x</p>", "%22 x"));
    assert!(is_all_there("<p>&amp;#x22; x</p>", "&#x22; x"));
    // In a long page, next to letters of more than a byte, and behind many of the same word.
    let long = "é<b title='onload'>".repeat(40);
    for around in ["é".repeat(5000), long] {
        let page = format!("{around}&lt;svg onload=alert(1)&gt;{around}");
        assert!(is_all_there(&page, "<svg onload=alert(1)>"));
        assert!(!is_all_there(&page, "<svg onload=alert(2)>"));
    }
    // The code of it is encoded, and the page shows it so or decoded.
    for body in ["<p>&lt;a&gt;&#97;lert(1)</p>", "<p>&lt;a&gt;alert(1)</p>"] {
        assert!(is_all_there(body, "<a>&#97;lert(1)"), "{body}");
    }
}

#[test]
fn letters_are_found_whatever_became_of_the_rest() {
    let payload = "\"><svg onload=alert(1) class=dlx1>";
    for body in [
        "<p>&quot;&gt;&lt;svg onload=alert(1) class=dlx1&gt;</p>",
        r#"<script>q = "\"\u003e\u003csvg onload=alert(1) class=dlx1\u003e"</script>"#,
        r#"<script>q = "\x22\x3e\x3csvg onload\x3dalert(1) class=dlx1"</script>"#,
        "<p>svg onload=alert(1) class=dlx1</p>",
        "<a href=\"?q=%22%3E%3Csvg%20onload%3Dalert(1)%20class%3Ddlx1%3E\">",
        "<p>&quot;&gt;&lt;SVG ONLOAD=ALERT(1) CLASS=DLX1&gt;</p>",
    ] {
        assert!(0 < whole_copies(body, payload), "{body}");
    }
    for body in [
        "",
        "<p>blocked</p>",
        // A word was taken out, or all of the tag.
        "<p>&quot;&gt;&lt;svg =alert(1) class=dlx1&gt;</p>",
        "<p>\"></p>",
        // Cut off.
        "<p>&quot;&gt;&lt;svg onload=ale</p>",
    ] {
        assert!(0 == whole_copies(body, payload), "{body}");
    }
    // Decoded by the server, once or twice.
    assert!(0 < whole_copies("<p>&lt;svg onload</p>", "%3Csvg%20onload"));
    assert!(0 < whole_copies("<p>&lt;svg onload</p>", "%253Csvg%2520onload"));
    assert!(0 < whole_copies("<p>&amp;#x3c;svg</p>", "&#x3c;svg"));
    // There is nothing to look for.
    assert!(0 == whole_copies("<p>x</p>", "\"-[]"));
}

#[test]
fn escapes_at_the_end_or_broken_are_kept_as_they_are() {
    for text in ["\\", "%", "%zz", "\\u12", "\\x", "a\\é", "%é"] {
        let _ = decode_escapes(text);
    }
    assert_eq!(decode_escapes("a\\u003cb\\nc%3Dd"), "a<b c=d");
    // A letter that is not ASCII takes more than one byte.
    assert_eq!(
        decode_escapes("%ED%95%98%e3%82%a6%F0%9F%98%80%3c"),
        "하ウ😀<"
    );
    // Bytes that are no UTF-8 stand for themselves.
    assert_eq!(decode_escapes("%E9t%C3%A9%ED%95x%f"), "étéí\u{95}x f");
}

#[test]
fn every_copy_of_a_page_is_counted() {
    let payload = "\"><svg onload=alert(1) class=dlx1>";
    let slug = "svg-onload-alert-1-class-dlx1";
    let escaped = "&quot;&gt;&lt;svg onload=alert(1) class=dlx1&gt;";
    let link = "%22%3E%3Csvg%20onload%3Dalert(1)%20class%3Ddlx1%3E";
    let page =
        |filtered: &str| format!("<body class={slug}><p>{filtered}</p><a href=\"?q={link}\">2</a>");
    assert_eq!(whole_copies(&page(escaped), payload), 3);
    assert_eq!(
        whole_copies(&page("&quot;&gt;&lt;svg =alert(1)"), payload),
        2
    );
    // An encoded payload that one copy has as it is and another one decoded.
    let encoded = "%22%3E%3Csvg%20onload=alert(1)%3E";
    let page = "<p>&lt;svg onload=alert(1)&gt;</p><p>%22%3E%3Csvg%20onload=alert(1)%3E</p>";
    assert_eq!(whole_copies(page, encoded), 2);
    // A slug without the letters that are not ASCII.
    let page = "<p>\u{ff1c}svg onload=alert(1)&gt;</p><p>svg-onload-alert-1</p>";
    assert_eq!(
        whole_copies(page, "\u{ff1c}\u{d55c}svg onload=alert(1)>"),
        2
    );
}

/// Each part is in another sample, but every one of those has a word that is on a
/// block list.
#[test]
fn a_payload_without_any_usual_word_is_a_sample() {
    let mut payloads = list(&["<svg onload=alert(1)>"; FIRST_PAYLOADS]);
    payloads.extend(list(&[
        "<svg onbegin=alert(1)>",
        "<svg onload=top[8](1)>",
        "<marquee onload=alert(1)>",
        "<marquee  onbegin=top[8](1)>",
        "<svg/onload=alert(1)>",
        "<marquee/onbegin=top[8](1)>",
        "<svg onbegin=top[9](1)//>",
        "<svg onbegin=top[9](1)///>",
    ]));
    let proof = ShapeProof::plan(
        &mut payloads,
        Seen::default(),
        &ShapeCache::default(),
        NONE,
        false,
    );
    let samples: Vec<&str> = payloads[..proof.samples_end]
        .iter()
        .map(|p| p.as_str())
        .collect();
    for wanted in [
        "<marquee  onbegin=top[8](1)>",
        "<marquee/onbegin=top[8](1)>",
        "<svg onbegin=top[9](1)//>",
    ] {
        assert!(samples.contains(&wanted), "{wanted} not in {samples:?}");
    }
    assert!(!samples.contains(&"<svg onbegin=top[9](1)///>"));
}

#[test]
fn payloads_put_in_are_extra_and_end_the_proof() {
    let filler: Vec<String> = (0..FIRST_PAYLOADS + 5)
        .map(|i| format!("<svg onload=alert({i})>"))
        .collect();
    let mut all: Vec<&str> = filler.iter().map(String::as_str).collect();
    all.push("<b onclick=confirm`1`>");
    let mut payloads = list(&all);
    let shapes = ShapeCache::default();
    let mut proof = ShapeProof::plan(&mut payloads, Seen::default(), &shapes, NONE, false);
    assert!(proof.holds);
    let extra = |proof: &ShapeProof| -> Vec<usize> {
        (0..all.len()).filter(|&at| proof.is_extra(at)).collect()
    };
    let before = extra(&proof);
    assert!(!before.is_empty() && !before.contains(&2));
    proof.make_room(2, 2);
    assert!(!proof.holds);
    let after = before.iter().map(|&at| if at < 2 { at } else { at + 2 });
    let mut expected: Vec<usize> = after.chain([2, 3]).collect();
    expected.sort_unstable();
    assert_eq!(extra(&proof), expected);
}

/// Under `--sxss` a page may show what another parameter left there.
#[test]
fn a_payload_that_tells_nothing_is_the_last_choice() {
    fn plan_with(payloads: &mut Vec<Payload>, stale: fn(&Payload) -> bool) -> ShapeProof {
        let shapes = ShapeCache::default();
        ShapeProof::plan(
            payloads,
            Seen::default(),
            &shapes,
            (|_| false, stale),
            false,
        )
    }
    let plan = |payloads: &mut Vec<Payload>| plan_with(payloads, |_| false);
    let filler: Vec<String> = (0..FIRST_PAYLOADS)
        .map(|i| format!("<svg onload=alert({i})>"))
        .collect();
    let mut all: Vec<&str> = filler.iter().map(String::as_str).collect();
    let (short, long) = ("<b onclick=alert(1)>", "<b title=long onclick=alert(1)>");
    all.extend([short, long]);
    let mut payloads = list(&all);
    plan(&mut payloads);
    assert_eq!(payloads[FIRST_PAYLOADS].as_str(), short);
    let mut payloads = list(&all);
    let mut proof = plan_with(&mut payloads, |p| p.as_str() == "<b onclick=alert(1)>");
    assert_eq!(payloads[FIRST_PAYLOADS].as_str(), long);
    for _ in 0..payloads.len() {
        proof.observe(None);
    }
    assert!(!proof.complete(payloads.len()));
    assert!(!proof.holds);

    let mut proof = plan(&mut payloads);
    for told in 0..payloads.len() {
        proof.observe((told % 3 != 0).then_some(true));
    }
    assert!(proof.complete(payloads.len()));
}

/// A filter that changes a sign once leaves the second one in a payload.
#[test]
fn a_sign_that_came_back_is_told_from_the_ones_of_the_page() {
    let changed = [('<', false), ('"', false)];
    let payload = "\"><svg onload=alert(1)><img src=x onerror=alert(1)>";
    let once = |sign: char, with: &str| payload.replacen(sign, with, 1);
    assert!(sign_came_back(&once('<', "&lt;"), payload, &changed));
    let all = payload.replace('<', "&lt;").replace('"', "&quot;");
    assert!(!sign_came_back(&all, payload, &changed));
    // The page has the same signs, but not at the code of the payload.
    let page = format!("<b title=\"x\">{all}</b><img src=x.png>");
    assert!(!sign_came_back(&page, payload, &changed));
    // A sign that the filter leaves alone says nothing.
    assert!(!sign_came_back(payload, payload, &[('\'', false)]));
    // Nor does a closing tag, which the page may have as well.
    let closing = "<script>alert(1)</script>";
    let page = "&lt;script&gt;alert(1)&lt;/script&gt;<script></script>";
    assert!(!sign_came_back(page, closing, &changed));
    let page = "&lt;script&gt;alert(1)</script>";
    assert!(sign_came_back(page, closing, &changed));
    // One that is sent encoded is decoded in the page.
    let encoded = urlencoding::encode(payload).into_owned();
    assert!(sign_came_back(&once('<', "&lt;"), &encoded, &changed));
}

#[test]
fn a_raw_angle_got_out_only_where_an_angle_leads_out() {
    let payload = "<svg onload=alert(1)>";
    let sealed = Sealed::of(&format!("<p>{}</p>", markers::open_marker()));
    for (page, is_out) in [
        ("<p>@</p>", true),
        ("<input value='@'>", false),
        ("<input value=\"a @ b\">", false),
        ("<input value='@'><p>@</p>", true),
        ("<input value=@>", true),
        ("<!-- @ -->", false),
        ("<iframe srcdoc='@'></iframe>", true),
        ("<script>var a = \"@\";</script>", false),
        ("<title>@</title>", false),
    ] {
        let body = page.replace('@', payload);
        assert_eq!(!stays_in_place(&body, payload), is_out, "{page}");
        if !is_out {
            assert!(!got_further(&body, payload, sealed), "{page}");
        }
    }
    let quoted = "'><svg onload=alert(1)>";
    assert!(!stays_in_place(
        &format!("<input value='{quoted}'>"),
        quoted
    ));
    // Nothing is known of a page without the payload.
    assert!(!stays_in_place("<p>a</p>", payload));
}

#[test]
fn samples_that_are_refused_for_a_known_reason_need_no_answer() {
    let proof = |answered: usize, explained: usize| {
        let mut payloads = list(&["<svg onload=alert(1)>"; 40]);
        let mut proof = ShapeProof::plan(
            &mut payloads,
            Seen::default(),
            &ShapeCache::default(),
            NONE,
            false,
        );
        proof.samples_end = 20;
        proof.told = answered;
        proof.note_explained(explained);
        proof.has_enough()
    };
    assert!(proof(10, 0));
    assert!(!proof(9, 0));
    assert!(proof(4, 12));
    assert!(!proof(4, 11));
    // Whether the parameter takes anything at all is open.
    assert!(!proof(MIN_TOLD - 1, 20));
}

#[test]
fn usual_tags_fit_into_a_short_value() {
    for limit in [30, 40, 200] {
        let (values, [before, behind]) = short_markup(limit);
        let written = |value: &String| value.replace('<', "&lt;").len();
        assert!(values.iter().all(|value| written(value) <= limit));
        assert!(
            values
                .iter()
                .all(|v| v.starts_with(before) && v.ends_with(behind))
        );
        for name in USUALLY_ALLOWED {
            let tag = format!("<{name}>");
            let found = values.iter().filter(|value| value.contains(&tag)).count();
            assert_eq!(found, 1, "{tag} {limit}");
        }
    }
    assert_eq!(short_markup(200).0.len(), 1);
    assert!(short_markup(8).0.is_empty());
}
