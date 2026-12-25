use super::*;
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
        HashSet::new(),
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
    assert_eq!(proof.batch_limit(payloads.len()), end);
    assert!(!proof.complete(end - 1));
    assert!(proof.complete(end));
}

#[test]
fn one_live_answer_ends_the_proof_for_good() {
    let mut payloads = list(&["<svg onload=alert(1)>", "<img src=x>"]);
    let mut proof = ShapeProof::plan(
        &mut payloads,
        HashSet::new(),
        &ShapeCache::default(),
        NONE,
        false,
    );
    proof.observe(Some(true));
    assert!(proof.holds);
    proof.observe(Some(false));
    proof.observe(Some(true));
    assert!(!proof.complete(2));
    assert_eq!(proof.batch_limit(9), 9);
    assert!(!ShapeProof::default().complete(9));
}

#[test]
fn the_next_phase_sends_only_what_is_new() {
    let mut payloads = list(&["<svg onload=alert(1)>", "<img src=x>"]);
    let mut seen = ShapeProof::plan(
        &mut payloads,
        HashSet::new(),
        &ShapeCache::default(),
        NONE,
        false,
    );
    assert!(
        ShapeProof::plan(
            &mut payloads,
            HashSet::new(),
            &ShapeCache::default(),
            NONE,
            false,
        )
        .into_seen(1)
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
        HashSet::new(),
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
    let mut proof = ShapeProof::plan(&mut payloads, HashSet::new(), &shapes, NONE, false);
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
        ShapeProof::plan(payloads, HashSet::new(), &shapes, (|_| false, stale), false)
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
