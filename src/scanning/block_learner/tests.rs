use super::*;
use crate::parameter_analysis::Location;

fn query() -> Param {
    Param::new("q", "a", Location::Query)
}

fn token(text: &str, any_case: bool) -> RefusedToken {
    RefusedToken {
        text: text.to_string(),
        any_case,
        depth: 20,
        len: 100,
        closed: false,
    }
}

fn covers(token: &RefusedToken, payload: &str) -> bool {
    token.covers(&Value::new(&query(), payload).unwrap())
}

fn payload(text: impl Into<String>) -> Payload {
    Payload::new(text.into())
}

fn skip(learner: &mut BlockLearner, param: &Param, text: &str) -> Option<Skip> {
    learner.skip(param, &payload(text))
}

/// A learner past its probes that knows `tokens`.
fn engaged(tokens: Vec<RefusedToken>) -> BlockLearner {
    BlockLearner {
        tokens,
        engaged: true,
        refusals: 1,
        ..BlockLearner::new(true)
    }
}

#[test]
fn a_token_covers_only_the_form_that_was_refused() {
    let exact = token("<svg", false);
    assert!(covers(&exact, "<svg onload=x>"));
    assert!(covers(&exact, "x<svg/onload=x>"));
    for other in [
        "<sVg onload=x>",
        "< svg",
        "<s vg",
        "%253Csvg",
        "&#60;svg",
        "<\u{200b}svg",
    ] {
        assert!(!covers(&exact, other), "{other}");
    }
    // A query value keeps `%XX`, so this one is the same request.
    assert!(covers(&exact, "%3Csvg onload=x>"));
    assert!(covers(&token("<svg", true), "<sVg onload=x>"));
}

/// Past an inspection window a refused token passes.
#[test]
fn a_token_covers_neither_deeper_nor_longer_payloads() {
    let token = token("alert", false);
    assert!(covers(&token, &format!("{}alert", "a".repeat(20))));
    assert!(!covers(&token, &format!("{}alert", "a".repeat(21))));
    // Counted as the wire has it: each `<` takes three bytes there.
    assert!(!covers(&token, &format!("{}alert", "<".repeat(7))));
    assert!(covers(&token, &format!("alert{}", "a".repeat(95))));
    assert!(!covers(&token, &format!("alert{}", "a".repeat(96))));
}

#[test]
fn a_value_that_is_not_text_is_never_left_out() {
    let mut learner = engaged(vec![token("alert", true)]);
    let overlong = "alert(1)%c0%bc";
    for _ in 0..3 {
        assert_eq!(skip(&mut learner, &query(), overlong), None);
    }
}

#[test]
fn pieces_are_what_rules_are_written_about() {
    let split = |text: &str| -> Vec<String> {
        pieces(text)
            .into_iter()
            .map(|p| text[p].to_string())
            .collect()
    };
    assert_eq!(
        split("\"><svg/onload =alert(1)></svg>"),
        [
            "\"", ">", "<svg", "/", "onload =", "alert", "(", "1", ")", ">", "</svg", ">"
        ]
    );
    assert_eq!(
        split("javascript:&#97;lert`1`<!--%3C é"),
        [
            "javascript:",
            "&#97;",
            "lert",
            "`",
            "1",
            "`",
            "<!--",
            "%3C",
            " ",
            "é"
        ]
    );
    assert_eq!(split("on=1 one=2"), ["on", "=", "1", " ", "one", "=", "2"]);
}

#[test]
fn a_probe_changes_case_and_touches_nothing_but_letters_and_digits() {
    for text in ["onerror=", "oNeRrOr=", "OnErRoR=", "ALERT", "<sVg", "x"] {
        let other = scramble_case(text);
        assert_ne!(other, text);
        assert!(other.eq_ignore_ascii_case(text));
    }
    let probe = embed("<svg", 40, 300);
    assert_eq!(probe.find("<svg"), Some(40));
    assert_eq!(probe.len(), 300);
    assert!(
        probe
            .replace("<svg", "")
            .chars()
            .all(|c| c.is_ascii_alphanumeric())
    );
    assert!(embed("<svg", 0, 0).find("<svg") >= Some(6));
}

/// Refused payloads that repeat what was sent are left out; one with a new piece
/// is not, and neither is every fiftieth.
#[test]
fn what_is_left_out_keeps_a_sample() {
    let mut learner = engaged(vec![token("alert", true)]);
    let q = query();
    assert_eq!(skip(&mut learner, &q, "<svg onload=alert(1)>"), None);
    assert_eq!(
        skip(&mut learner, &q, "<svg onload=alert(1)>"),
        Some(Skip::Refused)
    );
    // Same pieces, a new neighbourhood.
    assert_eq!(skip(&mut learner, &q, "<svg onload= alert(1)>"), None);
    assert_eq!(skip(&mut learner, &q, "<svg onload=prompt(1)>"), None);
    let sampled = (0..200)
        .filter(|_| skip(&mut learner, &q, "<svg onload=alert(1)>").is_none())
        .count();
    assert_eq!(sampled, 4);
}

#[test]
fn a_sample_that_gets_through_puts_the_payloads_back() {
    let mut learner = engaged(vec![token("onload=", true), token("alert", true)]);
    let q = query();
    let both = "<svg onload=alert(1)>";
    let one = "<svg onload=x>";
    for payload in [both, one, both, one] {
        skip(&mut learner, &q, payload);
    }
    assert_eq!(learner.left_out, [payload(both), payload(one)]);
    learner.observe(&q, "<svg/onload=x>", Verdict::Refused, None, false);
    assert_eq!(learner.take_restored(&q), Default::default());

    learner.observe(&q, "<svg/onload=x>", Verdict::Accepted, None, false);
    let (phase, reflection) = learner.take_restored(&q);
    // `both` is still covered by the other token.
    assert_eq!((phase, reflection.len()), (vec![payload(one)], 0));
    assert_eq!(learner.left_out, [payload(both)]);
    assert_eq!(skip(&mut learner, &q, one), None);
}

#[test]
fn a_family_is_recognised_by_encoding_it_again() {
    use crate::encoding::*;
    let payload = "<svg onload=alert(1)>";
    let family = |value: &str| {
        Family::of(value).map(|(family, decoded)| {
            assert_eq!(decoded, payload);
            family
        })
    };
    assert_eq!(family(&html_entity_encode(payload)), Some(Family::Entity));
    assert_eq!(
        family(&html_entity_zero_padded_encode(payload)),
        Some(Family::PaddedEntity)
    );
    assert_eq!(family(&repeat_url_encode(payload, 2)), Some(Family::Url(2)));
    for mixed in [
        payload,
        "<svg onload=&#97;lert(1)>",
        "&#x003c;svg onload=alert(1)>",
        "%3Csvg onload=alert(1)>",
        "％3C",
    ] {
        assert!(Family::of(mixed).is_none(), "{mixed}");
    }
}

#[test]
fn only_an_unchanged_echo_in_text_proves_an_encoding_inert() {
    let plain = "<svg onload=alert(1)>";
    let entity = crate::encoding::html_entity_encode(plain);
    let url = crate::encoding::repeat_url_encode(plain, 2);
    let once = crate::encoding::repeat_url_encode(plain, 1);
    let inert =
        |family: Family, value: &str, body: &str| family.echoed_undecoded(value, plain, body);
    assert!(inert(Family::Entity, &entity, &format!("<p>{entity}</p>")));
    assert!(inert(
        Family::Entity,
        &entity,
        &format!("<p>{}</p>", entity.replace('&', "&amp;"))
    ));
    assert!(inert(Family::Url(2), &url, &format!("<p>{url}</p>")));

    for (why, family, value, body) in [
        (
            "cut short",
            Family::Entity,
            &entity,
            format!("<p>{}</p>", &entity[..40]),
        ),
        (
            "decoded",
            Family::Entity,
            &entity,
            format!("<p>{plain}</p>"),
        ),
        (
            "decoded and escaped",
            Family::Entity,
            &entity,
            "<p>&lt;svg onload=alert(1)&gt;</p>".into(),
        ),
        (
            "also decoded",
            Family::Entity,
            &entity,
            format!("<p>{entity}</p>{plain}"),
        ),
        (
            "one layer less",
            Family::Url(2),
            &url,
            format!("<p>{url}</p>{once}"),
        ),
        (
            "attribute",
            Family::Entity,
            &entity,
            format!("<a title='a>b' href='{entity}'>"),
        ),
        (
            "script",
            Family::Url(2),
            &url,
            format!("<script>x='<p>{url}'</script>"),
        ),
    ] {
        assert!(!inert(family, value, &body), "{why}");
    }
}

/// Every echo counts, whatever the ones before it looked like.
#[test]
fn a_later_echo_in_a_tag_or_script_is_seen() {
    let value = crate::encoding::html_entity_encode("<svg onload=alert(1)>");
    let inert = |rest: &str| are_plain_text(&format!("<p>{value}</p>{rest}"), &value);
    for text in [
        "".to_string(),
        format!("{value}{value}"),
        format!("<SCRIPT>x</SCRIPT>{value}"),
        format!("<a title='>'>{value}"),
    ] {
        assert!(inert(&text), "{text}");
    }
    for hidden in [
        format!("<a href='{value}'>"),
        format!("<a title='>' href='{value}'>"),
        format!("<a {value} {value}>"),
        format!("<SCRIPT>x='{value}'</SCRIPT>"),
        format!("<script>x='<p>';</p>{value}</script>"),
        format!("<script>a</script><script>{value}</script>"),
    ] {
        assert!(!inert(&hidden), "{hidden}");
    }
}

/// The body used to be copied for every echo in it, which is minutes here.
#[test]
fn many_echoes_in_a_large_page_are_read_in_one_pass() {
    let plain = "<svg onload=alert(1)>";
    let value = crate::encoding::html_entity_encode(plain);
    let started = std::time::Instant::now();
    for echo in [format!("<p>{value}</p>"), format!("{value} ")] {
        let body = echo.repeat(4_000_000 / echo.len());
        assert!(Family::Entity.echoed_undecoded(&value, plain, &body));
    }
    assert!(started.elapsed() < std::time::Duration::from_secs(20));
}

#[test]
fn a_family_is_left_out_after_enough_proof_and_kept_after_one_exception() {
    let q = query();
    let encode = crate::encoding::html_entity_encode;
    let feed = |learner: &mut BlockLearner, plain: &str| {
        let value = encode(plain);
        let body = format!("<p>{value}</p>");
        learner.observe(&q, &value, Verdict::Accepted, Some(&body), false);
    };
    let mut learner = engaged(Vec::new());
    for _ in 1..FAMILY_PROOFS {
        feed(&mut learner, "<svg onload=alert(1)>");
    }
    let repeat = encode("<svg>");
    assert_eq!(skip(&mut learner, &q, &repeat), None);
    feed(&mut learner, "<svg onload=alert(1)>");
    assert_eq!(
        skip(&mut learner, &q, &repeat),
        Some(Skip::Undecoded { reflected: false })
    );
    // `"` was never seen to come back undecoded.
    let quoted = encode("\"><svg>");
    assert_eq!(learner.cover(&q, &Value::new(&q, &quoted).unwrap()), None);
    // Other families, and parameters known to be decoded, are not concerned.
    assert_eq!(
        skip(
            &mut learner,
            &q,
            &crate::encoding::repeat_url_encode("<svg>", 2)
        ),
        None
    );
    let decoded = Param {
        pre_encoding: Some("2url".to_string()),
        ..query()
    };
    assert_eq!(
        learner.cover(&decoded, &Value::new(&decoded, &repeat).unwrap()),
        None
    );

    let body = "<p><svg onload=confirm(1)></p>";
    let value = encode("<svg onload=confirm(1)>");
    learner.observe(&q, &value, Verdict::Accepted, Some(body), false);
    assert_eq!(learner.take_restored(&q).0, [payload(repeat.clone())]);
    for _ in 0..FAMILY_PROOFS {
        feed(&mut learner, "<svg onload=alert(1)>");
    }
    assert_eq!(skip(&mut learner, &q, &repeat), None);
}

/// Pieces that passed are not asked about, joined ones only when each half did.
#[test]
fn tokens_are_chosen_from_what_is_still_to_be_sent() {
    let q = query();
    let unsent: Vec<Payload> = (0..40)
        .map(|i| {
            payload(format!(
                "<svg onload={}(1)>",
                if i % 3 == 0 { "confirm" } else { "alert" }
            ))
        })
        .collect();
    let choose = |learner: &BlockLearner, shared: &[RefusedToken]| -> Vec<String> {
        let (chosen, ..) = learner.choose(&q, &unsent, shared, 5);
        chosen.into_iter().map(|c| c.text).collect()
    };
    let mut learner = engaged(Vec::new());
    // Either is in all of them, so one is enough.
    assert_eq!(choose(&learner, &[]).len(), 1);
    for fine in ["<svg", "onload=", "<", ">", "(", ")"] {
        learner.not_refused(fine);
    }
    let (chosen, depth, len) = learner.choose(&q, &unsent, &[], 5);
    assert_eq!(
        (&*chosen[0].text, chosen[0].in_context()),
        ("alert", "=alert(".into())
    );
    // Probes reach as deep and as far as the payloads they speak for.
    assert_eq!(depth, wire_len("<svg onload="));
    assert_eq!(len, wire_len("<svg onload=confirm(1)>"));
    // One refused on another parameter comes first, if it occurs here at all.
    let shared = [token("prompt", false), token("confirm", true)];
    assert_eq!(choose(&learner, &shared)[0], "confirm");
    for fine in ["alert", "confirm"] {
        learner.not_refused(fine);
    }
    let joined = choose(&learner, &[]);
    assert!(
        !joined.is_empty() && joined.iter().all(|t| pieces(t).len() == 2),
        "{joined:?}"
    );
}

/// A page that writes every value in lowercase refuses no word for that.
#[test]
fn another_case_is_no_change() {
    use crate::parameter_analysis::{FilterFingerprint, InjectionContext, Location};
    let param = Param {
        injection_context: Some(InjectionContext::Html(None)),
        filter: Some(FilterFingerprint::from_segment("<>", &['<', '>'])),
        ..Param::new("q", "a", Location::Query)
    };
    let check = FilterCheck::new(&param).unwrap();
    let page = "<p></title><img src=x onerror=alert(1)></p>";
    assert!(!check.is_changed("</tiTle><IMG src=x onerror=alert(1)>", page));
    let answer = "<p></title><img<q7z></p>";
    assert_eq!(check.verdict("</tiTle><IMG", answer), Verdict::Accepted);
    assert!(check.is_changed("</tiTle><IMG src=x onerror=confirm(1)>", page));
}

/// The input loses the word and the text loses the element, so no copy shows both.
#[test]
fn a_copy_without_the_sentinel_tells_nothing_of_the_word() {
    use crate::parameter_analysis::{FilterFingerprint, InjectionContext, Location};
    let check = FilterCheck::new(&Param {
        injection_context: Some(InjectionContext::Html(None)),
        filter: Some(FilterFingerprint::from_segment("<>", &['<', '>'])),
        ..Param::new("q", "a", Location::Query)
    })
    .unwrap();
    let verdict = |page: &str| check.verdict("a onerror= b", page);
    let refused = "<input value=\"a  b<q7z>\">";
    assert_eq!(verdict(refused), Verdict::Refused);
    assert_eq!(
        verdict(&format!("{refused}<p>a onerror= b</p>")),
        Verdict::Unknown
    );
    for escaped in ["&lt;q7z&gt;", "\\u003cq7z\\u003e", "q7z"] {
        assert_eq!(
            verdict(&format!("<p>a onerror= b{escaped}</p>")),
            Verdict::Refused
        );
    }
}

/// `<img` is taken out up to the next `>`, so without one it stays.
#[test]
fn a_tag_that_was_refused_closed_may_pass_open() {
    let img = RefusedToken {
        closed: true,
        ..token("<img", true)
    };
    assert!(covers(&img, "<img src=x onerror=alert(1)>"));
    assert!(!covers(&img, "<img src=x onerror=alert(1)//"));
    assert!(covers(
        &token("<img", true),
        "<img src=x onerror=alert(1)//"
    ));
}
