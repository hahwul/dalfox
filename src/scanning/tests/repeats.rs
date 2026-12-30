use super::request_efficiency::{handler, worker};
use super::*;

const LEN: usize = 200;

/// Payloads that are the same to a filter, with `last` behind them.
fn catalog(last: &str) -> Vec<String> {
    (100..100 + LEN)
        .map(|i| format!("<marquee onstart=alert({i})>"))
        .chain([last.to_string()])
        .collect()
}

/// How many requests a parameter that shows nothing gets, and whether the last payload
/// of the catalog is among them.
async fn scan(last: &str, adjust: fn(&mut ScanWorkerCtx)) -> (usize, bool) {
    let (mut ctx, param, requests, server) = worker(false).await;
    Arc::make_mut(&mut ctx.target).workers = 1;
    adjust(&mut ctx);
    let mut state = ParamScanState {
        asked_for_tags: true,
        ..Default::default()
    };
    let payloads: Vec<_> = catalog(last).into_iter().map(Arc::new).collect();
    ctx.run_reflection_phase(&param, payloads, &[], &mut state, &AtomicU32::new(0))
        .await;
    server.abort();
    let last = Arc::new(last.to_string());
    let sent = !state.repeats.end().contains(&last);
    (requests.load(Ordering::Relaxed), sent)
}

fn as_is(_: &mut ScanWorkerCtx) {}

#[tokio::test]
async fn payloads_that_a_filter_cannot_tell_apart_are_left_out() {
    let (requests, sent) = scan("<marquee onstart=alert(999)>", as_is).await;
    assert!(!sent);
    assert_eq!(requests, 64);
    // Each of these differs in one detail.
    for last in [
        "<marquee onfinish=alert(999)>",
        "<marquee onstart=prompt(999)>",
        "<marquee onstart='alert(999)'>",
        "<marquee/onstart=alert(999)>",
        "<marquee onstart=alert(999)//",
        "<details onstart=alert(999)>",
        "javas\tcript:alert(999)//////////",
        // A limit on the length may be all there is.
        "<marquee onstart=alert(9)>",
    ] {
        let (requests, sent) = scan(last, as_is).await;
        assert!(sent, "{last}");
        assert_eq!(requests, 65, "{last}");
    }
}

/// The operator asked for all of them, or a WAF looks at more than that.
#[tokio::test]
async fn nothing_is_left_out_that_was_asked_for() {
    for adjust in [
        (|ctx| Arc::make_mut(&mut ctx.args).deep_scan = true) as fn(&mut ScanWorkerCtx),
        |ctx| Arc::make_mut(&mut ctx.args).custom_payload = Some("list.txt".into()),
        |ctx| Arc::make_mut(&mut ctx.args).remote_payloads = vec!["portswigger".into()],
        |ctx| {
            Arc::make_mut(&mut ctx.target).waf_info = Some(crate::waf::WafDetectionResult {
                detected: vec![crate::waf::WafFingerprint {
                    waf_type: crate::waf::WafType::Cloudflare,
                    confidence: 1.0,
                    evidence: String::new(),
                }],
                ..Default::default()
            });
        },
    ] {
        let (requests, sent) = scan("<marquee onstart=alert(999)>", adjust).await;
        assert!(sent);
        assert_eq!(requests, LEN + 1);
    }
}

/// A payload that got no answer says nothing of those like it, and the escaped echoes
/// that are left out use up the budget all the same.
#[tokio::test]
async fn an_answer_decides_what_a_payload_counts_for() {
    let (ctx, _, _, server) = worker(false).await;
    server.abort();
    let payloads: Vec<_> = catalog("").into_iter().map(Arc::new).collect();
    let left_out = |status: u16, inert: bool| {
        let mut state = ParamScanState {
            repeats: ctx.repeats(),
            ..Default::default()
        };
        let mut inert_ones = 0;
        let mut left_out = 0;
        for at in 0..LEN {
            match state.repeats.leaves_out(&payloads, at, &ctx.shapes) {
                None => ctx.note_repeat(&payloads[at], status, inert, &mut state),
                Some(repeat) => {
                    left_out += 1;
                    inert_ones += usize::from(repeat.inert);
                }
            }
        }
        (left_out, inert_ones)
    };
    let all = LEN - 64;
    assert_eq!(left_out(200, false), (all, 0));
    assert_eq!(left_out(200, true), (all, all));
    // None of the later ones counts, so each of them is sent.
    assert_eq!(left_out(0, false).1, 0);
}

/// Only what ends the element or the comment that the value is in leads out of it.
#[tokio::test]
async fn payloads_that_do_not_end_the_place_of_the_value_are_left_out() {
    use crate::parameter_analysis::WaysOut;
    let probe = format!("{}{}", markers::open_marker(), markers::close_marker());
    let of = |page: &str| WaysOut::of(&page.replace('@', &probe)).unwrap();
    let leads_out =
        |page: &str, payload: &str| crate::scanning::shape_proof::leads_out(payload, of(page));
    for (page, out, in_place) in [
        (
            "<title>@</title>",
            vec![
                "</tiTle><script>alert(1)</script>",
                "&lt;/title&gt;&lt;svg onload=alert(1)&gt;",
                "%253C/title%253E%253Csvg onload=alert(1)%253E",
            ],
            vec!["</textarea><svg onload=alert(1)>", "<svg onload=alert(1)>"],
        ),
        (
            "<!-- @ -->",
            vec!["--><svg onload=alert(1)>", "--!><svg onload=alert(1)>"],
            vec!["<svg onload=alert(1)>", "-- <svg onload=alert(1)"],
        ),
        // Closed by the next `>`.
        ("<!--@-->", vec!["<svg onload=alert(1)>"], vec!["-- <svg"]),
        (
            r#"<script type="application/json">{"a":"@"}</script>"#,
            vec!["</script><svg onload=alert(1)>"],
            vec!["</title><svg onload=alert(1)>"],
        ),
        // One of the two copies is enough.
        (
            "<title>@</title><p>@</p>",
            vec!["<svg onload=alert(1)>"],
            vec!["\" onfocus=alert(1)"],
        ),
        // Without quotes, any white space or `>`.
        (
            "<input value=@>",
            vec![
                "x onfocus=alert(1) autofocus",
                "x\tonfocus=alert(1)",
                "><svg onload=alert(1)>",
                "x&#32;onfocus=alert(1)",
                // In base64, which only the server can read.
                "PElNRwpzcmM9eApvbmVycm9yPWFsZXJ0KDEpPg==",
            ],
            vec![
                "javascript:alert(1)",
                "java\tscript:alert(1)",
                "\"onfocus=alert(1)//",
            ],
        ),
    ] {
        for payload in out {
            assert!(leads_out(page, payload), "{page}: {payload}");
        }
        for payload in in_place {
            assert!(!leads_out(page, payload), "{page}: {payload}");
        }
    }
}

/// Once the filter has answered every question, one payload with a mark is enough from the
/// first on, and there is an end to those that are new.
#[tokio::test]
async fn a_filter_that_has_answered_everything_gets_only_what_is_new() {
    let (ctx, _, _, server) = worker(false).await;
    server.abort();
    let of = |texts: Vec<String>| -> Vec<Payload> { texts.into_iter().map(Arc::new).collect() };
    let alike = of(catalog("<details ontoggle=prompt(1)>"));
    let sent = |repeats: &mut crate::scanning::repeats::Repeats, payloads: &[Payload]| {
        let is_sent = |at: &usize| repeats.leaves_out(payloads, *at, &ctx.shapes).is_none();
        (0..payloads.len()).filter(is_sent).collect::<Vec<_>>()
    };
    let strict = || {
        let mut repeats = ctx.repeats();
        repeats.be_strict(false, false);
        repeats
    };
    assert_eq!(sent(&mut ctx.repeats(), &alike).len(), 65);
    assert_eq!(sent(&mut strict(), &alike), [0, LEN]);

    let new = of((0..400)
        .map(|i| format!("<marquee {}=", handler(i)))
        .collect());
    let mut repeats = strict();
    assert!(!repeats.is_used_up());
    let asked = sent(&mut repeats, &new).len();
    assert!(asked > 256 && repeats.is_used_up(), "{asked}");
    let mut patient = ctx.repeats();
    sent(&mut patient, &new);
    assert!(!patient.is_used_up());

    // What has a shape of its own comes first, and what runs nothing by itself last.
    let clobbering = crate::payload::get_dom_clobbering_payloads();
    let mut unsent = of(vec![
        clobbering[1].clone(),
        "<marquee onstart=alert(7)>".into(),
        "<marquee onstart=alert(8)>".into(),
        "<x-a onfocus=prompt`1` tabindex=0>".into(),
    ]);
    strict().sort(&alike[..1], &mut unsent, &ctx.shapes);
    assert!(unsent[0].starts_with("<x-a"), "{unsent:?}");
    assert_eq!(*unsent[3], clobbering[1]);

    // The next phase knows what this one sent, unless that found something.
    for (counts, expected) in [(true, 0), (false, 1)] {
        let mut repeats = strict();
        sent(&mut repeats, &alike[..5]);
        repeats.remember(&alike[..5], &ctx.shapes);
        let mut next = repeats.next_phase(ctx.repeats(), counts);
        assert!(next.is_strict());
        assert_eq!(sent(&mut next, &alike[5..10]).len(), expected, "{counts}");
    }

    // Where nothing may be left out, nothing is.
    let mut args = ctx;
    Arc::make_mut(&mut args.args).deep_scan = true;
    let mut repeats = args.repeats();
    repeats.be_strict(false, false);
    assert!(!repeats.is_strict());
}

/// In a string of the code that an attribute has, few payloads are unlike the others.
#[test]
fn a_string_of_code_has_a_smaller_budget() {
    let sent = |in_code_string: bool| {
        let mut repeats = Repeats::default();
        repeats.be_strict(true, in_code_string);
        // Not after a search, which has the smallest one.
        repeats.is_searched = false;
        let mut sent = 0;
        while !repeats.is_used_up() && sent < 1000 {
            repeats.asked += 1;
            sent += 1;
        }
        let next = repeats.next_phase(Repeats::default(), true);
        assert_eq!(next.in_code_string, in_code_string);
        sent
    };
    assert!(sent(true) < sent(false));
}

/// Behind a WAF nothing is left out, unless a search has shown that no spelling gets past it.
#[test]
fn a_search_makes_it_strict_behind_a_waf() {
    let mut repeats = Repeats::default();
    repeats.be_strict(false, false);
    assert!(!repeats.is_strict());
    repeats.be_strict(true, false);
    assert!(repeats.is_strict());
    // The DOM phase starts with one that is off as well.
    let next = repeats.next_phase(Repeats::default(), true);
    assert!(next.is_strict());
    let shapes = ShapeCache::default();
    let mut next = next;
    let twice = [
        Payload::new("<svg onload=alert(1)>".to_string()),
        Payload::new("<svg onload=alert(2)>".to_string()),
    ];
    assert!(next.leaves_out(&twice, 0, &shapes).is_none());
    assert!(next.leaves_out(&twice, 1, &shapes).is_some());
}
