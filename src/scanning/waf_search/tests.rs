use super::*;
use crate::scanning::check_dom_verification::classify_dom_evidence;

/// Where a value stands, what leads out of it, and what an element needs in front.
fn places() -> Vec<(&'static str, Vec<Way>, &'static str)> {
    vec![
        ("<div>@</div>", vec![Way::Element], ""),
        ("<!-- @ -->", vec![Way::Element], "-->"),
        ("<textarea>@</textarea>", vec![Way::Element], "</textarea>"),
        (
            "<input value=\"@\">",
            vec![Way::Handler('"'), Way::Element],
            "\">",
        ),
        (
            "<input value='@'>",
            vec![Way::Handler('\''), Way::Element],
            "'>",
        ),
        (
            "<input value=@ >",
            vec![Way::Handler(' '), Way::Element],
            ">",
        ),
        ("<a href=\"@\">go</a>", vec![Way::Address], "\">"),
        (
            "<script>var a='@';</script>",
            vec![Way::Code("'-", "-'"), Way::Element],
            "</script>",
        ),
        (
            "<script>var a=\"@\";</script>",
            vec![Way::Code("\"-", "-\"")],
            "",
        ),
        (
            "<script>var a=`@`;</script>",
            vec![Way::Code("${", "}")],
            "",
        ),
    ]
}

/// What the search takes for a payload has to be one, or a filter that lets it through ends
/// it with nothing.
#[test]
fn every_payload_that_can_be_asked_for_is_proven() {
    let calls = calls_with(|call| call);
    let mut wrong = Vec::new();
    for (page, ways, closer) in places() {
        let frames = frames(&ways, closer);
        // Each frame with one call, and each call in some frames.
        for (at, frame) in frames.iter().enumerate() {
            let fitting: Vec<_> = calls
                .iter()
                .filter(|(_, kind)| frame.takes(*kind))
                .collect();
            let some = match at % 97 {
                0 => fitting,
                _ => vec![fitting[at % fitting.len()]],
            };
            for (call, _) in some {
                let payload = frame.around(call);
                let shown = page.replace('@', &payload);
                let page = format!("<!doctype html><body>{shown}</body>");
                if classify_dom_evidence(&payload, &page).is_none() {
                    wrong.push(payload);
                }
            }
        }
    }
    let total = wrong.len();
    assert!(
        wrong.is_empty(),
        "{total}: {:#?}",
        wrong.iter().step_by(1 + total / 60).collect::<Vec<_>>()
    );
}

/// How many questions it takes to find a payload that none of `rules` matches.
fn questions_for(ways: &[Way], closer: &str, rules: &[&str]) -> Option<usize> {
    let rules = regex::RegexSet::new(rules.iter().map(|rule| format!("(?i){rule}"))).unwrap();
    let calls = calls_with(|call| call);
    let mut search = Search::new(frames(ways, closer), calls, |_| true, None).unwrap();
    let mut sent = 0;
    while sent < QUESTIONS {
        let questions = search.next(sent, AT_ONCE);
        sent += AT_ONCE;
        for question in questions {
            let decoded = without_escapes(&decode_html_entities(&question.text));
            let passes = !rules.is_match(&question.text) && !rules.is_match(&decoded);
            if passes && question.asked == Asked::Payload {
                return Some(sent);
            }
            search.note(question, passes);
        }
    }
    None
}

#[test]
fn it_learns_what_a_filter_looks_for() {
    let text: (&[Way], &str) = (&[Way::Element], "");
    let string: (&[Way], &str) = (&[Way::Code("'-", "-'"), Way::Element], "</script>");
    type Place<'a> = (&'a [Way], &'a str);
    let cases: &[(Place, &[&str])] = &[
        (text, &[r"<script", r"on\w+\s*="]),
        (
            text,
            &[
                r"<(?:script|a|form|iframe)",
                r"\son\w+\s*=",
                r"alert|confirm|prompt|print",
            ],
        ),
        (
            text,
            &[
                r"<[a-z]+\s[^>]*on[a-z]+\s*=",
                r"<script",
                r"javascript",
                r"\w\s*\(",
            ],
        ),
        (
            text,
            &[
                r"\bon\w+\s*=",
                r"<script",
                r"(?:alert|confirm|prompt|print)\s*[(`]",
            ],
        ),
        (string, &[r"<", r"\w\s*[(`]", r"\]\s*[(`]", r"/\*"]),
        (string, &[r"alert|confirm|prompt|print", r"[\[\\]"]),
    ];
    let mut total = 0;
    for ((ways, closer), rules) in &cases[..5] {
        let sent = questions_for(ways, closer, rules);
        total += sent.unwrap_or_else(|| panic!("{rules:?}"));
    }
    assert!(total < 5 * 24, "{total} questions");
    // No way to write a name without one of them.
    let ((ways, closer), rules) = &cases[5];
    let rules: Vec<&str> = rules.iter().copied().chain(["<"]).collect();
    assert_eq!(questions_for(ways, closer, &rules), None);
}

/// What is in a value that passed is not what the others were refused for.
#[test]
fn only_what_never_passed_is_to_blame() {
    let mut model = Model::default();
    let traits = |model: &mut Model, text: &str| model.traits(text);
    let refused = traits(&mut model, "<svg onload=alert(1)>");
    model.note(refused.clone(), false);
    let passed = traits(&mut model, "<svg onload=zq7>");
    model.note(passed.clone(), true);
    model.learn();
    let none = HashSet::new();
    assert_eq!(model.chance(&passed, &none), 0.0);
    let call = traits(&mut model, "zq7 alert(1)");
    let other = traits(&mut model, "zq7 [1].find(confirm)");
    assert!(model.chance(&call, &none) < model.chance(&other, &none));
}

/// What the page escapes is in no question, and without a way to do without it there is none.
#[test]
fn what_the_page_changes_is_not_asked_for() {
    let new = |keeps: fn(char) -> bool| {
        let ways = [Way::Handler('"'), Way::Element];
        Search::new(frames(&ways, "\">"), calls_with(|call| call), keeps, None)
    };
    let mut search = new(|c| c != '<').unwrap();
    for question in search.next(0, 40) {
        assert!(!question.text.contains('<'), "{}", question.text);
    }
    assert!(new(|c| c != '"').is_none());
}

/// A payload may be no longer than what the server takes.
#[test]
fn a_limit_on_the_length_is_kept_to() {
    let frames = frames(&[Way::Element], "");
    let mut search = Search::new(frames, calls_with(|call| call), |_| true, Some(30)).unwrap();
    let questions = search.next(0, 40);
    let payloads = questions.iter().filter(|q| q.asked == Asked::Payload);
    assert!(payloads.clone().count() > 0);
    for question in payloads {
        assert!(question.text.len() <= 30, "{}", question.text);
    }
}

/// What the operator wants to see stands in every kind of call.
#[test]
fn a_call_shows_what_the_operator_wants() {
    let args = EngineOptions {
        custom_alert_value: "document.domain".to_string(),
        ..crate::scanning::tests::shape_proof::scan_args()
    };
    let calls = calls_with(|call| with_operator_value(call, &args));
    let has_value = |call: &&(String, Kind)| call.0.contains("document.domain");
    let without: Vec<_> = calls.iter().filter(|call| !has_value(call)).collect();
    // `print()` takes none, and what is in references from end to end has none.
    assert!(without.len() * 4 < calls.len(), "{without:?}");
    let has = |call: &str| calls.iter().any(|(text, _)| text == call);
    assert!(has("alert&#40;document.domain&#41;"));
    assert!(has("[document.domain].find(alert)"));
    assert!(has("alert(document.domain)"));
}
