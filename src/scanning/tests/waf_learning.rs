//! Leaving out payloads a WAF is known to refuse (`block_learner`).
//!
//! Two things matter: a WAF without a hole gets far fewer requests, and a hole
//! the full list finds is still found.

use super::waf_switch::{Run, Waf, args, missing, scan};
use crate::scanning::result::FindingType;
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use regex::Regex;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

fn full() -> crate::engine_options::EngineOptions {
    crate::engine_options::EngineOptions {
        max_payloads_per_param: 0,
        ..args()
    }
}

/// Enough payloads to learn from, in a list that is quick to send.
fn some() -> crate::engine_options::EngineOptions {
    crate::engine_options::EngineOptions {
        max_payloads_per_param: 200,
        ..args()
    }
}

fn echo(value: &str) -> Response {
    Html(format!("<html><body><p>{value}</p></body></html>")).into_response()
}

fn refuse() -> Response {
    StatusCode::FORBIDDEN.into_response()
}

fn rule(pattern: &str) -> impl Fn(&str) -> bool + Clone + Send + Sync + 'static {
    let pattern = Arc::new(Regex::new(pattern).unwrap());
    move |v: &str| pattern.is_match(v)
}

fn requests(run: &Run) -> usize {
    run.sent.values().flat_map(|values| values.values()).sum()
}

fn verified(run: &Run, param: &str) -> bool {
    run.found
        .iter()
        .any(|r| r.param == param && r.result_type == FindingType::Verified)
}

const NO_HOLE: &str =
    r"(?i)</?[a-z!]|on\w+\s*=|javascript:|alert|prompt|confirm|script|\{\{|document\.|eval";

#[tokio::test]
async fn a_waf_without_a_hole_is_not_sent_what_it_refuses() {
    let refused = rule(NO_HOLE);
    // The full lists are 7502 requests, and 2615 without bypass variants.
    for (waf, most) in [(Waf::Active, 1600), (Waf::Passive, 1600), (Waf::None, 2000)] {
        let refused = refused.clone();
        let answer = move |_: &str, v: &str| if refused(v) { refuse() } else { echo(v) };
        let run = scan(waf, full(), &["q"], answer).await;
        assert!(run.found.is_empty(), "{:?}", run.found);
        let sent = requests(&run);
        assert!(sent < most, "{sent} requests");
        // What was left out is reported, not counted as sent.
        let stats = run.stats.snapshot();
        assert_eq!(stats.skipped > 5000, waf != Waf::None);
        assert!(stats.bypass_requests <= sent as u64);
    }
}

/// Rules with one hole each. The scan has learned tokens before it gets there.
#[tokio::test]
async fn the_hole_in_a_rule_is_still_found() {
    let decode = |v: &str| urlencoding::decode(v).unwrap_or_default().into_owned();
    let markup = rule(r"(?i)</?[a-z!]|on\w+\s*=");
    let words = rule(r"(?i)alert|confirm|prompt|eval");
    let scheme = rule(r"(?i)on\w+\s*=|<script|javascript:|srcdoc|</");
    let window = rule(r"(?i)alert|confirm|prompt|on\w+\s*=|script|&#");
    let handlers =
        rule(r"on(?:load|error|toggle|focus|start|mouse|click|pointer|animation)|<script|ert\b");
    type Answer = Box<dyn Fn(&str) -> Response + Send + Sync>;
    let holes: Vec<(&str, Answer)> = vec![
        ("a call put together from strings", {
            Box::new(move |v| if words(v) { refuse() } else { echo(v) })
        }),
        ("a scheme broken up by a reference", {
            Box::new(move |v| if scheme(v) { refuse() } else { echo(v) })
        }),
        ("only the start is looked at", {
            Box::new(move |v| {
                let start: String = v.chars().take(70).collect();
                if window(&start) { refuse() } else { echo(v) }
            })
        }),
        ("a handler and a call that are not listed", {
            Box::new(move |v| if handlers(v) { refuse() } else { echo(v) })
        }),
        ("the application undoes every layer of escapes", {
            Box::new(move |v| {
                if markup(v) {
                    refuse()
                } else {
                    echo(&decode(&decode(&decode(v))))
                }
            })
        }),
    ];
    for (name, answer) in holes {
        let answer = Arc::new(answer);
        let run = scan(Waf::Active, full(), &["q"], move |_: &str, v: &str| {
            answer(v)
        })
        .await;
        assert!(verified(&run, "q"), "{name}");
        // A token refused at the start of a value only is not learned.
        let learned = run.stats.snapshot().skipped > 0;
        assert_eq!(learned, name != "only the start is looked at", "{name}");
    }
}

/// A limit that refuses harmless text as well says nothing about any payload.
#[tokio::test]
async fn nothing_is_learned_from_a_ban() {
    let refused = rule(NO_HOLE);
    let hits = Arc::new(AtomicUsize::new(0));
    let answer = move |_: &str, v: &str| {
        let banned = hits.load(Ordering::Relaxed) >= 5;
        if banned || refused(v) {
            hits.fetch_add(1, Ordering::Relaxed);
            refuse()
        } else {
            echo(v)
        }
    };
    let run = scan(Waf::Active, args(), &["q"], answer).await;
    assert_eq!(run.stats.snapshot().skipped, 0);
    assert!(run.stats.snapshot().bypass_blocks > 100);
}

/// The same for a ban that ends before the round of probes does: the harmless
/// value in the middle of the round is refused.
#[tokio::test]
async fn a_ban_that_ends_during_a_round_teaches_nothing() {
    let probes = Arc::new(AtomicUsize::new(0));
    // Every payload is refused, and none of its pieces: what is learned here is
    // wrong, and no sample would show it. The first harmless value passes, then
    // ten probes do not, which is five pieces asked twice if nothing harmless is
    // sent between them.
    let answer = move |_: &str, v: &str| {
        let probe = v.contains("q7z3k9");
        if !probe || (1..=10).contains(&probes.fetch_add(1, Ordering::Relaxed)) {
            refuse()
        } else {
            echo("")
        }
    };
    let run = scan(Waf::Active, some(), &["q"], answer).await;
    assert_eq!(run.stats.snapshot().skipped, 0);
}

/// A WAF that opens up in either phase: what was left out until then is sent.
#[tokio::test]
async fn what_was_left_out_wrongly_is_sent_after_all() {
    let nothing = |_: &str, _: &str| echo("");
    let all = scan(Waf::Active, some(), &["q"], nothing).await;
    // Closed for good it is 1255 requests instead of 2225.
    for open_after in [300, 800] {
        let refused = rule(NO_HOLE);
        let hits = Arc::new(AtomicUsize::new(0));
        let answer = move |_: &str, v: &str| {
            let open = hits.fetch_add(1, Ordering::Relaxed) >= open_after;
            if refused(v) && !open {
                refuse()
            } else {
                echo("")
            }
        };
        let run = scan(Waf::Active, some(), &["q"], answer).await;
        assert_eq!(missing(&all.sent, &run.sent), []);
        assert_eq!(run.stats.snapshot().skipped, 0);
    }
}

/// Rules differ by parameter: what `q` refuses is asked about again for `r`.
#[tokio::test]
async fn another_parameter_keeps_what_only_the_first_one_refuses() {
    let (strict, tags) = (
        rule(NO_HOLE),
        // With all that is tried on an element that passes.
        rule(
            r"on(?:load|error|toggle|focus|start|mouse|click|pointer|animation|close|wheel|aux|before|page|resize|hash|scroll|key|copy|paste|content|dbl|touch|begin)|<script|</|javascript:",
        ),
    );
    let answer = move |name: &str, v: &str| {
        let refused = if name == "q" { strict(v) } else { tags(v) };
        if refused { refuse() } else { echo(v) }
    };
    // One worker: `r` starts when everything about `q` is known.
    let run = super::waf_switch::scan_with(1, Waf::Active, full(), &["q", "r"], answer).await;
    assert!(run.stats.snapshot().skipped > 5000);
    assert!(verified(&run, "r") && !verified(&run, "q"));
    // `r` was asked about a call name `q` refuses before relying on it.
    let asked = |v: &String| v.contains("q7z3k9w5") && v.to_lowercase().contains("alert");
    assert!(run.sent["r"].keys().any(asked));
}

/// Modes that ask for every payload, or for no WAF handling, get it.
#[tokio::test]
async fn deep_scan_and_bypass_off_leave_nothing_out() {
    type Set = fn(&mut crate::engine_options::EngineOptions);
    let modes: [Set; 2] = [|a| a.deep_scan = true, |a| a.waf_bypass = "off".into()];
    for set in modes {
        let refused = rule(NO_HOLE);
        let mut args = args();
        set(&mut args);
        let answer = move |_: &str, v: &str| if refused(v) { refuse() } else { echo(v) };
        let run = scan(Waf::Active, args, &["q"], answer).await;
        assert_eq!(run.stats.snapshot().skipped, 0);
        // Nor is anything asked.
        assert!(!run.sent["q"].keys().any(|v| v.contains("q7z3k9w5")));
    }
}

#[tokio::test]
async fn a_round_with_nothing_to_ask_about_is_not_counted() {
    let (mut ctx, param, requests, server) = super::request_efficiency::worker(false).await;
    Arc::make_mut(&mut ctx.args).waf_bypass = "auto".to_string();
    let streak = std::sync::atomic::AtomicU32::new(0);
    let mut state = crate::scanning::ParamScanState {
        learner: ctx.block_learner(&param),
        ..Default::default()
    };
    let refuse_ten = |state: &mut crate::scanning::ParamScanState| {
        for i in 0..10 {
            let payload = format!("x {}=alert(1)", super::request_efficiency::handler(i));
            ctx.observe_answer(&param, &payload, 403, Some(""), false, state);
        }
        state.learner.due()
    };
    assert!(refuse_ten(&mut state));
    // The end of a phase.
    ctx.learn_refused_tokens(&param, &[], &[], &mut state, &streak)
        .await;
    server.abort();
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    assert!(!state.learner.due());
    assert!(refuse_ten(&mut state));
}
