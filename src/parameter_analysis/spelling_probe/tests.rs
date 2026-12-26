use super::*;
use crate::target_parser::parse_target;
use axum::{
    Router,
    extract::{Path, Query},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::get,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};

type Page = fn(String) -> Response;

fn html(body: String) -> Response {
    Html(format!(
        "<html><body><i>x</i><div>{body}</div></body></html>"
    ))
    .into_response()
}

fn blocked() -> Response {
    Html("<html><body>Detect Special Character</body></html>").into_response()
}

fn unquote(v: &str) -> String {
    urlencoding::decode(v).map_or_else(|_| v.to_string(), |c| c.into_owned())
}

fn nfkc(v: &str) -> String {
    v.chars()
        .map(|c| match c as u32 {
            n @ 0xFF01..=0xFF5E => char::from_u32(n - 0xFF01 + 0x21).unwrap(),
            _ => c,
        })
        .collect()
}

fn escape(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn no_angles(v: &str) -> String {
    v.replace(['<', '>'], "")
}

/// Probe a parameter of a server that answers with `page(value)`; returns the
/// probed parameter, its target and how many requests it took.
async fn probe_at(page: Page, location: Location) -> (Param, Target, usize) {
    probe_in(page, location, None).await
}

/// [`probe_at`] for a value that discovery has seen in this `place`.
async fn probe_in(
    page: Page,
    location: Location,
    place: Option<InjectionContext>,
) -> (Param, Target, usize) {
    let hits = Arc::new(AtomicUsize::new(0));
    let (q_hits, p_hits) = (hits.clone(), hits.clone());
    let app = Router::new()
        .route(
            "/q",
            get(move |Query(p): Query<HashMap<String, String>>| {
                q_hits.fetch_add(1, Ordering::SeqCst);
                async move { page(p.get("q").cloned().unwrap_or_default()) }
            }),
        )
        .route(
            "/p/{seg}",
            get(move |Path(seg): Path<String>| {
                p_hits.fetch_add(1, Ordering::SeqCst);
                async move { page(seg) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let (path, name) = match location {
        Location::Path => ("p/a", "path_segment_1"),
        _ => ("q?q=a", "q"),
    };
    let target = parse_target(&format!("http://{addr}/{path}")).unwrap();
    let param = active_probe_param(
        &target,
        Param {
            // Discovery has seen the page of a plain value.
            plain_ways_out: Some(PlainWays {
                page: Some(WaysOut::default()),
                script: None,
            }),
            injection_context: place,
            ..Param::new(name, "a", location)
        },
        Arc::new(Semaphore::new(8)),
    )
    .await;
    (param, target, hits.load(Ordering::SeqCst))
}

async fn probe(page: Page) -> (Param, Target, usize) {
    probe_at(page, Location::Query).await
}

/// The body `payload` comes back in when the scan sends it for `param`, and when
/// the reported PoC URL is requested.
async fn scan_and_poc_bodies(param: &Param, target: &Target, payload: &str) -> (String, String) {
    let client = target.build_client_or_default();
    let wire = apply_param_encoding(payload, param);
    let sent = send_probe_request_for_param(&client, target, param, &wire)
        .await
        .unwrap();
    let poc = crate::scanning::url_inject::build_injected_url(&target.url, param, &wire);
    let replayed = client.get(poc).send().await.unwrap().text().await.unwrap();
    (sent, replayed)
}

fn respelled(param: &Param) -> Option<(Spelling, Vec<char>)> {
    match param.pre_encoding_pipeline.as_ref()?.steps.as_slice() {
        [EncodingStep::Respell { spelling, chars }] => {
            let mut chars = chars.clone();
            chars.sort_unstable();
            Some((*spelling, chars))
        }
        _ => None,
    }
}

fn nothing_recorded(param: &Param) -> bool {
    param.pre_encoding.is_none() && param.pre_encoding_pipeline.is_none()
}

const PAYLOAD: &str = "<svg onload=alert(1) class=\"x\">";

#[tokio::test]
async fn counts_the_url_decodes_and_replays_through_them() {
    // Angle check before every decode, none after the last one.
    let twice: Page = |v| html(unquote(&no_angles(&v)));
    let three: Page = |v| html(unquote(&unquote(&no_angles(&v))));
    let four: Page = |v| {
        let once = unquote(&v);
        let two = unquote(&once);
        if [&v, &once, &two].iter().any(|s| s.contains('<')) {
            return blocked();
        }
        html(unquote(&two))
    };
    for location in [Location::Query, Location::Path] {
        for (page, name) in [(twice, "2url"), (three, "3url"), (four, "4url")] {
            let (param, target, _) = probe_at(page, location.clone()).await;
            assert_eq!(param.pre_encoding.as_deref(), Some(name), "{location:?}");
            assert_eq!(param.invalid_specials, None);
            let (sent, replayed) = scan_and_poc_bodies(&param, &target, PAYLOAD).await;
            assert!(sent.contains(PAYLOAD), "{location:?} {name}: {sent}");
            assert!(
                replayed.contains(PAYLOAD),
                "{location:?} {name}: {replayed}"
            );
        }
    }
}

#[tokio::test]
async fn respells_only_what_the_filter_blocks() {
    let normalized: Page = |v| {
        if v.contains(['<', '>']) {
            return blocked();
        }
        html(nfkc(&v))
    };
    // Maps the two angles only; the raw quote must stay raw.
    let angles_only: Page = |v| html(no_angles(&v).replace('＜', "<").replace('＞', ">"));
    let escaped_first: Page = |v| html(nfkc(&escape(&v)));
    let unescaped: Page = |v| {
        if v.contains(['<', '>', '"']) {
            return blocked();
        }
        html(crate::scanning::check_reflection::decode_html_entities(&v))
    };
    let cases: [(Page, Spelling, &[char]); 4] = [
        (normalized, Spelling::Fullwidth, &['<', '>']),
        (angles_only, Spelling::Fullwidth, &['<', '>']),
        (escaped_first, Spelling::Fullwidth, &['"', '\'', '<', '>']),
        (unescaped, Spelling::Entity, &['"', '<', '>']),
    ];
    for (i, (page, spelling, chars)) in cases.into_iter().enumerate() {
        let (param, target, _) = probe(page).await;
        assert_eq!(
            respelled(&param),
            Some((spelling, chars.to_vec())),
            "case {i}"
        );
        let invalid = param.invalid_specials.clone().unwrap();
        let valid = param.valid_specials.clone().unwrap();
        assert!(chars.iter().all(|c| !invalid.contains(c)), "case {i}");
        assert!(chars.iter().all(|c| valid.contains(c)), "case {i}");
        let (sent, replayed) = scan_and_poc_bodies(&param, &target, PAYLOAD).await;
        assert!(sent.contains(PAYLOAD), "case {i}: {sent}");
        assert!(replayed.contains(PAYLOAD), "case {i}: {replayed}");
    }
}

/// A character the application does not turn back stays blocked, so payloads
/// keep avoiding it.
#[tokio::test]
async fn keeps_blocking_what_the_spelling_does_not_restore() {
    let page: Page = |v| {
        html(
            v.replace(['<', '>', '(', '`'], "")
                .replace('＜', "<")
                .replace('＞', ">"),
        )
    };
    let (param, ..) = probe(page).await;
    assert_eq!(
        respelled(&param),
        Some((Spelling::Fullwidth, vec!['<', '>']))
    );
    assert_eq!(param.invalid_specials, Some(vec!['`', '(']));
}

#[tokio::test]
async fn a_nul_carries_the_value_past_a_filter_that_stops_there() {
    let page: Page = |v| {
        if v.split('\0').next().unwrap().contains(['<', '>']) {
            return blocked();
        }
        html(v)
    };
    let (param, target, _) = probe(page).await;
    assert_eq!(
        param.pre_encoding_pipeline.as_ref().unwrap().steps,
        [EncodingStep::Splice {
            prefix: "\0".into(),
            suffix: String::new()
        }]
    );
    let (sent, replayed) = scan_and_poc_bodies(&param, &target, PAYLOAD).await;
    assert!(sent.contains(PAYLOAD) && replayed.contains(PAYLOAD));
}

/// One spelling the filter refuses must not hide another that works.
#[tokio::test]
async fn a_refused_shared_probe_is_split() {
    let no_percent: Page = |v| {
        if v.contains(['<', '>', '%']) {
            return blocked();
        }
        html(nfkc(&v))
    };
    let ascii_only: Page = |v| {
        if v.contains(['<', '>']) || !v.is_ascii() {
            return blocked();
        }
        html(unquote(&v))
    };
    assert_eq!(
        respelled(&probe(no_percent).await.0).map(|(s, _)| s),
        Some(Spelling::Fullwidth)
    );
    assert_eq!(
        probe(ascii_only).await.0.pre_encoding.as_deref(),
        Some("2url")
    );
}

/// The shared probe alone is not enough: the characters are confirmed again
/// before the spelling is recorded.
#[tokio::test]
async fn a_spelling_that_fails_the_second_request_is_not_recorded() {
    let page: Page = |v| {
        if v.contains(['<', '>', '"', '＂']) {
            return blocked();
        }
        html(nfkc(&v))
    };
    assert!(nothing_recorded(&probe(page).await.0));
}

/// The neighbours that look alike but never hand back a raw `<`.
#[tokio::test]
async fn records_nothing_for_harmless_echoes() {
    fn refuse(v: &str) -> bool {
        v.contains(['<', '>'])
    }
    let pages: [(&str, Page); 8] = [
        ("strips angles, echoes the rest", |v| html(no_angles(&v))),
        ("refuses angles, echoes the rest", |v| {
            if refuse(&v) {
                return blocked();
            }
            html(format!(
                "{v}</div><a href=\"/x?q={}\">",
                urlencoding::encode(&v)
            ))
        }),
        ("echoes into an attribute", |v| {
            html(format!("<input value=\"{}\">", no_angles(&v)))
        }),
        ("decodes, then escapes", |v| {
            if refuse(&v) {
                return blocked();
            }
            html(escape(&unquote(&unquote(&unquote(&v)))))
        }),
        ("normalizes, then escapes", |v| html(escape(&nfkc(&v)))),
        ("decodes entities, then escapes", |v| {
            html(escape(
                &crate::scanning::check_reflection::decode_html_entities(&no_angles(&v)),
            ))
        }),
        ("decodes twice, then strips", |v| {
            html(no_angles(&unquote(&unquote(&v))))
        }),
        ("decodes into a redirect", |v| {
            let mut v = unquote(&no_angles(&v));
            // The probe reads only an ASCII `Location`.
            v.retain(|c| c.is_ascii());
            (
                StatusCode::FOUND,
                [("location", format!("/n?next={v}"))],
                "moved",
            )
                .into_response()
        }),
    ];
    for (name, page) in pages {
        for location in [Location::Query, Location::Path] {
            let (param, ..) = probe_at(page, location.clone()).await;
            assert!(nothing_recorded(&param), "{name} ({location:?}): {param:?}");
        }
    }
}

/// Payloads in fullwidth characters are of no use there. One copy that shows the sign in
/// another way is enough to send them.
#[tokio::test]
async fn a_page_that_keeps_fullwidth_signs_is_known() {
    let pages: [(&str, Page, bool); 6] = [
        ("escaped", |v| html(escape(&v)), true),
        ("stripped", |v| html(no_angles(&v)), true),
        (
            "as a reference",
            |v| html(no_angles(&v).replace('＜', "&#65308;")),
            true,
        ),
        ("normalized", |v| html(escape(&nfkc(&v))), false),
        (
            "normalized in one copy",
            |v| html(format!("{}</div><div>{}", escape(&v), escape(&nfkc(&v)))),
            false,
        ),
        (
            "taken out",
            |v| html(no_angles(&v).replace('＜', "")),
            false,
        ),
    ];
    for (name, page, keeps) in pages {
        let (param, ..) = probe(page).await;
        assert_eq!(param.keeps_fullwidth, keeps, "{name}");
    }
}

/// What the probe costs when nothing decodes: one request on top of the bulk
/// probe for a parameter that echoes, none for one with a raw `<`.
#[tokio::test]
async fn costs_one_request_when_no_spelling_works() {
    let pages: [(&str, Page, usize); 5] = [
        ("escaped", |v| html(escape(&v)), 2),
        ("stripped", |v| html(no_angles(&v)), 2),
        ("raw", html, 1),
        // The bulk, window and bare-marker probes, and a value shorter than a marker.
        // Discovery leaves out a parameter that shows nothing.
        ("never echoed", |_| html("saved".into()), 4),
        (
            "escaped in JSON",
            |v| ([("content-type", "application/json")], escape(&v)).into_response(),
            1,
        ),
    ];
    for (name, page, requests) in pages {
        let (param, _, sent) = probe(page).await;
        assert!(nothing_recorded(&param), "{name}");
        assert_eq!(sent, requests, "{name}");
    }
}

/// `strip_tags($v, '<b><i>')` and the like, `allowed` being the tag names.
fn allow_tags(v: &str, allowed: &str) -> String {
    let tag = regex::Regex::new(&format!(r"&lt;(/?(?:{allowed})(?:\s[^&]*)?)&gt;")).unwrap();
    let escaped = v.replace('<', "&lt;").replace('>', "&gt;");
    tag.replace_all(&escaped, "<$1>").into_owned()
}

/// No request more than the question for other spellings costs anyway.
#[tokio::test]
async fn an_allowed_tag_is_found() {
    let (param, _, with) = probe_at(|v| html(allow_tags(&v, "div|i")), Location::Query).await;
    assert_eq!(param.allowed_tag, Some("i"));
    let (param, _, without) = probe_at(|v| html(allow_tags(&v, "none")), Location::Query).await;
    assert_eq!(param.allowed_tag, None);
    assert_eq!(with, without);

    // The attributes are gone.
    let bare = |v: String| {
        let v = allow_tags(&v, "b");
        html(
            regex::Regex::new(r"<b [^>]*>")
                .unwrap()
                .replace_all(&v, "<b>")
                .into_owned(),
        )
    };
    let (param, ..) = probe_at(bare, Location::Query).await;
    assert_eq!(param.allowed_tag, None);
}

/// `replace('<', '&lt;')` changes the first one only in JavaScript. That is asked along.
#[tokio::test]
async fn a_filter_that_changes_the_first_sign_only_is_told_apart() {
    // Not in text: there it is asked for elements.
    fn input(v: String) -> Response {
        Html(format!("<html><body><input value=\"{v}\"></body></html>")).into_response()
    }
    let probed = |page: Page| {
        let quote = Some(crate::parameter_analysis::DelimiterType::DoubleQuote);
        let place = Some(InjectionContext::Attribute(quote));
        probe_in(page, Location::Query, place)
    };
    let (param, _, once) = probed(|v| input(v.replacen('<', "&lt;", 1))).await;
    assert!(param.changes_first_lt);
    let (param, _, all) = probed(|v| input(v.replace('<', "&lt;"))).await;
    assert!(!param.changes_first_lt);
    assert_eq!(once, all);
    // It takes out whole tags, so a `<` alone stays: the first one as well.
    let (param, ..) = probed(|v| {
        let tag = regex::Regex::new("<[^>]*>").unwrap();
        input(tag.replace_all(&v, "").into_owned())
    })
    .await;
    assert!(!param.changes_first_lt);
    let (param, ..) = probed(input).await;
    assert!(!param.changes_first_lt);
}

#[test]
fn tags_are_asked_for_only_where_they_would_be_elements() {
    let tags = |context| {
        tag_list(&Param {
            injection_context: Some(context),
            ..Param::new("q", "", Location::Query)
        })
    };
    assert!(tags(InjectionContext::Html(None)).starts_with("<b id="));
    assert_eq!(tags(InjectionContext::Attribute(None)), "");
    assert_eq!(tags(InjectionContext::Javascript(None)), "");
    for body in [
        "<p><IMG  id='sqtq7z' ></p>",
        "&lt;b id=sqtq7z> <img id=\"sqtq7z\"/>",
    ] {
        assert_eq!(tag_back_in(body), Some("img"), "{body}");
    }
    assert_eq!(tag_back_in("<b title=x id=sqtq7z>"), None);
}

/// A filter that refuses tags still answers the question for other spellings.
#[tokio::test]
async fn refused_tags_do_not_hide_a_spelling() {
    let page = |v: String| {
        if v.contains("<b ") {
            blocked()
        } else {
            html(nfkc(&no_angles(&v)))
        }
    };
    let (param, ..) = probe_at(page, Location::Query).await;
    assert_eq!(param.allowed_tag, None);
    assert!(param.pre_encoding_pipeline.is_some());
}
