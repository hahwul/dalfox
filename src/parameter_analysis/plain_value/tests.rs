use super::*;
use crate::parameter_analysis::DelimiterType;
use axum::{Router, extract::RawQuery, http::StatusCode, response::Html};
use std::sync::atomic::{AtomicUsize, Ordering};

fn between(value: &str) -> String {
    use crate::scanning::markers::{close_marker, open_marker};
    format!("<p>{}{value}{}</p>", open_marker(), close_marker())
}

#[test]
fn a_copy_with_a_special_character_is_not_plain() {
    let html = Some(InjectionContext::Html(None));
    for value in ["", "abc", "___", "a-b.c", "/:", "\u{fffd}"] {
        assert!(
            only_plain_came_back(&between(value), html.as_ref()),
            "{value}"
        );
    }
    for value in ["<", "&lt;", "\"", "\\", "(", "%3C", "="] {
        assert!(
            !only_plain_came_back(&between(value), html.as_ref()),
            "{value}"
        );
    }
    // Every copy counts, and one that is cut off is unknown.
    let two = between("") + &between("&lt;");
    assert!(!only_plain_came_back(&two, html.as_ref()));
    let cut = format!("<p>{}abc</p>", crate::scanning::markers::open_marker());
    assert!(!only_plain_came_back(&cut, html.as_ref()));
    assert!(only_plain_came_back("<p>not shown</p>", html.as_ref()));
    // `/` and `:` start a URL.
    let url = Some(InjectionContext::AttributeUrl(Some(
        DelimiterType::DoubleQuote,
    )));
    assert!(!only_plain_came_back(&between("/:"), url.as_ref()));
}

#[test]
fn a_character_between_the_digits_shows() {
    assert!(only_digits_are_back("<p>90197752</p>"));
    assert!(only_digits_are_back("<p>901977</p>"));
    assert!(only_digits_are_back("<p>invalid</p>"));
    // `&#60;` and `%2560` without their special characters.
    assert!(only_digits_are_back("<p>9019776052</p>"));
    assert!(only_digits_are_back("<p>901977256052</p>"));
    for shown in [
        "901977a52",
        "901977&lt;52",
        "901977\\u003c52",
        "901977%2552",
        "901977`52",
        "901977&lt;52",
    ] {
        assert!(!only_digits_are_back(&format!("<p>{shown}</p>")), "{shown}");
    }
}

/// What the server makes of `q`: a status and what the page shows.
type Handler = fn(&str, usize) -> (u16, String);

/// The verdict for `q` on a server that answers with `handler`, which also gets
/// the number of requests so far, and the number of requests it took.
async fn probe(context: InjectionContext, handler: Handler) -> (Param, usize) {
    probe_at(Location::Query, context, handler).await
}

async fn probe_at(
    location: Location,
    context: InjectionContext,
    handler: Handler,
) -> (Param, usize) {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let app = Router::new().route(
        "/",
        axum::routing::any(move |RawQuery(query): RawQuery, body: String| {
            let nth = count.fetch_add(1, Ordering::Relaxed);
            let sent = query.unwrap_or(body);
            let q = url::form_urlencoded::parse(sent.as_bytes())
                .find(|(name, _)| name == "q")
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default();
            let (status, shown) = handler(&q, nth);
            async move {
                (
                    StatusCode::from_u16(status).unwrap(),
                    Html(format!("<!doctype html><html><body>{shown}</body></html>")),
                )
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let in_body = location == Location::Body;
    let query = if in_body { "" } else { "?q=7" };
    let mut target = crate::target_parser::parse_target(&format!("http://{addr}/{query}")).unwrap();
    if in_body {
        target.method = "POST".to_string();
        target.data = Some("q=7".to_string());
    }
    let mut param = Param::new("q", "7", location);
    param.injection_context = Some(context);
    let param = active_probe_param(&target, param, Arc::new(Semaphore::new(8))).await;
    server.abort();
    (param, hits.load(Ordering::Relaxed))
}

fn html() -> InjectionContext {
    InjectionContext::Html(None)
}

fn word(q: &str) -> String {
    q.chars()
        .filter(|c| c.is_alphanumeric() || *c == '_')
        .collect()
}

#[tokio::test]
async fn letters_and_digits_only_is_plain() {
    let (param, _) = probe(html(), |q, _| (200, format!("<p>{}</p>", word(q)))).await;
    assert!(param.plain_only, "{param:?}");
    // The check refuses the request instead.
    let (param, _) = probe(html(), |q, _| match word(q) == q {
        true => (200, format!("<p>{q}</p>")),
        false => (400, "<p>Bad request</p>".to_string()),
    })
    .await;
    assert!(param.plain_only, "{param:?}");
}

#[tokio::test]
async fn one_useful_character_is_enough_to_keep_the_catalog() {
    let handlers: [Handler; 4] = [
        |q, _| {
            (
                200,
                format!("<p>{}</p>", word(&q.replace('<', "LT")).replace("LT", "<")),
            )
        },
        // The two that the bulk probe does not have.
        |q, _| {
            (
                200,
                format!("<p>{}</p>", word(&q.replace('%', "PC")).replace("PC", "%")),
            )
        },
        |q, _| {
            (
                200,
                format!("<p>{}</p>", word(&q.replace('&', "AM")).replace("AM", "&")),
            )
        },
        // Escaped is not gone.
        |q, _| {
            (
                200,
                format!(
                    "<p>{}</p>",
                    word(&q.replace('"', "QT")).replace("QT", "&quot;")
                ),
            )
        },
    ];
    for (nth, handler) in handlers.into_iter().enumerate() {
        let (param, _) = probe(html(), handler).await;
        assert!(!param.plain_only, "{nth}: {param:?}");
    }
}

/// A ban or a rate limit looks like a check that takes nothing.
#[tokio::test]
async fn a_server_that_stops_answering_gives_no_verdict() {
    let banned: Handler = |q, nth| match nth {
        0 => (200, format!("<p>{}</p>", word(q))),
        _ => (403, "<p>Banned</p>".to_string()),
    };
    let (param, _) = probe(html(), banned).await;
    assert!(!param.plain_only, "{param:?}");
    let limited: Handler = |q, nth| match nth {
        0 => (200, format!("<p>{}</p>", word(q))),
        _ => (429, "<p>Slow down</p>".to_string()),
    };
    let (param, _) = probe(html(), limited).await;
    assert!(!param.plain_only, "{param:?}");
}

/// A strict decoder behind the filter: a `%` that starts no escape is an error.
#[tokio::test]
async fn a_server_that_decodes_after_its_filter_is_not_plain() {
    fn strict(q: &str) -> Option<String> {
        let mut rest = q;
        while let Some(at) = rest.find('%') {
            let hex = rest.get(at + 1..at + 3)?;
            u8::from_str_radix(hex, 16).ok()?;
            rest = &rest[at + 3..];
        }
        urlencoding::decode(q).ok().map(|q| q.into_owned())
    }
    let decodes: Handler = |q, _| {
        let kept: String = q
            .chars()
            .filter(|c| c.is_alphanumeric() || "_%.,+-".contains(*c))
            .collect();
        match strict(&kept) {
            Some(q) => (200, format!("<p>{q}</p>")),
            None => (500, "<p>Error</p>".to_string()),
        }
    };
    for location in [Location::Query, Location::Body] {
        let (param, _) = probe_at(location, html(), decodes).await;
        assert!(!param.plain_only, "{param:?}");
    }
    // A body with a filter that decodes nothing.
    let plain: Handler = |q, _| (200, format!("<p>{}</p>", word(q)));
    let (param, _) = probe_at(Location::Body, html(), plain).await;
    assert!(param.plain_only, "{param:?}");
}

/// Digits are no code, whichever way the others are refused. One bracket may be.
#[tokio::test]
async fn code_needs_more_than_digits() {
    let script = || InjectionContext::Javascript(None);
    let handlers: [(Handler, bool); 5] = [
        (|q, _| shown_if(q, |c| c.is_ascii_digit()), true),
        // A cast.
        (
            |q, _| {
                let end = q.find(|c: char| !c.is_ascii_digit()).unwrap_or(q.len());
                (200, format!("<script>go({})</script>", &q[..end]))
            },
            true,
        ),
        (
            |q, _| shown_if(q, |c| c.is_ascii_digit() || c == '['),
            false,
        ),
        (
            |q, _| shown_if(q, |c| c.is_ascii_digit() || c == '\''),
            false,
        ),
        (|q, _| shown_if(q, |c| !c.is_alphabetic()), false),
    ];
    for (nth, (handler, is_plain)) in handlers.into_iter().enumerate() {
        let (param, requests) = probe(script(), handler).await;
        assert_eq!(param.plain_only, is_plain, "{nth}: {param:?}");
        assert!(!is_plain || requests <= 16, "{nth}: {requests} requests");
    }
}

/// A page that shows `q` if it takes all of its characters.
fn shown_if(q: &str, takes: fn(char) -> bool) -> (u16, String) {
    match q.chars().all(takes) {
        true => (200, format!("<script>go('{q}')</script>")),
        false => (400, "<p>Bad request</p>".to_string()),
    }
}

/// The bulk probe and each character are refused for their length.
#[tokio::test]
async fn a_length_limit_is_not_a_check_of_the_characters() {
    for limit in [21, 22, 23, 24, 26] {
        let app_limit: Handler = match limit {
            21 => |q, _| limited(q, 21),
            22 => |q, _| limited(q, 22),
            23 => |q, _| limited(q, 23),
            24 => |q, _| limited(q, 24),
            _ => |q, _| limited(q, 26),
        };
        let (param, _) = probe(html(), app_limit).await;
        assert!(!param.plain_only, "{limit}: {param:?}");
    }
}

fn limited(q: &str, limit: usize) -> (u16, String) {
    match q.len() <= limit {
        true => (200, format!("<p>{q}</p>")),
        false => (400, "<p>Too long</p>".to_string()),
    }
}
