//! Pages whose filter does one thing to some values and another to the rest: it refuses a
//! word and escapes the others, or treats two copies of the value in two ways.

use super::shape_proof::{escape, scan_any, verified};
use crate::scanning::result::Result as Finding;

const HOME: &str = "<title>Home</title><p>Welcome back. Try another search.</p>";

type Filter = fn(&str) -> String;
type Status = fn(&str) -> u16;

fn is(pattern: &str, value: &str) -> bool {
    regex::Regex::new(pattern).unwrap().is_match(value)
}

fn without(pattern: &str, value: &str) -> String {
    let pattern = regex::Regex::new(pattern).unwrap();
    pattern.replace_all(value, "").into_owned()
}

/// Escapes every tag that is not one of `allowed`, whatever attributes it has.
fn escape_but(allowed: &str, value: &str) -> String {
    let tags = regex::Regex::new(&format!(r"(?i)^</?(?:{allowed})(?:[\s/][^<>]*)?>")).unwrap();
    let mut out = String::new();
    for (at, sign) in value.char_indices() {
        let rest = &value[at..];
        let is_allowed = tags.is_match(rest)
            || value[..at].rfind('<').is_some_and(|open| {
                let tag = tags.find(&value[open..]);
                tag.is_some_and(|tag| open + tag.end() > at)
            });
        match is_allowed {
            true => out.push(sign),
            false => out.push_str(&escape(&sign.to_string())),
        }
    }
    out
}

/// The findings of a scan of `page`, and how many requests it took.
async fn scan(page: &'static str, render: Filter, status: Status) -> (Vec<Finding>, usize) {
    let (_, found, sent) = scan_any(page, 4, render, status, |_| ()).await;
    (found, sent.len())
}

fn ok(_: &str) -> u16 {
    200
}

/// Each of these filters lets a payload through that runs.
#[tokio::test]
async fn what_a_mixed_filter_lets_through_is_found() {
    let cases: Vec<(&str, &'static str, Filter, Status, usize)> = vec![
        (
            "one element is allowed, and some words are refused with the start page",
            "<h1>@</h1>",
            |v| match is(r"(?i)alert\(|<script|<svg|onload", v) {
                true => HOME.to_string(),
                false => escape_but("img|b", v),
            },
            ok,
            150,
        ),
        (
            "plain elements only, but for one",
            "<h1>@</h1>",
            |v| {
                let plain = regex::Regex::new(r"(?i)&lt;(/?(?:b|i|em|p))&gt;").unwrap();
                escape_but("details", &plain.replace_all(v, "<$1>"))
            },
            ok,
            150,
        ),
        (
            "a comment that keeps the elements of a list",
            "<!-- @ --><p>text</p>",
            |v| escape_but("img|a", v).replace("--&gt;", "-->"),
            ok,
            150,
        ),
        (
            "the comment loses whole tags, an attribute shows them all",
            "@",
            |v| {
                let title = v.replace('"', "&quot;");
                let comment = without("<[^>]*>", v);
                format!("<!-- {comment} --><p title=\"{title}\">text</p>")
            },
            |v| if is(r"\s", v) { 400 } else { 200 },
            60,
        ),
    ];
    for (what, page, render, status, most) in cases {
        let (found, sent) = scan(page, render, status).await;
        assert!(verified(&found), "{what}: {sent} requests, {found:?}");
        assert!(sent < most, "{what}: {sent} requests");
    }
}

/// Two copies of the value, of which the filter leaves a way out of one only. What the other
/// does must not decide how the payloads are written, or that there is no way.
#[tokio::test]
async fn the_copy_with_a_way_out_is_the_one_that_counts() {
    let cases: Vec<(&str, Filter, Status, usize)> = vec![
        (
            "a comment has all of it, and a lone quote is refused",
            |v| {
                let link = escape(v);
                format!("<link rel=canonical href=\"/s?q={link}\"><!-- q={v} --><p>bye</p>")
            },
            |v| match v.matches('"').count() % 2 {
                1 => 400,
                _ => 200,
            },
            100,
        ),
        (
            "an address keeps its quotes, a style decodes once more",
            |v| {
                let link = v.replace('<', "&lt;").replace('>', "&gt;");
                let style = urlencoding::decode(v).unwrap_or_default();
                let style = escape(&style);
                format!("<a href=\"{link}\">b</a><style>.x{{content:\"{style}\"}}</style>")
            },
            ok,
            100,
        ),
        (
            "data keeps its end tag, a style changes the first signs only",
            |v| {
                let data = v.replace('"', "\\\"").replace("</", "<\\/");
                let style = v.replacen('<', "&lt;", 1).replacen('>', "&gt;", 1);
                match is(r"(?i)%[0-9a-f]{2}|&#|\\u|<script|onload", v) {
                    true => "<h1>Error</h1><p>Your request was blocked.</p>".to_string(),
                    false => format!(
                        "<script type=\"application/json\">{{\"q\":\"{data}\"}}</script>\
                         <style>.x{{content:\"{style}\"}}</style>"
                    ),
                }
            },
            ok,
            100,
        ),
        (
            "only an element is allowed that no sample has, and words are refused",
            |v| format!("<h1>{}</h1>", escape_but("select", v)),
            |v| {
                let words = r"(?i)<script|javascript:|\bon(load|error|click|mouse\w+|focus)\s*=";
                if is(words, v) { 403 } else { 200 }
            },
            200,
        ),
    ];
    for (what, render, status, most) in cases {
        let (found, sent) = scan("@", render, status).await;
        assert!(verified(&found), "{what}: {sent} requests, {found:?}");
        assert!(sent < most, "{what}: {sent} requests");
    }
}

/// None of these lets anything through, and each is known for that after a few questions.
#[tokio::test]
async fn a_mixed_filter_that_is_tight_ends_the_scan() {
    let cases: Vec<(&str, &'static str, Filter, usize)> = vec![
        (
            "elements without attributes only",
            "<h1>@</h1>",
            |v| {
                let plain = regex::Regex::new(r"(?i)&lt;(/?(?:b|i|em|strong|p))&gt;").unwrap();
                plain.replace_all(&escape(v), "<$1>").into_owned()
            },
            110,
        ),
        (
            "all is escaped, and some words get the start page",
            "<h1>@</h1>",
            |v| match is(r"(?i)alert|<script|onerror|\son\w+=", v) {
                true => HOME.to_string(),
                false => escape(v),
            },
            110,
        ),
        (
            "all is escaped, in three places",
            "<!-- @ --><h1>@</h1><p title=\"@\">text</p>",
            escape,
            110,
        ),
    ];
    for (what, page, render, most) in cases {
        let (found, sent) = scan(page, render, ok).await;
        assert!(!verified(&found), "{what}: {found:?}");
        assert!(sent < most, "{what}: {sent} requests");
    }
}

/// The error page shows what was refused, escaped. The page itself escapes nothing.
#[tokio::test]
async fn an_error_page_with_the_value_on_it_tells_nothing_of_the_filter() {
    let render: Filter = |v| match is(r"(?i)\s|alert\(|<script", v) {
        true => escape(v),
        false => v.to_string(),
    };
    let status = |v: &str| {
        if is(r"(?i)\s|alert\(|<script", v) {
            400
        } else {
            200
        }
    };
    let (found, sent) = scan("<h1>@</h1>", render, status).await;
    assert!(verified(&found), "{sent} requests, {found:?}");
    assert!(sent < 60, "{sent} requests");
}

fn in_list(allowed: &[&str], value: &str) -> bool {
    let tags = regex::Regex::new(r"<\s*/?\s*([a-zA-Z][\w:-]*)").unwrap();
    let mut tags = tags.captures_iter(value);
    tags.all(|tag| allowed.contains(&&*tag[1].to_ascii_lowercase()))
}

/// One tag that is not allowed, and all of the value is escaped or refused. Many tags in one
/// value tell nothing of any of them then.
#[tokio::test]
async fn a_list_that_judges_the_whole_value_is_found() {
    fn all_or_nothing(allowed: &[&str], value: &str) -> String {
        match in_list(allowed, value) {
            true => value.to_string(),
            false => escape(value),
        }
    }
    let braces: Status = |v| if v.contains('{') { 403 } else { 200 };
    let cases: Vec<(&str, Filter, Status)> = vec![
        ("pictures", |v| all_or_nothing(&["img"], v), braces),
        (
            "a picture, or text",
            |v| all_or_nothing(&["br", "hr", "img"], v),
            braces,
        ),
        (
            "what other sites give",
            |v| all_or_nothing(&["iframe"], v),
            braces,
        ),
        ("plug-ins", |v| all_or_nothing(&["embed"], v), ok),
        ("the rest is refused", str::to_string, |v| {
            match in_list(&["iframe"], v) && !v.contains('(') {
                true => 200,
                false => 403,
            }
        }),
        (
            "the rest is refused, plug-ins",
            str::to_string,
            |v| match in_list(&["embed"], v) {
                true => 200,
                false => 403,
            },
        ),
    ];
    for (what, render, status) in cases {
        let (found, sent) = scan("<p>@</p>", render, status).await;
        assert!(verified(&found), "{what}: {sent} requests, {found:?}");
        assert!(sent < 120, "{what}: {sent} requests");
    }
}

/// White space before a handler costs every tag of the value its attributes.
#[tokio::test]
async fn a_handler_is_asked_for_without_white_space_as_well() {
    let render: Filter = |v| {
        let value = without(r"(?i)</?(?:[^d/s]|d[^e]|s[^u])[^<>]*>?", v);
        match is(r"(?i)\son\w+\s*=", &value) {
            true => {
                let tags = regex::Regex::new(r"<(/?[a-zA-Z][\w-]*)[^>]*>").unwrap();
                tags.replace_all(&value, "<$1>").into_owned()
            }
            false => value,
        }
    };
    let (found, sent) = scan("<p>@</p>", render, ok).await;
    assert!(verified(&found), "{sent} requests, {found:?}");
    assert!(sent < 120, "{sent} requests");
}

/// If the probe is refused, each quote is asked for on its own. What comes back as `\"` ends
/// no string if a `\` is escaped as well.
#[tokio::test]
async fn the_string_that_a_quote_ends_is_found_among_others() {
    let parens: Status = |v| if v.contains('(') { 403 } else { 200 };
    fn as_json(value: &str) -> String {
        let value = value.replace('\\', "\\\\").replace('"', "\\\"");
        format!("var a=\"{}\";", value.replace('<', "\\u003c"))
    }
    fn no_lt(value: &str) -> String {
        value.replace('<', "&lt;")
    }
    let cases: Vec<(&str, Filter)> = vec![
        ("a template before a string", |v| {
            let (first, second) = (no_lt(v), as_json(v));
            format!("<script>var c=`{first}`;</script><script>{second}</script>")
        }),
        ("a template behind a string", |v| {
            let (first, second) = (as_json(v), no_lt(v));
            format!("<script>{first}</script><script>var b=`{second}`;</script>")
        }),
        ("another string behind it", |v| {
            let (first, second) = (as_json(v), no_lt(v));
            format!("<script>{first}</script><script>var b='{second}';</script>")
        }),
        ("a handler behind a comment", |v| {
            let (first, second) = (escape(v), no_lt(v));
            format!("<!-- {first} --><button onclick=\"go('{second}')\">b</button>")
        }),
    ];
    for (what, render) in cases {
        let (found, sent) = scan("@", render, parens).await;
        assert!(verified(&found), "{what}: {sent} requests, {found:?}");
        assert!(sent < 60, "{what}: {sent} requests");
    }
}

/// A page with the last `Referer` on it runs what that has, whatever else is sent. The other
/// parameter is escaped, or runs a payload of its own.
#[tokio::test]
async fn what_another_parameter_left_on_the_page_is_not_reported_for_this_one() {
    use super::*;
    use axum::extract::Query;
    use axum::http::{HeaderMap, Uri};
    use axum::response::Html;
    type Last = Arc<std::sync::Mutex<String>>;

    async fn page(
        axum::extract::State(last): axum::extract::State<Last>,
        headers: HeaderMap,
        uri: Uri,
        Query(params): Query<HashMap<String, String>>,
    ) -> Html<String> {
        let mut last = last.lock().unwrap();
        if let Some(referer) = headers.get("referer") {
            *last = String::from_utf8_lossy(referer.as_bytes()).into_owned();
        }
        let value = params.get("q").cloned().unwrap_or_default();
        let value = match uri.path() {
            "/raw" => value,
            _ => escape(&value),
        };
        Html(format!("<p>{value}</p><p>{last}</p>"))
    }
    for (path, expected) in [("/", &["Referer"][..]), ("/raw", &["Referer", "q"])] {
        let app = axum::Router::new()
            .fallback(axum::routing::any(page))
            .with_state(Last::default());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut target = parse_target(&format!("http://{addr}{path}?q=a")).unwrap();
        let mut args = integration_scan_args(false);
        (args.skip_discovery, args.skip_reflection_header) = (false, false);
        crate::parameter_analysis::analyze_parameters(&mut target, &args, None).await;
        let results = Arc::new(Mutex::new(Vec::new()));
        let handles = ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0)));
        run_scanning(&target, Arc::new(args), handles).await;
        server.abort();
        let results = results.lock().await;
        let found = results
            .iter()
            .filter(|found| found.result_type == FindingType::Verified);
        let mut found: Vec<&str> = found.map(|found| &*found.param).collect();
        found.sort_unstable();
        found.dedup();
        assert_eq!(found, expected, "{path}");
    }
}

/// A filter for whole tags lets one without its `>` through, in front of which a comment ends.
#[tokio::test]
async fn a_tag_that_is_not_closed_leads_out_of_a_comment() {
    let render: Filter = |v| match is(r"(?i)<[^>]*>|onerror|\(", v) {
        true => HOME.to_string(),
        false => format!("<!-- {v} -->"),
    };
    let status: Status = |v| match is(r"(?i)<[^>]*>|onerror|\(", v) {
        true => 400,
        false => 200,
    };
    let (found, sent) = scan("@<p>bye</p>", render, status).await;
    assert!(verified(&found), "{sent} requests, {found:?}");
    assert!(sent < 80, "{sent} requests");
}

/// No browser runs `javascript:` in an `<object>`, but one takes any handler.
#[tokio::test]
async fn an_object_is_given_other_handlers_than_its_own() {
    let render: Filter = |v| match is("(?i)onerror|onload|onfocus", v) {
        true => "Bad request".to_string(),
        false => escape_but("object", v),
    };
    let status: Status = |v| match is("(?i)onerror|onload|onfocus", v) {
        true => 403,
        false => 200,
    };
    let (found, sent) = scan("<p>@</p>", render, status).await;
    assert!(verified(&found), "{sent} requests, {found:?}");
    assert!(sent < 100, "{sent} requests");
}

/// Which fields of the JSON `data` are tested, and which have a payload that runs, if the
/// server shows the body as `render` says.
async fn scan_json(
    data: &str,
    param: &[&str],
    render: fn(&serde_json::Value) -> String,
) -> (Vec<String>, Vec<String>) {
    use super::*;
    let page = move |axum::Json(body): axum::Json<serde_json::Value>| {
        let page = render(&body);
        async move { axum::response::Html(page) }
    };
    let app = axum::Router::new().route("/", axum::routing::post(page));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut target = parse_target(&format!("http://{addr}/")).unwrap();
    target.method = "POST".to_string();
    target.data = Some(data.to_string());
    let mut args = integration_scan_args(false);
    (args.skip_mining, args.skip_discovery) = (false, false);
    args.data = Some(data.to_string());
    args.param = param.iter().map(|name| name.to_string()).collect();
    crate::parameter_analysis::analyze_parameters(&mut target, &args, None).await;
    let results = Arc::new(Mutex::new(Vec::new()));
    let handles = ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0)));
    run_scanning(&target, Arc::new(args), handles).await;
    server.abort();
    let tested = target.reflection_params.iter().map(|p| p.name.clone());
    let results = results.lock().await;
    let found = results
        .iter()
        .filter(|found| found.result_type == FindingType::Verified);
    let mut names = [
        tested.collect::<Vec<_>>(),
        found.map(|found| found.param.clone()).collect(),
    ];
    names.iter_mut().for_each(|names| {
        names.sort_unstable();
        names.dedup();
    });
    let [tested, found] = names;
    (tested, found)
}

/// A list has one template for all of its items, unless they stand in different places or the
/// page does something else with one of them.
#[tokio::test]
async fn items_that_are_shown_alike_are_one_field() {
    fn text(value: &serde_json::Value) -> &str {
        value.as_str().unwrap_or_default()
    }
    let item = r#"{"name":"a","text":"b","id":1}"#;
    let items = format!(r#"{{"items":[{}]}}"#, [item; 6].join(","));
    let in_places: fn(&serde_json::Value) -> String = |body| {
        let items = body["items"].as_array().cloned().unwrap_or_default();
        let shown = items.iter().enumerate().map(|(at, item)| {
            let tag = if at == 2 { "h1" } else { "li" };
            let (name, about) = (escape(text(&item["name"])), escape(text(&item["text"])));
            format!("<{tag}>{name}</{tag}><b title=\"{about}\">x</b>")
        });
        shown.collect()
    };
    let (tested, _) = scan_json(&items, &[], in_places).await;
    assert_eq!(tested, ["items.0.name", "items.0.text", "items.2.name"]);
    // The operator may ask for one of them.
    let (tested, _) = scan_json(&items, &["items.4.name:json"], in_places).await;
    assert_eq!(tested, ["items.4.name"]);

    let second_is_raw: fn(&serde_json::Value) -> String = |body| {
        let of = |at: usize| text(&body["params"][at]);
        format!("<p>{}</p><p>{}</p>", escape(of(0)), of(1))
    };
    let (_, found) = scan_json(r#"{"params":["Bob","x"]}"#, &[], second_is_raw).await;
    assert_eq!(found, ["params.1"]);
    // Both have a payload that runs, but only one of them takes a quote.
    let second_is_raw: fn(&serde_json::Value) -> String = |body| {
        let of = |at: usize| text(&body["params"][at]);
        let first = of(0).replace('\\', "\\\\").replace('"', "\\\"");
        format!("<script>var a=\"{first}\";var b=\"{}\";</script>", of(1))
    };
    let (_, found) = scan_json(r#"{"params":["Bob","x"]}"#, &[], second_is_raw).await;
    assert_eq!(found, ["params.0", "params.1"]);
}

/// A page with a history, which it escapes, next to the value. What was sent before stands in
/// the same tag, or in the same script.
#[tokio::test]
async fn a_history_that_is_escaped_does_not_hide_a_finding() {
    use super::*;
    type Page = fn(&str, &str) -> String;
    let pages: Vec<(&str, Page)> = vec![
        ("the same tag", |q, history| {
            let q = q.replace('<', "&lt;");
            format!("<input name=q value=\"{q}\" data-recent=\"{history}\">")
        }),
        ("another attribute, before a handler", |q, history| {
            let q = q.replace('<', "&lt;").replace('"', "&quot;");
            format!("<button data-r=\"{history}\" onclick=\"go('{q}')\">b</button>")
        }),
        ("the same script", |q, history| {
            let q = q.replace('<', "\\u003c");
            format!("<script>var q=\"{q}\", recent=\"{history}\"</script>")
        }),
        ("in capitals", |q, history| {
            let q = q.to_uppercase();
            format!("<textarea data-r=\"{history}\">{q}</textarea>")
        }),
        ("a list, and the value is cut", |q, history| {
            let q: String = q.chars().take(40).collect();
            let history = history.replace(", ", "</li><li>");
            format!("<ul><li>{history}</li></ul><textarea>{q}</textarea>")
        }),
        ("the same without this one", |q, history| {
            let q: String = q.chars().take(40).collect();
            let earlier = history
                .rsplit_once("</li><li>")
                .map_or("", |(earlier, _)| earlier);
            format!("<title>{q}</title><ul><li>{earlier}</li></ul>")
        }),
    ];
    for (what, page) in pages {
        let last = Arc::new(std::sync::Mutex::new(std::collections::VecDeque::new()));
        let requests = Arc::new(AtomicUsize::new(0));
        let sent = requests.clone();
        let answer =
            move |axum::extract::Query(params): axum::extract::Query<HashMap<String, String>>| {
                let q = params.get("q").cloned().unwrap_or_default();
                sent.fetch_add(1, Ordering::Relaxed);
                let mut last = last.lock().unwrap();
                let searched = escape(&q);
                if !last.contains(&searched) {
                    last.push_back(searched);
                }
                if last.len() > 60 {
                    last.pop_front();
                }
                let history = last.iter().cloned().collect::<Vec<_>>().join(", ");
                let body = page(&q, &history);
                async move { axum::response::Html(body) }
            };
        let app = axum::Router::new().route("/", axum::routing::get(answer));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut target = parse_target(&format!("http://{addr}/?q=a")).unwrap();
        let mut args = integration_scan_args(false);
        (args.skip_discovery, args.skip_reflection_header) = (false, false);
        crate::parameter_analysis::analyze_parameters(&mut target, &args, None).await;
        let results = Arc::new(Mutex::new(Vec::new()));
        let handles = ScanRunHandles::new(results.clone(), Arc::new(AtomicUsize::new(0)));
        run_scanning(&target, Arc::new(args), handles).await;
        server.abort();
        let sent = requests.load(Ordering::Relaxed);
        let found = results.lock().await;
        assert!(verified(&found), "{what}: {sent} requests, {found:?}");
        assert!(sent < 150, "{what}: {sent} requests");
    }
}
