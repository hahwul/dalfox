use super::*;
use crate::target_parser::parse_target;
use axum::{
    Router,
    extract::Query,
    response::Html,
    routing::{get, post},
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

/// Whether the page accepts a value.
type Check = fn(&str) -> bool;

/// Run the stage against a page that shows `q` in `<p>…</p>` when `accepts`
/// agrees. Returns what it found and the number of requests it sent.
async fn run(accepts: Check, query: &str, template: &'static str) -> (Vec<Param>, usize) {
    let mut target = start(accepts, template, &format!("?{query}")).await;
    run_on(&mut target.0, &target.1, Vec::new()).await
}

async fn start(accepts: Check, template: &'static str, query: &str) -> (Target, Arc<AtomicUsize>) {
    let hits = Arc::new(AtomicUsize::new(0));
    let page = move |q: Option<&String>| {
        let q = q.map(String::as_str).unwrap_or_default();
        let shown = if accepts(q) { q } else { "invalid" };
        Html(format!(
            "<html><body>{}</body></html>",
            template.replace("{}", shown)
        ))
    };
    let (g, p) = (hits.clone(), hits.clone());
    let app = Router::new()
        .route(
            "/",
            get(move |Query(map): Query<HashMap<String, String>>| {
                g.fetch_add(1, Ordering::SeqCst);
                async move { page(map.get("q")) }
            }),
        )
        .route(
            "/form",
            post(
                move |axum::Form(map): axum::Form<HashMap<String, String>>| {
                    p.fetch_add(1, Ordering::SeqCst);
                    async move { page(map.get("q")) }
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (
        parse_target(&format!("http://{addr}/{query}")).unwrap(),
        hits,
    )
}

async fn run_on(target: &mut Target, hits: &AtomicUsize, known: Vec<Param>) -> (Vec<Param>, usize) {
    target.workers = 4;
    let args = EngineOptions::from(&crate::cmd::scan::ScanArgs::default());
    let params = Mutex::new(known);
    probe_checked_params(target, &args, &params, &Arc::new(Semaphore::new(4))).await;
    (params.into_inner(), hits.load(Ordering::SeqCst))
}

fn sent(param: &Param) -> String {
    apply_param_encoding("X", param)
}

fn starts_with_number(v: &str) -> bool {
    v.starts_with(|c: char| c.is_ascii_digit())
}

#[tokio::test]
async fn keeps_the_end_the_check_looks_at() {
    let cases: [(Check, &str, &str, &str); 6] = [
        (starts_with_number, "q=12", "<p>{}</p>", "12X"),
        (
            |v| v.ends_with(|c: char| c.is_ascii_digit()),
            "q=12",
            "<p>{}</p>",
            "X12",
        ),
        (
            |v| v.starts_with("http://"),
            "q=http://a.co/",
            "<p>{}</p>",
            "http://a.co/X",
        ),
        // Both ends count: nothing less than both gets through.
        (
            |v| v.starts_with("id-") && v.ends_with("-id"),
            "q=id-7-id",
            "<p>{}</p>",
            "id-7-idXid-7-id",
        ),
        // Free of a check on the start, a URL attribute gets the payload there.
        (
            |v| v.contains("http"),
            "q=http://a.co/",
            r#"<a href="{}">x</a>"#,
            "Xhttp://a.co/",
        ),
        // `filter_var($v, FILTER_VALIDATE_EMAIL)`.
        (
            |v| {
                v.rsplit_once('@').is_some_and(|(local, domain)| {
                    domain == "a.co"
                        && ((local.len() > 1 && local.starts_with('"') && local.ends_with('"'))
                            || local.chars().all(|c| c.is_ascii_alphanumeric()))
                })
            },
            "q=me@a.co",
            "<p>{}</p>",
            "\"X\"@a.co",
        ),
    ];
    for (accepts, query, template, expected) in cases {
        let (found, _) = run(accepts, query, template).await;
        assert_eq!(found.len(), 1, "{query} {template}");
        assert_eq!(sent(&found[0]), expected, "{query} {template}");
        assert!(found[0].injection_context.is_some());
    }
}

/// The marker of discovery has 36 characters.
#[tokio::test]
async fn a_value_that_must_be_short_is_found_without_company() {
    let (found, _) = run(|v| v.len() <= 25, "q=12", "<p>{}</p>").await;
    assert_eq!(found.len(), 1);
    assert_eq!(sent(&found[0]), "X");
    assert_eq!(
        found[0].injection_context,
        Some(InjectionContext::Html(None))
    );
}

#[tokio::test]
async fn costs_nothing_when_the_page_does_not_show_the_value() {
    // One request: the page itself, which a full scan has already fetched.
    for query in ["q=12", "q=en", "q=", "p=7&lang=de"] {
        let (found, requests) = run(|_| false, query, "<p>{} 1234 token</p>").await;
        assert!(found.is_empty());
        assert!(requests <= 1, "{query}: {requests} requests");
    }
}

#[tokio::test]
async fn an_empty_value_is_guessed_from_the_name() {
    assert_eq!(sample_for("user_email"), Some("a@example.com"));
    assert_eq!(sample_for("returnUrl"), Some("http://example.com/"));
    assert_eq!(sample_for("q"), None);
}

#[tokio::test]
async fn a_body_parameter_is_checked_too() {
    let (mut target, hits) = start(starts_with_number, "<p>{}</p>", "form").await;
    target.method = "POST".to_string();
    target.data = Some("q=12&x=1".to_string());
    target.headers.push((
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    ));
    // The page itself does not show the value: only the answer to the form does.
    target.method = "GET".to_string();
    let (found, _) = run_on(&mut target, &hits, Vec::new()).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].location, Location::Body);
    assert_eq!(sent(&found[0]), "12X");

    // `x` is not shown at all, so it costs nothing.
    let (mut target, hits) = start(|_| true, "<p>nothing</p>", "form").await;
    target.data = Some("q=12&x=1".to_string());
    let (found, requests) = run_on(&mut target, &hits, Vec::new()).await;
    assert_eq!((found.len(), requests), (0, 1));
}

#[test]
fn a_form_field_takes_what_its_type_says() {
    assert_eq!(sample_for_field("Email", "x"), Some("a@example.com"));
    assert_eq!(sample_for_field("number", "x"), Some("1"));
    assert_eq!(sample_for_field("text", "email"), Some("a@example.com"));
    assert_eq!(sample_for_field("text", "comment"), None);
}

#[tokio::test]
async fn takes_over_a_parameter_found_by_its_digits_only() {
    let digits = Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("q", "abc", Location::Query)
    };
    let (mut target, hits) = start(starts_with_number, "<p>{}</p>", "?q=abc").await;
    let (found, _) = run_on(&mut target, &hits, vec![digits.clone()]).await;
    assert_eq!(found.len(), 1);
    assert_eq!(sent(&found[0]), "1X");

    // Letters are removed instead: the parameter stays as it was found.
    let (mut target, hits) = start(|v| !v.contains('d'), "<p>{}</p>", "?q=abc").await;
    let (found, _) = run_on(&mut target, &hits, vec![digits]).await;
    assert_eq!(found.len(), 1);
    assert_eq!(sent(&found[0]), "X");
}

/// The page changed with mining's marker, and did not show it.
#[tokio::test]
async fn takes_over_a_parameter_whose_marker_never_came_back() {
    let changed = || vec![Param::new("q", "marker", Location::Query)];
    let (mut target, hits) = start(starts_with_number, "<p>{}</p>", "?q=12").await;
    let (found, _) = run_on(&mut target, &hits, changed()).await;
    assert_eq!(found.len(), 1);
    assert_eq!(sent(&found[0]), "12X");

    // Nothing the page accepts is shown either.
    let (mut target, hits) = start(starts_with_number, "<p>ok</p>", "?q=12").await;
    let (found, _) = run_on(&mut target, &hits, changed()).await;
    assert_eq!(found.len(), 1);
    assert_eq!(sent(&found[0]), "X");
}

/// The same name in the query and in the body is two parameters.
#[tokio::test]
async fn a_body_parameter_does_not_replace_the_query_one() {
    let digits = Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..Param::new("q", "12", Location::Query)
    };
    let (mut target, hits) = start(starts_with_number, "<p>{}</p>", "form?q=12").await;
    target.method = "POST".to_string();
    target.data = Some("q=12".to_string());
    target.headers.push((
        "Content-Type".to_string(),
        "application/x-www-form-urlencoded".to_string(),
    ));
    let (found, _) = run_on(&mut target, &hits, vec![digits]).await;
    let mut places: Vec<_> = found.iter().map(|p| format!("{:?}", p.location)).collect();
    places.sort();
    assert_eq!(places, ["Body", "Query"]);
}

#[tokio::test]
async fn leaves_known_parameters_alone() {
    let known = Param {
        valid_specials: Some(vec!['<']),
        ..Param::new("q", "12", Location::Query)
    };
    let (mut target, hits) = start(starts_with_number, "<p>{}</p>", "?q=12").await;
    let (found, requests) = run_on(&mut target, &hits, vec![known]).await;
    assert_eq!((found.len(), requests), (1, 0));
    assert_eq!(sent(&found[0]), "X");
}

#[test]
fn a_value_inside_a_longer_word_is_not_shown() {
    for (page, value, shown) in [
        ("<p>1</p>", "1", true),
        ("<p>2012</p>", "1", false),
        ("<a href=\"/x?a=1&amp;b=2\">", "/x?a=1&b=2", true),
        ("<html lang=en>", "en", true),
        ("<p>token</p>", "en", false),
    ] {
        assert_eq!(shows(page, value), shown, "{page} {value}");
    }
}

/// A request body of 1 MiB can name 100,000 parameters. Each was compared with
/// every one before it.
#[tokio::test]
async fn many_names_are_collected_in_linear_time() {
    let mut target = parse_target("http://127.0.0.1:1/?q=1").unwrap();
    let body: Vec<String> = (0..50_000).map(|i| format!("a{i}=1")).collect();
    target.data = Some(body.join("&"));
    let args = EngineOptions::from(&crate::cmd::scan::ScanArgs {
        ignore_param: (0..50_000).map(|i| format!("b{i}")).collect(),
        ..Default::default()
    });
    let start = crate::utils::thread_time();
    let found = candidates(&target, &args, &[]);
    let elapsed = crate::utils::thread_time() - start;
    assert_eq!(found.len(), 50_001);
    assert!(elapsed < Duration::from_secs(3), "took {elapsed:?}");
}

/// The request says how many names there are, and each costs requests of its own.
#[tokio::test]
async fn a_long_query_does_not_have_every_name_tried() {
    let query: Vec<String> = (0..MAX_PARAMS + 50).map(|i| format!("a{i}=12")).collect();
    let (found, requests) = run(|_| true, &query.join("&"), "<p>12</p>").await;
    assert!(found.is_empty());
    // The page once, then three tries for each name.
    assert_eq!(requests, 1 + 3 * MAX_PARAMS);
}

/// The page is read once per value, and both sizes come from outside. Without an
/// await in between, a cancel or `scan_timeout` waited for all of them.
#[tokio::test]
async fn a_scan_budget_stops_the_search_for_shown_values() {
    // `1` is everywhere in it, and always a part of a longer word.
    let page = "x1".repeat(128 * 1024);
    let app = Router::new().route("/", get(move || async move { Html(page) }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let query: Vec<String> = (0..400).map(|i| format!("a{i}=1")).collect();
    let target = parse_target(&format!("http://{addr}/?{}", query.join("&"))).unwrap();
    let args = EngineOptions::from(&crate::cmd::scan::ScanArgs::default());
    let params = Mutex::new(Vec::new());
    let semaphore = Arc::new(Semaphore::new(4));
    BASE_RESPONSE
        .scope(SharedBase::default(), async {
            // Fetched up front, so only the search is on the clock.
            assert!(base_response(&target).await.is_some());
            let search = probe_checked_params(&target, &args, &params, &semaphore);
            assert!(
                tokio::time::timeout(Duration::from_millis(20), search)
                    .await
                    .is_err(),
                "the search ran to its end"
            );
        })
        .await;
}

/// `<a href="…">` for a URL with a host, whatever its scheme.
#[tokio::test]
async fn a_check_for_a_host_leaves_a_script_url() {
    let has_host = |v: &str| {
        v.split_once("://")
            .is_some_and(|(scheme, rest)| scheme.len() < 12 && rest.contains(".test/"))
    };
    let page = "<a href=\"{}\">x</a>";
    let (found, _) = run(has_host, "q=https://a.test/", page).await;
    assert_eq!(found.len(), 1);
    // The server reads `%0a`, which the browser decodes.
    assert_eq!(sent(&found[0]), "javascript://a.test/%250aX");
    assert!(matches!(
        found[0].injection_context,
        Some(InjectionContext::AttributeUrl(_))
    ));
}

/// Every payload is sent in the wrapping that is found, and one for a script URL
/// is of no use in an attribute that does not run it.
#[tokio::test]
async fn a_script_url_is_only_for_an_attribute_that_runs_it() {
    let has_scheme = |v: &str| {
        let scheme = v.split_once(':').map_or("", |(scheme, _)| scheme);
        !scheme.is_empty() && scheme.chars().all(|c| c.is_ascii_lowercase())
    };
    for page in ["<img src=\"{}\">", "<a href=\"/go?u={}\">x</a>"] {
        let (found, _) = run(has_scheme, "q=https://a.test/x", page).await;
        assert_eq!(sent(&found[0]), "https://a.test/xX", "{page}");
    }
    let (found, _) = run(has_scheme, "q=https://a.test/x", "<a href=\"{}\">x</a>").await;
    assert_eq!(sent(&found[0]), "Xhttps://a.test/x");
}

/// An address has to end like one, and a marker alone would.
#[tokio::test]
async fn a_word_at_the_end_of_an_address_is_no_proof() {
    let address = |v: &str| {
        let word = |s: &str| !s.is_empty() && s.chars().all(char::is_alphanumeric);
        !v.contains(' ') && v.rsplit_once('.').is_some_and(|(_, end)| word(end)) && v.contains('@')
    };
    let (found, _) = run(address, "q=a@example.com", "<p>{}</p>").await;
    assert_eq!(sent(&found[0]), "Xa@example.com");
}

/// `/form` shows a `q` of its own, which is not the one of this page.
#[tokio::test]
async fn a_field_of_a_form_to_another_page_is_not_the_pages_own() {
    let (mut target, hits) = start(starts_with_number, "<p>{}</p>", "?q=12").await;
    let mut other = Param::new("q".to_string(), String::new(), Location::Query);
    other.form_action_url = Some(target.url.join("/form").unwrap().to_string());
    other.injection_context = Some(crate::parameter_analysis::InjectionContext::Html(None));
    other.valid_specials = Some(vec!['<']);
    let (params, _) = run_on(&mut target, &hits, vec![other]).await;
    assert_eq!(params.len(), 2, "{params:?}");
}

/// A server that takes the parts of a value apart. Returns the target and its requests.
async fn start_parts(path: &str) -> (Target, Arc<AtomicUsize>) {
    use axum::http::{HeaderMap, StatusCode, Uri};
    let hits = Arc::new(AtomicUsize::new(0));
    let page = |text: &str| Html(format!("<p>Hi {text}</p>"));
    let name_of = |json: &str| {
        let json: serde_json::Value = serde_json::from_str(json).ok()?;
        Some(json.get("name")?.as_str()?.to_string())
    };
    let (g, p) = (hits.clone(), hits.clone());
    let app = Router::new()
        .route(
            "/form",
            post(
                move |axum::Form(map): axum::Form<HashMap<String, String>>| {
                    p.fetch_add(1, Ordering::SeqCst);
                    async move { page(&name_of(&map["data"]).unwrap_or("bad".into())) }
                },
            ),
        )
        .fallback(get(
            move |uri: Uri, headers: HeaderMap, Query(map): Query<HashMap<String, String>>| {
                g.fetch_add(1, Ordering::SeqCst);
                async move {
                    if let Some(file) = uri.path().strip_prefix("/user/") {
                        let file = urlencoding::decode(file).unwrap().into_owned();
                        return match file.strip_suffix(".html") {
                            Some(stem) => (StatusCode::OK, page(stem)),
                            None => (StatusCode::NOT_FOUND, page(&file)),
                        };
                    }
                    if let Some(u) = map.get("u") {
                        let url = url::Url::parse(u).ok();
                        let name = url.and_then(|url| {
                            let mut pairs = url.query_pairs();
                            let name = pairs.find(|(key, _)| key == "name");
                            name.map(|(_, value)| value.into_owned())
                        });
                        return (StatusCode::OK, page(&name.unwrap_or("bad".into())));
                    }
                    let cookie = headers.get("cookie").map(|c| c.to_str().unwrap());
                    let prefs = cookie.and_then(|cookie| cookie.strip_prefix("prefs="));
                    let prefs = prefs.map(|value| urlencoding::decode(value).unwrap());
                    let name = prefs.and_then(|json| name_of(&json));
                    (StatusCode::OK, page(&name.unwrap_or("nobody".into())))
                }
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (parse_target(&format!("http://{addr}{path}")).unwrap(), hits)
}

/// The only parameter found, with what is sent for `<svg onload=a&b>`.
fn only(found: &[Param]) -> (&str, String) {
    let [param] = found else {
        panic!("{} found", found.len());
    };
    let value = apply_param_encoding("<svg onload=a&b>", param);
    (&param.name, value)
}

#[tokio::test]
async fn a_field_of_a_json_value_is_found() {
    let (mut target, hits) = start_parts("/form").await;
    target.method = "POST".to_string();
    target.data = Some("x=1&data=%7B%22id%22%3A%22ab7%22%2C%22name%22%3A%22ann%22%7D".to_string());
    let (found, sent) = run_on(&mut target, &hits, Vec::new()).await;
    let value = r#"{"id":"ab7","name":"<svg onload=a&b>"}"#;
    assert_eq!(only(&found), ("data", value.to_string()));
    assert_eq!(found[0].location, Location::Body);
    // The form as it came, and the field that the page shows.
    assert_eq!(sent, 2);
}

#[tokio::test]
async fn a_field_of_a_cookie_is_found() {
    let (mut target, hits) = start_parts("/").await;
    let prefs = "%7B%22name%22%3A%22ann%22%2C%22tz%22%3A%22utc%22%7D";
    target.cookies = vec![("prefs".to_string(), prefs.to_string())];
    let (found, sent) = run_on(&mut target, &hits, Vec::new()).await;
    let (name, value) = only(&found);
    assert_eq!(name, "prefs");
    assert!(value.starts_with("%7B%22name%22%3A%22%3Csvg"), "{value}");
    assert_eq!(found[0].is_cookie, Some(true));
    assert_eq!(sent, 2);

    // Left alone when cookies are.
    let mut args = EngineOptions::from(&crate::cmd::scan::ScanArgs::default());
    args.skip_reflection_cookie = true;
    assert!(candidates(&target, &args, &[]).is_empty());
}

#[tokio::test]
async fn a_parameter_of_an_address_is_found() {
    let query = "/?u=https%3A%2F%2Fsite.example%2Fx%3Fid%3D77%26name%3Dann%26z%3D1";
    let (mut target, hits) = start_parts(query).await;
    let (found, _) = run_on(&mut target, &hits, Vec::new()).await;
    let (name, value) = only(&found);
    assert_eq!(name, "u");
    // A query keeps the `%XX` of a payload, so that it is decoded with the query.
    let own = "%253Csvg%2520onload%253Da%2526b%253E";
    let whole = format!("https://site.example/x?id=77&name={own}&z=1");
    assert_eq!(value, whole);
}

#[tokio::test]
async fn a_file_name_keeps_its_extension() {
    let (mut target, hits) = start_parts("/user/ann.html").await;
    let (found, sent) = run_on(&mut target, &hits, Vec::new()).await;
    let value = "<svg onload=a&b>.html".to_string();
    assert_eq!(only(&found), ("path_segment_1", value));
    assert_eq!(found[0].location, Location::Path);
    assert_eq!(sent, 2);

    // Its error page shows the path. That is asked for by the discovery of paths.
    let (mut target, hits) = start_parts("/user/ann.php").await;
    assert!(run_on(&mut target, &hits, Vec::new()).await.0.is_empty());
    for path in ["/user/index.html", "/user/ann", "/v1.2", "/.html", "/"] {
        let (target, _) = start_parts(path).await;
        assert!(file_of_path(&target).is_none(), "{path}");
    }
}

#[tokio::test]
async fn a_check_of_a_line_leaves_the_others() {
    fn has_line_with_number(v: &str) -> bool {
        v.lines()
            .any(|line| !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()))
    }
    let (found, _) = run(has_line_with_number, "q=5", "<p>{}</p>").await;
    assert_eq!(sent(&found[0]), "5\nX");

    // `/^\d+$/m` of a form, which keeps the CR of the browser at the end of a line.
    fn ends_with_number(v: &str) -> bool {
        v.split('\n')
            .any(|line| !line.is_empty() && line.bytes().all(|b| b.is_ascii_digit()))
    }
    let (mut target, hits) = start(ends_with_number, "<p>{}</p>", "form").await;
    target.method = "POST".to_string();
    target.data = Some("q=5".to_string());
    let (found, _) = run_on(&mut target, &hits, Vec::new()).await;
    assert_eq!(sent(&found[0]), "X\r\n5");
}

/// An address that the page shows whole takes the payload as it is, and is not taken apart.
#[tokio::test]
async fn an_address_that_is_shown_whole_is_asked_for_first() {
    let query = "q=https%3A%2F%2Fsite.example%2Fx%3Fid%3D77%26name%3Dann";
    let is_address = |v: &str| v.starts_with("https://");
    let (found, _) = run(is_address, query, "<p>{}</p>").await;
    let [param] = &found[..] else {
        panic!("{found:?}");
    };
    let value = sent(param);
    assert!(
        value.starts_with("https://") && value.contains('X'),
        "{value}"
    );
    assert!(!value.contains("name=X"), "{value}");
}
