use super::*;
use crate::parameter_analysis::{Location, Param, Sealed};
use crate::target_parser::parse_target;
use axum::Router;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, Uri};
use axum::response::Html;
use axum::routing::any;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddr};

mod header_sweep;

/// [`check_form_discovery_with`] under default scan args.
async fn check_form_discovery(
    target: &Target,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    check_form_discovery_with(
        target,
        &EngineOptions::default(),
        reflection_params,
        semaphore,
    )
    .await;
}

fn default_scan_args() -> crate::engine_options::EngineOptions {
    crate::engine_options::EngineOptions {
        silence: true,
        workers: 4,
        max_concurrent_targets: 4,
        encoders: vec!["none".to_string()],
        skip_xss_scanning: true,
        ..Default::default()
    }
}

async fn discovery_reflect_handler(
    Query(params): Query<HashMap<String, String>>,
    headers: HeaderMap,
    uri: Uri,
) -> String {
    let mut values: Vec<String> = params.values().cloned().collect();
    values.sort();
    let query_values = values.join(",");
    let header_values: Vec<String> = headers
        .get_all("x-reflect-me")
        .iter()
        .filter_map(|v| v.to_str().ok().map(|s| s.to_string()))
        .collect();
    let header_value = header_values.join(",");
    let cookie_value = headers
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    format!(
        "path={} query={} header={} cookie={}",
        uri.path(),
        query_values,
        header_value,
        cookie_value
    )
}

async fn start_discovery_mock_server() -> SocketAddr {
    let app = Router::new()
        .route("/", any(discovery_reflect_handler))
        .route("/{*rest}", any(discovery_reflect_handler));

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;
    addr
}

/// The page every `dedupe_reflection_params` test treats as the scanned target.
fn page_url() -> url::Url {
    url::Url::parse("https://x/y?q=1").unwrap()
}

async fn reflect_last_query_value(uri: Uri) -> String {
    uri.query()
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .filter(|(name, _)| name == "q")
        .last()
        .map(|(_, value)| value.into_owned())
        .unwrap_or_default()
}

async fn reflect_x_dual_header(headers: HeaderMap) -> String {
    headers
        .get("x-dual")
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string()
}

#[tokio::test]
async fn same_named_header_and_cookie_keep_distinct_injection_locations() {
    // Headers and cookies share Location::Header in the parameter model. If a
    // target carries both with the same name, inferring cookie-ness from the
    // target alone misroutes the reflected header payload into Cookie.
    let app = Router::new().route("/", any(reflect_x_dual_header));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let mut target = parse_target(&format!("http://{addr}/")).expect("target parses");
    target
        .headers
        .push(("X-Dual".to_string(), "header-seed".to_string()));
    target
        .cookies
        .push(("X-Dual".to_string(), "cookie-seed".to_string()));

    let args = default_scan_args();
    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(2));
    check_header_discovery(&target, &args, reflection_params.clone(), semaphore.clone()).await;
    check_cookie_discovery(&target, &args, reflection_params.clone(), semaphore).await;
    {
        let mut params = reflection_params.lock().await;
        dedupe_reflection_params(&mut params, &page_url());
    }

    let param = reflection_params
        .lock()
        .await
        .iter()
        .find(|param| param.name == "X-Dual" && param.location == Location::Header)
        .expect("header reflection should be discovered")
        .clone();
    let target = Arc::new(target);
    let client = target.build_client_or_default();
    let response =
        crate::scanning::url_inject::build_inject_request(&client, &target, &param, "PAY")
            .send()
            .await
            .expect("injection request should reach the mock server");
    assert_eq!(
        response.text().await.expect("read response"),
        "PAY",
        "the payload must be sent in the header slot that discovery found"
    );
}

#[tokio::test]
async fn query_discovery_reaches_last_value_duplicate_parameters() {
    // Some servers use the last occurrence of a repeated query key. Since the
    // scanner represents that key as one named parameter, its payload sender
    // must mutate every occurrence or only the first receives the payload.
    let app = Router::new().route("/", any(reflect_last_query_value));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/?q=first&q=last")).unwrap();
    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_query_discovery(
        &target,
        reflection_params.clone(),
        Arc::new(Semaphore::new(1)),
    )
    .await;

    let params = reflection_params.lock().await;
    let param = params
        .iter()
        .find(|param| param.name == "q" && param.location == Location::Query)
        .expect("query discovery should find the repeated q parameter")
        .clone();
    drop(params);

    // Exercise the same sender the reflection and verification phases use,
    // including any pre-encoding discovery attached to the parameter. A
    // successful discovery alone is insufficient if scan payloads still land
    // only in the duplicate occurrence this server ignores.
    let target = Arc::new(target);
    let client = target.build_client_or_default();
    let payload = crate::encoding::pre_encoding::apply_param_encoding("PAY", &param);
    let response =
        crate::scanning::url_inject::build_inject_request(&client, &target, &param, &payload)
            .send()
            .await
            .expect("scan injection request should reach the mock server");
    let reflected = response.text().await.expect("read mock response");
    assert_eq!(
        reflected, "PAY",
        "the scanner payload must replace the value consumed by last-value servers"
    );
}

async fn reflect_only_double_slash_path(uri: Uri) -> String {
    if uri.path().contains("//") {
        format!("<body>{}</body>", uri.path())
    } else {
        "<body>no matching route</body>".to_string()
    }
}

#[tokio::test]
async fn path_discovery_preserves_empty_route_segments() {
    // Repeated slashes are empty path segments and can be part of a route.
    // This sink responds only on paths retaining the original `//`, so a
    // discovery request that flattens the path misses both path parameters.
    let app = Router::new().route("/{*rest}", any(reflect_only_double_slash_path));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/a//b/")).unwrap();
    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_path_discovery(
        &target,
        reflection_params.clone(),
        Arc::new(Semaphore::new(1)),
    )
    .await;

    let params = reflection_params.lock().await;
    assert_eq!(
        params
            .iter()
            .filter(|param| param.location == Location::Path)
            .count(),
        2,
        "both non-empty path segments should be probed on the original route"
    );
}

#[tokio::test]
async fn test_check_query_discovery_discovers_reflection_and_extends_batch() {
    let addr = start_discovery_mock_server().await;
    let mut target = parse_target(&format!("http://{}/reflect?a=1&b=2", addr)).unwrap();
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_query_discovery(&target, reflection_params.clone(), semaphore).await;

    let params = reflection_params.lock().await.clone();
    assert_eq!(params.len(), 2);
    assert!(
        params
            .iter()
            .any(|p| p.name == "a" && p.location == Location::Query)
    );
    assert!(
        params
            .iter()
            .any(|p| p.name == "b" && p.location == Location::Query)
    );
    assert!(params.iter().all(|p| p.valid_specials.is_some()));
    assert!(params.iter().all(|p| p.invalid_specials.is_some()));
}

/// Percent-encoding leaves the marker as it is, so the double- and triple-URL
/// probes of a silent parameter repeated its first request.
#[tokio::test]
async fn query_discovery_sends_no_request_twice_for_a_silent_parameter() {
    let seen = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let log = seen.clone();
    let app = Router::new().route(
        "/",
        any(move |uri: Uri| {
            log.lock().unwrap().push(uri.to_string());
            async { Html("<html><body>static</body></html>") }
        }),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let target = parse_target(&format!("http://{addr}/?q=1")).unwrap();
    let params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_query_discovery(&target, params.clone(), semaphore.clone()).await;
    query::check_query_names(&target, params.clone(), semaphore).await;
    assert!(params.lock().await.is_empty());

    let seen = seen.lock().unwrap();
    let unique: std::collections::HashSet<&String> = seen.iter().collect();
    assert_eq!(unique.len(), seen.len(), "repeated request in {seen:?}");
    // Plain, base64, double base64, numeric, and the marker as a name.
    assert_eq!(seen.len(), 5, "{seen:?}");
}

/// Mock that mirrors xss-quiz.int21h.jp / phpinfo: every incoming
/// request header value is echoed into the response body. Used to
/// verify the blanket-echo differential filter.
async fn start_printenv_style_mock_server() -> SocketAddr {
    async fn echo_all_headers(headers: axum::http::HeaderMap) -> String {
        let mut out = String::from("<html><body><table>");
        for (k, v) in headers.iter() {
            let v = v.to_str().unwrap_or("");
            out.push_str(&format!(
                "<tr><th>HTTP_{}</th><td>{}</td></tr>",
                k.as_str().to_ascii_uppercase().replace('-', "_"),
                v
            ));
        }
        out.push_str("</table></body></html>");
        out
    }
    let app = Router::new()
        .route("/", any(echo_all_headers))
        .route("/{*rest}", any(echo_all_headers));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;
    addr
}

#[tokio::test]
async fn test_check_header_discovery_blanket_echo_skips_default_probes() {
    // Site echoes every header back. Without the differential filter,
    // each of the 11 `COMMON_PROBE_HEADERS` becomes a noisy
    // reflection finding with identical payloads. The blanket-echo
    // guard should pre-detect this and skip the default probe set.
    let addr = start_printenv_style_mock_server().await;
    let target = parse_target(&format!("http://{}/", addr)).unwrap();

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_header_discovery(
        &target,
        &default_scan_args(),
        reflection_params.clone(),
        semaphore,
    )
    .await;

    let params = reflection_params.lock().await.clone();
    let names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
    let common_hit = names.iter().any(|n| {
        COMMON_PROBE_HEADERS
            .iter()
            .flat_map(|group| group.iter())
            .any(|h| n.eq_ignore_ascii_case(h))
    });
    assert!(
        !common_hit,
        "blanket-echo guard must suppress COMMON_PROBE_HEADERS probes (got {:?})",
        names
    );
}

/// The page shows the last search, which is a probe that was sent at the same time. That
/// is no sign that it shows every header.
#[tokio::test]
async fn a_probe_of_another_place_does_not_hide_a_header() {
    use axum::{Router, http::HeaderMap, response::Html, routing::get};
    let probe = crate::scanning::markers::bracketed_marker();
    let app = Router::new().route(
        "/",
        get(move |headers: HeaderMap| async move {
            let referer = headers.get("referer").and_then(|value| value.to_str().ok());
            let referer = referer.unwrap_or_default();
            Html(format!("<p>Last search: {probe}</p><p>{referer}</p>"))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let target = parse_target(&format!("http://{addr}/")).unwrap();
    let found = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_header_discovery(&target, &default_scan_args(), found.clone(), semaphore).await;
    let found = found.lock().await;
    let is_referer = |param: &Param| param.name.eq_ignore_ascii_case("referer");
    assert!(found.iter().any(is_referer), "{found:?}");
}

#[tokio::test]
async fn test_check_header_discovery_blanket_echo_keeps_user_supplied_headers() {
    // Even on a blanket-echo site, an operator who explicitly passes
    // `-H "X-Reflect-Me: x"` is asking dalfox to look at that header.
    // Don't suppress that finding — it's user intent.
    let addr = start_printenv_style_mock_server().await;
    let mut target = parse_target(&format!("http://{}/", addr)).unwrap();
    target
        .headers
        .push(("X-Reflect-Me".to_string(), "orig".to_string()));

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_header_discovery(
        &target,
        &default_scan_args(),
        reflection_params.clone(),
        semaphore,
    )
    .await;

    let params = reflection_params.lock().await.clone();
    assert!(
        params.iter().any(|p| p.name == "X-Reflect-Me"),
        "user-supplied X-Reflect-Me must survive blanket-echo suppression"
    );
}

#[tokio::test]
async fn test_check_header_discovery_discovers_reflected_header() {
    let addr = start_discovery_mock_server().await;
    let mut target = parse_target(&format!("http://{}/reflect?q=1", addr)).unwrap();
    target
        .headers
        .push(("X-Reflect-Me".to_string(), "orig".to_string()));
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_header_discovery(
        &target,
        &default_scan_args(),
        reflection_params.clone(),
        semaphore,
    )
    .await;

    let params = reflection_params.lock().await.clone();
    assert!(
        !params.is_empty(),
        "should discover at least the explicit header"
    );
    let p = params
        .iter()
        .find(|p| p.name == "X-Reflect-Me")
        .expect("X-Reflect-Me should be discovered");
    assert_eq!(p.value, "orig");
    assert_eq!(p.location, Location::Header);
    assert!(p.injection_context.is_some());
}

#[tokio::test]
async fn test_check_cookie_discovery_single_cookie_branch() {
    let addr = start_discovery_mock_server().await;
    let mut target = parse_target(&format!("http://{}/reflect", addr)).unwrap();
    target
        .cookies
        .push(("session".to_string(), "abc".to_string()));
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_cookie_discovery(
        &target,
        &default_scan_args(),
        reflection_params.clone(),
        semaphore,
    )
    .await;

    let params = reflection_params.lock().await.clone();
    assert_eq!(params.len(), 1);
    assert_eq!(params[0].name, "session");
    assert_eq!(params[0].location, Location::Header);
}

#[tokio::test]
async fn test_check_cookie_discovery_multiple_cookies_branch() {
    let addr = start_discovery_mock_server().await;
    let mut target = parse_target(&format!("http://{}/reflect", addr)).unwrap();
    target
        .cookies
        .push(("session".to_string(), "abc".to_string()));
    target
        .cookies
        .push(("theme".to_string(), "dark".to_string()));
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_cookie_discovery(
        &target,
        &default_scan_args(),
        reflection_params.clone(),
        semaphore,
    )
    .await;

    let params = reflection_params.lock().await.clone();
    assert_eq!(params.len(), 2);
    assert!(params.iter().any(|p| p.name == "session"));
    assert!(params.iter().any(|p| p.name == "theme"));
}

#[tokio::test]
async fn test_check_header_discovery_explicit_param_survives_skip_flag() {
    // Regression: `-p Name:header` is an explicit injection point and must be
    // probed even under `--skip-reflection-header`, which only disables the
    // blanket common-header sweep — not operator-named headers.
    let addr = start_discovery_mock_server().await;
    let target = parse_target(&format!("http://{}/reflect?q=1", addr)).unwrap();
    let mut args = default_scan_args();
    args.skip_reflection_header = true;
    args.param = vec!["X-Reflect-Me:header".to_string()];

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_header_discovery(&target, &args, reflection_params.clone(), semaphore).await;

    let params = reflection_params.lock().await.clone();
    assert!(
        params
            .iter()
            .any(|p| p.name == "X-Reflect-Me" && p.location == Location::Header),
        "explicit -p X-Reflect-Me:header must be probed under --skip-reflection-header, got {:?}",
        params.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_check_header_discovery_skip_flag_without_explicit_is_noop() {
    // Control: with the sweep off and nothing explicit, no headers are probed.
    let addr = start_discovery_mock_server().await;
    let target = parse_target(&format!("http://{}/reflect?q=1", addr)).unwrap();
    let mut args = default_scan_args();
    args.skip_reflection_header = true;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_header_discovery(&target, &args, reflection_params.clone(), semaphore).await;
    assert!(reflection_params.lock().await.is_empty());
}

#[tokio::test]
async fn test_check_cookie_discovery_explicit_param_survives_skip_flag() {
    // Regression: `-p name:cookie` is probed even under
    // `--skip-reflection-cookie`; other supplied cookies stay suppressed.
    let addr = start_discovery_mock_server().await;
    let mut target = parse_target(&format!("http://{}/reflect", addr)).unwrap();
    target
        .cookies
        .push(("session".to_string(), "abc".to_string()));
    target
        .cookies
        .push(("theme".to_string(), "dark".to_string()));
    target.delay = 1;
    let mut args = default_scan_args();
    args.skip_reflection_cookie = true;
    args.param = vec!["session:cookie".to_string()];

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_cookie_discovery(&target, &args, reflection_params.clone(), semaphore).await;

    let params = reflection_params.lock().await.clone();
    assert!(
        params.iter().any(|p| p.name == "session"),
        "explicit -p session:cookie must be probed under --skip-reflection-cookie"
    );
    assert!(
        !params.iter().any(|p| p.name == "theme"),
        "non-explicit cookie must stay suppressed under --skip-reflection-cookie"
    );
}

#[tokio::test]
async fn test_check_path_discovery_discovers_reflected_segments() {
    let addr = start_discovery_mock_server().await;
    let mut target = parse_target(&format!("http://{}/one/two", addr)).unwrap();
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_path_discovery(&target, reflection_params.clone(), semaphore).await;

    let params = reflection_params.lock().await.clone();
    assert_eq!(params.len(), 2);
    assert!(
        params
            .iter()
            .any(|p| p.name == "path_segment_0" && p.value == "one")
    );
    assert!(
        params
            .iter()
            .any(|p| p.name == "path_segment_1" && p.value == "two")
    );
    assert!(params.iter().all(|p| p.location == Location::Path));
}

/// The segment that is written by a script that shows its own path.
#[tokio::test]
async fn a_script_gets_a_segment_after_its_name() {
    async fn names(path: &str, write: fn(String) -> String) -> Vec<String> {
        // Any other path is not found, and says nothing of it.
        let page = move |uri: axum::http::Uri| async move {
            let path = urlencoding::decode(uri.path()).unwrap().into_owned();
            let form = format!("<form action=\"{}\">", write(path.clone()));
            match path.split('/').nth(1) {
                Some("list.php" | "list") => (axum::http::StatusCode::OK, Html(form)),
                _ => (axum::http::StatusCode::NOT_FOUND, Html(String::new())),
            }
        };
        let app = Router::new().fallback(page);
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let target = parse_target(&format!("http://{addr}{path}")).unwrap();
        let params = Arc::new(Mutex::new(Vec::<Param>::new()));
        check_path_discovery(&target, params.clone(), Arc::new(Semaphore::new(1))).await;
        let params = params.lock().await;
        let url = |p: &Param| {
            let url = crate::scanning::url_inject::build_injected_url(&target.url, p, "\"x");
            url::Url::parse(&url).unwrap().path().to_string()
        };
        params.iter().map(url).collect()
    }
    let found = ["/list.php/%22x"];
    assert_eq!(names("/list.php", |path| path).await, found);
    assert_eq!(names("/list.php/", |path| path).await, found);
    assert!(names("/list", |path| path).await.is_empty());
    let escape = |path: String| path.replace('<', "&lt;");
    assert!(names("/list.php", escape).await.is_empty());
}

/// The page shows the last `Referer` that anybody sent, so it has the marker in each answer.
#[tokio::test]
async fn what_the_page_shows_of_the_last_visitor_is_no_other_parameter() {
    type Last = Arc<std::sync::Mutex<String>>;
    async fn page(State(last): State<Last>, headers: HeaderMap, uri: Uri) -> Html<String> {
        let referer = headers.get("referer").and_then(|v| v.to_str().ok());
        let mut last = last.lock().unwrap();
        if let Some(referer) = referer {
            *last = referer.to_string();
        }
        let query = uri.query().unwrap_or_default();
        let shown = query
            .split('&')
            .find_map(|pair| pair.strip_prefix("shown="));
        let shown = shown.unwrap_or_default();
        Html(format!("<p>From: {last}</p><p>{shown}</p>"))
    }
    let app = Router::new()
        .fallback(any(page))
        .with_state(Last::default());
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
    let listener = listener.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let mut target = parse_target(&format!("http://{addr}/?q=1&r=2&shown=3")).unwrap();
    let found = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(8));
    check_discovery(&mut target, &default_scan_args(), found, semaphore).await;
    let found = target.reflection_params.iter().map(|param| &*param.name);
    assert_eq!(found.collect::<Vec<_>>(), ["shown", "Referer"]);
}

/// The places are asked side by side. What is found has to come in one order all the same.
#[tokio::test]
async fn places_are_found_in_the_same_order_whichever_answers_first() {
    async fn page(headers: HeaderMap, uri: Uri) -> Html<String> {
        let marker = crate::scanning::markers::bracketed_marker();
        // The query answers last, the path first.
        let is_in_path = uri.path().contains(marker);
        let is_in_header = headers.contains_key("cookie") as u64;
        let delay = 60 * u64::from(!is_in_path) + 30 * is_in_header;
        sleep(Duration::from_millis(delay)).await;
        let cookies = headers.get("cookie").and_then(|v| v.to_str().ok());
        Html(format!(
            "<p>{uri}</p><p>{}</p>",
            cookies.unwrap_or_default()
        ))
    }
    let app = Router::new().fallback(any(page));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await;
    let listener = listener.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    let mut target = parse_target(&format!("http://{addr}/a?q=1")).unwrap();
    target.cookies.push(("session".into(), "abc".into()));
    let found = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(8));
    check_discovery(&mut target, &default_scan_args(), found, semaphore).await;
    let found = target.reflection_params.iter().map(|param| &*param.name);
    let found: Vec<&str> = found.collect();
    let expected = [
        "q",
        "__dalfox_key_inject__",
        "Cookie",
        "session",
        "path_segment_0",
    ];
    assert_eq!(found, expected);
}

#[tokio::test]
async fn test_check_discovery_skip_discovery_true_keeps_empty() {
    let addr = start_discovery_mock_server().await;
    let mut target = parse_target(&format!("http://{}/a/b?q=1", addr)).unwrap();
    target
        .headers
        .push(("X-Reflect-Me".to_string(), "orig".to_string()));
    target
        .cookies
        .push(("session".to_string(), "abc".to_string()));

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    let mut args = default_scan_args();
    args.skip_discovery = true;

    check_discovery(&mut target, &args, reflection_params, semaphore).await;
    assert!(target.reflection_params.is_empty());
}

/// Mock that mimics Firing Range / App Engine 404 pages: any path that
/// doesn't match the known route returns 404 with the requested URI
/// echoed in an HTML `<td>...</td>` — exploitable text-content context.
async fn start_404_td_echo_mock_server() -> SocketAddr {
    async fn echo_404(uri: Uri) -> (axum::http::StatusCode, String) {
        // Mirror a real "exploitable" 404 template: server decodes the
        // URL path (`%3C` → `<`) before emitting it into the response.
        // Without that decode, the bracket-survival probe used by
        // `check_path_discovery` correctly skips the endpoint as
        // structurally inert, which would defeat this test's intent.
        let decoded = urlencoding::decode(uri.path())
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| uri.path().to_string());
        (
            axum::http::StatusCode::NOT_FOUND,
            format!(
                "<html><body><tr><th>URI:</th><td>{}</td></tr></body></html>",
                decoded
            ),
        )
    }
    async fn ok_root() -> &'static str {
        "ok"
    }
    let app = Router::new()
        .route("/", any(ok_root))
        .fallback(any(echo_404));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;
    addr
}

/// Mock that mimics the xssmaze 404 template: path echoed inside a
/// `<span>` text-content element with `<` / `>` HTML-entity-escaped.
/// The URL-attr-only filter keeps this candidate (text content, not a
/// URL attribute), so it's the bracket-survival probe that has to
/// reject it — without that gate, every 4xx error page like this
/// would burn the full payload set on guaranteed-negative requests.
async fn start_404_escaped_text_echo_mock_server() -> SocketAddr {
    async fn echo_404(uri: Uri) -> (axum::http::StatusCode, String) {
        // Decode the percent-encoded path first (mirrors a real
        // template's URL parsing) and then HTML-entity-escape the
        // brackets the way `html_escape`-style helpers do. The result:
        // the marker survives but `<MARKER>` shows up as `&lt;MARKER&gt;`,
        // so the structural probe should treat the segment as inert.
        let decoded = urlencoding::decode(uri.path())
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| uri.path().to_string());
        let escaped = decoded.replace('<', "&lt;").replace('>', "&gt;");
        (
            axum::http::StatusCode::NOT_FOUND,
            format!(
                "<html><body><span class='path'>{}</span></body></html>",
                escaped
            ),
        )
    }
    async fn ok_root() -> &'static str {
        "ok"
    }
    let app = Router::new()
        .route("/", any(ok_root))
        .fallback(any(echo_404));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;
    addr
}

/// Mock that mimics a generic 404 page echoing the path only inside an
/// `<a href>` breadcrumb — URL-attribute echo with no script-execution
/// surface, the noise pattern that should still be suppressed.
async fn start_404_anchor_echo_mock_server() -> SocketAddr {
    async fn echo_404(uri: Uri) -> (axum::http::StatusCode, String) {
        (
            axum::http::StatusCode::NOT_FOUND,
            format!(
                "<html><body>Page not found. Try <a href=\"{}\">again</a>.</body></html>",
                uri.path()
            ),
        )
    }
    async fn ok_root() -> &'static str {
        "ok"
    }
    let app = Router::new()
        .route("/", any(ok_root))
        .fallback(any(echo_404));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;
    addr
}

#[tokio::test]
async fn test_check_path_discovery_keeps_exploitable_404_td_echo() {
    // Firing-range / App Engine 404 template: URI rendered inside
    // `<td>...</td>`. Pre-TP-fix this was suppressed wholesale on
    // non-2xx; the scan-time filter had the same blanket drop.
    // Both paths now classify the response and KEEP the finding,
    // because `<td>` is plain text content and a `<svg/onload=...>`
    // payload would actually break out and execute.
    let addr = start_404_td_echo_mock_server().await;
    let mut target = parse_target(&format!("http://{}/no/such/route", addr)).unwrap();
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_path_discovery(&target, reflection_params.clone(), semaphore).await;

    let params = reflection_params.lock().await.clone();
    let names: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
    assert!(
        names.contains(&"path_segment_0"),
        "exploitable 404 td-echo path discovery must surface path_segment_0 (got {:?})",
        names
    );
}

#[tokio::test]
async fn test_check_path_discovery_drops_escaped_text_echo_404() {
    // xssmaze-style 404 page: server decodes `%3C` but then HTML-entity-
    // escapes the brackets before emitting them into text content. The
    // URL-attr-only filter keeps the candidate (it's not a URL attribute),
    // so this case is the bracket-survival probe's contract: `<MARKER>`
    // never appears literally in the response, so no tag-shaped payload
    // can ever land — discovery must skip the segment.
    let addr = start_404_escaped_text_echo_mock_server().await;
    let mut target = parse_target(&format!("http://{}/no/such/route", addr)).unwrap();
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_path_discovery(&target, reflection_params.clone(), semaphore).await;

    let params = reflection_params.lock().await.clone();
    assert!(
        params.is_empty(),
        "bracket-escaped 404 echo must NOT surface path segments (got {:?})",
        params.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_check_path_discovery_drops_url_attr_only_404_echo() {
    // Generic 404 page that echoes the path only inside `<a href>` —
    // unexploitable URL echo. Discovery must continue to skip it
    // so we don't waste payload-set requests on noise.
    let addr = start_404_anchor_echo_mock_server().await;
    let mut target = parse_target(&format!("http://{}/no/such/route", addr)).unwrap();
    target.delay = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));
    check_path_discovery(&target, reflection_params.clone(), semaphore).await;

    let params = reflection_params.lock().await.clone();
    assert!(
        params.is_empty(),
        "url-attr-only 404 echo must NOT surface path segments (got {:?})",
        params.iter().map(|p| &p.name).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_check_path_discovery_skips_existing_segment() {
    let target = {
        let mut t = parse_target("https://example.com/only").unwrap();
        t.timeout = 1;
        t
    };

    let reflection_params = Arc::new(Mutex::new(vec![Param::new(
        "path_segment_0".to_string(),
        "only".to_string(),
        Location::Path,
    )]));

    let semaphore = Arc::new(Semaphore::new(1));

    let before_len = reflection_params.lock().await.len();
    check_path_discovery(&target, reflection_params.clone(), semaphore.clone()).await;
    let after_len = reflection_params.lock().await.len();

    assert_eq!(before_len, 1);
    assert_eq!(after_len, 1);
}

#[tokio::test]
async fn test_check_path_discovery_respects_semaphore_single_permit() {
    let target = {
        let mut t = parse_target("https://example.com/").unwrap();
        t.timeout = 1;
        t
    };

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));

    check_path_discovery(&target, reflection_params.clone(), semaphore.clone()).await;
    assert!(reflection_params.lock().await.is_empty());
}

#[tokio::test]
async fn test_check_discovery_skips_path_when_flag_set() {
    let mut target = parse_target("https://example.com/a/b").unwrap();
    target.timeout = 1;

    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    let semaphore = Arc::new(Semaphore::new(1));

    let mut args = default_scan_args();
    args.workers = 1;
    args.max_concurrent_targets = 1;
    args.skip_reflection_path = true;

    check_discovery(
        &mut target,
        &args,
        reflection_params.clone(),
        semaphore.clone(),
    )
    .await;
    assert!(reflection_params.lock().await.is_empty());
}

#[test]
fn test_dedupe_collapses_same_name_location_pair() {
    let mut params = vec![
        Param {
            valid_specials: Some(vec!['<', '>']),
            invalid_specials: Some(vec!['"', '\'']),
            ..Param::new("query".to_string(), "v".to_string(), Location::Query)
        },
        Param {
            injection_context: Some(crate::parameter_analysis::InjectionContext::Html(None)),
            valid_specials: Some(vec!['<', '/']),
            invalid_specials: Some(vec!['"']),
            form_action_url: Some("https://x/y".to_string()),
            form_fields: Some(Arc::from("q=1&query=")),
            ..Param::new("query".to_string(), String::new(), Location::Query)
        },
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 1, "duplicates must collapse");
    // injection_context filled in from the second entry
    assert!(params[0].injection_context.is_some());
    // The form sends what the page's own parameter does.
    assert_eq!(params[0].form_action_url.as_deref(), Some("https://x/y"));
    // valid_specials union: {<, >, /}
    let v = params[0].valid_specials.as_ref().unwrap();
    assert!(v.contains(&'<'));
    assert!(v.contains(&'>'));
    assert!(v.contains(&'/'));
    // invalid_specials intersection: only `"` (since `'` wasn't in the second set)
    let i = params[0].invalid_specials.as_ref().unwrap();
    assert!(i.contains(&'"'));
    assert!(!i.contains(&'\''));
}

/// The same field name probed at two endpoints is two sinks: a form that posts
/// to another path must not be folded into the page's own query param (the
/// merge used to graft the form's action onto it, so only the form's endpoint
/// was ever scanned), and two forms with different actions must both survive.
#[test]
fn test_dedupe_keeps_same_name_at_different_form_actions_distinct() {
    let form = |action: &str, location: Location| Param {
        form_action_url: Some(action.to_string()),
        ..Param::new("q".to_string(), String::new(), location)
    };
    // Page query `q` (no action) + a GET form to /search.
    let mut params = vec![
        Param::new("q".to_string(), "1".to_string(), Location::Query),
        form("https://x/search", Location::Query),
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 2);
    assert_eq!(params[0].form_action_url, None, "page param keeps its URL");

    // Two forms, same field, different actions.
    let mut params = vec![
        form("https://x/a", Location::Body),
        form("https://x/b", Location::Body),
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 2);

    // A form that posts back to the page itself is still the same slot.
    let mut params = vec![
        Param::new("q".to_string(), "1".to_string(), Location::Query),
        form("https://x/y", Location::Query),
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 1);

    // Same path, different routing query: two handlers, two sinks.
    let mut params = vec![
        form("https://x/index.php?page=search", Location::Body),
        form("https://x/index.php?page=profile", Location::Body),
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 2);

    // One URL, told apart by the other fields: `admin-ajax.php`. A token that
    // each form has a value of its own for does not make two of one form.
    let with_fields = |fields: &str, location: Location| Param {
        form_fields: Some(Arc::from(fields)),
        ..form("https://x/ajax", location)
    };
    for location in [Location::Body, Location::Query] {
        let mut params = vec![
            with_fields("action=search&t=1&q=", location.clone()),
            with_fields("action=search&t=2&q=", location.clone()),
            with_fields("action=login&t=3&q=&pass=", location),
        ];
        dedupe_reflection_params(&mut params, &page_url());
        assert_eq!(params.len(), 2, "{params:?}");
    }
    let mut params = vec![
        with_fields(r#"{"q":"","t":"1"}"#, Location::JsonBody),
        with_fields(r#"{"q":"","t":"2"}"#, Location::JsonBody),
        with_fields(r#"{"q":"","id":"2"}"#, Location::JsonBody),
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 2, "{params:?}");

    // A form that sends what the page was asked for is the page's own parameter.
    // One that asks for more, or less, may be answered in another way.
    let other = |fields: &str| Param {
        form_fields: Some(Arc::from(fields)),
        ..form("https://x/y", Location::Query)
    };
    for (page, own) in [
        ("https://x/y?q=1", "q="),
        ("https://x/y?q=1&page=news", "page=news&q="),
    ] {
        let page = url::Url::parse(page).unwrap();
        let mut params = vec![
            Param::new("q".to_string(), "1".to_string(), Location::Query),
            other(own),
            other("q=&go=Go"),
            other("q=&page=search"),
        ];
        if page.query_pairs().count() > 1 {
            // Too long a form to send more than the parameter.
            params.push(form("https://x/y", Location::Query));
        }
        let expected = page.query_pairs().count() + 2;
        for _ in 0..2 {
            dedupe_reflection_params(&mut params, &page);
            assert_eq!(params.len(), expected, "{params:?}");
        }
    }

    // An empty field may be why the server showed the form again.
    let mut params = vec![other("q=&mail="), other("q=&mail=a%40example.com")];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 2);

    // Same route on both forms: one slot.
    let mut params = vec![
        form("https://x/index.php?page=search", Location::Body),
        form("https://x/index.php?page=search", Location::Body),
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 1);
}

/// A form asks the page for something else than the address the user gave. Each is
/// probed, and only one whose value comes back in another way is worth a scan.
#[test]
fn forms_probed_alike_are_folded_into_one() {
    let page = url::Url::parse("https://x/y?q=1&page=news").unwrap();
    // `page=search` shows the value in one more place.
    let probed = |fields: Option<&str>, valid: &str| Param {
        page_traits: Some(Arc::new(match fields {
            Some("q=&page=search") => [1, 2].into(),
            _ => [1].into(),
        })),
        form_action_url: fields.map(|_| "https://x/y".to_string()),
        form_fields: fields.map(Arc::from),
        valid_specials: Some(valid.chars().collect()),
        // More often in the results than on the page itself.
        sealed: Sealed {
            copies: fields.map_or(1, |_| 2),
            ..Sealed::default()
        },
        marker_echoed: true,
        ..Param::new("q".to_string(), String::new(), Location::Query)
    };
    let left = |mut params: Vec<Param>| -> Vec<String> {
        fold_alike(&mut params, &page);
        let fields = params.iter().map(|p| p.form_fields.as_deref());
        fields.map(|f| f.unwrap_or("-").to_string()).collect()
    };
    // The page's own may be found last, by mining, or through a form.
    for own in [None, Some("q=1&page=news")] {
        let mut params = vec![
            probed(Some("q=&color=1"), "("),
            probed(Some("q=&size=1"), "("),
            probed(Some("q=&raw=1"), "(<"),
            probed(Some("q=&raw=2"), "(<"),
            probed(Some("q=&page=search"), "("),
            probed(own, "("),
        ];
        let own = own.unwrap_or("-");
        assert_eq!(left(params.clone()), ["q=&raw=1", "q=&page=search", own]);
        // Without a parameter of the page they are folded into the first one.
        params.pop();
        let first = ["q=&color=1", "q=&raw=1", "q=&page=search"];
        assert_eq!(left(params), first);
    }

    // Not another address, and not one that the probe says nothing about.
    let own = || probed(None, "(");
    let elsewhere = Param {
        form_action_url: Some("https://x/search".to_string()),
        ..probed(Some("q="), "(")
    };
    let alike = Param {
        form_fields: Some("q=&size=1".into()),
        ..elsewhere.clone()
    };
    assert_eq!(left(vec![own(), elsewhere, alike]), ["-", "q="]);
    let mute = Param {
        marker_echoed: false,
        ..probed(Some("q="), "(")
    };
    let own_mute = Param {
        marker_echoed: false,
        ..own()
    };
    assert_eq!(left(vec![own_mute, mute]), ["-", "q="]);
}

#[test]
fn test_dedupe_keeps_different_locations_distinct() {
    let mut params = vec![
        Param::new("q".to_string(), String::new(), Location::Query),
        Param::new("q".to_string(), String::new(), Location::Body),
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 2);
}

#[test]
fn test_dedupe_is_noop_for_unique_entries() {
    let mut params = vec![
        Param::new("a".to_string(), String::new(), Location::Query),
        Param::new("b".to_string(), String::new(), Location::Query),
    ];
    let before = params.clone();
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 2);
    assert_eq!(params[0].name, before[0].name);
    assert_eq!(params[1].name, before[1].name);
}

#[test]
fn test_dedupe_fills_remaining_metadata_from_duplicate() {
    // The canonical (first) entry is bare; the duplicate carries every
    // optional carrier the merge is supposed to graft back in. Exercises
    // the js_breakout / framework_sink / pre_encoding / form_origin_url
    // carry-over branches plus the `None`-base arm of the char-set merge
    // helpers (the existing dedupe tests only cover Some+Some).
    let mut params = vec![
        Param::new("p".to_string(), "v".to_string(), Location::Query),
        Param {
            valid_specials: Some(vec!['<', '>']),
            invalid_specials: Some(vec!['"']),
            pre_encoding: Some("url".to_string()),
            form_origin_url: Some("https://origin/form".to_string()),
            framework_sink: Some("v-html".to_string()),
            js_breakout: Some("';alert(1)//".to_string()),
            ..Param::new("p".to_string(), String::new(), Location::Query)
        },
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 1, "same name+location must collapse");
    let merged = &params[0];
    assert_eq!(merged.js_breakout.as_deref(), Some("';alert(1)//"));
    assert_eq!(merged.framework_sink.as_deref(), Some("v-html"));
    assert_eq!(merged.pre_encoding.as_deref(), Some("url"));
    assert_eq!(
        merged.form_origin_url.as_deref(),
        Some("https://origin/form")
    );
    // None-base char-set merge takes the duplicate's set wholesale.
    assert_eq!(merged.valid_specials.as_deref(), Some(&['<', '>'][..]));
    assert_eq!(merged.invalid_specials.as_deref(), Some(&['"'][..]));
}

#[test]
fn test_dedupe_keeps_canonical_metadata_over_duplicate() {
    // When the canonical entry already carries a value, the duplicate's
    // competing value must not clobber it — guards the `is_none()` carry-over
    // gate against a future regression that blindly overwrites.
    let mut params = vec![
        Param {
            injection_context: Some(crate::parameter_analysis::InjectionContext::Html(None)),
            pre_encoding: Some("base-enc".to_string()),
            form_origin_url: Some("https://base/form".to_string()),
            framework_sink: Some("ng-bind-html".to_string()),
            js_breakout: Some("base-breakout".to_string()),
            ..Param::new("p".to_string(), "v".to_string(), Location::Query)
        },
        Param {
            injection_context: Some(crate::parameter_analysis::InjectionContext::Attribute(None)),
            pre_encoding: Some("dup-enc".to_string()),
            form_origin_url: Some("https://dup/form".to_string()),
            framework_sink: Some("v-html".to_string()),
            js_breakout: Some("dup-breakout".to_string()),
            ..Param::new("p".to_string(), String::new(), Location::Query)
        },
    ];
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 1);
    let merged = &params[0];
    assert_eq!(merged.pre_encoding.as_deref(), Some("base-enc"));
    assert_eq!(merged.js_breakout.as_deref(), Some("base-breakout"));
    assert_eq!(merged.framework_sink.as_deref(), Some("ng-bind-html"));
    assert_eq!(merged.form_origin_url.as_deref(), Some("https://base/form"));
}

#[test]
fn test_merge_char_sets_treats_none_as_unconstrained() {
    assert_eq!(merge_char_sets(None, Some(vec!['a'])), Some(vec!['a']));
    assert_eq!(merge_char_sets(Some(vec!['a']), None), Some(vec!['a']));
    assert_eq!(merge_char_sets(None, None), None);
    assert_eq!(merge_char_sets(Some(vec![]), None), Some(vec![]));
}

#[test]
fn test_merge_char_sets_unions_preserving_first_occurrence_order() {
    // Discovery inputs are internally unique; deduplication is needed across probes.
    assert_eq!(
        merge_char_sets(Some(vec!['>', '<']), Some(vec!['<', '/'])),
        Some(vec!['>', '<', '/'])
    );
}

#[test]
fn test_intersect_char_sets_treats_none_as_unconstrained() {
    assert_eq!(intersect_char_sets(None, Some(vec!['a'])), Some(vec!['a']));
    assert_eq!(intersect_char_sets(Some(vec!['a']), None), Some(vec!['a']));
    assert_eq!(intersect_char_sets(None, None), None);
}

#[test]
fn test_intersect_char_sets_keeps_only_shared_chars() {
    assert_eq!(
        intersect_char_sets(Some(vec!['a', 'b']), Some(vec!['b', 'c'])),
        Some(vec!['b'])
    );
    assert_eq!(
        intersect_char_sets(Some(vec!['a']), Some(vec!['b'])),
        Some(vec![])
    );
    assert_eq!(
        intersect_char_sets(Some(vec![]), Some(vec!['a'])),
        Some(vec![])
    );
}

// Exercises the pure `-p name:<type>` spec parser directly. In production it is
// only reached from async, network-bound discovery/mining call sites (issue
// #1202), so its four match-arm behaviors are asserted here in isolation.
#[test]
fn test_explicit_param_names() {
    // Matching type returns the name.
    assert_eq!(
        explicit_param_names(&["sid:cookie".to_string()], "cookie"),
        vec!["sid".to_string()],
    );

    // Mismatched type returns nothing.
    assert!(explicit_param_names(&["sid:cookie".to_string()], "header").is_empty());

    // Empty-name spec is rejected (guard `!name.is_empty()`).
    assert!(explicit_param_names(&[":header".to_string()], "header").is_empty());

    // A spec with no colon is rejected: the single-element slice fails the
    // `[name, ty, ..]` arity.
    assert!(explicit_param_names(&["foo".to_string()], "header").is_empty());

    // A trailing third field (`name:type:extra`) is tolerated by the `..` rest
    // pattern and still matches on the type.
    assert_eq!(
        explicit_param_names(&["file:multipart:extra".to_string()], "multipart"),
        vec!["file".to_string()],
    );

    // Multiple specs: only the matching-type entries are collected, in order.
    let specs = vec![
        "a:header".to_string(),
        "b:cookie".to_string(),
        "c:header".to_string(),
    ];
    assert_eq!(
        explicit_param_names(&specs, "header"),
        vec!["a".to_string(), "c".to_string()],
    );
}

/// Discovery fans its per-parameter probes out with `tokio::spawn`, and tokio
/// task-locals are NOT inherited across `spawn`. Before those workers re-entered
/// the captured scopes they wrote only to the process-wide globals, so a
/// REST/MCP job's `requests_sent` under-counted the discovery and mining phase
/// — and, the part that actually matters, those requests bypassed the per-job
/// rate limiter, letting a job submitted with `rate_limit: N` hammer the target
/// unthrottled for its whole analysis phase.
///
/// The assertion compares the per-job counter against what the server actually
/// received. Asserting merely `> 0` is NOT enough and does not fail without the
/// fix: `check_query_discovery` also issues several probes inline (outside any
/// spawn), and those tick the per-job counter either way.
#[tokio::test]
async fn spawned_discovery_requests_reach_the_per_job_counter() {
    crate::ensure_crypto_provider();

    // Count what the server truly received, independent of dalfox's bookkeeping.
    static SERVER_HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    SERVER_HITS.store(0, std::sync::atomic::Ordering::SeqCst);

    async fn counting_handler(uri: Uri) -> axum::response::Html<String> {
        SERVER_HITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let q = uri.query().unwrap_or("").to_string();
        axum::response::Html(format!("<html><body><div>{q}</div></body></html>"))
    }

    let app = Router::new()
        .route("/", any(counting_handler))
        .route("/{*rest}", any(counting_handler));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/?a=1&b=2&c=3")).expect("target");
    let per_job = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let params = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));

    crate::REQUEST_COUNT_JOB
        .scope(per_job.clone(), async {
            check_query_discovery(
                &target,
                params.clone(),
                std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            )
            .await;
        })
        .await;

    let counted = per_job.load(std::sync::atomic::Ordering::Relaxed) as usize;
    let served = SERVER_HITS.load(std::sync::atomic::Ordering::SeqCst);
    assert!(served > 0, "the mock server should have been probed at all");
    // `>=` rather than `==`: `record_outbound_request()` ticks *before*
    // `send()`, so a request that fails at the transport layer is counted but
    // never served, and this repo has a documented ephemeral-port-exhaustion
    // flake class under parallel test runs. `>=` still fails loudly on the
    // regression (uncounted spawned workers give counted < served) without
    // turning an environment hiccup into a false regression report.
    assert!(
        counted >= served,
        "every request the server saw must be billed to the per-job counter; \
         {counted} counted vs {served} served means the spawned workers fell back \
         to the process-wide globals — which is also the rate-limit bypass"
    );
}

/// A target that sends headers and then dies mid-body (or stalls past
/// `--timeout` before finishing it) gives discovery a response whose body can
/// never be read. Discovery dropped that `Err` uncounted, so every probe read
/// as "this parameter does not reflect": `0 reflected params`, `clean`,
/// `failed_requests: 0`, exit 0 — a scan that tested nothing reading as a
/// verdict. The failed read has to reach the failure tally like a failed send.
#[tokio::test]
async fn discovery_counts_a_body_that_never_finishes_as_a_failed_request() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    crate::ensure_crypto_provider();

    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = sock.read(&mut buf).await;
                // Promises 100000 bytes, delivers a few, hangs up.
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                          Content-Length: 100000\r\n\r\n<html><body>",
                    )
                    .await;
            });
        }
    });

    let target = parse_target(&format!("http://{addr}/?a=1")).expect("target");
    let failures = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    let params = std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new()));
    crate::REQUEST_FAILURE_COUNT_JOB
        .scope(failures.clone(), async {
            check_query_discovery(
                &target,
                params.clone(),
                std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            )
            .await;
        })
        .await;

    assert!(
        failures.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "a probe whose body was cut off was never tested and must count as a failed request"
    );
}

/// A target that rate-limits every probe (HTTP 429) never lets one reach the
/// application, yet discovery read each refusal as "does not reflect": a run
/// against a fully throttled host ended `clean`, `failed_requests: 0`, exit 0.
#[tokio::test]
async fn discovery_counts_a_rate_limited_probe_as_a_failed_request() {
    crate::ensure_crypto_provider();
    let app = Router::new().fallback(any(|| async {
        (axum::http::StatusCode::TOO_MANY_REQUESTS, "slow down")
    }));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move { axum::serve(listener, app).await.expect("serve") });

    let target = parse_target(&format!("http://{addr}/?a=1")).expect("target");
    let failures = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));
    crate::REQUEST_FAILURE_COUNT_JOB
        .scope(failures.clone(), async {
            check_query_discovery(
                &target,
                std::sync::Arc::new(tokio::sync::Mutex::new(Vec::new())),
                std::sync::Arc::new(tokio::sync::Semaphore::new(4)),
            )
            .await;
        })
        .await;

    assert!(
        failures.load(std::sync::atomic::Ordering::Relaxed) > 0,
        "a probe refused with 429 was never tested and must count as a failed request"
    );
}

/// Serves a page holding one POST form whose `action` the test chooses, and
/// echoes any submitted body back so a probe that lands here reflects its
/// marker. The listener is bound before the HTML is built so an action can
/// point at this same server's port.
async fn start_form_page_server(make_action: impl FnOnce(SocketAddr) -> String) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind form page listener");
    let addr = listener.local_addr().expect("local addr");
    let html = format!(
        "<html><body><form action=\"{}\" method=\"POST\">\
         <input name=\"q\" value=\"search\">\
         <input name=\"user\" value=\"test\">\
         </form></body></html>",
        make_action(addr)
    );
    let app = Router::new()
        .route(
            "/",
            any(move || {
                let html = html.clone();
                async move { html }
            }),
        )
        .route(
            "/{*rest}",
            any(|body: String| async move { format!("echo {body}") }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;
    addr
}

/// Stands in for the attacker's collector: counts every request it receives and
/// echoes the body, so a probe that reaches it both trips the counter and would
/// be recorded as a discovered parameter.
async fn start_foreign_origin_server(hits: Arc<std::sync::atomic::AtomicUsize>) -> SocketAddr {
    let app = Router::new().route(
        "/{*rest}",
        any(move |body: String| {
            let hits = hits.clone();
            async move {
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                format!("echo {body}")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind foreign listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;
    addr
}

async fn discover_form_params(page: SocketAddr) -> Vec<Param> {
    let mut target = parse_target(&format!("http://{}/?q=test", page)).unwrap();
    target.delay = 1;
    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_form_discovery(
        &target,
        reflection_params.clone(),
        Arc::new(Semaphore::new(4)),
    )
    .await;
    reflection_params.lock().await.clone()
}

async fn reflect_get_form_route_state(uri: Uri) -> String {
    let pairs: Vec<(String, String)> = uri
        .query()
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    let mode = pairs
        .iter()
        .find(|(name, _)| name == "mode")
        .map(|(_, value)| value.as_str());
    if mode == Some("search") {
        pairs
            .iter()
            .filter(|(name, _)| name == "q")
            .map(|(_, value)| value.as_str())
            .next_back()
            .unwrap_or("missing q")
            .to_string()
    } else {
        "missing route state".to_string()
    }
}

async fn reflect_first_q_or_form(uri: Uri) -> Html<String> {
    let first_q = uri
        .query()
        .into_iter()
        .flat_map(|query| url::form_urlencoded::parse(query.as_bytes()))
        .find(|(name, _)| name == "q")
        .map(|(_, value)| value.into_owned());
    match first_q.as_deref() {
        Some("foo") => Html(
            "<html><body><form method=\"GET\"><input name=\"q\" value=\"seed\"></form></body></html>"
                .to_string(),
        ),
        Some(value) => Html(format!("<html><body>{value}</body></html>")),
        None => Html("<html><body>missing q</body></html>".to_string()),
    }
}

#[tokio::test]
async fn get_form_discovery_replaces_page_query_collision_for_first_value_server() {
    // An action-less GET form resolves to the page URL. If its `q` control is
    // appended to the page's `?q=foo`, a first-value server never sees the
    // probe marker and discovery misses the field.
    let app = Router::new().route("/", any(reflect_first_q_or_form));
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind first-value form listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/?q=foo")).expect("target parses");
    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_form_discovery(
        &target,
        reflection_params.clone(),
        Arc::new(Semaphore::new(4)),
    )
    .await;

    let param = reflection_params
        .lock()
        .await
        .iter()
        .find(|param| param.name == "q" && param.location == Location::Query)
        .expect("discovery must replace the action's first q value")
        .clone();
    let target = Arc::new(target);
    let client = target.build_client_or_default();
    let response =
        crate::scanning::url_inject::build_inject_request(&client, &target, &param, "PAY")
            .send()
            .await
            .expect("scan injection request should reach the page");
    assert_eq!(
        response.text().await.expect("read response"),
        "<html><body>PAY</body></html>",
        "the scan sender and discovery probe must both replace the colliding page query"
    );
}

#[tokio::test]
async fn get_form_discovery_preserves_action_query_for_probe_and_injection() {
    // Discovery and injection retain unrelated action-query state such as
    // `mode=search`; clearing it sends the probe to a different route.
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind form listener");
    let addr = listener.local_addr().expect("local addr");
    let html = "<form action=\"/search?mode=search\" method=\"GET\"><input name=\"q\" value=\"seed\"></form>";
    let app = Router::new()
        .route("/", any(move || async move { html.to_string() }))
        .route("/{*rest}", any(reflect_get_form_route_state));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let target = parse_target(&format!("http://{addr}/")).expect("target parses");
    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_form_discovery(
        &target,
        reflection_params.clone(),
        Arc::new(Semaphore::new(4)),
    )
    .await;

    let param = reflection_params
        .lock()
        .await
        .iter()
        .find(|param| param.name == "q" && param.location == Location::Query)
        .expect("GET form discovery should find q when action state is retained")
        .clone();
    assert!(
        param
            .form_action_url
            .as_deref()
            .is_some_and(|action| { action.contains("?mode=search") })
    );

    // Verify the ordinary payload request takes the same action URL and keeps
    // the route-state query that made discovery possible.
    let target = Arc::new(target);
    let client = target.build_client_or_default();
    let response =
        crate::scanning::url_inject::build_inject_request(&client, &target, &param, "PAY")
            .send()
            .await
            .expect("scan injection request should reach the form action");
    assert_eq!(response.text().await.expect("read response"), "PAY");
}

#[tokio::test]
async fn test_check_form_discovery_probes_same_origin_form_action() {
    // Relative and absolute spellings of the target's own origin both resolve
    // through `Url::join`, so both must survive the origin gate. This is the
    // control for the two skip tests below: without it they would still pass
    // if form discovery stopped working altogether.
    for action in ["/submit", "ABSOLUTE"] {
        let page = start_form_page_server(|addr| {
            if action == "ABSOLUTE" {
                format!("http://{}/submit", addr)
            } else {
                action.to_string()
            }
        })
        .await;

        let params = discover_form_params(page).await;
        // Assert the `Location`, not just the name: this two-field form also
        // trips the `fields.len() <= 3` JSON-body probe, which records every
        // field as `JsonBody` on a single reflecting response. Matching on the
        // name alone would stay green even if the per-field urlencoded POST
        // loop — the path this control exists to cover — stopped working.
        for field in ["q", "user"] {
            assert!(
                params
                    .iter()
                    .any(|p| p.name == field && p.location == Location::Body),
                "same-origin form action {action} should discover `{field}` as a \
                 urlencoded body param, got {:?}",
                params
                    .iter()
                    .map(|p| (&p.name, &p.location))
                    .collect::<Vec<_>>()
            );
        }
    }
}

#[tokio::test]
async fn test_check_form_discovery_skips_cross_origin_form_action() {
    // A scanned page that points its form at another origin must not make
    // dalfox send the operator's credentials there. The foreign server echoes,
    // so a regression shows up twice: as a request count and as a discovered
    // param carrying that host in `form_action_url`.
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let foreign = start_foreign_origin_server(hits.clone()).await;
    let page = start_form_page_server(|_| format!("http://{}/collect", foreign)).await;

    let params = discover_form_params(page).await;

    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no request may be sent to a cross-origin form action"
    );
    assert!(
        params.is_empty(),
        "a cross-origin form must not yield discovered params, got {:?}",
        params
            .iter()
            .map(|p| (&p.name, &p.form_action_url))
            .collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn test_check_form_discovery_skips_backslash_authority_form_action() {
    // `http://foreign\@page/submit` resolves — correctly, per WHATWG — to the
    // authority *before* the backslash, so it reaches `foreign` while reading
    // as if it named `page`. The gate compares parsed origins precisely so this
    // cannot slip through; a textual prefix check against the target URL would
    // let it past.
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let foreign = start_foreign_origin_server(hits.clone()).await;
    let page = start_form_page_server(|addr| format!("http://{}\\@{}/submit", foreign, addr)).await;

    let params = discover_form_params(page).await;

    assert_eq!(
        hits.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "a backslash-authority action must not be probed either"
    );
    assert!(params.is_empty(), "got {:?}", params);
}

/// `MAX_FORM_FIELDS` must bound the GET-form branch too. It bounded only the
/// POST and multipart loops, so a hostile page could serve a GET form with tens
/// of thousands of inputs and buy one request per input — while the debug log
/// claimed only the first 200 were probed.
#[tokio::test]
async fn test_check_form_discovery_caps_get_form_fields() {
    const FIELDS: usize = 260;

    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let inputs: String = (0..FIELDS)
        .map(|i| format!("<input name=\"f{i}\" value=\"v\">"))
        .collect();
    let html =
        format!("<html><body><form action=\"/s\" method=\"GET\">{inputs}</form></body></html>");
    let app = Router::new()
        .route(
            "/",
            any(move || {
                let html = html.clone();
                async move { html }
            }),
        )
        .route(
            "/{*rest}",
            any(move || {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    "no reflection here".to_string()
                }
            }),
        );
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let mut target = parse_target(&format!("http://{}/?q=test", addr)).unwrap();
    target.delay = 0;
    let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_form_discovery(
        &target,
        reflection_params.clone(),
        Arc::new(Semaphore::new(4)),
    )
    .await;

    let probed = hits.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        probed <= 201,
        "a {FIELDS}-field GET form must be capped at MAX_FORM_FIELDS probes \
         (plus the single JSON-body probe), got {probed}"
    );
}

/// An inline JSON object / `JSON.stringify` literal with many keys must not buy
/// one full-object POST per key: probing is capped at `MAX_FORM_FIELDS` like
/// the form branches (keys^2 bytes otherwise).
#[tokio::test]
async fn test_check_form_discovery_caps_inline_json_keys() {
    const KEYS: usize = 260;
    let obj = (0..KEYS)
        .map(|i| format!("\"k{i}\":\"v\""))
        .collect::<Vec<_>>()
        .join(",");
    // The stringify literal is also an inline JSON object, so it is probed by
    // both loops: 2 x MAX_FORM_FIELDS.
    let pages = [
        (format!("<html>{{{obj}}}</html>"), 200),
        (
            format!("<script>fetch(u,{{body:JSON.stringify({{{obj}}})}})</script>"),
            400,
        ),
    ];
    for (html, max) in pages {
        let posts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = posts.clone();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        let app = Router::new().route(
            "/",
            any(move |method: axum::http::Method| {
                let html = html.clone();
                let counter = counter.clone();
                async move {
                    if method == axum::http::Method::POST {
                        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    }
                    html
                }
            }),
        );
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        sleep(Duration::from_millis(20)).await;

        let mut target = parse_target(&format!("http://{}/", addr)).unwrap();
        target.delay = 0;
        let reflection_params = Arc::new(Mutex::new(Vec::<Param>::new()));
        check_form_discovery(&target, reflection_params, Arc::new(Semaphore::new(4))).await;
        let probed = posts.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            (1..=max).contains(&probed),
            "a {KEYS}-key object must be probed at most MAX_FORM_FIELDS times per loop, got {probed}"
        );
    }
}

/// Under `--sxss`, form fields are kept even when the write response does not
/// echo the probe (a stored sink answers "saved"), carrying the form URLs the
/// stored-XSS stages resolve their check URLs from. Without `--sxss` the same
/// non-echoing form still yields nothing.
#[tokio::test]
async fn test_check_form_discovery_keeps_unreflected_fields_only_when_asked() {
    use axum::{Router, response::Html, routing::get};
    let app = Router::new()
        .route(
            "/",
            get(|| async { Html(r#"<form action="/save" method="post"><input name="c"></form>"#) }),
        )
        .route("/save", axum::routing::post(|| async { Html("saved") }));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let target = crate::target_parser::parse_target(&format!("http://{addr}/")).expect("target");

    for keep in [false, true] {
        let params = Arc::new(Mutex::new(Vec::new()));
        let args = EngineOptions {
            sxss: keep,
            ..Default::default()
        };
        check_form_discovery_with(&target, &args, params.clone(), Arc::new(Semaphore::new(4)))
            .await;
        let params = params.lock().await;
        let body: Vec<_> = params
            .iter()
            .filter(|p| p.location == Location::Body)
            .collect();
        if keep {
            assert_eq!(body.len(), 1, "{params:?}");
            assert_eq!(body[0].name, "c");
            assert_eq!(
                body[0].form_action_url.as_deref(),
                Some(format!("http://{addr}/save").as_str())
            );
            assert_eq!(
                body[0].form_origin_url.as_deref(),
                Some(format!("http://{addr}/").as_str())
            );
        } else {
            assert!(params.is_empty(), "{params:?}");
        }
    }
}

/// `--exclude-url` / `--include-url` say which URLs may be scanned. A form's
/// action is a URL the scan would POST probes (and later payloads) to, so an
/// excluded one must not be touched.
#[tokio::test]
async fn test_check_form_discovery_respects_url_scope() {
    use axum::{Router, response::Html, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new()
        .route(
            "/",
            get(|| async {
                Html(r#"<form action="/account" method="post"><input name="c"></form>"#)
            }),
        )
        .route(
            "/account",
            axum::routing::post(move || {
                let counter = counter.clone();
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    Html("bye")
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let target = crate::target_parser::parse_target(&format!("http://{addr}/")).expect("target");

    for args in [
        EngineOptions {
            exclude_url: vec!["/account".to_string()],
            ..Default::default()
        },
        EngineOptions {
            include_url: vec![r"/$".to_string()],
            ..Default::default()
        },
    ] {
        let params = Arc::new(Mutex::new(Vec::new()));
        check_form_discovery_with(&target, &args, params, Arc::new(Semaphore::new(4))).await;
    }
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "out-of-scope form was probed"
    );

    // Control: unscoped, the form is probed.
    let params = Arc::new(Mutex::new(Vec::new()));
    check_form_discovery_with(
        &target,
        &EngineOptions::default(),
        params,
        Arc::new(Semaphore::new(4)),
    )
    .await;
    assert!(hits.load(Ordering::SeqCst) > 0);
}

/// Serve `html` at `/` and count every other request (probes), including
/// POSTs to `/` itself (the inline-JSON / `JSON.stringify` probes target the
/// page URL).
async fn probe_count_for_page(html: String) -> usize {
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let app = Router::new().fallback(any(move |method: axum::http::Method, uri: Uri| {
        let html = html.clone();
        let counter = counter.clone();
        async move {
            if method == axum::http::Method::GET && uri.path() == "/" {
                return html;
            }
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            "no reflection here".to_string()
        }
    }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let mut target = parse_target(&format!("http://{}/?q=test", addr)).unwrap();
    target.delay = 0;
    check_form_discovery(
        &target,
        Arc::new(Mutex::new(Vec::<Param>::new())),
        Arc::new(Semaphore::new(4)),
    )
    .await;
    hits.load(std::sync::atomic::Ordering::SeqCst)
}

/// A page's forms, inline JSON objects and `JSON.stringify` calls each cost a
/// probe per field, and nothing bounded how many a page could declare: K
/// identical forms were 2K requests. Identical ones fold; distinct ones cap.
#[tokio::test]
async fn test_check_form_discovery_folds_repeated_forms_and_caps_distinct_ones() {
    let repeated = format!(
        "<html><body>{}</body></html>",
        "<form action=\"/s\"><input name=\"a\"></form>".repeat(50)
    );
    // One field probe + one JSON-body probe for the single distinct form.
    assert_eq!(probe_count_for_page(repeated).await, 2);

    let distinct: String = (0..300)
        .map(|i| format!("<form action=\"/s{i}\"><input name=\"a\"></form>"))
        .collect();
    let probed = probe_count_for_page(format!("<html><body>{distinct}</body></html>")).await;
    assert_eq!(probed, 200, "100 distinct forms x (field + JSON probe)");

    // A hidden field can say that they differ, but one per product is enough.
    for (field, probes) in [("value=item", 2 * 4), ("value=1", 2)] {
        let products: String = (b'a'..=b'z')
            .map(|c| {
                let hidden = format!("<input type=hidden name=p {field}{}>", c as char);
                format!("<form action=\"/s\">{hidden}<input name=\"a\"></form>")
            })
            .collect();
        let probed = probe_count_for_page(format!("<html><body>{products}</body></html>")).await;
        // Two fields and the JSON body.
        assert_eq!(probed, probes / 2 * 3, "{field}");
    }

    let json = format!(
        "<html><body>{}<script>{}</script></body></html>",
        "<pre>{\"a\":\"b\"}</pre>".repeat(50),
        "fetch('/x', {body: JSON.stringify({\"c\":1})});".repeat(50)
    );
    assert_eq!(probe_count_for_page(json).await, 2);
}

#[test]
fn dedupe_reflection_params_is_linear_in_duplicates() {
    // Every duplicate used to search the kept list, rebuilding each kept
    // entry's key (O(unique x duplicates): 4 000 + 4 000 took ~1.8 s).
    let mut params: Vec<Param> = (0..20_000)
        .map(|i| Param::new(format!("p{i}"), "v".to_string(), Location::Query))
        .collect();
    params
        .extend((0..20_000).map(|i| Param::new(format!("p{i}"), "w".to_string(), Location::Query)));
    let start = std::time::Instant::now();
    dedupe_reflection_params(&mut params, &page_url());
    assert_eq!(params.len(), 20_000);
    assert_eq!(params[0].value, "v", "first occurrence stays canonical");
    assert!(
        start.elapsed() < std::time::Duration::from_secs(3),
        "dedupe took {:?}",
        start.elapsed()
    );
}

/// A non-GET target without a body (`-X PUT`) still has its forms read: form
/// discovery fetches the page with GET, which is not the target's own request,
/// so it does not go through the shared base page.
#[tokio::test]
async fn test_check_form_discovery_reads_the_page_with_get_for_a_put_target() {
    let probes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = probes.clone();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind listener");
    let addr = listener.local_addr().expect("local addr");
    let app = Router::new().fallback(any(move |method: axum::http::Method, uri: Uri| {
        let counter = counter.clone();
        async move {
            if method == axum::http::Method::GET && uri.path() == "/" && uri.query().is_none() {
                return "<html><body><form action=\"/s\"><input name=\"a\"></form></body></html>"
                    .to_string();
            }
            // Only probes of the form's own field count.
            if uri.path() == "/s" {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            "no reflection here".to_string()
        }
    }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    sleep(Duration::from_millis(20)).await;

    let mut target = parse_target(&format!("http://{addr}/")).unwrap();
    target.method = "PUT".to_string();
    target.delay = 0;
    check_form_discovery(
        &target,
        Arc::new(Mutex::new(Vec::<Param>::new())),
        Arc::new(Semaphore::new(4)),
    )
    .await;
    assert!(
        probes.load(std::sync::atomic::Ordering::SeqCst) > 0,
        "the form on the GET page must be found and probed"
    );
}

/// End to end from a page with a form, whose fields take only what they name.
#[tokio::test]
async fn a_checked_form_field_is_discovered() {
    let form = r#"<form method="post" action="/form"><input type="number" name="q"></form>"#;
    let app = axum::Router::new()
        .route("/", axum::routing::get(move || async move { axum::response::Html(form) }))
        .route(
            "/form",
            axum::routing::post(
                |axum::Form(map): axum::Form<std::collections::HashMap<String, String>>| async move {
                    let q = map.get("q").cloned().unwrap_or_default();
                    axum::response::Html(if q.starts_with(|c: char| c.is_ascii_digit()) {
                        format!("<p>{q}</p>")
                    } else {
                        "no".into()
                    })
                },
            ),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let target = parse_target(&format!("http://{addr}/")).unwrap();
    let args = EngineOptions::from(&crate::cmd::scan::ScanArgs::default());
    let params = Arc::new(Mutex::new(Vec::new()));
    check_form_discovery_with(&target, &args, params.clone(), Arc::new(Semaphore::new(2))).await;
    let params = params.lock().await;
    assert_eq!(params.len(), 1);
    assert_eq!(
        crate::encoding::pre_encoding::apply_param_encoding("X", &params[0]),
        "1X"
    );
    assert_eq!(params[0].location, Location::Body);
}

/// A page with `form` at `/`, and a handler at `/do` that shows `q` only if
/// `accepts` likes the submitted fields. Returns what discovery finds and the
/// number of requests to the handler.
async fn discover_behind(
    form: &str,
    accepts: fn(&std::collections::HashMap<String, String>) -> bool,
) -> (Vec<Param>, usize) {
    let page = format!("<html><body>{form}</body></html>");
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    let app = Router::new()
        .route(
            "/",
            axum::routing::get(move || async move { axum::response::Html(page) }),
        )
        .route(
            "/do",
            any(move |uri: Uri, body: String| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                async move {
                    let sent = if body.starts_with("--") {
                        crate::target_parser::raw_multipart_parts(&body)
                            .unwrap_or_default()
                            .into_iter()
                            .map(|part| (part.name, part.value))
                            .collect()
                    } else {
                        let sent = if body.is_empty() {
                            uri.query().unwrap_or("").to_string()
                        } else {
                            body
                        };
                        url::form_urlencoded::parse(sent.as_bytes())
                            .into_owned()
                            .collect()
                    };
                    axum::response::Html(if accepts(&sent) {
                        format!("<p>{}</p>", sent.get("q").map_or("", |q| q))
                    } else {
                        "<p>incomplete</p>".to_string()
                    })
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let params = discover_form_params(addr).await;
    (params, hits.load(std::sync::atomic::Ordering::SeqCst))
}

/// What the scan sends afterwards has to be accepted like the discovery probe.
#[tokio::test]
async fn a_form_field_is_sent_with_the_rest_of_its_form() {
    let inputs = r#"<input type=hidden name=act value="find it"><input name=q>
        <select name=cat><option value="">-</option><option>Books</option></select>
        <textarea name=t>a &amp; b</textarea><input name=who required>
        <button name=go value=1>Go</button><button name=delete value=1>Delete</button>"#;
    for (attrs, location) in [
        ("", Location::Query),
        ("method=post", Location::Body),
        (
            "method=post enctype=multipart/form-data",
            Location::MultipartBody,
        ),
    ] {
        let form = format!("<form action=/do {attrs}>{inputs}</form>");
        let (params, _) = discover_behind(&form, |sent| {
            let is = |name: &str, value: &str| sent.get(name).is_some_and(|v| v == value);
            is("act", "find it")
                && is("cat", "Books")
                && is("t", "a & b")
                && is("who", "a")
                && is("go", "1")
                && !sent.contains_key("delete")
        })
        .await;
        let [q] = &params[..] else {
            panic!("{location:?}: {params:?}")
        };
        assert_eq!((q.name.as_str(), &q.location), ("q", &location));

        // The finding shows the request that was sent.
        let target = parse_target("http://127.0.0.1:1/").unwrap();
        let q = Param {
            form_action_url: Some("http://127.0.0.1:1/do".into()),
            ..q.clone()
        };
        let poc = crate::scanning::build_request_text(&target, &q, "<svg>");
        for part in ["Books", "who", "go"] {
            assert!(poc.contains(part), "{location:?}: {poc}");
        }
        assert!(!poc.contains("delete"), "{poc}");
    }
}

#[tokio::test]
async fn a_handler_that_wants_every_field_is_reached() {
    let all = |sent: &std::collections::HashMap<String, String>| {
        ["name", "email", "q"]
            .iter()
            .all(|name| sent.get(*name).is_some_and(|v| !v.is_empty()))
            && sent["email"].contains('@')
    };
    let fields = "<input name=name><input name=email><input name=q>";
    let form = format!("<form action=/do method=post>{fields}</form>");
    let (params, _) = discover_behind(&form, all).await;
    assert_eq!(params.len(), 1);
    assert_eq!(
        params[0].form_fields.as_deref(),
        Some("name=a&email=a%40example.com&q=a")
    );

    // Filling in this one could open an account.
    let form = format!("<form action=/do method=post>{fields}<input type=password name=p></form>");
    assert!(discover_behind(&form, all).await.0.is_empty());

    // Neither does one whose fields are all required, whichever is tried.
    static OPENED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let form = "<form action=/do method=post><input name=name required>
        <input name=email type=email required><input name=p type=password required></form>";
    discover_behind(form, |sent| {
        let given = |name: &str| sent.get(name).is_some_and(|v| !v.is_empty());
        if given("name") && given("email") && given("p") {
            OPENED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        false
    })
    .await;
    assert_eq!(OPENED.load(std::sync::atomic::Ordering::SeqCst), 0);

    // One request says that nothing here comes back.
    let count = async |fields: &str| {
        let form = format!("<form action=/do method=post>{fields}</form>");
        discover_behind(&form, |_| false).await.1
    };
    let extra = "<input type=hidden name=c><input type=hidden name=d>";
    assert_eq!(count(&format!("<input name=a>{extra}")).await, 4);
    assert_eq!(
        count(&format!("<input name=a><input name=b>{extra}")).await,
        5
    );
}

/// A browser leaves an unticked box out, and it may say "delete".
#[tokio::test]
async fn an_unticked_box_is_sent_only_where_the_form_needs_it() {
    let boxes = "<input type=checkbox name=del><input type=checkbox name=on checked>
        <input type=checkbox name=must required><button name=x>Go</button>
        <button name=drop>Drop</button>";
    let form = |inputs: &str| format!("<form action=/do method=post><input name=q>{inputs}</form>");
    let (params, _) = discover_behind(&form(boxes), |sent| {
        !sent.contains_key("del") && sent.contains_key("on") && sent.contains_key("must")
    })
    .await;
    assert_eq!(params.len(), 1);
    assert_eq!(
        params[0].form_fields.as_deref(),
        Some("q=&on=on&must=on&x=")
    );

    // Not required, but the handler wants it: found on the second try, which
    // presses one button too.
    let (params, _) = discover_behind(&form(boxes), |sent| {
        sent.contains_key("del") && sent.contains_key("q") && !sent.contains_key("drop")
    })
    .await;
    assert_eq!(params.len(), 1);
    assert_eq!(
        params[0].form_fields.as_deref(),
        Some("q=a&del=on&on=on&must=on&x=")
    );
}

/// A field name with a space or a quote reaches the server as a plain `name`,
/// the way a browser sends it, for the probed field and its siblings alike.
#[tokio::test]
async fn multipart_form_discovery_sends_field_names_as_a_browser_does() {
    let bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = bodies.clone();
    let app = Router::new()
        .route(
            "/",
            any(|| async {
                axum::response::Html(
                    r#"<form action="/up" method="post" enctype="multipart/form-data">
                    <input name='x y"z' value="1"><input name="csrf" value="t"></form>"#,
                )
            }),
        )
        .route(
            "/up",
            any(move |body: String| {
                let seen = seen.clone();
                async move {
                    seen.lock().await.push(body.clone());
                    axum::response::Html(body)
                }
            }),
        );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind form listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let target = parse_target(&format!("http://{addr}/")).expect("target parses");
    let found = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_form_discovery(&target, found.clone(), Arc::new(Semaphore::new(2))).await;

    // The form's fields are also tried once as JSON.
    let mut bodies = bodies.lock().await.clone();
    bodies.retain(|body| body.starts_with("--"));
    assert_eq!(bodies.len(), 2, "one multipart probe per field");
    for body in bodies.iter() {
        assert!(body.contains("form-data; name=\"x y%22z\"\r\n"), "{body}");
        assert!(body.contains("form-data; name=\"csrf\"\r\n"), "{body}");
        assert!(!body.contains("name*="), "{body}");
    }
    // The finding keeps the name the page used.
    assert!(
        found
            .lock()
            .await
            .iter()
            .any(|p| p.name == "x y\"z" && p.location == Location::MultipartBody)
    );
}
