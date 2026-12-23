//! The common headers share requests. What one of them does to the response
//! must not hide another one's echo, and nothing echoing must stay cheap.

use super::*;
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};

type Seen = Arc<std::sync::Mutex<Vec<HeaderMap>>>;

fn marker() -> &'static str {
    crate::scanning::markers::bracketed_marker()
}

/// The value of `name` when a probe put the marker there, else empty.
fn probed(headers: &HeaderMap, name: &str) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .filter(|v| v.contains(marker()))
        .unwrap_or_default()
        .to_string()
}

fn page(body: String) -> Response {
    Html(format!("<html><body>{body}</body></html>")).into_response()
}

async fn serve(
    handler: impl Fn(&HeaderMap) -> Response + Clone + Send + Sync + 'static,
) -> (Target, Seen) {
    let seen = Seen::default();
    let log = seen.clone();
    let app = Router::new().route(
        "/",
        any(move |_: Method, headers: HeaderMap| {
            let response = handler(&headers);
            // A probe of `X-Debug: <marker>` stalls when the page says so.
            let stall = response.headers().contains_key("x-stall");
            log.lock().unwrap().push(headers);
            async move {
                if stall {
                    sleep(Duration::from_secs(30)).await;
                }
                response
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let mut target = parse_target(&format!("http://{addr}/")).unwrap();
    target.timeout = 1;
    (target, seen)
}

async fn discover(target: &Target) -> Vec<String> {
    let params = Arc::new(Mutex::new(Vec::<Param>::new()));
    check_header_discovery(
        target,
        &default_scan_args(),
        params.clone(),
        Arc::new(Semaphore::new(8)),
    )
    .await;
    let mut names: Vec<String> = params.lock().await.iter().map(|p| p.name.clone()).collect();
    names.sort_unstable();
    names
}

#[tokio::test]
async fn a_page_that_echoes_no_header_costs_one_request_per_group() {
    let (target, seen) = serve(|_| page("static".to_string())).await;
    assert!(discover(&target).await.is_empty());

    let seen = seen.lock().unwrap();
    assert_eq!(
        seen.len(),
        COMMON_PROBE_HEADERS.len(),
        "no blanket-echo guard and no per-header probe"
    );
    for name in COMMON_PROBE_HEADERS.iter().flat_map(|group| group.iter()) {
        assert_eq!(
            seen.iter().filter(|h| !probed(h, name).is_empty()).count(),
            1,
            "{name} must still be probed"
        );
    }
}

#[tokio::test]
async fn an_echo_in_a_group_is_credited_to_its_own_header() {
    let (target, _) = serve(|h| page(probed(h, "accept-language"))).await;
    assert_eq!(discover(&target).await, ["Accept-Language"]);
}

/// Spring answers an unknown `Origin` with 403, an API a bad `Authorization`
/// with 401: the group's response then says nothing about the others in it.
#[tokio::test]
async fn a_header_refused_with_its_own_status_does_not_hide_its_group() {
    for (refused, status) in [("origin", 403), ("authorization", 401)] {
        let (target, _) = serve(move |h| {
            if !probed(h, refused).is_empty() {
                return StatusCode::from_u16(status).unwrap().into_response();
            }
            page(probed(h, "x-forwarded-host"))
        })
        .await;
        assert_eq!(discover(&target).await, ["X-Forwarded-Host"], "{refused}");
    }
}

/// These change the page under the same 200, where the status says nothing.
#[tokio::test]
async fn a_header_that_swaps_the_page_does_not_hide_the_others() {
    for swaps in ["user-agent", "accept", "cookie"] {
        let (target, _) = serve(move |h| {
            if !probed(h, swaps).is_empty() {
                return page("another page".to_string());
            }
            page(probed(h, "referer") + &probed(h, "authorization"))
        })
        .await;
        assert_eq!(
            discover(&target).await,
            ["Authorization", "Referer"],
            "{swaps}"
        );
    }
}

#[tokio::test]
async fn a_failed_group_request_is_retried_one_header_at_a_time() {
    let (target, _) = serve(|h| {
        let mut response = page(probed(h, "referer"));
        if !probed(h, "x-debug").is_empty() {
            response
                .headers_mut()
                .insert("x-stall", "1".parse().unwrap());
        }
        response
    })
    .await;
    assert_eq!(discover(&target).await, ["Referer"]);
}

/// A 404 page answers every probe with 404. One plain request explains that;
/// it is not a reason to probe each header.
#[tokio::test]
async fn a_page_whose_own_status_is_an_error_is_not_probed_per_header() {
    let (target, seen) = serve(|_| StatusCode::NOT_FOUND.into_response()).await;
    assert!(discover(&target).await.is_empty());
    assert_eq!(seen.lock().unwrap().len(), COMMON_PROBE_HEADERS.len() + 1);
}

#[tokio::test]
async fn a_supplied_header_keeps_its_value_in_the_sweep_and_its_own_probe() {
    let (mut target, seen) = serve(|h| page(probed(h, "referer"))).await;
    target
        .headers
        .push(("Referer".to_string(), "https://ok.example/".to_string()));
    assert_eq!(discover(&target).await, ["Referer"]);

    let seen = seen.lock().unwrap();
    assert_eq!(seen.len(), COMMON_PROBE_HEADERS.len() + 1);
    assert!(
        seen.iter()
            .filter(|h| !probed(h, "x-debug").is_empty())
            .all(|h| h["referer"] == "https://ok.example/"),
        "the sweep must not replace a supplied header"
    );
}
