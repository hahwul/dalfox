//! A bucket's response has to be attributed to the right names: a failure or
//! a refusal must not discard every name in it, and a response difference
//! (or a redirect echo) must not credit names that did nothing.

use super::*;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use std::sync::atomic::{AtomicUsize, Ordering};

async fn serve(
    handler: impl Fn(HashMap<String, String>, usize) -> Response + Clone + Send + Sync + 'static,
) -> (Target, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let app = Router::new().route(
        "/",
        get(move |Query(params): Query<HashMap<String, String>>| {
            let count = count.clone();
            let handler = handler.clone();
            async move {
                let n = count.fetch_add(1, Ordering::Relaxed);
                handler(params, n)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut target = parse_target(&format!("http://{addr}/")).unwrap();
    target.workers = 1;
    (target, requests, server)
}

async fn mine(target: &Target, words: &str) -> Vec<Param> {
    let wordlist = TempWordlist::new("bucket-attribution", words);
    let args = EngineOptions {
        mining_dict_word: Some(wordlist.as_str()),
        ..default_scan_args()
    };
    let params = Arc::new(Mutex::new(Vec::new()));
    probe_dictionary_params(
        target,
        &args,
        params.clone(),
        Arc::new(Semaphore::new(1)),
        None,
    )
    .await;
    params.lock().await.clone()
}

fn names(params: &[Param]) -> Vec<&str> {
    let mut n: Vec<&str> = params.iter().map(|p| p.name.as_str()).collect();
    n.sort_unstable();
    n
}

/// `int(request.GET['page'])` answers 500 for a non-numeric value. The bucket
/// carrying `page` failed as a whole and every other name in it — here the
/// reflecting `q` — was dropped untested.
#[tokio::test]
async fn a_name_that_errors_does_not_discard_its_bucket() {
    let (target, _, server) = serve(|params, _| {
        if params.contains_key("page") {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        let echo = params.get("q").cloned().unwrap_or_default();
        Html(format!("<html><body>{echo}</body></html>")).into_response()
    })
    .await;
    let words =
        "page\nq\n".to_string() + &(0..20).map(|i| format!("miss_{i}\n")).collect::<String>();
    let params = mine(&target, &words).await;
    server.abort();
    assert_eq!(names(&params), ["q"]);
}

/// A server with a 2 KB query-string limit (IIS / ASP.NET defaults, AWS WAF's
/// size rule) refuses a full bucket and its same-width control alike. That
/// read as "nothing changed" and resolved the whole bucket as empty.
#[tokio::test]
async fn a_bucket_refused_for_its_size_is_split_not_dropped() {
    let (target, _, server) = serve(|params, _| {
        let query_len: usize = params.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
        if query_len > 400 {
            return (StatusCode::NOT_FOUND, "query string too long").into_response();
        }
        let echo = params.get("q").cloned().unwrap_or_default();
        Html(format!("<html><body>{echo}</body></html>")).into_response()
    })
    .await;
    let words = (0..30).map(|i| format!("miss_{i}\n")).collect::<String>() + "q\n";
    let params = mine(&target, &words).await;
    server.abort();
    assert_eq!(names(&params), ["q"]);
}

/// A name that changes nothing shares a bucket with one that echoes. The
/// control never echoes, so the bucket always "differs" from it, and the one
/// name left over was accepted without ever being tested on its own.
#[tokio::test]
async fn a_name_sharing_a_bucket_with_an_echo_is_not_accepted_untested() {
    let (target, _, server) = serve(|params, _| {
        let echo = params.get("q").cloned().unwrap_or_default();
        Html(format!("<html><body>stable {echo}</body></html>")).into_response()
    })
    .await;
    let params = mine(&target, "q\nzzz\n").await;
    server.abort();
    assert_eq!(names(&params), ["q"]);
}

/// A page whose length changes between identical requests (a rotating
/// widget, a render-time footer). Every comparison differed, so every bucket
/// bisected down to single names and each was accepted as a parameter.
#[tokio::test]
async fn an_unstable_page_does_not_turn_the_wordlist_into_parameters() {
    let (target, requests, server) = serve(|params, n| {
        let echo = params.get("q").cloned().unwrap_or_default();
        let noise = "x".repeat(n % 7);
        Html(format!("<html><body>{noise} {echo}</body></html>")).into_response()
    })
    .await;
    let words = (0..40).map(|i| format!("miss_{i}\n")).collect::<String>() + "q\n";
    let params = mine(&target, &words).await;
    let sent = requests.load(Ordering::Relaxed);
    server.abort();
    assert_eq!(names(&params), ["q"]);
    assert!(sent < 12, "no bisection on noise; sent {sent} requests");
}

/// On an unstable page a status change is still attributable: the body
/// varies between identical requests, the status does not.
#[tokio::test]
async fn an_unstable_page_still_finds_a_name_that_changes_the_status() {
    let (target, _, server) = serve(|params, n| {
        if params.contains_key("debug") {
            return (StatusCode::BAD_REQUEST, "debug disabled").into_response();
        }
        Html(format!("<html><body>{}</body></html>", "x".repeat(n % 7))).into_response()
    })
    .await;
    let words = (0..20).map(|i| format!("miss_{i}\n")).collect::<String>() + "debug\n";
    let params = mine(&target, &words).await;
    server.abort();
    assert_eq!(names(&params), ["debug"]);
}

/// `lang` redirects to the same URL minus itself, carrying the rest of the
/// query. Every other canary in the bucket then sits in `Location`, and all of
/// those names were reported as redirect sinks — none of which reflect when
/// sent alone.
#[tokio::test]
async fn a_redirect_carrying_the_query_does_not_credit_every_name() {
    let (target, _, server) = serve(|params, _| {
        if params.contains_key("lang") {
            let rest: String = params
                .iter()
                .filter(|(k, _)| k.as_str() != "lang")
                .map(|(k, v)| format!("{k}={v}&"))
                .collect();
            let mut h = HeaderMap::new();
            h.insert("location", format!("/?{rest}").parse().unwrap());
            return (StatusCode::FOUND, h, "").into_response();
        }
        let next = params.get("next").cloned().unwrap_or_default();
        if !next.is_empty() {
            let mut h = HeaderMap::new();
            h.insert("location", next.parse().unwrap());
            return (StatusCode::FOUND, h, "").into_response();
        }
        Html("<html><body>home</body></html>").into_response()
    })
    .await;
    let words =
        "lang\nnext\n".to_string() + &(0..10).map(|i| format!("miss_{i}\n")).collect::<String>();
    let params = mine(&target, &words).await;
    server.abort();
    // `next` is a genuine redirect sink; `lang` changes the response (a 302)
    // and is kept as a metric-only name; the `miss_*` names that only rode
    // along in `lang`'s redirect are not parameters.
    assert_eq!(names(&params), ["lang", "next"]);
    let next = params.iter().find(|p| p.name == "next").unwrap();
    assert!(matches!(
        next.injection_context,
        Some(InjectionContext::AttributeUrl(_))
    ));
}

/// A rule that matches the *name* (`script`, or `config` for its `on…=`)
/// answers 403 for it and 200 for the control, which read as a parameter that
/// changes the page. Refused names are dropped; the echoing `q` and the
/// metric-only `debug` in the same bucket are still found, the latter although
/// a refusal hid it at first.
#[tokio::test]
async fn a_name_the_waf_refuses_is_not_a_parameter() {
    for status in [403, 406, 429, 503] {
        let (target, _, server) = serve(move |params, _| {
            if params.keys().any(|k| k == "script" || k == "config") {
                return StatusCode::from_u16(status).unwrap().into_response();
            }
            if params.contains_key("debug") {
                return Html("<html><body>debug panel</body></html>").into_response();
            }
            let echo = params.get("q").cloned().unwrap_or_default();
            Html(format!("<html><body>{echo}</body></html>")).into_response()
        })
        .await;
        let words = "script\nconfig\nq\ndebug\n".to_string()
            + &(0..20).map(|i| format!("miss_{i}\n")).collect::<String>();
        let params = mine(&target, &words).await;
        server.abort();
        assert_eq!(names(&params), ["debug", "q"], "status {status}");
    }
}

/// Without a baseline (the calibration request failed) the control is the
/// clean page, and a refusal still differs from it.
#[tokio::test]
async fn a_refused_name_is_not_a_parameter_without_a_baseline_either() {
    let (target, _, server) = serve(|params, n| {
        if n == 0 {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        if params.contains_key("script") {
            return StatusCode::FORBIDDEN.into_response();
        }
        Html("<html><body>stable</body></html>").into_response()
    })
    .await;
    let params = mine(&target, "script\nmiss\n").await;
    server.abort();
    assert!(params.is_empty(), "{:?}", names(&params));
}

/// A block page that prints the value is a reflection like any other.
#[tokio::test]
async fn a_name_echoed_by_the_block_page_is_kept() {
    let (target, _, server) = serve(|params, _| match params.get("script") {
        Some(value) => (
            StatusCode::FORBIDDEN,
            Html(format!("<html><body>blocked: {value}</body></html>")),
        )
            .into_response(),
        None => Html("<html><body>stable</body></html>").into_response(),
    })
    .await;
    let params = mine(&target, "script\nmiss\n").await;
    server.abort();
    assert_eq!(names(&params), ["script"]);
}

/// When the clean page itself is a 403 the status is not a refusal of the
/// name, and a body that changes with it still counts.
#[tokio::test]
async fn a_page_that_is_always_forbidden_still_finds_a_name_that_changes_it() {
    let (target, _, server) = serve(|params, _| {
        let body = if params.contains_key("debug") {
            "<html><body>forbidden, trace follows</body></html>"
        } else {
            "<html><body>forbidden</body></html>"
        };
        (StatusCode::FORBIDDEN, Html(body)).into_response()
    })
    .await;
    let params = mine(&target, "debug\nmiss\n").await;
    server.abort();
    assert_eq!(names(&params), ["debug"]);
}

fn refused() -> Response {
    StatusCode::FORBIDDEN.into_response()
}

fn echo(params: &HashMap<String, String>, name: &str) -> Response {
    let value = params.get(name).cloned().unwrap_or_default();
    Html(format!("<html><body>{value}</body></html>")).into_response()
}

/// Bisecting a refused bucket looks for the name behind it. When the target
/// refuses everyone there is none, and every name used to be asked on its own.
#[tokio::test]
async fn mining_stops_when_harmless_requests_are_refused_too() {
    let (target, requests, server) = serve(|params, n| {
        if n < 20 {
            echo(&params, "none")
        } else {
            refused()
        }
    })
    .await;
    let words: String = (0..2000).map(|i| format!("name_{i}\n")).collect();
    let params = mine(&target, &words).await;
    server.abort();
    assert!(params.is_empty());
    let sent = requests.load(Ordering::Relaxed);
    assert!(sent < 40, "{sent} requests");
}

/// The same names refused by a limit that lifts by itself are asked again.
#[tokio::test]
async fn names_refused_during_a_short_ban_are_not_lost() {
    let banned = Arc::new(AtomicUsize::new(0));
    let (target, _, server) = serve(move |params, _| {
        // From the first request with `q` on, nine are refused: enough to give
        // up `q` on its own, and the check without any name after it.
        let started = banned.load(Ordering::Relaxed) > 0;
        if (started || params.contains_key("q")) && banned.fetch_add(1, Ordering::Relaxed) < 9 {
            return refused();
        }
        echo(&params, "q")
    })
    .await;
    let words: String = std::iter::once("q\n".to_string())
        .chain((1..16).map(|i| format!("name_{i}\n")))
        .collect();
    let params = mine(&target, &words).await;
    server.abort();
    assert_eq!(names(&params), ["q"]);
}

/// Many refused names in a row do not end mining while a harmless request passes.
#[tokio::test]
async fn a_long_row_of_refused_names_does_not_stop_mining() {
    let (target, _, server) = serve(|params, _| {
        if params.keys().any(|name| name.starts_with("bad_")) {
            refused()
        } else {
            echo(&params, "q")
        }
    })
    .await;
    let words: String = (0..200)
        .map(|i| format!("bad_{i}\n"))
        .chain(["q\n".to_string()])
        .collect();
    let params = mine(&target, &words).await;
    server.abort();
    assert_eq!(names(&params), ["q"]);
}

/// A page that fails for everyone from the start is not a limit that may lift.
#[tokio::test]
async fn a_page_that_never_answers_is_not_waited_for() {
    let harmless = Arc::new(AtomicUsize::new(0));
    let seen = harmless.clone();
    let (target, _, server) = serve(move |params, _| {
        if params.is_empty() {
            seen.fetch_add(1, Ordering::Relaxed);
        }
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    })
    .await;
    let words: String = (0..2000).map(|i| format!("name_{i}\n")).collect();
    let params = mine(&target, &words).await;
    server.abort();
    assert!(params.is_empty());
    // The one request that asks for a baseline.
    assert_eq!(harmless.load(Ordering::Relaxed), 1);
}
