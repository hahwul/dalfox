//! End-to-end guards for values that the server escapes well for the place it writes them to,
//! and that run all the same: a script or a framework of the page takes them from there.
//! Each page has a twin that does nothing with the value and must yield no finding, for few
//! requests. The unit tests of `scanning::written_string` and `scanning::framework_code`
//! cover the shapes; these cover that the scan asks at all.

use axum::Router;
use axum::extract::{OriginalUri, Query};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use dalfox::cmd::scan::{ScanArgs, run_scan};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// `run_scan` resets and reads process-global counters.
static RUN_SCAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The pages: `[html]` stands for the value as HTML, `[json]` for it as a string of JSON,
/// `[js]` for it in a string of JavaScript in an attribute, and `[bare]` for the value
/// itself if it has no quote: the probe gets out nowhere then, but a payload does.
/// The policy of those that end in `-no-eval` lets inline scripts run, but no string.
const PAGES: &[(&str, &str)] = &[
    (
        "goes",
        "<script>var c={next:[json]};location.href=c.next;</script>",
    ),
    (
        "goes-below",
        "<script>var c={next:[json]};location.href='/'+c.next;</script>",
    ),
    (
        "goes-if-own",
        "<script>var n=[json];if(/^\\//.test(n)){location.href=n}</script>",
    ),
    (
        "field",
        "<p id=o></p><input id=n value=\"[html]\">\
         <script>document.getElementById('o').innerHTML=document.getElementById('n').value</script>",
    ),
    (
        "field-as-text",
        "<p id=o></p><input id=n value=\"[html]\">\
         <script>document.getElementById('o').textContent=document.getElementById('n').value</script>",
    ),
    (
        "alpine",
        "<div x-data=\"{open:false,q:'[html]'}\"><b x-text=\"q\"></b></div>\
         <script src=\"/alpinejs/dist/cdn.min.js\" defer></script>",
    ),
    (
        "alpine-link",
        "<div x-data=\"{q:'[js]'}\"><a :href=\"q\">x</a></div>\
         <script src=\"/alpinejs/dist/cdn.min.js\" defer></script>",
    ),
    (
        "alpine-no-eval",
        "<div x-data=\"{open:false,q:'[html]'}\"><b x-text=\"q\"></b></div>\
         <script src=\"/alpinejs/dist/cdn.min.js\" defer></script>",
    ),
    (
        "alpine-and-raw-no-eval",
        "<div x-data=\"{open:false,q:'[html]'}\"><b x-text=\"q\"></b></div><p>[bare]</p>\
         <script src=\"/alpinejs/dist/cdn.min.js\" defer></script>",
    ),
    (
        "guarded-and-raw",
        "<script>var c={next:[json]};if(window.preview){location.href=c.next}</script><p>[bare]</p>",
    ),
    (
        "handler",
        "<p id=o></p><button onclick=\"show('[js]')\">x</button>\
         <script>function show(s){document.getElementById('o').innerHTML=s}</script>",
    ),
    (
        "handler-as-text",
        "<p id=o></p><button onclick=\"show('[js]')\">x</button>\
         <script>function show(s){document.getElementById('o').textContent=s}</script>",
    ),
    // The script changes the value, and only some payloads get through it.
    (
        "strips-words",
        "<p id=o></p><script>document.getElementById('o').innerHTML=\
         [json].replace(/script|onerror|<img/gi,'')</script>",
    ),
    (
        "strips-tags",
        "<p id=o></p><script>document.getElementById('o').innerHTML=\
         [json].replace(/<[^>]*>?/g,'').replace(/[<>]/g,'')</script>",
    ),
    (
        "asks-for-host",
        "<script>var u=[json];if(u.includes('example.com'))location.href=u</script>",
    ),
    (
        "decodes",
        "<p id=o></p><script>document.getElementById('o').innerHTML=atob([json])</script>",
    ),
    (
        "vue",
        "<script src=\"/vue/2.7.16/vue.js\"></script><div id=app><p v-html=\"q\"></p></div>\
         <script>new Vue({el:'#app',data:{q:[json]}})</script>",
    ),
    (
        "vue-as-text",
        "<script src=\"/vue/2.7.16/vue.js\"></script><div id=app><p v-text=\"q\"></p></div>\
         <script>new Vue({el:'#app',data:{q:[json]}})</script>",
    ),
    (
        "goes-no-eval",
        "<script>var c={next:[json]};location.href=c.next;</script>",
    ),
    ("script-address-no-eval", "<script src=\"[html]\"></script>"),
    ("script-address", "<script src=\"[html]\"></script>"),
    (
        "link-with-code",
        "<a href=\"javascript:show('[js]')\">x</a><script>function show(){}</script>",
    ),
    ("shut-frame", "<iframe sandbox src=\"[html]\"></iframe>"),
    // No one knows what the function does.
    (
        "handler-elsewhere",
        "<script src=\"/app.js\"></script><div x-data=\"find('[js]')\"></div>\
         <script src=\"/alpinejs/dist/cdn.min.js\" defer></script>",
    ),
    (
        "alpine-data",
        "<div x-data data-q=\"[html]\"><b x-text=\"$el.dataset.q\"></b></div>\
         <script src=\"/alpinejs/dist/cdn.min.js\" defer></script>",
    ),
];

async fn show(OriginalUri(uri): OriginalUri, query: Query<HashMap<String, String>>) -> Response {
    let path = uri.path().to_string();
    let q = query.get("q").cloned().unwrap_or_default();
    // An address that moved, with its parameters.
    if path == "/moved" {
        let to = format!("/moved/?{}", uri.query().unwrap_or_default());
        return (StatusCode::MOVED_PERMANENTLY, [(header::LOCATION, to)]).into_response();
    }
    if path == "/moved/" {
        return Html(format!("<html><body><p>{q}</p></body></html>")).into_response();
    }
    if path == "/download" {
        let mut headers = HeaderMap::new();
        let name = "attachment; filename=a.html";
        headers.insert(header::CONTENT_DISPOSITION, name.parse().unwrap());
        return (headers, Html(format!("<p>{q}</p>"))).into_response();
    }
    let page = PAGES.iter().find(|(name, _)| path[1..] == **name);
    let Some((_, page)) = page else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let json = serde_json::to_string(&q).unwrap();
    let json = json.replace('<', "\\u003c").replace('>', "\\u003e");
    let bare = match q.contains(['"', '\'', '`']) {
        true => escape(&q),
        false => q.clone(),
    };
    let js = serde_json::to_string(&q).unwrap().replace('\'', "\\'");
    let js = js[1..js.len() - 1].replace("\\\"", "\"");
    let page = page
        .replace("[json]", &json)
        .replace("[html]", &escape(&q))
        .replace("[js]", &escape(&js))
        .replace("[bare]", &bare);
    let mut headers = HeaderMap::new();
    if path.ends_with("-no-eval") {
        let policy = "script-src 'self' 'unsafe-inline'";
        headers.insert(header::CONTENT_SECURITY_POLICY, policy.parse().unwrap());
    }
    (headers, Html(format!("<html><body>{page}</body></html>"))).into_response()
}

/// What a scan of `path` finds, best first, and the requests it took.
async fn scan(path: &str) -> (Vec<serde_json::Value>, usize) {
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    let app = Router::new()
        .fallback(get(show))
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                count.fetch_add(1, Ordering::SeqCst);
                next.run(request)
            },
        ));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let out = std::env::temp_dir().join(format!(
        "dalfox-value-flow-{}-{}.json",
        std::process::id(),
        addr.port()
    ));
    let args = ScanArgs {
        targets: vec![format!("http://{addr}{path}?q=abc")],
        format: "json".to_string(),
        output: Some(out.to_string_lossy().into_owned()),
        skip_mining: true,
        silence: true,
        no_color: true,
        ..Default::default()
    };
    run_scan(&args).await;
    server.abort();
    let report = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_file(&out);
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    let findings = report["findings"].as_array().unwrap().clone();
    (findings, hits.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_that_the_page_itself_runs_is_verified() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    for (path, payload) in [
        ("/goes", "javascript:alert(1)"),
        ("/field", "<img src=x onerror=alert(1)"),
        ("/alpine", "'+alert(1)+'"),
        ("/alpine-link", "javascript:alert(1)"),
        ("/handler", "<img src=x onerror=alert(1)"),
        ("/strips-words", "<svg onload=alert(1)"),
        ("/asks-for-host", "javascript:alert(1)"),
        // `<img src=x on…`
        ("/decodes", "PGltZyBzcmM9eCBvb"),
        ("/vue", "<img src=x onerror=alert(1)"),
        ("/script-address", "data:text/javascript,alert(1)"),
        // The browser decodes the address.
        ("/link-with-code", "%2527%252Balert%25281%2529"),
        // The page is behind a redirect that keeps the parameters.
        ("/moved", "<svg onload=alert(1)"),
    ] {
        let (findings, requests) = scan(path).await;
        let found = findings.iter().find(|finding| finding["type"] == "V");
        let found = found.unwrap_or_else(|| panic!("{path}: {findings:?}"));
        assert_eq!(found["confidence"], "high", "{path}: {found}");
        assert_eq!(found["param"], "q", "{path}");
        let sent = found["payload"].as_str().unwrap();
        assert!(sent.starts_with(payload), "{path}: {sent}");
        assert!(requests < 60, "{path}: {requests}");
    }
}

/// What may not run is reported as such, and only if nothing better is found.
#[tokio::test(flavor = "multi_thread")]
async fn a_weak_finding_hides_no_better_one() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let (findings, _) = scan("/alpine-no-eval").await;
    let [found] = &findings[..] else {
        panic!("{findings:?}");
    };
    assert_eq!(found["confidence"], "low", "{found}");
    let reason = found["confidence_reason"].as_str().unwrap();
    assert!(reason.contains("evaluate a string"), "{reason}");
    // The policy takes no script from `data:`, and may have another host that serves one.
    let (findings, _) = scan("/script-address-no-eval").await;
    let is_low = |finding: &serde_json::Value| finding["confidence"] == "low";
    assert!(
        !findings.is_empty() && findings.iter().all(is_low),
        "{findings:?}"
    );
    // An address with a scheme is no string that a script evaluates.
    let (findings, _) = scan("/goes-no-eval").await;
    let found = findings.first().expect("the page goes to the value");
    assert_eq!(found["confidence"], "high", "{found}");

    for path in ["/alpine-and-raw-no-eval", "/guarded-and-raw"] {
        let (findings, _) = scan(path).await;
        let found = findings.iter().find(|finding| finding["type"] == "V");
        let found = found.unwrap_or_else(|| panic!("{path}: {findings:?}"));
        assert_eq!(found["confidence"], "high", "{path}: {found}");
        assert!(found["payload"].as_str().unwrap().contains('<'), "{path}");
        let is_high = |finding: &serde_json::Value| finding["confidence"] == "high";
        assert!(findings.iter().all(is_high), "{path}: {findings:?}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_value_that_the_page_only_shows_is_no_finding() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    for path in [
        "/goes-below",
        "/goes-if-own",
        "/field-as-text",
        "/alpine-data",
        "/handler-as-text",
        "/strips-tags",
        "/vue-as-text",
        "/shut-frame",
        "/download",
    ] {
        let (findings, requests) = scan(path).await;
        assert!(findings.is_empty(), "{path}: {findings:?}");
        // Hundreds, if nothing tells that the payloads do nothing there.
        assert!(requests < 120, "{path}: {requests}");
    }
}

/// How a payload is spelled is of no use to a string that nothing gets out of.
#[tokio::test(flavor = "multi_thread")]
async fn a_string_for_an_unknown_function_costs_few_requests() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let (_, requests) = scan("/handler-elsewhere").await;
    assert!(requests < 200, "{requests}");
}
