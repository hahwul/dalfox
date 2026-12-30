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

/// Requests for script files: those that are being answered, and the most there were at once.
static OPEN_FILES: AtomicUsize = AtomicUsize::new(0);
static MOST_FILES: AtomicUsize = AtomicUsize::new(0);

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

/// Script files, and pages that leave the value to one of them.
const FILES: &[(&str, &str)] = &[
    (
        "/js/app.js",
        "function show(s){document.getElementById('o').innerHTML=s}\
         function tell(s){document.getElementById('o').textContent=s}",
    ),
    (
        "/js/cart.mjs",
        "import {put} from './put.mjs';put(window.cart.title)",
    ),
    (
        "/js/put.mjs",
        "export function put(s){document.getElementById('o').innerHTML=s}",
    ),
    ("/js/broken.js", "<!doctype html><p>gone</p>"),
    // A library of the site, of which not all is understood.
    (
        "/js/core.js",
        "window.$=function(s){var l=[].filter.call(document.querySelectorAll(s),Boolean);\
         return {html:function(v){for(var i=0;i<l.length;i++)Reflect.set(l[i],'innerHTML',v)}}}",
    ),
];

const FILE_PAGES: &[(&str, &str)] = &[
    (
        "file-handler",
        "<p id=o></p><button onclick=\"show('[js]')\">x</button><script src=\"/js/app.js\"></script>",
    ),
    (
        "file-handler-as-text",
        "<p id=o></p><button onclick=\"tell('[js]')\">x</button><script src=\"/js/app.js\"></script>",
    ),
    (
        "file-module",
        "<p id=o></p><script>window.cart={title:[json]}</script>\
         <script type=module src=\"js/cart.mjs\"></script>",
    ),
    (
        "file-dated",
        "<p id=o></p><button onclick=\"show('[js]')\">x</button><script src=\"/js/app.js?_=[time]\"></script>",
    ),
    (
        "file-many",
        "<p id=o></p><button onclick=\"show('[js]')\">x</button><script src=\"/js/app.js\"></script>\
         <script src=\"/js/app.js?b\"></script><script src=\"/js/app.js?c\"></script>\
         <script src=\"/js/app.js?d\"></script>",
    ),
    (
        "file-own-library",
        "<p id=o></p><script src=\"/js/core.js\"></script><script>$('#o').html([json])</script>",
    ),
    // Neither says what becomes of the value.
    (
        "file-broken",
        "<p id=o></p><script>window.cart={title:[json]}</script><script src=\"/js/broken.js\"></script>",
    ),
    // No script gets at a text without a name.
    (
        "file-for-nothing",
        "<p>[html]</p><script src=\"/js/app.js\"></script>",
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
    if let Some((_, code)) = FILES.iter().find(|(name, _)| path == *name) {
        let open = OPEN_FILES.fetch_add(1, Ordering::SeqCst) + 1;
        MOST_FILES.fetch_max(open, Ordering::SeqCst);
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        OPEN_FILES.fetch_sub(1, Ordering::SeqCst);
        return ([(header::CONTENT_TYPE, "text/javascript")], *code).into_response();
    }
    let mut pages = PAGES.iter().chain(FILE_PAGES);
    let page = pages.find(|(name, _)| path[1..] == **name);
    let Some((_, page)) = page else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let json = serde_json::to_string(&q).unwrap();
    let json = json.replace('<', "\\u003c").replace('>', "\\u003e");
    static ANSWERS: AtomicUsize = AtomicUsize::new(1_767_000_000);
    let stamp = ANSWERS.fetch_add(1, Ordering::SeqCst);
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
        .replace("[time]", &stamp.to_string())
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
    let (findings, requests, _) = scan_with(&format!("{path}?q=abc"), ScanArgs::default()).await;
    (findings, requests)
}

/// The same with `args`, and how many requests were for a script file.
async fn scan_with(target: &str, args: ScanArgs) -> (Vec<serde_json::Value>, usize, usize) {
    let hits = Arc::new(AtomicUsize::new(0));
    let files = Arc::new(AtomicUsize::new(0));
    let (count, count_files) = (hits.clone(), files.clone());
    let app = Router::new()
        .fallback(get(show))
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                count.fetch_add(1, Ordering::SeqCst);
                let is_file = request.uri().path().starts_with("/js/");
                count_files.fetch_add(usize::from(is_file), Ordering::SeqCst);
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
        targets: vec![format!("http://{addr}{target}")],
        format: "json".to_string(),
        output: Some(out.to_string_lossy().into_owned()),
        skip_mining: true,
        silence: true,
        no_color: true,
        ..args
    };
    run_scan(&args).await;
    server.abort();
    let report = std::fs::read_to_string(&out).unwrap();
    let _ = std::fs::remove_file(&out);
    let report: serde_json::Value = serde_json::from_str(&report).unwrap();
    let findings = report["findings"].as_array().unwrap().clone();
    let [hits, files] = [hits, files].map(|count| count.load(Ordering::SeqCst));
    (findings, hits, files)
}

/// Most pages have their scripts in files.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_file_of_the_site_is_read_once() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    for (path, files) in [
        ("/file-handler", 1),
        ("/file-module", 2),
        ("/file-dated", 1),
    ] {
        let target = format!("{path}?q=abc");
        let (findings, requests, read) = scan_with(&target, ScanArgs::default()).await;
        let found = findings.iter().find(|finding| finding["type"] == "V");
        let found = found.unwrap_or_else(|| panic!("{path}: {findings:?}"));
        assert_eq!(found["confidence"], "high", "{path}: {found}");
        assert_eq!(read, files, "{path}");
        assert!(requests < 60, "{path}: {requests}");
    }
    for (path, files) in [
        ("/file-handler-as-text", 1),
        ("/file-broken", 1),
        ("/file-for-nothing", 0),
    ] {
        let target = format!("{path}?q=abc");
        let (findings, requests, read) = scan_with(&target, ScanArgs::default()).await;
        assert!(findings.is_empty(), "{path}: {findings:?}");
        assert_eq!(read, files, "{path}");
        assert!(requests < 80, "{path}: {requests}");
    }
}

/// What the operator leaves out is not asked for, and what `--analyze-external-js` has read
/// is not asked for again.
#[tokio::test(flavor = "multi_thread")]
async fn script_files_follow_the_options() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let target = "/file-handler?q=abc";
    for args in [
        ScanArgs {
            skip_ast_analysis: true,
            ..Default::default()
        },
        ScanArgs {
            exclude_url: vec!["/js/".to_string()],
            ..Default::default()
        },
    ] {
        let (_, _, read) = scan_with(target, args).await;
        assert_eq!(read, 0);
    }
    // A file that is known hides nothing that the page does by itself.
    for target in [target, "/file-own-library?q=abc"] {
        let args = ScanArgs {
            analyze_external_js: true,
            ..Default::default()
        };
        let (findings, _, read) = scan_with(target, args).await;
        let is_proven =
            |finding: &serde_json::Value| finding["type"] == "V" && finding["confidence"] == "high";
        assert!(findings.iter().any(is_proven), "{target}: {findings:?}");
        assert_eq!(read, 1, "{target}");
    }
}

/// Files are asked for at the pace of the payloads.
#[tokio::test(flavor = "multi_thread")]
async fn script_files_keep_the_pace() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let paced = [
        ScanArgs {
            waf_evasion: true,
            ..Default::default()
        },
        ScanArgs {
            delay: 1,
            ..Default::default()
        },
        ScanArgs {
            workers: 1,
            ..Default::default()
        },
    ];
    for args in paced {
        MOST_FILES.store(0, Ordering::SeqCst);
        let (_, _, read) = scan_with("/file-many?q=abc", args).await;
        assert_eq!((read, MOST_FILES.load(Ordering::SeqCst)), (4, 1));
    }
    MOST_FILES.store(0, Ordering::SeqCst);
    scan_with("/file-many?q=abc", ScanArgs::default()).await;
    assert!(MOST_FILES.load(Ordering::SeqCst) > 1);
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
