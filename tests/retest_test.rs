//! `--retest` against a server that is vulnerable, then fixed, then asks for a
//! login. The verdicts that matter most are the last ones: a page that was not
//! reached must never read as fixed.

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::get;
use dalfox::cmd::scan::{ScanArgs, ScanOutcome, run_scan};
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

const VULNERABLE: usize = 0;
const FIXED: usize = 1;
/// Redirects to the login page.
const LOGIN: usize = 2;
/// Shows a login form in place of the page.
const LOGIN_FORM: usize = 3;

type Mode = Arc<AtomicUsize>;
type Fields = HashMap<String, String>;

/// `run_scan` counts requests in process globals.
static RUN_SCAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn echo(mode: &Mode, value: &str) -> Response {
    let value = match mode.load(Ordering::SeqCst) {
        VULNERABLE => value.to_string(),
        FIXED => value
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('"', "&quot;"),
        LOGIN => return (StatusCode::FOUND, [(header::LOCATION, "/login")], "").into_response(),
        _ => {
            return Html("<form method=post action=/login><input type=password name=pw></form>")
                .into_response();
        }
    };
    Html(format!("<html><body><p>{value}</p></body></html>")).into_response()
}

fn field<'a>(fields: &'a Fields, name: &str) -> &'a str {
    fields.get(name).map_or("", String::as_str)
}

fn fields(body: &str) -> Fields {
    url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect()
}

async fn spawn_app() -> (String, Mode) {
    let mode = Mode::default();
    let app = Router::new()
        // Needs its other parameter to be kept.
        .route(
            "/search",
            get(|State(mode): State<Mode>, Query(q): Query<Fields>| async move {
                let value = if field(&q, "lang") == "en" { field(&q, "q") } else { "" };
                echo(&mode, value)
            }),
        )
        .route(
            "/beta",
            get(
                |State(mode): State<Mode>, headers: HeaderMap, Query(q): Query<Fields>| async move {
                    let shown = headers.contains_key("x-beta");
                    echo(&mode, if shown { field(&q, "q") } else { "" })
                },
            ),
        )
        .route(
            "/user/{name}/posts",
            get(|State(mode): State<Mode>, Path(name): Path<String>| async move {
                echo(&mode, &name)
            }),
        )
        .route(
            "/theme",
            get(|State(mode): State<Mode>, headers: HeaderMap| async move {
                let cookies = headers.get("cookie").and_then(|v| v.to_str().ok());
                let theme = cookies
                    .and_then(|c| c.split("; ").find_map(|c| c.strip_prefix("theme=")))
                    .unwrap_or_default();
                echo(&mode, theme)
            }),
        )
        .route(
            "/contact",
            get(|State(mode): State<Mode>| async move {
                match mode.load(Ordering::SeqCst) {
                    LOGIN | LOGIN_FORM => echo(&mode, ""),
                    _ => Html(
                        "<form method=post action=/send><input name=message>\
                         <input type=hidden name=topic value=7></form>",
                    )
                    .into_response(),
                }
            }),
        )
        .route(
            "/send",
            get(|| async { StatusCode::METHOD_NOT_ALLOWED }).post(
                |State(mode): State<Mode>, body: String| async move {
                    let fields = fields(&body);
                    let topic = field(&fields, "topic") == "7";
                    echo(&mode, if topic { field(&fields, "message") } else { "" })
                },
            ),
        )
        .route(
            "/api",
            get(|State(mode): State<Mode>| async move { echo(&mode, "") }).post(
                |State(mode): State<Mode>, body: String| async move {
                    let fields = fields(&body);
                    let key = field(&fields, "key") == "5";
                    echo(&mode, if key { field(&fields, "name") } else { "" })
                },
            ),
        )
        .route(
            "/dom",
            get(|State(mode): State<Mode>| async move {
                let sink = match mode.load(Ordering::SeqCst) {
                    VULNERABLE => "innerHTML",
                    FIXED => "textContent",
                    _ => return echo(&mode, ""),
                };
                Html(format!(
                    "<div id=o></div><script>document.querySelector('#o').{sink} = location.hash</script>"
                ))
                .into_response()
            }),
        )
        .route(
            "/list.php/{rest}",
            get(|State(mode): State<Mode>, Path(rest): Path<String>| async move {
                echo(&mode, &rest)
            }),
        )
        .route("/list.php", get(|State(mode): State<Mode>| async move { echo(&mode, "") }))
        // Shows both values between quotes that do not come through.
        .route(
            "/pair",
            get(|State(mode): State<Mode>, Query(q): Query<Fields>| async move {
                let removed: &[char] = match mode.load(Ordering::SeqCst) {
                    VULNERABLE => &['\'', '"', '<', '>'],
                    FIXED => &['\'', '"', '<', '>', '\\'],
                    _ => return echo(&mode, ""),
                };
                let show = |name| field(&q, name).replace(removed, "");
                let (a, b) = (show("a"), show("b"));
                Html(format!("<html><script>var a='{a}', b='{b}';</script></html>"))
                    .into_response()
            }),
        )
        .with_state(mode.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (base, mode)
}

/// Run a scan and return its JSON report.
async fn scan(args: ScanArgs) -> (ScanOutcome, serde_json::Value) {
    let output = tempfile::NamedTempFile::new().unwrap();
    let outcome = run_scan(&ScanArgs {
        format: "json".into(),
        output: Some(output.path().to_string_lossy().into_owned()),
        silence: true,
        skip_mining: true,
        ..args
    })
    .await;
    let text = std::fs::read_to_string(output.path()).unwrap();
    (outcome, serde_json::from_str(&text).unwrap())
}

fn save(report: &serde_json::Value) -> tempfile::NamedTempFile {
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), report.to_string()).unwrap();
    file
}

fn retest(report: &tempfile::NamedTempFile) -> ScanArgs {
    ScanArgs {
        retest: Some(report.path().to_string_lossy().into_owned()),
        ..Default::default()
    }
}

/// `(param, status)` of every entry of `meta.retest`, sorted.
fn statuses(report: &serde_json::Value) -> Vec<(String, String)> {
    let mut rows: Vec<(String, String)> = report["meta"]["retest"]["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let text = |key: &str| f[key].as_str().unwrap_or_default().to_string();
            (text("param"), text("status"))
        })
        .collect();
    rows.sort();
    rows
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_report_is_tested_again_finding_by_finding() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let (base, mode) = spawn_app().await;

    // One report over every place a finding can be in.
    let mut findings = Vec::new();
    let mut summary = Vec::new();
    let page = |path: &str| ScanArgs {
        targets: vec![format!("{base}{path}")],
        ..Default::default()
    };
    for args in [
        page("/search?lang=en&q=a"),
        page("/user/bob/posts"),
        page("/contact"),
        page("/dom"),
        ScanArgs {
            cookies: vec!["theme=dark".into()],
            ..page("/theme")
        },
        ScanArgs {
            method: "POST".into(),
            data: Some("name=a&key=5".into()),
            include_request: true,
            ..page("/api")
        },
    ] {
        let target = args.targets.clone();
        let (outcome, report) = scan(args).await;
        assert_eq!(outcome, ScanOutcome::Findings, "{target:?}: {report}");
        findings.extend(report["findings"].as_array().unwrap().clone());
        summary.extend(report["meta"]["target_summary"].as_array().unwrap().clone());
    }
    let report = save(&serde_json::json!({
        "meta": {"findings_count": findings.len(), "target_summary": summary},
        "findings": findings,
    }));
    let params = [
        "location.hash",
        "message",
        "name",
        "path_segment_1",
        "q",
        "theme",
    ];
    let all = |status: &str| -> Vec<(String, String)> {
        params
            .iter()
            .map(|param| (param.to_string(), status.to_string()))
            .collect()
    };

    let (outcome, again) = scan(retest(&report)).await;
    assert_eq!(statuses(&again), all("found"), "{again}");
    assert_eq!(outcome, ScanOutcome::Findings);

    mode.store(FIXED, Ordering::SeqCst);
    let (outcome, fixed) = scan(retest(&report)).await;
    assert_eq!(statuses(&fixed), all("not_found"), "{fixed}");
    assert_eq!(outcome, ScanOutcome::Clean);

    // Nothing is found on a login page either, which says nothing about a fix.
    for login in [LOGIN, LOGIN_FORM] {
        mode.store(login, Ordering::SeqCst);
        let (outcome, login) = scan(retest(&report)).await;
        assert_eq!(statuses(&login), all("not_tested"), "{login}");
        assert_eq!(outcome, ScanOutcome::Error);
        assert_eq!(login["meta"]["retest"]["not_tested"], params.len());
    }
}

/// A page can look the same to a visitor, minus the part that needs a login.
/// Neither request is the scanned URL with another value for the parameter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_finding_that_changed_more_than_its_parameter_is_tested_again() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    for (path, param) in [("/list.php", "path_segment_1"), ("/pair?a=1&b=2", "b")] {
        let (base, mode) = spawn_app().await;
        let (outcome, report) = scan(ScanArgs {
            targets: vec![format!("{base}{path}")],
            ..Default::default()
        })
        .await;
        assert_eq!(outcome, ScanOutcome::Findings, "{path}");
        let report = save(&report);
        for (state, status) in [
            (VULNERABLE, "found"),
            (FIXED, "not_found"),
            (LOGIN, "not_tested"),
        ] {
            mode.store(state, Ordering::SeqCst);
            let (_, again) = scan(retest(&report)).await;
            let expected = [(param.to_string(), status.to_string())];
            assert_eq!(statuses(&again), expected, "{path}: {again}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_scan_with_a_login_is_not_tested_again_without_one() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let (base, _) = spawn_app().await;
    let login = || vec!["session=abc".to_string()];
    let (_, saved) = scan(ScanArgs {
        targets: vec![format!("{base}/user/bob/posts")],
        cookies: login(),
        ..Default::default()
    })
    .await;
    assert_eq!(saved["meta"]["credentials"], true);
    let report = save(&saved);

    let (outcome, without) = scan(retest(&report)).await;
    let row = &without["meta"]["retest"]["findings"][0];
    assert_eq!(row["status"], "not_tested", "{without}");
    assert!(row["reason"].as_str().unwrap().contains("--cookies"));
    assert_eq!(without["meta"]["total_requests"], 0);
    assert_eq!(outcome, ScanOutcome::Error);

    let (outcome, with) = scan(ScanArgs {
        cookies: login(),
        ..retest(&report)
    })
    .await;
    assert_eq!(with["meta"]["retest"]["found"], 1, "{with}");
    assert_eq!(outcome, ScanOutcome::Findings);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_the_report_does_not_hold_is_not_tested() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let (base, mode) = spawn_app().await;
    let (_, saved) = scan(ScanArgs {
        targets: vec![format!("{base}/api")],
        method: "POST".into(),
        data: Some("name=a&key=5".into()),
        ..Default::default()
    })
    .await;
    let report = save(&saved);
    let one = |param: &str, status: &str| vec![(param.to_string(), status.to_string())];

    // `key` is not in the report, so a request without it would find nothing.
    let (outcome, without) = scan(retest(&report)).await;
    assert_eq!(statuses(&without), one("name", "not_tested"), "{without}");
    assert_eq!(outcome, ScanOutcome::Error);

    let (outcome, with) = scan(ScanArgs {
        data: Some("name=a&key=5".into()),
        ..retest(&report)
    })
    .await;
    assert_eq!(statuses(&with), one("name", "found"), "{with}");
    assert_eq!(outcome, ScanOutcome::Findings);

    // An output filter hides the finding, not the verdict.
    let (outcome, filtered) = scan(ScanArgs {
        data: Some("name=a&key=5".into()),
        only_poc: vec!["i".into()],
        ..retest(&report)
    })
    .await;
    assert_eq!(filtered["findings"], serde_json::json!([]));
    assert_eq!(statuses(&filtered), one("name", "found"));
    assert_eq!(outcome, ScanOutcome::Findings);

    // Without the list of scanned pages, nothing names the page of the form.
    let (_, saved) = scan(ScanArgs {
        targets: vec![format!("{base}/contact")],
        ..Default::default()
    })
    .await;
    let bare = save(&saved["findings"]);
    let (outcome, lost) = scan(retest(&bare)).await;
    assert_eq!(statuses(&lost), one("message", "not_tested"), "{lost}");
    assert_eq!(outcome, ScanOutcome::Error);

    // A target the scope flags drop is not tested, and not an error by itself.
    let (outcome, scoped) = scan(ScanArgs {
        exclude_url: vec!["/contact".into()],
        ..retest(&save(&saved))
    })
    .await;
    assert_eq!(statuses(&scoped), one("message", "not_tested"), "{scoped}");
    assert_eq!(outcome, ScanOutcome::Error);
    let _ = mode;
}

/// The page shows the value only to a request with the header the scan had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_header_of_the_scan_is_asked_for_again() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let (base, _) = spawn_app().await;
    let headers = || vec!["X-Beta: 1".to_string(), "Accept: text/html".to_string()];
    let (_, saved) = scan(ScanArgs {
        targets: vec![format!("{base}/beta?q=a")],
        headers: headers(),
        ..Default::default()
    })
    .await;
    assert_eq!(
        saved["meta"]["custom_headers"],
        serde_json::json!(["X-Beta"])
    );
    let report = save(&saved);

    let (outcome, without) = scan(retest(&report)).await;
    let row = &without["meta"]["retest"]["findings"][0];
    assert_eq!(row["status"], "not_tested", "{without}");
    assert!(row["reason"].as_str().unwrap().ends_with("X-Beta"), "{row}");
    assert_eq!(outcome, ScanOutcome::Error);

    let (outcome, with) = scan(ScanArgs {
        headers: vec!["x-beta: 1".into()],
        ..retest(&report)
    })
    .await;
    assert_eq!(with["meta"]["retest"]["found"], 1, "{with}");
    assert_eq!(outcome, ScanOutcome::Findings);
}

/// The new report holds only what is still found, so writing it over the saved
/// one would lose every finding that was not tested.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_saved_report_is_not_overwritten() {
    let _guard = RUN_SCAN_LOCK.lock().await;
    let report = save(&serde_json::json!({"meta": {"findings_count": 0}, "findings": []}));
    let before = std::fs::read(report.path()).unwrap();
    let outcome = run_scan(&ScanArgs {
        output: retest(&report).retest,
        silence: true,
        ..retest(&report)
    })
    .await;
    assert_eq!(outcome, ScanOutcome::Error);
    assert_eq!(std::fs::read(report.path()).unwrap(), before);
}
