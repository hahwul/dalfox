//! `target_summary[].params`: a scan without a finding says for each parameter why.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path, Query};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use dalfox::cmd::scan::{ScanArgs, run_scan};
use serde_json::Value;
use std::collections::HashMap;

/// `run_scan` counts its requests in process globals.
static RUN_SCAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

const SIGNS: [char; 4] = ['<', '>', '"', '\''];

fn escape(value: &str) -> String {
    let value = value.replace('&', "&amp;").replace('<', "&lt;");
    let value = value.replace('>', "&gt;").replace('"', "&quot;");
    value.replace('\'', "&#39;")
}

async fn page(Path(kind): Path<String>, Query(query): Query<HashMap<String, String>>) -> Response {
    let value = query.get("q").cloned().unwrap_or_default();
    let has_sign = value.contains(SIGNS);
    let shown = |value: &str| Html(format!("<html><body><p>{value}</p></body></html>"));
    match kind.as_str() {
        "open" => shown(&value).into_response(),
        "escaped" => shown(&escape(&value)).into_response(),
        "stripped" => shown(&value.replace(SIGNS, "")).into_response(),
        "blocked" if has_sign => (StatusCode::FORBIDDEN, shown("Forbidden")).into_response(),
        "blocked" => shown(&value).into_response(),
        "json_refusal" if has_sign => {
            let error = axum::Json(serde_json::json!({ "error": "refused" }));
            (StatusCode::FORBIDDEN, error).into_response()
        }
        "json_refusal" => shown(&value).into_response(),
        "bare_refusal" if has_sign => StatusCode::FORBIDDEN.into_response(),
        "bare_refusal" => shown(&value).into_response(),
        "echo_refusal" if has_sign => {
            let why = format!("{} was refused", escape(&value));
            (StatusCode::FORBIDDEN, shown(&why)).into_response()
        }
        "echo_refusal" => shown(&value).into_response(),
        "cloudflare" => {
            let page = match has_sign {
                true => shown(&format!(
                    "Attention Required! | Cloudflare. You sent {}",
                    escape(&value)
                )),
                false => shown(&value),
            };
            (
                [("server", "cloudflare"), ("cf-ray", "8a1b2c3d4e5f-ICN")],
                page,
            )
                .into_response()
        }
        "guarded_json" if has_sign => (StatusCode::FORBIDDEN, shown("Forbidden")).into_response(),
        "guarded_json" => axum::Json(serde_json::json!({ "q": value })).into_response(),
        "other_json" => axum::Json(serde_json::json!({ "ok": true })).into_response(),
        "denied" => (StatusCode::FORBIDDEN, shown("Forbidden")).into_response(),
        "data" => {
            let json = serde_json::json!({ "q": value }).to_string();
            let kind = [("content-type", "application/javascript")];
            (kind, format!("cb({json})")).into_response()
        }
        "json" => axum::Json(serde_json::json!({ "q": value })).into_response(),
        "moved" => (StatusCode::FOUND, [("location", "/login")]).into_response(),
        "script" => shown(
            "<b id=b></b><script>const q = new URLSearchParams(location.search).get('q');\
             document.getElementById('b').innerHTML = q</script>",
        )
        .into_response(),
        _ => shown("nothing").into_response(),
    }
}

async fn form(body: Bytes) -> Response {
    let fields: HashMap<String, String> =
        (url::form_urlencoded::parse(&body).into_owned()).collect();
    let shown = escape(fields.get("shown").map_or("", String::as_str));
    Html(format!("<html><body><p>{shown}</p></body></html>")).into_response()
}

/// Two forms with a field of one name. Only the page of the second one shows it as it is.
async fn two_forms() -> Html<&'static str> {
    Html(
        "<html><body>\
         <form action=/p/escaped><input name=q value=1></form>\
         <form action=/p/open><input name=q value=1></form></body></html>",
    )
}

/// The value is the last part of the path.
async fn in_path(Path((kind, value)): Path<(String, String)>) -> Response {
    let has_sign = value.contains(SIGNS);
    // A page for an address that does not exist is scanned only if it shows a lone tag.
    let value = match value.contains(['=', '(', '`', ' ', '/']) {
        true => escape(&value),
        false => value,
    };
    let shown = Html(format!("<html><body><p>{value}</p></body></html>"));
    match kind.as_str() {
        "missing" => (StatusCode::NOT_FOUND, shown).into_response(),
        _ if has_sign => (StatusCode::FOUND, [("location", "/login")]).into_response(),
        _ => shown.into_response(),
    }
}

/// Keeps `q` without its signs, and another page shows it.
async fn store(Query(query): Query<HashMap<String, String>>) -> &'static str {
    let value = query.get("q").map_or("", String::as_str);
    *STORED.lock().unwrap() = value.replace(SIGNS, "");
    "saved"
}

static STORED: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

async fn stored() -> Html<String> {
    let value = STORED.lock().unwrap().clone();
    Html(format!("<html><body><p>{value}</p></body></html>"))
}

async fn start() -> String {
    let app = Router::new()
        .route("/p/{kind}", get(page))
        .route("/form", post(form))
        .route("/forms", get(two_forms))
        .route("/path/{kind}/{*value}", get(in_path))
        .route("/store", get(store))
        .route("/stored", get(stored));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await });
    format!("http://{addr}")
}

async fn report_of(args: ScanArgs) -> Value {
    let _serial = RUN_SCAN_LOCK.lock().await;
    let file = tempfile::NamedTempFile::new().unwrap();
    let is_in_path = args.targets[0].contains("/path/");
    let args = ScanArgs {
        input_type: "url".to_string(),
        format: "json".to_string(),
        output: Some(file.path().to_string_lossy().to_string()),
        silence: true,
        skip_mining_dict: true,
        skip_reflection_header: true,
        skip_reflection_path: !is_in_path,
        ..args
    };
    run_scan(&args).await;
    serde_json::from_str(&std::fs::read_to_string(file.path()).unwrap()).unwrap()
}

/// `name: result` of each parameter of `target`.
fn told(target: &Value) -> Vec<String> {
    let params = target["params"]
        .as_array()
        .expect("a scanned target has it");
    (params.iter())
        .map(|p| format!("{}: {}", p["param"], p["result"]).replace('"', ""))
        .collect()
}

#[tokio::test]
async fn each_ending_is_told_from_the_others() {
    let base = start().await;
    let expected = [
        ("open", "findings", "q: finding"),
        ("escaped", "clean", "q: inert"),
        ("stripped", "clean", "q: filtered"),
        ("blocked", "clean", "q: blocked"),
        ("denied", "clean", "q: blocked"),
        ("json_refusal", "clean", "q: blocked"),
        ("bare_refusal", "clean", "q: blocked"),
        ("echo_refusal", "clean", "q: blocked"),
        ("none", "clean", "q: not_reflected"),
        ("moved", "clean", "q: redirected"),
        // Each payload comes back as it was sent, in a string of a script.
        ("data", "clean", "q: inert"),
        // It is in the response, but a browser only shows that as text.
        ("json", "clean", "q: inert"),
        // No response shows it, but a script of the page does.
        ("script", "findings", "q: finding"),
    ];
    let targets = expected.map(|(kind, ..)| format!("{base}/p/{kind}?q=1"));
    let report = report_of(ScanArgs {
        targets: targets.to_vec(),
        ..Default::default()
    })
    .await;
    let summary = report["meta"]["target_summary"].as_array().unwrap();
    for (kind, status, param) in expected {
        let target = (summary.iter())
            .find(|t| t["target"].as_str().unwrap().contains(&format!("/{kind}?")))
            .unwrap();
        assert_eq!(target["status"], status, "{target}");
        assert_eq!(told(target), [param], "{target}");
    }
    let escaped = &summary[1]["params"][0];
    assert_eq!(escaped["conclusive"], true, "{escaped}");
    assert_eq!(escaped["location"], "Query");
    assert!(escaped["replies"]["inert"].as_u64() > Some(0), "{escaped}");
    assert!(escaped["filter"]["encoded"].as_array().unwrap().len() >= 4);
    // What the page itself does with a payload is not known.
    let blocked = &summary[3]["params"][0];
    assert!(blocked.get("conclusive").is_none(), "{blocked}");
    assert!(
        blocked["replies"]["blocked"].as_u64() > Some(0),
        "{blocked}"
    );
}

/// The same for `--deep-scan`, which sends payloads to a parameter that no page shows too.
#[tokio::test]
async fn a_deep_scan_tells_the_endings_apart_as_well() {
    let base = start().await;
    let expected = [
        ("json_refusal", "q: blocked"),
        ("bare_refusal", "q: blocked"),
        ("echo_refusal", "q: blocked"),
        ("json", "q: inert"),
        ("guarded_json", "q: blocked"),
        ("other_json", "q: not_reflected"),
    ];
    let report = report_of(ScanArgs {
        targets: expected
            .map(|(kind, _)| format!("{base}/p/{kind}?q=1"))
            .to_vec(),
        param: vec!["q".to_string()],
        deep_scan: true,
        max_payloads_per_param: 40,
        ..Default::default()
    })
    .await;
    for (target, (_, param)) in
        (report["meta"]["target_summary"].as_array().unwrap().iter()).zip(expected)
    {
        assert_eq!(told(target), [param], "{target}");
    }
}

/// Without `--deep-scan` no payload goes to a response that runs nothing.
#[tokio::test]
async fn a_json_response_is_told_from_one_without_the_value() {
    let base = start().await;
    let report = report_of(ScanArgs {
        targets: vec![
            format!("{base}/p/guarded_json?q=1"),
            format!("{base}/p/other_json?q=1"),
        ],
        param: vec!["q".to_string()],
        ..Default::default()
    })
    .await;
    let target = |i: usize| &report["meta"]["target_summary"][i];
    assert_eq!(told(target(0)), ["q: inert"]);
    assert_eq!(target(0)["params"][0]["conclusive"], false, "{}", target(0));
    assert_eq!(told(target(1)), ["q: not_reflected"]);
}

/// Some answer a refused payload with 200, and show it.
#[tokio::test]
async fn a_block_page_with_the_payload_on_it_is_a_refusal() {
    let base = start().await;
    let report = report_of(ScanArgs {
        targets: vec![format!("{base}/p/cloudflare?q=1")],
        max_payloads_per_param: 60,
        ..Default::default()
    })
    .await;
    let target = &report["meta"]["target_summary"][0];
    assert_eq!(told(target), ["q: blocked"], "{target}");
}

/// The operator does not want that status looked at, so nobody knows what the page does.
#[tokio::test]
async fn a_page_with_an_ignored_status_is_not_judged() {
    let base = start().await;
    for deep_scan in [false, true] {
        let report = report_of(ScanArgs {
            targets: vec![format!("{base}/p/open?q=1")],
            ignore_return: vec![200],
            deep_scan,
            max_payloads_per_param: 20,
            ..Default::default()
        })
        .await;
        let target = &report["meta"]["target_summary"][0];
        assert_eq!(
            told(target),
            ["q: incomplete"],
            "deep: {deep_scan}, {target}"
        );
        assert!(target["params"][0].get("conclusive").is_none(), "{target}");
    }
}

#[tokio::test]
async fn a_value_in_the_path_is_judged_by_its_usual_status() {
    let base = start().await;
    for (kind, result) in [("missing", "inert"), ("moved", "blocked")] {
        let report = report_of(ScanArgs {
            targets: vec![format!("{base}/path/{kind}/abc")],
            param: vec!["path_segment_2:path".to_string()],
            ..Default::default()
        })
        .await;
        let target = &report["meta"]["target_summary"][0];
        assert_eq!(target["params"][0]["result"], result, "{kind}: {target}");
    }
}

#[tokio::test]
async fn a_stored_value_that_loses_its_signs_was_filtered() {
    let base = start().await;
    for deep_scan in [false, true] {
        let report = report_of(ScanArgs {
            targets: vec![format!("{base}/store?q=1")],
            sxss: true,
            sxss_url: vec![format!("{base}/stored")],
            deep_scan,
            // Each of them waits for the page.
            max_payloads_per_param: 2,
            ..Default::default()
        })
        .await;
        let target = &report["meta"]["target_summary"][0];
        assert_eq!(told(target), ["q: filtered"], "deep: {deep_scan}, {target}");
    }
}

#[tokio::test]
async fn a_target_without_a_parameter_says_so() {
    let base = start().await;
    let report = report_of(ScanArgs {
        targets: vec![format!("{base}/p/none")],
        ..Default::default()
    })
    .await;
    let target = &report["meta"]["target_summary"][0];
    assert_eq!(target["params"], serde_json::json!([]), "{target}");
}

#[tokio::test]
async fn fields_of_a_body_that_no_page_shows_are_listed() {
    let base = start().await;
    let args = || ScanArgs {
        targets: vec![format!("{base}/form")],
        method: "POST".to_string(),
        data: Some("shown=1&hidden=2&left_out=3".to_string()),
        ignore_param: vec!["left_out".to_string()],
        ..Default::default()
    };
    let report = report_of(args()).await;
    let target = &report["meta"]["target_summary"][0];
    assert_eq!(told(target), ["shown: inert", "hidden: not_reflected"]);

    // Only what the operator named.
    let report = report_of(ScanArgs {
        param: vec!["shown:body".to_string()],
        ..args()
    })
    .await;
    let target = &report["meta"]["target_summary"][0];
    assert_eq!(told(target), ["shown: inert"]);
}

#[tokio::test]
async fn a_deep_scan_knows_an_escaped_payload_from_one_that_is_gone() {
    let base = start().await;
    let report = report_of(ScanArgs {
        targets: vec![format!("{base}/p/escaped?q=1")],
        deep_scan: true,
        max_payloads_per_param: 300,
        ..Default::default()
    })
    .await;
    let replies = &report["meta"]["target_summary"][0]["params"][0]["replies"];
    let count = |kind: &str| replies[kind].as_u64().unwrap_or(0);
    assert!(
        count("inert") > 100 && count("removed") * 10 < count("inert"),
        "{replies}"
    );
}

#[tokio::test]
async fn a_value_that_no_page_shows_was_not_stored() {
    let base = start().await;
    let report = report_of(ScanArgs {
        targets: vec![format!("{base}/p/none?q=1")],
        sxss: true,
        ..Default::default()
    })
    .await;
    let target = &report["meta"]["target_summary"][0];
    assert_eq!(told(target), ["q: not_stored"]);
}

#[tokio::test]
async fn a_deep_scan_of_a_value_that_is_not_shown_says_so() {
    let base = start().await;
    let report = report_of(ScanArgs {
        targets: vec![format!("{base}/p/none?q=1")],
        param: vec!["q".to_string()],
        deep_scan: true,
        max_payloads_per_param: 20,
        ..Default::default()
    })
    .await;
    let target = &report["meta"]["target_summary"][0];
    assert_eq!(told(target), ["q: not_reflected"]);
}

#[tokio::test]
async fn a_parameter_that_an_option_leaves_out_is_not_called_clean() {
    let base = start().await;
    let report = report_of(ScanArgs {
        targets: vec![format!("{base}/p/open?q=1")],
        skip_discovery: true,
        ..Default::default()
    })
    .await;
    let target = &report["meta"]["target_summary"][0];
    assert_eq!(told(target), ["q: incomplete"]);
}

/// A finding has the name of its field, which both forms have.
#[tokio::test]
async fn a_form_is_told_from_another_one_with_the_same_field() {
    let base = start().await;
    for deep_scan in [false, true] {
        let report = report_of(ScanArgs {
            targets: vec![format!("{base}/forms")],
            deep_scan,
            max_payloads_per_param: if deep_scan { 100 } else { 0 },
            ..Default::default()
        })
        .await;
        let target = &report["meta"]["target_summary"][0];
        let mut told: Vec<_> = (target["params"].as_array().unwrap().iter())
            .map(|p| format!("{} {}", p["action"], p["result"]).replace(['"'], ""))
            .collect();
        told.sort();
        let expected = [
            format!("{base}/p/escaped inert"),
            format!("{base}/p/open finding"),
        ];
        assert_eq!(told, expected, "deep_scan: {deep_scan}, {target}");
    }
}
