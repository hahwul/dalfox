//! Forms protected by an anti-CSRF token, forms bound to a session cookie, and
//! what the report says when a form refuses everything. Runs the binary, so the
//! exit code is checked too.

use axum::Router;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Token {
    /// The form has no token.
    None,
    /// Each token is taken once, from anyone.
    OneTime,
    /// The same for as long as the session lasts.
    PerSession,
    /// As above, but every page load spells it differently (Django).
    Masked,
    /// Only the last one issued to the session is taken.
    Latest,
    /// Nothing is ever taken.
    Never,
}

#[derive(Clone, Copy)]
struct App {
    token: Token,
    /// Status of the "invalid token" page.
    refusal: u16,
    multipart: bool,
    /// Answer with a redirect; the value shows up on the page once, from a
    /// cookie set by the redirect.
    flash: bool,
    /// The form is on `/edit` and posts to `/save`.
    split: bool,
    blocks: Blocks,
}

/// What a `<` in the value leads to. Unless it is `Nothing`, the value is shown
/// in an attribute.
#[derive(Clone, Copy, PartialEq)]
enum Blocks {
    Nothing,
    /// An error page. Quotes are encoded as well, so there is nothing to find.
    Value,
    /// An error page and the end of the session.
    Session,
}

impl Default for App {
    fn default() -> Self {
        App {
            token: Token::None,
            refusal: 403,
            multipart: false,
            flash: false,
            split: false,
            blocks: Blocks::Nothing,
        }
    }
}

impl App {
    fn token_name(&self) -> &'static str {
        match self.token {
            Token::Masked => "csrfmiddlewaretoken",
            _ => "csrf_token",
        }
    }
}

#[derive(Default)]
struct Log {
    serial: u64,
    sessions: HashMap<String, String>,
    unspent: HashSet<String>,
    /// `(method, path, cookie, status)` of every request.
    seen: Vec<(String, String, String, u16)>,
}

type Shared = Arc<(App, Mutex<Log>)>;

fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(header::COOKIE)?
        .to_str()
        .ok()?
        .split("; ")
        .find_map(|pair| {
            pair.strip_prefix(name)?
                .strip_prefix('=')
                .map(str::to_string)
        })
}

/// Field values of an urlencoded or multipart body.
fn fields(body: &str) -> HashMap<String, String> {
    if !body.starts_with("--") {
        return url::form_urlencoded::parse(body.as_bytes())
            .into_owned()
            .collect();
    }
    let boundary = body.lines().next().unwrap().to_string();
    body.split(&boundary)
        .filter_map(|part| {
            let (head, value) = part.split_once("\r\n\r\n")?;
            let name = head.split("name=\"").nth(1)?.split('"').next()?;
            Some((name.to_string(), value.trim_end_matches("\r\n").to_string()))
        })
        .collect()
}

async fn serve(
    State(shared): State<Shared>,
    method: axum::http::Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (app, log) = &*shared;
    let mut log = log.lock().unwrap();
    let body = String::from_utf8_lossy(&body).to_string();
    let (page, action) = if app.split {
        ("/edit", "/save")
    } else {
        ("/", "/")
    };
    let sid = cookie(&headers, "sid");
    let mut response = if method == "GET" && uri.path() == page {
        let mut set = Vec::new();
        let sid = sid.clone().unwrap_or_else(|| {
            log.serial += 1;
            let sid = format!("s{}", log.serial);
            set.push(format!("sid={sid}; Path=/; HttpOnly"));
            sid
        });
        log.serial += 1;
        let serial = log.serial;
        let token = match app.token {
            Token::None => String::new(),
            Token::PerSession => format!("t.{sid}"),
            Token::Masked => format!("{serial}.{sid}"),
            _ => format!("tok{serial}"),
        };
        match app.token {
            Token::OneTime => {
                log.unspent.insert(token.clone());
            }
            _ => {
                log.sessions.insert(sid, token.clone());
            }
        }
        let hidden = match app.token {
            Token::None => String::new(),
            _ => format!(
                "<input type=hidden name={} value='{token}'>",
                app.token_name()
            ),
        };
        let enctype = if app.multipart {
            "enctype='multipart/form-data'"
        } else {
            ""
        };
        let flash = cookie(&headers, "flash").unwrap_or_default();
        if !flash.is_empty() {
            set.push("flash=; Path=/; Max-Age=0".to_string());
        }
        let flash = urlencoding::decode(&flash).unwrap().to_string();
        // Reflected, but of no use: it only keeps the scan busy with this page.
        let q = self::fields(uri.query().unwrap_or("")).remove("q");
        let q = q.unwrap_or_default().replace(['<', '>'], "");
        let mut response = axum::response::Html(format!(
            "<!doctype html><html><body><p>{flash}</p><p>{q}</p>\
             <form method=post action='{action}' {enctype}>{hidden}\
             <input type=hidden name=kind value=profile><input name=nick value=a>\
             </form></body></html>"
        ))
        .into_response();
        for cookie in set {
            response
                .headers_mut()
                .append(header::SET_COOKIE, cookie.parse().unwrap());
        }
        response
    } else if method == "POST" && uri.path() == action {
        let fields = fields(&body);
        let token = fields.get(app.token_name()).cloned().unwrap_or_default();
        // Django and gorilla/csrf want to know where a submission comes from.
        let named = app.token == Token::None || headers.contains_key(header::REFERER);
        let valid = match app.token {
            Token::None => true,
            Token::Never => false,
            Token::OneTime => log.unspent.remove(&token),
            Token::PerSession | Token::Masked => sid
                .as_ref()
                .is_some_and(|sid| token.split_once('.').is_some_and(|(_, s)| s == sid)),
            Token::Latest => sid
                .as_ref()
                .is_some_and(|sid| log.sessions.get(sid) == Some(&token)),
        };
        let nick = fields.get("nick").cloned().unwrap_or_default();
        if !valid || !named {
            (
                StatusCode::from_u16(app.refusal).unwrap(),
                axum::response::Html("<p>the form expired</p>"),
            )
                .into_response()
        } else if !fields.contains_key("kind") {
            axum::response::Html("<p>missing field</p>").into_response()
        } else if app.blocks == Blocks::Value {
            let nick = nick.replace('"', "&quot;");
            let nick = if nick.contains('<') { "blocked" } else { &nick };
            let input = format!("<!doctype html><input name=x value=\"{nick}\">");
            axum::response::Html(input).into_response()
        } else if app.blocks == Blocks::Session && nick.contains('<') {
            log.serial += 1;
            let sid = format!("sid=s{}; Path=/; HttpOnly", log.serial);
            ([(header::SET_COOKIE, sid)], "blocked").into_response()
        } else if app.blocks == Blocks::Session {
            let input = format!("<!doctype html><input name=x value=\"{nick}\">");
            axum::response::Html(input).into_response()
        } else if app.flash {
            let flash = format!("flash={}; Path=/", urlencoding::encode(&nick));
            (
                StatusCode::FOUND,
                [
                    (header::LOCATION, page.to_string()),
                    (header::SET_COOKIE, flash),
                ],
            )
                .into_response()
        } else {
            axum::response::Html(format!("<!doctype html><p>Hello {nick}</p>")).into_response()
        }
    } else {
        (StatusCode::NOT_FOUND, "nothing here").into_response()
    };
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    log.seen.push((
        method.to_string(),
        uri.to_string(),
        headers
            .get(header::COOKIE)
            .map(|c| String::from_utf8_lossy(c.as_bytes()).to_string())
            .unwrap_or_default(),
        response.status().as_u16(),
    ));
    response
}

struct Run {
    exit: i32,
    report: serde_json::Value,
    seen: Vec<(String, String, String, u16)>,
}

impl Run {
    fn verified(&self, param: &str) -> bool {
        self.report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["type"] == "V" && f["param"] == param)
    }

    fn posts(&self) -> impl Iterator<Item = &(String, String, String, u16)> {
        self.seen.iter().filter(|(method, ..)| method == "POST")
    }

    fn status(&self) -> (&str, Option<&str>) {
        let target = &self.report["meta"]["target_summary"][0];
        (
            target["status"].as_str().unwrap(),
            target["error_code"].as_str(),
        )
    }
}

/// Scan `path` on `app` with the binary. `{base}` in an argument is the server.
async fn scan(app: App, path: &str, args: &[&str]) -> Run {
    let shared: Shared = Arc::new((app, Mutex::default()));
    let router = Router::new()
        .fallback(get(serve).post(serve))
        .with_state(shared.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "").unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .arg("scan")
        .arg(format!("{base}{path}"))
        .args(args.iter().map(|a| a.replace("{base}", &base)))
        .args(["-f", "json", "--skip-mining-dict", "--config"])
        .arg(&config)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "no report ({e}): {}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    let seen = shared.1.lock().unwrap().seen.clone();
    Run {
        exit: output.status.code().unwrap(),
        report,
        seen,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn every_kind_of_token_gets_through() {
    for token in [
        Token::OneTime,
        Token::PerSession,
        Token::Masked,
        Token::Latest,
    ] {
        for multipart in [false, true] {
            // An application may refuse with a 200 page as well.
            for refusal in [403, 200] {
                let app = App {
                    token,
                    refusal,
                    multipart,
                    ..App::default()
                };
                let run = scan(app, "/", &[]).await;
                assert!(
                    run.verified("nick") && run.exit == 1,
                    "{token:?} multipart={multipart} refusal={refusal}: {}",
                    run.report
                );
            }
        }
    }
}

/// The page is loaded again before a submission only when the token needs it.
#[tokio::test(flavor = "multi_thread")]
async fn a_reusable_token_costs_no_page_load_per_payload() {
    let loads = async |token| {
        let app = App {
            token,
            blocks: Blocks::Value,
            ..App::default()
        };
        let run = scan(app, "/", &["-p", "nick:body"]).await;
        let pages = run.seen.iter().filter(|(m, ..)| m == "GET").count();
        (pages, run.posts().count())
    };
    let ((plain, _), (constant, _), (masked, _), (single, submissions)) = tokio::join!(
        loads(Token::None),
        loads(Token::PerSession),
        loads(Token::Masked),
        loads(Token::OneTime)
    );
    assert!(submissions > 20, "{submissions}");
    // Discovery loads it for each field, the scan twice: to get a token, and to
    // see that it stays.
    assert!(
        constant <= plain + 5 && masked <= plain + 5,
        "{plain} {constant} {masked}"
    );
    assert!(
        single > plain + submissions / 2,
        "{single} page loads for {submissions} submissions, {plain} without a token"
    );
}

/// A payload can cost the session, and the token with it. What is sent after it
/// still has to arrive.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_session_is_replaced() {
    for token in [Token::PerSession, Token::Masked] {
        let app = App {
            token,
            blocks: Blocks::Session,
            ..App::default()
        };
        let run = scan(app, "/", &[]).await;
        assert!(run.verified("nick"), "{token:?}: {}", run.report);
    }
}

/// The server says so on an ordinary page, so nothing but the token itself tells
/// that it was spent. The payload that gets through is not among the first.
#[tokio::test(flavor = "multi_thread")]
async fn a_spent_token_is_not_sent_again() {
    let app = App {
        token: Token::OneTime,
        refusal: 200,
        blocks: Blocks::Session,
        ..App::default()
    };
    let run = scan(app, "/", &[]).await;
    assert!(run.verified("nick"), "{}", run.report);
}

/// With the operator's session everything sent is one visitor. A page loaded for
/// `q` must not void the token `nick` is about to be submitted with.
#[tokio::test(flavor = "multi_thread")]
async fn other_requests_wait_while_a_token_is_in_use() {
    let app = App {
        token: Token::Latest,
        ..App::default()
    };
    let run = scan(app, "/?q=1", &["--cookies", "sid=mine"]).await;
    assert!(run.verified("nick"), "{}", run.report);
    let refused = run.posts().filter(|(.., status)| *status == 403).count();
    // One probe replaces the token itself, one submits the form as JSON.
    assert!(refused <= 2, "{refused} submissions refused");
}

/// A required field that is not a token was dropped after discovery too.
#[tokio::test(flavor = "multi_thread")]
async fn the_reported_request_is_the_whole_submission() {
    let app = App {
        token: Token::PerSession,
        ..App::default()
    };
    let run = scan(app, "/", &["--include-request"]).await;
    assert!(run.verified("nick"), "{}", run.report);
    let request = run.report["findings"][0]["request"].as_str().unwrap();
    assert!(request.contains("kind=profile&nick="), "{request}");
    assert!(request.contains("Cookie: sid=s"), "{request}");
    assert!(request.contains("\r\nReferer: http://127."), "{request}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flash_message_kept_in_a_cookie_is_seen() {
    for args in [&["-F"][..], &["--sxss"][..]] {
        for token in [Token::None, Token::PerSession, Token::OneTime] {
            let app = App {
                token,
                flash: true,
                ..App::default()
            };
            let run = scan(app, "/", args).await;
            assert!(run.verified("nick"), "{args:?} {token:?}: {}", run.report);
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_refuses_everything_is_not_clean() {
    let app = App {
        token: Token::Never,
        ..App::default()
    };
    let run = scan(app, "/", &[]).await;
    assert_eq!(run.status(), ("incomplete", Some("SUBMISSION_REJECTED")));
    assert_eq!(run.report["meta"]["incomplete"], true);
    assert_eq!(run.exit, 2);
    // Nor does it get the payload catalog thrown at it.
    assert!(run.posts().count() < 12, "{}", run.posts().count());

    let body = ["-X", "POST", "-d", "csrf_token=stale&nick=a&kind=b"];
    let run = scan(app, "/", &body).await;
    assert_eq!(run.status(), ("incomplete", Some("SUBMISSION_REJECTED")));
    assert_eq!(run.exit, 2);
}

/// The body comes from the operator, with a token that is long spent.
#[tokio::test(flavor = "multi_thread")]
async fn a_supplied_body_gets_a_working_token() {
    let raw = "--B\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\nstale\r\n\
               --B\r\nContent-Disposition: form-data; name=\"kind\"\r\n\r\nprofile\r\n\
               --B\r\nContent-Disposition: form-data; name=\"nick\"\r\n\r\na\r\n--B--\r\n";
    let plain = "csrf_token=stale&token_type=x&kind=profile&nick=a";
    for token in [Token::OneTime, Token::PerSession, Token::Latest] {
        for (data, multipart) in [(plain, false), (raw, true)] {
            let data = format!("--data={data}");
            let app = App {
                token,
                multipart,
                split: true,
                ..App::default()
            };
            let args = ["-X", "POST", &data, "-H", "Referer: {base}/edit"];
            // Without `-X` the body goes out as a POST all the same.
            let args = if multipart { &args[..] } else { &args[2..] };
            let run = scan(app, "/save", args).await;
            assert!(
                run.verified("nick"),
                "{token:?} multipart={multipart}: {}",
                run.report
            );
        }
    }
}

/// A server with session files handles one request per session at a time, so
/// cookies go only where a token needs them. The operator's own is never replaced.
#[tokio::test(flavor = "multi_thread")]
async fn the_session_stays_out_of_unrelated_requests() {
    let run = scan(App::default(), "/?q=1", &[]).await;
    assert!(run.verified("nick"));
    assert!(
        run.seen
            .iter()
            .all(|(_, _, cookie, _)| !cookie.contains("sid="))
    );

    let app = App {
        token: Token::PerSession,
        ..App::default()
    };
    let run = scan(app, "/?q=1", &[]).await;
    assert!(run.verified("nick"));
    for (method, uri, cookie, _) in &run.seen {
        assert!(
            method == "POST" || uri == "/?q=1" || !cookie.contains("sid="),
            "{uri} sent {cookie}"
        );
    }

    let app = App {
        token: Token::PerSession,
        ..App::default()
    };
    let run = scan(app, "/", &["--cookies", "sid=mine"]).await;
    assert!(run.verified("nick"), "{}", run.report);
    for (method, uri, cookie, _) in &run.seen {
        // A probe of the `Cookie` header itself carries no `sid` at all.
        assert!(
            cookie.matches("sid=").count() <= 1 && !cookie.contains("sid=s"),
            "{method} {uri} {cookie}"
        );
    }
    assert!(
        run.posts()
            .all(|(_, _, cookie, _)| cookie.contains("sid=mine"))
    );
}

/// Serve `router` and scan `path` on it.
async fn scan_router(router: Router, path: &str, args: &[&str]) -> (i32, serde_json::Value) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "").unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .args(["scan", &format!("{base}{path}"), "-f", "json"])
        .args(["--skip-mining-dict", "--config"])
        .arg(&config)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap();
    (output.status.code().unwrap(), report)
}

fn params(report: &serde_json::Value) -> std::collections::BTreeSet<&str> {
    let findings = report["findings"].as_array().unwrap();
    findings
        .iter()
        .map(|f| f["param"].as_str().unwrap())
        .collect()
}

/// Every page prints the nickname kept in the session. A payload stored through
/// `nick` must not be found in the answers to `msg`, which is never printed.
#[tokio::test(flavor = "multi_thread")]
async fn one_parameters_session_does_not_leak_into_anothers() {
    type Nicks = Arc<Mutex<HashMap<String, String>>>;
    async fn site(
        State(nicks): State<Nicks>,
        method: axum::http::Method,
        uri: Uri,
        headers: HeaderMap,
        body: Bytes,
    ) -> Response {
        let known = cookie(&headers, "sid");
        let mut nicks = nicks.lock().unwrap();
        let sid = known.clone().unwrap_or_else(|| format!("s{}", nicks.len()));
        let nick = nicks.entry(sid.clone()).or_default();
        if method == "POST" && uri.path() == "/profile" {
            let sent = fields(&String::from_utf8_lossy(&body));
            // An empty value leaves the old one, also when only `bio` is sent.
            if let Some(new) = sent.get("nick").filter(|new| !new.is_empty()) {
                nick.clone_from(new);
            }
        }
        let page = format!(
            "<!doctype html><p>Hi {nick}</p>\
             <form method=post action=/profile><input name=nick><input name=bio></form>\
             <form method=post action=/contact><input name=msg></form>"
        );
        let mut response = axum::response::Html(page).into_response();
        if known.is_none() {
            response.headers_mut().insert(
                header::SET_COOKIE,
                format!("sid={sid}; Path=/").parse().unwrap(),
            );
        }
        response
    }
    for args in [&[][..], &["-F"][..]] {
        let router = Router::new()
            .fallback(get(site).post(site))
            .with_state(Nicks::default());
        let (_, report) = scan_router(router, "/?z=1", args).await;
        assert_eq!(params(&report), ["nick"].into(), "{args:?}: {report}");
    }
}

/// `-F`: a redirect target that throttles or stumbles is held to the same rules
/// as the first request.
#[tokio::test(flavor = "multi_thread")]
async fn redirect_hops_are_retried_and_their_429_counted() {
    #[derive(Clone)]
    struct Hop {
        throttle: bool,
        seen: Arc<Mutex<HashSet<String>>>,
    }
    async fn go(uri: Uri) -> Response {
        let to = format!("/dst?{}", uri.query().unwrap_or(""));
        (StatusCode::FOUND, [(header::LOCATION, to)]).into_response()
    }
    async fn dst(State(hop): State<Hop>, uri: Uri) -> Response {
        let query = uri.query().unwrap_or("").to_string();
        if query == "q=1" {
            return axum::response::Html("<!doctype html><p>1</p>").into_response();
        }
        if hop.throttle {
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        }
        // Payloads only: discovery probes are not retried anywhere.
        if query.contains("alert") && hop.seen.lock().unwrap().insert(query.clone()) {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
        let q = fields(&query).remove("q").unwrap_or_default();
        axum::response::Html(format!("<!doctype html><p>{q}</p>")).into_response()
    }
    let router = |throttle| {
        let seen = Arc::default();
        Router::new()
            .route("/go", get(go))
            .route("/dst", get(dst))
            .with_state(Hop { throttle, seen })
    };
    let args = ["-F", "-p", "q:query", "--skip-mining"];
    let (exit, report) = scan_router(router(true), "/go?q=1", &args).await;
    assert_eq!(
        (exit, &report["meta"]["incomplete"]),
        (2, &true.into()),
        "{report}"
    );

    async fn around(uri: Uri) -> Response {
        if uri.query() == Some("q=1") {
            return axum::response::Html("<!doctype html><p>1</p>").into_response();
        }
        (StatusCode::FOUND, [(header::LOCATION, uri.to_string())]).into_response()
    }
    let endless = Router::new().route("/around", get(around));
    let (exit, report) = scan_router(endless, "/around?q=1", &args).await;
    assert_eq!(
        (exit, &report["meta"]["incomplete"]),
        (2, &true.into()),
        "{report}"
    );

    let args = [&args[..], &["--retries", "2", "--retry-delay", "1"]].concat();
    let (_, report) = scan_router(router(false), "/go?q=1", &args).await;
    assert_eq!(params(&report), ["q"].into(), "{report}");
}

/// Some servers redirect twice, and not every method becomes a GET on the way.
#[tokio::test(flavor = "multi_thread")]
async fn redirects_keep_the_method_the_client_would() {
    async fn show(uri: Uri) -> Response {
        let q = fields(uri.query().unwrap_or("")).remove("q");
        let q = q.unwrap_or_default();
        axum::response::Html(format!("<!doctype html><p>{q}</p>")).into_response()
    }
    let to = |status: StatusCode, path: &'static str| {
        async move |uri: Uri| {
            let to = format!("{path}?{}", uri.query().unwrap_or(""));
            (status, [(header::LOCATION, to)]).into_response()
        }
    };
    let page = "<!doctype html><form method=post action=/save><input name=q></form>";
    let router = Router::new()
        .route("/", get(move || async move { axum::response::Html(page) }))
        .route(
            "/save",
            axum::routing::post(async |body: String| {
                (
                    StatusCode::FOUND,
                    [(header::LOCATION, format!("/done?{body}"))],
                )
            }),
        )
        .route("/done", get(to(StatusCode::PERMANENT_REDIRECT, "/done/")))
        .route("/done/", get(show))
        .route("/put", axum::routing::any(to(StatusCode::FOUND, "/put/")))
        .route("/put/", axum::routing::put(show));
    let (_, report) = scan_router(router.clone(), "/", &["-F"]).await;
    assert_eq!(params(&report), ["q"].into(), "POST, 302, 308: {report}");
    let (_, report) = scan_router(router, "/put?q=1", &["-F", "-X", "PUT"]).await;
    assert_eq!(params(&report), ["q"].into(), "PUT, 302: {report}");
}

/// A token in the operator's body also has to be fresh when the payload goes
/// somewhere else in the same request.
#[tokio::test(flavor = "multi_thread")]
async fn a_query_parameter_is_tested_behind_a_token_in_the_body() {
    async fn save(State(log): State<Arc<Mutex<Log>>>, uri: Uri, body: Bytes) -> Response {
        let token = fields(&String::from_utf8_lossy(&body)).remove("csrf_token");
        if !log
            .lock()
            .unwrap()
            .unspent
            .remove(&token.unwrap_or_default())
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        let q = fields(uri.query().unwrap_or("")).remove("q");
        let q = q.unwrap_or_default();
        axum::response::Html(format!("<!doctype html><p>{q}</p>")).into_response()
    }
    async fn edit(State(log): State<Arc<Mutex<Log>>>) -> Response {
        let mut log = log.lock().unwrap();
        log.serial += 1;
        let token = format!("tok{}", log.serial);
        log.unspent.insert(token.clone());
        axum::response::Html(format!(
            "<form method=post><input type=hidden name=csrf_token value={token}><input name=a></form>"
        ))
        .into_response()
    }
    let router = Router::new()
        .route("/save", get(edit).post(save))
        .with_state(Arc::default());
    let data = ["-X", "POST", "-d", "csrf_token=stale&a=1"];
    let (_, report) = scan_router(router, "/save?q=1", &data).await;
    assert_eq!(params(&report), ["q"].into(), "{report}");
}

/// A login form answers the marker as it answers any wrong password.
#[tokio::test(flavor = "multi_thread")]
async fn a_login_form_that_says_401_was_tested() {
    let page = "<!doctype html><form method=post action=/in><input name=user>\
                <input type=password name=password></form>";
    let router = Router::new()
        .route("/", get(move || async move { axum::response::Html(page) }))
        .route(
            "/in",
            axum::routing::post(|| async { (StatusCode::UNAUTHORIZED, "wrong password") }),
        );
    let (exit, report) = scan_router(router, "/", &[]).await;
    assert_eq!(report["meta"]["target_summary"][0]["status"], "clean");
    assert_eq!(exit, 0);
}
