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
    /// Two fields are empty, and the handler wants both without the page saying so.
    wants_all: bool,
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
            wants_all: false,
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
        let inputs = if app.wants_all {
            "<input name=nick><input name=bio>"
        } else {
            "<input name=nick value=a>"
        };
        let mut response = axum::response::Html(format!(
            "<!doctype html><html><body><p>{flash}</p><p>{q}</p>\
             <form method=post action='{action}' {enctype}>{hidden}\
             <input type=hidden name=kind value=profile>{inputs}\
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
        } else if !fields.contains_key("kind")
            || app.wants_all
                && ["nick", "bio"]
                    .iter()
                    .any(|n| fields.get(*n).is_none_or(String::is_empty))
        {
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

/// The one request that finds out whether a form wants all fields needs a valid
/// token as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_wants_every_field_gets_them_with_a_token() {
    for token in [Token::OneTime, Token::PerSession] {
        let app = App {
            token,
            wants_all: true,
            ..App::default()
        };
        let run = scan(app, "/", &[]).await;
        assert!(run.verified("nick"), "{token:?}: {}", run.report);
    }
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

/// The same for a form that sends its fields in the query. One field that gets
/// through is enough.
#[tokio::test(flavor = "multi_thread")]
async fn a_query_form_that_refuses_everything_is_not_clean() {
    let site = |method: &'static str, refuses: fn(&str) -> bool| {
        Router::new().fallback(move |uri: Uri| {
            let query = uri.query().unwrap_or("");
            let status = match uri.path() == "/find" && refuses(query) {
                true => StatusCode::FORBIDDEN,
                false => StatusCode::OK,
            };
            let page = format!(
                "<!doctype html><form action=/find {method}><input type=hidden name=t value=1>\
                 <input name=q><input name=sort></form>"
            );
            std::future::ready((status, axum::response::Html(page)))
        })
    };
    let run = |router| async {
        let (exit, report) = scan_router(router, "/", &["--skip-mining"]).await;
        let target = report["meta"]["target_summary"][0].clone();
        (exit, target["error_code"].as_str().map(str::to_string))
    };
    let refused = (2, Some("SUBMISSION_REJECTED".to_string()));
    assert_eq!(run(site("", |_| true)).await, refused);
    assert_eq!(run(site("method=get", |_| true)).await, refused);
    let some = |query: &str| !query.contains("sort=dlx");
    assert_eq!(run(site("", some)).await, (0, None));
    assert_eq!(run(site("", |_| false)).await, (0, None));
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
        .args(args.iter().map(|a| a.replace("{base}", &base)))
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
async fn a_login_form_that_refuses_the_marker_was_tested() {
    let page = "<!doctype html><form method=post action=/in><input name=user>\
                <input type=password name=password></form>";
    for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
        let router = Router::new()
            .route("/", get(move || async move { axum::response::Html(page) }))
            .route(
                "/in",
                axum::routing::post(move || async move { (status, "wrong password") }),
            );
        let (exit, report) = scan_router(router, "/", &[]).await;
        assert_eq!(report["meta"]["target_summary"][0]["status"], "clean");
        assert_eq!(exit, 0);
    }
}

/// A page whose token lasts until a submission is accepted. `accepts` looks at
/// the submitted fields; what it returns is the answer, `None` a complaint that
/// leaves the token alone. The server never answers with an error status.
fn one_token_at_a_time(
    form: &'static str,
    accepts: fn(&HashMap<String, String>) -> Option<String>,
) -> Router {
    let state = Arc::new(Mutex::new(0u32));
    let shown = state.clone();
    Router::new()
        .route(
            "/",
            get(move || async move {
                let serial = *shown.lock().unwrap();
                axum::response::Html(format!(
                    "<!doctype html><form method=post action=/save>\
                     <input type=hidden name=csrf_token value=tok{serial}>{form}</form>"
                ))
            }),
        )
        .route(
            "/save",
            axum::routing::post(move |body: Bytes| async move {
                let fields = fields(&String::from_utf8_lossy(&body));
                let mut serial = state.lock().unwrap();
                if fields.get("csrf_token") != Some(&format!("tok{serial}")) {
                    return axum::response::Html("<p>expired</p>".to_string());
                }
                let Some(answer) = accepts(&fields) else {
                    return axum::response::Html("<p>invalid value</p>".to_string());
                };
                *serial += 1;
                axum::response::Html(format!("<!doctype html>{answer}"))
            }),
        )
}

/// A payload that fails validation leaves the token unspent. The page then shows
/// it again, which does not mean that it can be used twice.
#[tokio::test(flavor = "multi_thread")]
async fn a_token_left_by_a_refused_value_is_not_taken_for_a_reusable_one() {
    let site = one_token_at_a_time("<input name=nick value=a>", |fields| {
        let nick = fields.get("nick")?;
        (!nick.contains('<')).then(|| format!("<input name=x value=\"{nick}\">"))
    });
    let (_, report) = scan_router(site, "/", &["--skip-mining"]).await;
    let found = report["findings"].as_array().unwrap();
    assert!(
        found
            .iter()
            .any(|f| f["type"] == "V" && f["param"] == "nick"),
        "{report}"
    );
}

/// `id` is shown only if it starts with a number, and only to a valid token.
#[tokio::test(flavor = "multi_thread")]
async fn a_checked_value_in_a_supplied_body_goes_with_a_token() {
    let site = one_token_at_a_time("<input name=id value=12>", |fields| {
        let id = fields.get("id")?;
        id.starts_with("12").then(|| format!("<p>Number {id}</p>"))
    });
    let args = [
        "-X",
        "POST",
        "-d",
        "csrf_token=old&id=12",
        "-H",
        "Referer: {base}/",
    ];
    let (_, report) = scan_router(site, "/save", &args).await;
    let found = report["findings"].as_array().unwrap();
    assert!(
        found.iter().any(|f| f["type"] == "V" && f["param"] == "id"),
        "{report}"
    );
}

/// What a test server gets to see of a request.
struct Ask {
    post: bool,
    path: String,
    cookie: String,
    body: String,
}

/// Answer every request with `(status, headers, body)`.
type Answer = (u16, Vec<(&'static str, String)>, String);

fn answering(answer: impl Fn(&Ask) -> Answer + Send + Sync + 'static) -> Router {
    let answer = Arc::new(answer);
    let handle = move |method: axum::http::Method, uri: Uri, headers: HeaderMap, body: Bytes| {
        let cookie = headers.get(header::COOKIE).map(|c| c.as_bytes().to_vec());
        let (status, headers, body) = answer(&Ask {
            post: method == "POST",
            path: uri.path().to_string(),
            cookie: String::from_utf8(cookie.unwrap_or_default()).unwrap(),
            body: String::from_utf8_lossy(&body).to_string(),
        });
        let mut response = axum::response::Html(body).into_response();
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        for (name, value) in headers {
            response.headers_mut().append(name, value.parse().unwrap());
        }
        std::future::ready(response)
    };
    Router::new().fallback(get(handle.clone()).post(handle))
}

/// Tokens that are taken once each. `name` is what their field is called. `save`
/// also gets what came with a spent one (`false`), but its answer is not used.
fn single_use(
    name: &'static str,
    inputs: &'static str,
    save: impl Fn(&HashMap<String, String>, bool) -> (u16, String) + Send + Sync + 'static,
) -> Router {
    let state = Mutex::new((0, HashSet::new()));
    answering(move |ask| {
        let (serial, unspent) = &mut *state.lock().unwrap();
        if ask.post {
            let fields = fields(&ask.body);
            let Some(token) = fields.get(name) else {
                return (403, vec![], "no token".into());
            };
            let valid = unspent.remove(token);
            let (status, body) = save(&fields, valid);
            if !valid {
                return (403, vec![], "expired".into());
            }
            return (status, vec![], format!("<!doctype html>{body}"));
        }
        *serial += 1;
        unspent.insert(format!("tok{serial}"));
        let page = format!(
            "<!doctype html><form method=post action=/save>\
             <input type=hidden name={name} value=tok{serial}>{inputs}</form>"
        );
        (200, vec![], page)
    })
}

/// A product code looks like a token. The payload goes there, and the real token
/// still has to be a new one.
#[tokio::test(flavor = "multi_thread")]
async fn a_field_that_only_looks_like_a_token_is_tested_with_one() {
    let inputs = "<input name=nick><input type=hidden name=item value=SKU1234567890abcd>";
    let site = single_use("csrf_token", inputs, |fields, _| {
        (200, fields["item"].clone())
    });
    let (_, report) = scan_router(site, "/", &["-p", "item", "--skip-mining"]).await;
    assert_eq!(params(&report), ["item"].into(), "{report}");
}

/// `_csrf` usually lasts for the session, here it does not. A refusal of the
/// payload must not pass for proof that the token was fine.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_payload_does_not_hide_that_tokens_are_spent() {
    let sent: Arc<[Mutex<HashSet<String>>; 2]> = Arc::default();
    let log = sent.clone();
    let inputs = "<input name=nick value=a>";
    let site = single_use("_csrf", inputs, move |fields, valid| {
        let nick = &fields["nick"];
        log[usize::from(valid)].lock().unwrap().insert(nick.clone());
        if nick.contains("onload") || nick.contains("onerror") {
            return (403, "blocked".into());
        }
        let tags = ["<svg", "<img", "<details"];
        (
            200,
            tags.iter().fold(nick.clone(), |s, tag| s.replace(tag, "")),
        )
    });
    let (_, report) = scan_router(site, "/", &["--skip-mining"]).await;
    assert_eq!(params(&report), ["nick"].into(), "{report}");
    // What went out with a spent token was sent again with a new one.
    let [spent, valid] = &*sent;
    let (spent, valid) = (spent.lock().unwrap(), valid.lock().unwrap());
    let untested: Vec<_> = spent.difference(&valid).collect();
    // The default value, next to a payload in the token field itself.
    assert_eq!(untested, ["a"]);
}

/// A busy server has used up the token before it says so.
#[tokio::test(flavor = "multi_thread")]
async fn a_retry_gets_a_token_of_its_own() {
    let seen = Mutex::new(HashSet::new());
    let site = single_use(
        "csrf_token",
        "<input name=nick value=a>",
        move |fields, valid| {
            let nick = &fields["nick"];
            if valid && nick.contains('<') && seen.lock().unwrap().insert(nick.clone()) {
                return (503, "busy".into());
            }
            (200, nick.clone())
        },
    );
    let args = ["--skip-mining", "--retries", "1", "--retry-delay", "10"];
    let (_, report) = scan_router(site, "/", &args).await;
    assert_eq!(params(&report), ["nick"].into(), "{report}");
    let requests = report["meta"]["total_requests"].as_u64().unwrap();
    assert!(requests < 200, "{requests}");
}

/// The cookie the form needs is set on the way to its page.
#[tokio::test(flavor = "multi_thread")]
async fn a_cookie_from_a_redirect_to_the_page_goes_with_the_form() {
    let site = answering(|ask| match (ask.post, &*ask.path) {
        (true, _) if ask.cookie.contains("seen=1") => {
            let nick = fields(&ask.body).remove("nick");
            (200, vec![], nick.unwrap_or_default())
        }
        (true, _) => (403, vec![], "no".into()),
        (false, "/") => {
            let to = ("location", "/form".to_string());
            (
                302,
                vec![to, ("set-cookie", "seen=1; Path=/".into())],
                String::new(),
            )
        }
        _ => {
            let page = "<!doctype html><form method=post action=/save><input name=nick></form>";
            (200, vec![], page.into())
        }
    });
    let (_, report) = scan_router(site, "/", &["-F", "--skip-mining"]).await;
    assert_eq!(params(&report), ["nick"].into(), "{report}");
}

/// The server takes only the last token it issued to the session, and both pages
/// are scanned at once with the operator's.
#[tokio::test(flavor = "multi_thread")]
async fn pages_behind_one_login_do_not_void_each_others_tokens() {
    let serial = Mutex::new(0);
    let site = answering(move |ask| {
        std::thread::sleep(std::time::Duration::from_millis(3));
        let mut serial = serial.lock().unwrap();
        if ask.post {
            let fields = fields(&ask.body);
            return match fields.get("csrf_token") == Some(&format!("tok{serial}")) {
                true => (200, vec![], fields["nick"].clone()),
                false => (403, vec![], "expired".into()),
            };
        }
        *serial += 1;
        let page = format!(
            "<!doctype html><form method=post action={}><input type=hidden name=csrf_token \
             value=tok{serial}><input name=nick></form>",
            ask.path
        );
        (200, vec![], page)
    });
    let args = [
        "{base}/b",
        "{base}/c",
        "--cookies",
        "sid=me",
        "--skip-mining",
    ];
    let (_, report) = scan_router(site, "/a", &args).await;
    let targets = report["meta"]["target_summary"].as_array().unwrap();
    assert_eq!(targets.len(), 3);
    assert!(
        targets.iter().all(|t| t["status"] == "findings"),
        "{report}"
    );
}

/// The endpoint reads JSON, and only with the token of the session.
#[tokio::test(flavor = "multi_thread")]
async fn a_json_endpoint_behind_the_form_gets_the_token_too() {
    let sessions = Mutex::new(0);
    let site = answering(move |ask| {
        let sid = ask.cookie.strip_prefix("sid=").map(str::to_string);
        if ask.post {
            let Ok(json) = serde_json::from_str::<serde_json::Value>(&ask.body) else {
                return (415, vec![], "JSON only".into());
            };
            return match json["csrf_token"].as_str() == sid.map(|sid| format!("t{sid}")).as_deref()
            {
                true => (200, vec![], json["nick"].as_str().unwrap().into()),
                false => (403, vec![], "expired".into()),
            };
        }
        let sid = sid.unwrap_or_else(|| {
            let mut sessions = sessions.lock().unwrap();
            *sessions += 1;
            sessions.to_string()
        });
        let page = format!(
            "<!doctype html><form method=post action=/save><input type=hidden \
             name=csrf_token value=t{sid}><input name=nick value=a></form>"
        );
        (
            200,
            vec![("set-cookie", format!("sid={sid}; Path=/"))],
            page,
        )
    });
    let (_, report) = scan_router(site, "/", &["--skip-mining"]).await;
    assert_eq!(params(&report), ["nick"].into(), "{report}");
}

/// A mail address that is refused is shown in its field again, next to a token that
/// was not used. That says nothing about the token once a message was taken.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_field_does_not_make_the_token_of_the_others_reusable() {
    let serial = Mutex::new(0);
    let site = answering(move |ask| {
        let mut serial = serial.lock().unwrap();
        let form = |serial: u32, mail: &str| {
            let mail = mail.replace('"', "&quot;").replace('<', "&lt;");
            format!(
                "<!doctype html><form method=post action=/save><input type=hidden \
                 name=csrf_token value=tok{serial}><input name=contact value=\"{mail}\">\
                 <input name=msg value=hi></form>"
            )
        };
        if !ask.post {
            return (200, vec![], form(*serial, "a@b.cd"));
        }
        let sent = fields(&ask.body);
        let of = |name: &str| sent.get(name).map_or("", String::as_str);
        if of("csrf_token") != format!("tok{serial}") {
            return (200, vec![], "<p>the form expired</p>".into());
        }
        let plain = |c: char| c.is_ascii_alphanumeric() || "@.".contains(c);
        if !of("contact").contains('@') || !of("contact").chars().all(plain) {
            return (200, vec![], form(*serial, of("contact")));
        }
        *serial += 1;
        let page = format!("<!doctype html><p>Sent: {}</p>", of("msg"));
        (200, vec![], page)
    });
    let (_, report) = scan_router(site, "/", &["--skip-mining"]).await;
    assert_eq!(params(&report), ["msg"].into(), "{report}");
}

/// The scan is over once it logs the operator out.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_logs_out_is_left_alone() {
    for logout in [
        "<form method=post action=/users/sign_out><input type=hidden name=next value=/></form>",
        "<form method=post action=/profile><input type=hidden name=do value=logout>\
         <input name=all></form>",
        "<form method=post action=/profile><button name=logout value=1>Bye</button></form>",
        "<form method=post action=/session><input type=hidden name=next value=/>\
         <button>Log out</button></form>",
        "<form method=post action=/session><input type=hidden name=next>\
         <input type=submit value='Sign out'></form>",
        "<form method=post action=/session><input type=hidden name=logout value=1></form>",
        "<form method=post action=/logout/confirm><input name=next></form>",
    ] {
        let alive = Mutex::new(true);
        let site = answering(move |ask| {
            let mut alive = alive.lock().unwrap();
            if !*alive || ask.cookie != "sid=me" {
                return (200, vec![], "Please log in".into());
            }
            let sent = fields(&ask.body);
            if ["next", "do", "logout"]
                .iter()
                .any(|name| sent.contains_key(*name))
            {
                *alive = false;
            }
            let nick = sent.get("nick").cloned().unwrap_or_default();
            let form = "<form method=post action=/profile><input name=nick></form>";
            let page = format!("<!doctype html>{logout}<p>{nick}</p>{form}");
            (200, vec![], page)
        });
        let args = ["--cookies", "sid=me", "--skip-mining"];
        let (_, report) = scan_router(site, "/", &args).await;
        assert_eq!(params(&report), ["nick"].into(), "{logout}: {report}");
    }
}

/// Next to the button that saves, or that asks for more, there is one that logs out.
/// The form is submitted with the other one, by a blind scan as well.
#[tokio::test(flavor = "multi_thread")]
async fn a_button_that_logs_out_is_not_pressed() {
    for blind in [&[][..], &["-b", "http://127.0.0.1:9/x"][..]] {
        let alive = Mutex::new(true);
        let site = answering(move |ask| {
            let mut alive = alive.lock().unwrap();
            if !*alive || ask.cookie != "sid=me" {
                return (200, vec![], "Please log in".into());
            }
            let sent = fields(&ask.body);
            if sent.contains_key("op") {
                *alive = false;
            }
            let nick = sent.get("nick").filter(|_| sent.contains_key("save"));
            let nick = nick.cloned().unwrap_or_default();
            let page = format!(
                "<!doctype html><p>{nick}</p><form method=post action=/profile><input name=nick>\
                 <button name=op value=1>Log out</button><button name=save value=1>Save</button>\
                 </form>"
            );
            (200, vec![], page)
        });
        let args = ["--cookies", "sid=me", "--skip-mining"];
        let (_, report) = scan_router(site, "/", &[&args, blind].concat()).await;
        assert_eq!(params(&report), ["nick"].into(), "{blind:?}: {report}");
    }
}

/// `admin-post.php` in WordPress: one address, the same fields, and what is done
/// with them depends on a hidden one.
#[tokio::test(flavor = "multi_thread")]
async fn forms_told_apart_by_a_hidden_value_are_all_tested() {
    for method in ["get", "post"] {
        let form = |action: &str| {
            format!(
                "<form method={method} action=/do><input type=hidden name=action \
                 value={action}><input name=text></form>"
            )
        };
        let page = format!("<!doctype html>{}{}", form("set_name"), form("set_bio"));
        let site = Router::new().fallback(move |uri: Uri, body: String| {
            let sent = fields(&format!("{}&{body}", uri.query().unwrap_or("")));
            let answer = match sent.get("action").map(String::as_str) {
                Some("set_bio") => format!("<p>{}</p>", sent["text"]),
                Some(_) => "<p>saved</p>".to_string(),
                None => page.clone(),
            };
            std::future::ready(axum::response::Html(answer))
        });
        let (_, report) = scan_router(site, "/", &["--skip-mining"]).await;
        assert_eq!(params(&report), ["text"].into(), "{method}: {report}");
    }
}

/// An incomplete form is shown again with what was typed in, escaped. Only the
/// complete one gets to the page that shows a value as it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_is_shown_again_is_also_sent_complete() {
    // The latest token of each session, which is the first field of the form.
    let tokens = Mutex::new(Vec::<usize>::new());
    let site = answering(move |ask| {
        let mut tokens = tokens.lock().unwrap();
        let known = ask
            .cookie
            .strip_prefix("sid=")
            .map(|sid| sid.parse().unwrap());
        let sid: usize = known.unwrap_or(tokens.len());
        if known.is_none() {
            tokens.push(0);
        }
        let expected = format!("tok{:09}", tokens[sid]);
        tokens[sid] += 1;
        let token = tokens[sid];
        let cookie = vec![("set-cookie", format!("sid={sid}; Path=/"))];
        let sent = fields(&ask.body);
        let of = |name: &str| sent.get(name).map_or("", String::as_str);
        let names = ["name", "subject", "message"];
        if ask.post && of("csrf_token") != expected {
            return (200, vec![], "the form expired".into());
        }
        if ask.post && names.iter().all(|name| !of(name).is_empty()) {
            return (
                200,
                vec![],
                format!("<!doctype html><h1>{}</h1>", of("name")),
            );
        }
        let inputs: String = names
            .iter()
            .map(|name| {
                let value = of(name).replace('"', "&quot;").replace('<', "&lt;");
                format!("<input name={name} value=\"{value}\">")
            })
            .collect();
        let page = format!(
            "<!doctype html><form method=post action=/><input type=hidden name=csrf_token \
             value=tok{token:09}>{inputs}</form>"
        );
        (200, cookie, page)
    });
    let (_, report) = scan_router(site, "/", &["--skip-mining"]).await;
    assert_eq!(params(&report), ["name"].into(), "{report}");
}

/// A search form on the page has the parameter that is in its address as well, and
/// drops the rest of the address. One of the two shows the term as it is.
#[tokio::test(flavor = "multi_thread")]
async fn the_pages_own_query_and_its_search_form_are_both_tested() {
    let site = |raw_in_list: bool| {
        Router::new().fallback(move |uri: Uri| {
            let sent = fields(uri.query().unwrap_or(""));
            let q = sent.get("q").cloned().unwrap_or_default();
            let q = match sent.contains_key("view") == raw_in_list {
                true => q,
                false => q.replace('<', "&lt;").replace('"', "&quot;"),
            };
            std::future::ready(axum::response::Html(format!(
                "<!doctype html><form action=/><input name=q></form><p>{q}</p>"
            )))
        })
    };
    for raw_in_list in [true, false] {
        let site = || site(raw_in_list);
        let (_, report) = scan_router(site(), "/?q=x&view=list", &["--skip-mining"]).await;
        assert_eq!(params(&report), ["q"].into(), "{report}");
        // Not in the address, but found in the form and tried on the page as well.
        let (_, report) = scan_router(site(), "/?view=list", &[]).await;
        assert_eq!(params(&report), ["q"].into(), "{report}");
    }
}

/// The first form is answered like the page itself, the second one is not.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_form_with_the_pages_parameter_is_tested_too() {
    let site = Router::new().fallback(|uri: Uri| {
        let sent = fields(uri.query().unwrap_or(""));
        let q = sent.get("q").cloned().unwrap_or_default();
        let q = match sent.contains_key("track") {
            true => q,
            false => q.replace('<', "&lt;").replace('"', "&quot;"),
        };
        std::future::ready(axum::response::Html(format!(
            "<!doctype html><form action=/><input type=hidden name=find value=1><input name=q>\
             </form><form action=/><input type=hidden name=track value=1><input name=q></form>\
             <p>{q}</p>"
        )))
    });
    let (_, report) = scan_router(site, "/?q=x", &["--skip-mining"]).await;
    assert_eq!(params(&report), ["q"].into(), "{report}");
}

/// The two strings on one line are filled from the page's own form.
#[tokio::test(flavor = "multi_thread")]
async fn two_strings_of_a_script_are_paired_with_a_form_on_the_page() {
    let site = Router::new().fallback(|uri: Uri| {
        let sent = fields(uri.query().unwrap_or(""));
        let of = |name: &str| sent.get(name).cloned().unwrap_or_default();
        let of = |name: &str| of(name).replace(['\'', '"', '<', '>'], "");
        std::future::ready(axum::response::Html(format!(
            "<!doctype html><form action=/><input name=first><input name=last>\
             <input type=hidden name=go value=1></form><script>var a='{}', b='{}';</script>",
            of("first"),
            of("last")
        )))
    });
    let (_, report) = scan_router(site, "/?first=x&last=y", &["--skip-mining"]).await;
    assert_eq!(params(&report), ["last"].into(), "{report}");
}

/// "Log output" is not the end of a session, and a visitor or a loan is signed out by
/// typing in who or what it is.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_only_sounds_like_a_logout_is_tested() {
    for form in [
        "<form method=post action=/log_output><input name=nick></form>",
        "<form method=post action=/report><input name=nick><button>Log outage</button></form>",
        "<form method=post action=/visitor/sign-out><input name=nick><button>Go</button></form>",
        "<form method=post action=/loan><input name=nick><button>Sign out</button></form>",
        // One form around the whole page.
        "<form method=post action=/><input name=op type=submit value='Log out'>\
         <input name=nick></form>",
    ] {
        let site = answering(move |ask| {
            let sent = fields(&ask.body);
            assert!(!sent.contains_key("op"), "{}", ask.body);
            let nick = sent.get("nick").cloned().unwrap_or_default();
            let page = format!("<!doctype html>{form}<p>{nick}</p>");
            (200, vec![], page)
        });
        let (_, report) = scan_router(site, "/", &["--skip-mining"]).await;
        assert_eq!(params(&report), ["nick"].into(), "{form}: {report}");
    }
}

/// Only the first button of a form is pressed, also if that one has no name to send.
#[tokio::test(flavor = "multi_thread")]
async fn a_button_after_one_without_a_name_is_not_pressed() {
    for blind in [&[][..], &["-b", "http://127.0.0.1:9/x"][..]] {
        let pressed = Arc::new(Mutex::new(false));
        let seen = pressed.clone();
        let site = answering(move |ask| {
            let sent = fields(&ask.body);
            let nick = match sent.get("op").is_some_and(|op| op == "delete") {
                true => {
                    *seen.lock().unwrap() = true;
                    "deleted".to_string()
                }
                false => sent.get("nick").cloned().unwrap_or_default(),
            };
            let page = format!(
                "<!doctype html><p>{nick}</p><form method=post action=/profile><input name=nick>\
                 <button>Save</button><button name=op value=delete>Delete</button></form>"
            );
            (200, vec![], page)
        });
        let args = [&["--skip-mining"], blind].concat();
        let (_, report) = scan_router(site, "/", &args).await;
        assert_eq!(params(&report), ["nick"].into(), "{blind:?}: {report}");
        assert!(!*pressed.lock().unwrap(), "{blind:?}");
    }
}

/// The page of the form shows the value like the page itself, but has a script that
/// takes it out of the URL.
#[tokio::test(flavor = "multi_thread")]
async fn a_script_that_only_the_page_of_the_form_has_is_read() {
    let site = Router::new().fallback(|uri: Uri| {
        let sent = fields(uri.query().unwrap_or(""));
        let s = sent.get("s").cloned().unwrap_or_default();
        let s = s.replace('<', "&lt;").replace('"', "&quot;");
        let script = match sent.contains_key("shop") {
            true => {
                "<script>document.getElementById('o').innerHTML = \
                 new URLSearchParams(location.search).get('s')</script>"
            }
            false => "",
        };
        std::future::ready(axum::response::Html(format!(
            "<!doctype html><form action=/><input type=hidden name=shop value=1><input name=s>\
             </form><h1>{s}</h1><p id=o></p>{script}"
        )))
    });
    let (_, report) = scan_router(site, "/?s=x", &["--skip-mining"]).await;
    let found = &report["findings"][0];
    assert_eq!(
        (&found["type"], &found["param"]),
        (&"A".into(), &"s".into())
    );
}

/// A shop has a form per filter and order, each with the search term. They all lead to
/// one page, which shows the term in the same places.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_per_filter_costs_a_few_probes_only() {
    let scan = async |filters: usize, path: &str| {
        let site = Router::new().fallback(move |uri: Uri| {
            let sent = fields(uri.query().unwrap_or(""));
            let q = sent.get("q").cloned().unwrap_or_default();
            let q = q.replace('&', "&amp;").replace('<', "&lt;");
            let q = q.replace('"', "&quot;").replace('\'', "&#39;");
            let forms: String = ["red", "blue", "green", "white", "black", "pink"][..filters]
                .iter()
                .map(|color| {
                    format!(
                        "<form action=/><input type=hidden name=q value=\"{q}\">\
                         <input type=hidden name=color value={color}><button>{color}</button></form>"
                    )
                })
                .collect();
            let color = sent.get("color").cloned().unwrap_or_default();
            std::future::ready(axum::response::Html(format!(
                "<!doctype html>{forms}<h1>{color}: {q}</h1><script>var c = '{color}';</script>"
            )))
        });
        let args = ["--skip-mining", "-p", "q"];
        let (_, report) = scan_router(site, path, &args).await;
        assert_eq!(params(&report), [].into(), "{report}");
        report["meta"]["total_requests"].as_u64().unwrap()
    };
    // The home page has them as well.
    for path in ["/?q=x", "/home?q=x"] {
        let (one, six) = (scan(1, path).await, scan(6, path).await);
        assert!(
            six < one + 60,
            "{path}: {one} requests with one, {six} with six"
        );
    }
}
