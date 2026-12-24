//! `--sxss` without `--sxss-url`: the scan finds the page that shows a stored
//! value itself. Runs the binary against small sites that keep what is posted.

use axum::Router;
use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode, Uri, header};
use axum::response::{Html, IntoResponse};
use axum::routing::get;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Fields = HashMap<String, String>;

struct Ask<'a> {
    post: bool,
    path: &'a str,
    cookie: &'a str,
    fields: Fields,
}

#[derive(Default)]
struct Answer {
    location: Option<String>,
    cookie: Option<String>,
    body: String,
    is_json: bool,
}

fn page(body: impl Into<String>) -> Answer {
    Answer {
        body: format!("<!doctype html><html><body>{}</body></html>", body.into()),
        ..Answer::default()
    }
}

fn redirect(to: impl Into<String>) -> Answer {
    Answer {
        location: Some(to.into()),
        ..Answer::default()
    }
}

fn escaped(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn links(to: &[&str]) -> String {
    to.iter()
        .map(|to| format!("<a href=\"{to}\">more</a> "))
        .collect()
}

const FORM: &str = "<form method=post action=/save><input name=title>\
                    <textarea name=content></textarea></form>";

struct Run {
    base: String,
    exit: i32,
    stderr: String,
    findings: Vec<serde_json::Value>,
    /// `GET /path` of every request.
    seen: Vec<String>,
}

impl Run {
    /// The parameters with a verified finding.
    fn verified(&self) -> BTreeSet<&str> {
        let verified = self.findings.iter().filter(|f| f["type"] == "V");
        verified.map(|f| f["param"].as_str().unwrap()).collect()
    }

    /// The page the finding for `param` names, without the server.
    fn stored_on(&self, param: &str) -> &str {
        let mut findings = self.findings.iter();
        let found = findings.find(|f| f["param"] == param).unwrap();
        let page = found["stored_on"].as_str().unwrap_or_default();
        page.strip_prefix(&self.base).unwrap_or(page)
    }

    fn loaded(&self, path: &str) -> bool {
        self.seen.iter().any(|seen| seen == &format!("GET {path}"))
    }

    fn posts(&self) -> usize {
        let posts = self.seen.iter().filter(|seen| seen.starts_with("POST "));
        posts.count()
    }
}

/// Field values of an urlencoded or multipart body.
fn fields(body: &[u8]) -> Fields {
    let text = String::from_utf8_lossy(body);
    if !text.starts_with("--") {
        return url::form_urlencoded::parse(body).into_owned().collect();
    }
    let boundary = text.lines().next().unwrap();
    text.split(boundary)
        .filter_map(|part| {
            let (head, value) = part.split_once("\r\n\r\n")?;
            let name = head.split("name=\"").nth(1)?.split('"').next()?;
            let value = value.strip_suffix("\r\n").unwrap_or(value);
            Some((name.to_string(), value.to_string()))
        })
        .collect()
}

/// Scan `/write` on a site that answers with `answer`. `{base}` in an argument is
/// the server.
async fn scan(answer: impl Fn(&Ask) -> Answer + Send + Sync + 'static, args: &[&str]) -> Run {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (answer, log) = (Arc::new(answer), seen.clone());
    let handle = move |method: Method, uri: Uri, headers: HeaderMap, body: Bytes| {
        log.lock().unwrap().push(format!("{method} {uri}"));
        let cookie = headers.get(header::COOKIE);
        let answer = answer(&Ask {
            post: method == Method::POST,
            path: uri.path(),
            cookie: cookie.and_then(|c| c.to_str().ok()).unwrap_or(""),
            fields: fields(&body),
        });
        let mut response = Html(answer.body).into_response();
        if answer.is_json {
            let headers = response.headers_mut();
            headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        }
        if let Some(to) = answer.location {
            *response.status_mut() = StatusCode::FOUND;
            let headers = response.headers_mut();
            headers.insert(header::LOCATION, to.parse().unwrap());
        }
        if let Some(cookie) = answer.cookie {
            let headers = response.headers_mut();
            headers.insert(header::SET_COOKIE, cookie.parse().unwrap());
        }
        std::future::ready(response)
    };
    let router = Router::new().fallback(get(handle.clone()).post(handle));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router).await });

    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    std::fs::write(&config, "").unwrap();
    let output = tokio::process::Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .args(["scan", &format!("{base}/write"), "--sxss", "-f", "json"])
        .args(["--skip-mining", "--config"])
        .arg(&config)
        .args(args.iter().map(|a| a.replace("{base}", &base)))
        .stdin(std::process::Stdio::null())
        .output()
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("no report ({e}): {stderr}"));
    let seen = seen.lock().unwrap().clone();
    Run {
        base,
        exit: output.status.code().unwrap(),
        stderr,
        findings: report["findings"].as_array().unwrap().clone(),
        seen,
    }
}

/// What a visitor wrote in `field`. Not every submission has all of them.
fn text<'a>(post: &'a Fields, field: &str) -> &'a str {
    post.get(field).map_or("", String::as_str)
}

/// What was posted so far, oldest first.
type Posts = Mutex<Vec<Fields>>;

#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_lists_every_value_is_found() {
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/about", "/forum"]))),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    page("Thank you.")
                }
                "/forum" => page(links(&["/forum/board"])),
                "/forum/board" => page(
                    posts
                        .iter()
                        .map(|post| format!("<p>{}</p>", text(post, "title")))
                        .collect::<String>(),
                ),
                _ => page("Nothing here."),
            }
        },
        &[],
    )
    .await;
    assert_eq!(run.exit, 1);
    assert_eq!(run.verified(), BTreeSet::from(["title"]));
    assert_eq!(run.stored_on("title"), "/forum/board");
    assert!(run.stderr.is_empty(), "{}", run.stderr);
    assert!(run.posts() < 60, "{} submissions", run.posts());
}

/// The form is sent as multipart, and only as a whole: a hidden field, the button,
/// and both text fields.
#[tokio::test(flavor = "multi_thread")]
async fn a_multipart_form_is_submitted_whole() {
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            let has = |field| !text(&ask.fields, field).is_empty();
            match ask.path {
                "/write" => page(format!(
                    "{}<form method=post action=/save enctype=multipart/form-data>\
                     <input type=hidden name=kind value=note><input name=title>\
                     <textarea name=content></textarea><button name=go value=1>Go</button></form>",
                    links(&["/board"])
                )),
                "/save" if ask.post && ["kind", "title", "content", "go"].into_iter().all(has) => {
                    posts.push(ask.fields.clone());
                    redirect("/write")
                }
                "/board" => page(posts.last().map_or("", |post| text(post, "content"))),
                _ => page("Nothing here."),
            }
        },
        &[],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["content"]));
    assert_eq!(run.stored_on("content"), "/board");
}

/// The answer to an upload names the file, under a new address each time.
#[tokio::test(flavor = "multi_thread")]
async fn an_uploaded_file_is_a_page_too() {
    let files = Mutex::new(Vec::<String>::new());
    let body = "--b\r\nContent-Disposition: form-data; name=\"doc\"; filename=\"a.html\"\r\n\
                Content-Type: text/html\r\n\r\nhi\r\n--b--\r\n";
    let run = scan(
        move |ask| {
            let mut files = files.lock().unwrap();
            let stored = ask.path.strip_prefix("/files/");
            let id = stored.and_then(|file| file.strip_suffix("/a.html")?.parse::<usize>().ok());
            if let Some(file) = id.and_then(|id| files.get(id)) {
                return page(file);
            }
            if !ask.post {
                return page("Nothing here.");
            }
            files.push(text(&ask.fields, "doc").to_string());
            Answer {
                body: format!("{{\"url\": \"/files/{}/a.html\"}}", files.len() - 1),
                ..Answer::default()
            }
        },
        &[
            "-X",
            "POST",
            &format!("--data={body}"),
            "-H",
            "Content-Type: multipart/form-data; boundary=b",
        ],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["doc"]));
    assert!(run.stored_on("doc").starts_with("/files/"));
    assert!(run.stderr.is_empty(), "{}", run.stderr);
}

/// Each post has a page of its own. A payload is on the page of its post only,
/// and the pages made before are of no use to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_made_for_each_submission_is_found() {
    let site = |answer_leads_there: bool| {
        let posts = Posts::default();
        move |ask: &Ask| {
            let mut posts = posts.lock().unwrap();
            let id = ask.path.strip_prefix("/post/");
            if let Some(post) = id.and_then(|id| posts.get(id.parse::<usize>().ok()?)) {
                let (title, content) = (escaped(text(post, "title")), text(post, "content"));
                return page(format!("<h1>{title}</h1><div>{content}</div>"));
            }
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/board"]))),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    match answer_leads_there {
                        true => redirect(format!("/post/{}", posts.len() - 1)),
                        false => page("Thank you."),
                    }
                }
                "/board" if !answer_leads_there => {
                    let newest = (0..posts.len()).rev().take(10);
                    let entry = |i: usize| {
                        format!(
                            "<a href=/post/{i}>{}</a>",
                            escaped(text(&posts[i], "title"))
                        )
                    };
                    page(newest.map(entry).collect::<String>())
                }
                _ => page("Nothing here."),
            }
        }
    };
    let (named, listed) = tokio::join!(scan(site(true), &[]), scan(site(false), &[]));
    for run in [named, listed] {
        // `title` is always escaped.
        assert_eq!(run.verified(), BTreeSet::from(["content"]));
        let page = run.stored_on("content");
        assert!(page.starts_with("/post/"), "{page}");
    }
}

/// Next to each post is `listed` of the latest ones, so what was stored through it
/// is still there when `other`, which is always escaped, is tested.
#[tokio::test(flavor = "multi_thread")]
async fn a_value_shown_beside_another_parameters_is_not_credited_to_it() {
    let site = |listed: &'static str, other: &'static str| {
        let posts = Posts::default();
        move |ask: &Ask| {
            let mut posts = posts.lock().unwrap();
            let id = ask.path.strip_prefix("/post/");
            if let Some(post) = id.and_then(|id| posts.get(id.parse::<usize>().ok()?)) {
                let latest = posts.iter().rev().take(20);
                let latest: String = latest
                    .map(|post| format!("<li>{}</li>", text(post, listed)))
                    .collect();
                return page(format!("<div>{}</div>{latest}", escaped(text(post, other))));
            }
            match ask.path {
                "/write" => page(FORM),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    redirect(format!("/post/{}", posts.len() - 1))
                }
                _ => page("Nothing here."),
            }
        }
    };
    // Whichever of the two is tested first.
    let (title, content) = tokio::join!(
        scan(site("title", "content"), &[]),
        scan(site("content", "title"), &[])
    );
    assert_eq!(title.verified(), BTreeSet::from(["title"]));
    assert_eq!(content.verified(), BTreeSet::from(["content"]));
}

/// The search has the operator's cookies, and some links do something.
#[tokio::test(flavor = "multi_thread")]
async fn links_that_do_something_are_left_alone() {
    const DO: [&str; 6] = [
        "/logout",
        "/post/delete/1",
        "/account?action=remove",
        "/signOut",
        "/item/buy",
        "http://127.0.0.2:1/other-site",
    ];
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            match ask.path {
                "/write" => page(format!(
                    "{}<a href=/menu data-method=delete>x</a>\
                     <a href=/sure onclick=\"return confirm('Sure?')\">x</a>{}{FORM}",
                    links(&DO),
                    links(&["/board"]),
                )),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    page("Thank you.")
                }
                "/board" => page(format!(
                    "{}{}",
                    links(&DO),
                    posts.last().map_or("", |post| text(post, "title"))
                )),
                _ => page("Nothing here."),
            }
        },
        &["--cookies", "sid=mine"],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["title"]));
    for path in DO.iter().chain(&["/menu", "/sure"]) {
        assert!(!run.loaded(path), "{path} was loaded");
    }
}

/// The value is shown to the visitor who stored it, and to no one else.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_only_the_writer_sees_is_found() {
    let visitors = Mutex::new(HashMap::<String, String>::new());
    let run = scan(
        move |ask| {
            let mut visitors = visitors.lock().unwrap();
            let is_known = visitors.contains_key(ask.cookie);
            let mut answer = match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/me"]))),
                "/save" if ask.post && is_known => {
                    visitors.insert(ask.cookie.into(), text(&ask.fields, "title").to_string());
                    page("Saved.")
                }
                "/me" => page(visitors.get(ask.cookie).cloned().unwrap_or_default()),
                _ => page("Nothing here."),
            };
            if !is_known {
                let sid = format!("sid={}", visitors.len());
                visitors.insert(sid.clone(), String::new());
                answer.cookie = Some(format!("{sid}; Path=/"));
            }
            answer
        },
        &[],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["title"]));
    assert_eq!(run.stored_on("title"), "/me");
}

/// As if a queue had to be worked off first.
#[tokio::test(flavor = "multi_thread")]
async fn a_value_that_shows_up_late_is_found() {
    let posts = Mutex::new(Vec::<(Instant, String)>::new());
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/board"]))),
                "/save" if ask.post => {
                    posts.push((Instant::now(), text(&ask.fields, "title").to_string()));
                    page("Thank you.")
                }
                "/board" => {
                    let ready =
                        |(at, _): &&(Instant, String)| at.elapsed() > Duration::from_millis(700);
                    let shown = posts.iter().filter(ready);
                    page(shown.map(|(_, title)| title.as_str()).collect::<String>())
                }
                _ => page("Nothing here."),
            }
        },
        &[],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["title"]));
}

/// The same with a page for each post, which only the list names.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_is_listed_late_is_found() {
    let posts = Mutex::new(Vec::<(Instant, String)>::new());
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            let ready = |post: &&(Instant, String)| post.0.elapsed() > Duration::from_millis(700);
            let id = ask.path.strip_prefix("/post/");
            let post = id.and_then(|id| posts.get(id.parse::<usize>().ok()?));
            if let Some((_, title)) = post.filter(ready) {
                return page(title);
            }
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/board"]))),
                "/save" if ask.post => {
                    posts.push((Instant::now(), text(&ask.fields, "title").to_string()));
                    page("Thank you.")
                }
                "/board" => page(
                    (0..posts.iter().filter(ready).count())
                        .map(|i| format!("<a href=/post/{i}>more</a>"))
                        .collect::<String>(),
                ),
                _ => page("Nothing here."),
            }
        },
        &["-p", "title:body"],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["title"]));
    assert!(run.stored_on("title").starts_with("/post/"));
}

/// The words that keep the search off a link do not count for the pages of the form.
#[tokio::test(flavor = "multi_thread")]
async fn the_page_of_the_form_is_checked_whatever_its_name() {
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            if ask.post {
                posts.push(ask.fields.clone());
                return page("Thank you.");
            }
            let title = posts.last().map_or("", |post| text(post, "title"));
            match ask.path {
                "/write" => page(format!(
                    "{}{}",
                    links(&["/board"]),
                    FORM.replace("/save", "/confirm")
                )),
                "/confirm" => page(title),
                "/board" => page(escaped(title)),
                _ => page("Nothing here."),
            }
        },
        &["-p", "title:body"],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["title"]));
    assert_eq!(run.stored_on("title"), "/confirm");
}

/// An API that repeats what it was sent shows it to no one.
#[tokio::test(flavor = "multi_thread")]
async fn a_value_repeated_as_json_only_is_pointed_out() {
    let run = scan(
        |ask| match ask.path {
            "/write" => page(FORM),
            "/save" if ask.post => Answer {
                body: format!("{{\"title\": {:?}}}", text(&ask.fields, "title")),
                is_json: true,
                ..Answer::default()
            },
            _ => page("Nothing here."),
        },
        &[],
    )
    .await;
    assert_eq!((run.exit, run.findings.len()), (0, 0));
    assert!(run.stderr.contains("--sxss-url"), "{}", run.stderr);
}

/// Nothing is ever shown. That is no clean result, and the operator may know more.
#[tokio::test(flavor = "multi_thread")]
async fn a_value_that_is_shown_nowhere_is_pointed_out() {
    let run = scan(
        |ask| match ask.path {
            "/write" => page(format!("{}{FORM}", links(&["/a", "/b"]))),
            _ => page("Nothing here."),
        },
        &[],
    )
    .await;
    assert_eq!((run.exit, run.findings.len()), (0, 0));
    assert!(run.stderr.contains("--sxss-url"), "{}", run.stderr);
    assert!(run.seen.len() < 250, "{} requests", run.seen.len());
}

/// The operator said where to look.
#[tokio::test(flavor = "multi_thread")]
async fn a_given_page_is_not_searched_for() {
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/about"]))),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    page("Thank you.")
                }
                "/hidden" => page(posts.last().map_or("", |post| text(post, "title"))),
                _ => page("Nothing here."),
            }
        },
        &["--sxss-url", "{base}/hidden"],
    )
    .await;
    assert_eq!(run.verified(), BTreeSet::from(["title"]));
    assert_eq!(run.stored_on("title"), "/hidden");
    assert!(!run.loaded("/about") && !run.loaded("/"));
}

/// Every page that shows the value escapes it. The payloads that are left would
/// come back the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_value_escaped_everywhere_does_not_cost_every_payload() {
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/board"]))),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    page("Thank you.")
                }
                "/board" => page(
                    posts
                        .last()
                        .map_or(String::new(), |p| escaped(text(p, "title"))),
                ),
                _ => page("Nothing here."),
            }
        },
        &["-p", "title:body"],
    )
    .await;
    assert_eq!((run.exit, run.findings.len()), (0, 0));
    assert!(run.posts() < 250, "{} submissions", run.posts());
}

/// The token lasts for the session, and the search submits in the session that its
/// own first submission got. A refused one is answered like any other.
#[tokio::test(flavor = "multi_thread")]
async fn the_search_sends_tokens_of_its_own_session() {
    let state = Mutex::new((0, Vec::<String>::new()));
    let answer = move |ask: &Ask| {
        let (sessions, posts) = &mut *state.lock().unwrap();
        let sid = ask.cookie.strip_prefix("sid=").map(str::to_string);
        if ask.post {
            let token = sid.map(|sid| format!("tok{sid}"));
            if token.as_deref() != Some(text(&ask.fields, "csrf_token")) {
                return page("the form expired");
            }
            posts.push(text(&ask.fields, "msg").to_string());
            return page(format!("Thanks for {}", escaped(posts.last().unwrap())));
        }
        if let Some(number) = ask.path.strip_prefix("/post/") {
            return page(posts[number.parse::<usize>().unwrap()].clone());
        }
        if ask.path == "/board" {
            let links = (0..posts.len()).map(|i| format!("<a href=/post/{i}>post</a>"));
            return page(links.collect::<String>());
        }
        let new = sid.is_none().then(|| {
            *sessions += 1;
            sessions.to_string()
        });
        let sid = sid.or(new.clone()).unwrap();
        Answer {
            cookie: new.map(|sid| format!("sid={sid}; Path=/")),
            ..page(format!(
                "<a href=/board>all</a><form method=post action=/save><input type=hidden \
                 name=csrf_token value=tok{sid}><input name=msg></form>"
            ))
        }
    };
    let run = scan(answer, &[]).await;
    assert_eq!(run.verified(), ["msg"].into(), "{:?}", run.findings);
}

/// The answer repeats the value, escaped or as JSON, long before the list has it as
/// it was written.
#[tokio::test(flavor = "multi_thread")]
async fn an_answer_that_repeats_the_value_does_not_hide_a_late_page() {
    for (is_json, args) in [
        (false, &["--sxss-url", "{base}/board"][..]),
        (true, &["--sxss-url", "{base}/board"][..]),
        (false, &[][..]),
    ] {
        let posts = Mutex::new(Vec::<(Instant, String)>::new());
        let run = scan(
            move |ask| {
                let mut posts = posts.lock().unwrap();
                let title = text(&ask.fields, "title").to_string();
                match ask.path {
                    "/write" => page(format!("{}{FORM}", links(&["/board"]))),
                    "/save" if ask.post => {
                        let body = match is_json {
                            true => format!("{{\"title\": {title:?}}}"),
                            false => format!("<p>Thanks for {}</p>", escaped(&title)),
                        };
                        posts.push((Instant::now(), title));
                        Answer {
                            body,
                            is_json,
                            ..Answer::default()
                        }
                    }
                    "/board" => {
                        let ready = |post: &&(Instant, String)| {
                            post.0.elapsed() > Duration::from_millis(700)
                        };
                        let last = posts.iter().rfind(ready);
                        page(last.map_or("", |(_, title)| title))
                    }
                    _ => page("Nothing here."),
                }
            },
            &[&["-p", "title:body"], args].concat(),
        )
        .await;
        assert_eq!(run.verified(), ["title"].into(), "{is_json} {args:?}");
        assert_eq!(run.stored_on("title"), "/board");
    }
}

/// The list has every value escaped. The page of the form has the last one as it was
/// written: it had the harmless value before the probe too, or takes long ones only.
#[tokio::test(flavor = "multi_thread")]
async fn a_page_that_shows_the_value_beside_an_escaped_one_is_still_read() {
    for (shortest, args) in [
        (0, &["--sxss-url", "{base}/board"][..]),
        (0, &["--sxss-method", "POST"][..]),
        (45, &["--sxss-url", "{base}/board"][..]),
    ] {
        let posts = Posts::default();
        let run = scan(
            move |ask| {
                let mut posts = posts.lock().unwrap();
                match ask.path {
                    "/write" => {
                        let long = |post: &&Fields| text(post, "title").len() >= shortest;
                        let last = posts.iter().rfind(long);
                        let last = last.map_or("", |post| text(post, "title"));
                        page(format!("{FORM}<p>Your last title: {last}</p>"))
                    }
                    "/save" if ask.post => {
                        posts.push(ask.fields.clone());
                        page("Thank you.")
                    }
                    "/board" => {
                        let titles = posts.iter().map(|post| escaped(text(post, "title")));
                        page(titles.collect::<Vec<_>>().join("<br>"))
                    }
                    _ => page("Nothing here."),
                }
            },
            &[&["-p", "title:body"], args].concat(),
        )
        .await;
        assert_eq!(run.verified(), ["title"].into(), "{shortest} {args:?}");
        assert_eq!(run.stored_on("title"), "/write");
    }
}

/// Where the value is shown escaped: on the page the operator named, or only in the
/// answer to the submission.
#[tokio::test(flavor = "multi_thread")]
async fn an_escaped_value_costs_little_wherever_it_is_shown() {
    for (in_answer, args) in [
        (false, &["--sxss-url", "{base}/board"][..]),
        (true, &[][..]),
    ] {
        let posts = Posts::default();
        let run = scan(
            move |ask| {
                let mut posts = posts.lock().unwrap();
                let shown = |post: Option<&Fields>| {
                    page(post.map_or(String::new(), |post| escaped(text(post, "title"))))
                };
                match ask.path {
                    "/write" => page(FORM),
                    "/save" if ask.post && in_answer => shown(Some(&ask.fields)),
                    "/save" if ask.post => {
                        posts.push(ask.fields.clone());
                        page("Thank you.")
                    }
                    "/board" => shown(posts.last()),
                    _ => page("Nothing here."),
                }
            },
            &[&["-p", "title:body"], args].concat(),
        )
        .await;
        assert_eq!((run.exit, run.findings.len()), (0, 0));
        assert!(run.seen.len() < 500, "{in_answer}: {}", run.seen.len());
    }
}

/// The list escapes `<` alone, but lets one harmless element through as it is, with
/// all its attributes. Payloads that come back escaped are no proof against that.
#[tokio::test(flavor = "multi_thread")]
async fn an_element_that_the_list_allows_is_still_found() {
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/board"]))),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    page("Thank you.")
                }
                "/board" => {
                    let title = posts.last().map_or("", |post| text(post, "title"));
                    page(match title.to_ascii_lowercase().contains("<details") {
                        true => title.to_string(),
                        false => escaped(title),
                    })
                }
                _ => page("Nothing here."),
            }
        },
        &["-p", "title:body"],
    )
    .await;
    assert_eq!(run.verified(), ["title"].into(), "{} posts", run.posts());
}

/// Only the answer shows the value, escaped, and Angular evaluates it there.
#[tokio::test(flavor = "multi_thread")]
async fn a_template_in_the_answer_is_still_reported() {
    let app = |body: &str| Answer {
        body: format!("<!doctype html><html ng-app=\"x\"><body>{body}</body></html>"),
        ..Answer::default()
    };
    let run = scan(
        move |ask| match ask.path {
            "/save" if ask.post => app(&format!(
                "<h1>Thanks for {}</h1>",
                escaped(text(&ask.fields, "title"))
            )),
            "/write" => app(FORM),
            _ => page("Nothing here."),
        },
        &["-p", "title:body"],
    )
    .await;
    assert_eq!(run.findings.len(), 1, "{:?}", run.findings);
}

/// A list of the latest entries: what the first field left there goes as fast as the
/// second one adds the same.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_of_the_latest_entries_does_not_cost_every_payload() {
    let posts = Posts::default();
    let run = scan(
        move |ask| {
            let mut posts = posts.lock().unwrap();
            match ask.path {
                "/write" => page(format!("{}{FORM}", links(&["/board"]))),
                "/save" if ask.post => {
                    posts.push(ask.fields.clone());
                    page("Thank you.")
                }
                "/board" => {
                    let latest = posts.iter().rev().take(50);
                    let entry = |post: &Fields| {
                        escaped(&format!(
                            "{} {}",
                            text(post, "title"),
                            text(post, "content")
                        ))
                    };
                    page(latest.map(entry).collect::<Vec<_>>().join("<hr>"))
                }
                _ => page("Nothing here."),
            }
        },
        &["-p", "title:body", "-p", "content:body"],
    )
    .await;
    assert_eq!((run.exit, run.findings.len()), (0, 0));
    assert!(run.posts() < 500, "{} submissions", run.posts());
}

/// The answer has the value in an attribute without quotes, where an escaped payload
/// needs no more than a space.
#[tokio::test(flavor = "multi_thread")]
async fn an_escaped_value_without_quotes_around_it_is_no_plain_text() {
    let run = scan(
        move |ask| match ask.path {
            "/write" => page(FORM),
            "/save" if ask.post => page(format!(
                "Saved <input value={}>",
                escaped(text(&ask.fields, "title"))
            )),
            _ => page("Nothing here."),
        },
        &["-p", "title:body"],
    )
    .await;
    assert_eq!(run.verified(), ["title"].into(), "{} posts", run.posts());
}
