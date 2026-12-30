use super::*;
use crate::utils::http::LANDING_PAGE_ATTEMPTS;
use axum::Router;
use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use std::sync::Arc;

type Answer = fn(&str, &str, &HeaderMap) -> Response;

fn to(location: String) -> Response {
    (StatusCode::FOUND, [("location", location)]).into_response()
}

/// A server that answers a path and a query with `answer`, and what it was asked for.
async fn serve(answer: Answer) -> (String, Arc<Mutex<Vec<String>>>) {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let log = asked.clone();
    let app = Router::new().fallback(move |request: Request| {
        let log = log.clone();
        async move {
            let uri = request.uri();
            lock(&log).push(uri.to_string());
            answer(
                uri.path(),
                uri.query().unwrap_or_default(),
                request.headers(),
            )
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    (base, asked)
}

struct Outcome {
    base: String,
    target: Target,
    body: String,
    redirect: Option<Redirect>,
    requests: usize,
}

impl Outcome {
    /// Where the target is, without the origin.
    fn address(&self) -> &str {
        &self.target.url.as_str()[self.base.len()..]
    }

    fn is_followed(&self) -> bool {
        self.redirect.as_ref().is_some_and(|r| r.is_followed)
    }
}

async fn follow(answer: Answer, change: impl FnOnce(&mut Target, &mut ScanArgs)) -> Outcome {
    let (base, asked) = serve(answer).await;
    let mut target = Target::for_url(Url::parse(&base).unwrap());
    let mut args = ScanArgs::default();
    change(&mut target, &mut args);
    let key = target.state_key();
    let client = target.build_client().unwrap();
    let page = fetch_landing_page(
        &client,
        &target,
        PREFLIGHT_BODY_BYTES,
        LANDING_PAGE_ATTEMPTS,
    );
    let page = page.await.unwrap();
    let moves = Moves::of([key.clone()]);
    let page = moves.follow(&client, &mut target, page, &args).await;
    assert_eq!(target.state_key(), key, "all that is known goes by it");
    let requests = lock(&asked).len();
    Outcome {
        base,
        body: page.into_body().unwrap_or_default(),
        redirect: moves.redirect_of(&key),
        target,
        requests,
    }
}

fn at(path: &str) -> impl FnOnce(&mut Target, &mut ScanArgs) {
    move |target, _| target.url = target.url.join(path).unwrap()
}

#[tokio::test]
async fn a_page_that_gets_the_same_parameters_is_followed_without_another_question() {
    let outcome = follow(
        |path, query, _| match path {
            "/search/" => "here".into_response(),
            path => to(format!("{path}/?{query}")),
        },
        at("/search?q=a%20b#top"),
    )
    .await;
    assert_eq!(outcome.address(), "/search/?q=a%20b#top");
    assert_eq!(outcome.body, "here");
    assert!(outcome.is_followed());
    assert_eq!(outcome.requests, 2);
}

#[tokio::test]
async fn several_redirects_are_followed() {
    let outcome = follow(
        |path, query, _| match path {
            "/a" => to(format!("/b?{query}")),
            "/b" => to(format!("/c?{query}")),
            _ => "here".into_response(),
        },
        at("/a?q=1"),
    )
    .await;
    assert_eq!(outcome.address(), "/c?q=1");
}

#[tokio::test]
async fn a_circle_ends() {
    let outcome = follow(
        |path, query, _| match path {
            "/a" => to(format!("/b?{query}")),
            _ => to(format!("/a?{query}")),
        },
        at("/a?q=1"),
    )
    .await;
    assert_eq!(outcome.requests, 3);
    assert_eq!(outcome.address(), "/a?q=1");
    assert!(!outcome.is_followed());
}

/// Only the value of the target is sent away. A payload gets a page here.
#[tokio::test]
async fn a_redirect_for_one_value_is_not_followed() {
    let only: [(Answer, &str); 5] = [
        (
            |path, query, _| match (path, query) {
                ("/a", "q=shoes") => to("/cat?q=shoes".into()),
                _ => "nothing for it".into_response(),
            },
            "/a?q=shoes",
        ),
        (
            |path, query, _| match (path, query) {
                ("/a", "id=5") => to("/slug-of-5?id=5".into()),
                _ => "unknown product".into_response(),
            },
            "/a?id=5",
        ),
        (
            |path, query, _| match (path, query) {
                ("/a", "q=") => to("/home".into()),
                _ => "results".into_response(),
            },
            "/a?q=",
        ),
        // It finds the names of its parameters later.
        (
            |path, query, _| match (path, query.contains("q=")) {
                ("/a", false) => to("/home".into()),
                _ => "results".into_response(),
            },
            "/a",
        ),
        // One value survives, but the other is what the page is about.
        (
            |path, query, _| match (path, query) {
                ("/a", "next=/home&lang=en") => to("/home?lang=en".into()),
                _ => "cannot go there".into_response(),
            },
            "/a?next=/home&lang=en",
        ),
    ];
    for (answer, address) in only {
        let outcome = follow(answer, at(address)).await;
        assert_eq!(outcome.address(), address);
        assert!(outcome.redirect.is_some_and(|r| !r.is_followed));
    }
    // The operator names a parameter that the address does not have.
    let named: Answer = |path, query, _| match (path, query.contains("term=")) {
        ("/a", false) => to("/home".into()),
        _ => "results".into_response(),
    };
    let outcome = follow(named, |target, args| {
        target.url = target.url.join("/a").unwrap();
        args.param = vec!["term:query".to_string()];
    })
    .await;
    assert_eq!(outcome.address(), "/a");
}

#[tokio::test]
async fn a_page_that_does_something_is_not_followed() {
    for (answer, address) in [
        (
            (|path, _, _| match path {
                "/account" => to("/account/logout".into()),
                _ => "bye".into_response(),
            }) as Answer,
            "/account",
        ),
        (
            |path, query, _| match path {
                "/orders" => to(format!("/orders/delete?{query}")),
                _ => "gone".into_response(),
            },
            "/orders?tab=all",
        ),
    ] {
        let outcome = follow(answer, at(address)).await;
        assert_eq!(outcome.address(), address);
        assert!(!outcome.is_followed());
    }
}

/// If the way does not end at the page, the target stays where it is.
#[tokio::test]
async fn a_way_to_another_page_is_not_followed_in_part() {
    let outcome = follow(
        |path, query, _| match path {
            "/a" => to(format!("/a/?{query}")),
            "/a/" => to(format!("/b?{query}")),
            _ => to("/login".into()),
        },
        at("/a?q=1"),
    )
    .await;
    assert_eq!(outcome.address(), "/a?q=1");
    let redirect = outcome.redirect.unwrap();
    assert!(!redirect.is_followed);
    assert!(redirect.to.path() == "/login", "{redirect:?}");

    // One that sends to the value is the page.
    let outcome = follow(
        |path, query, _| match path {
            "/go" => to(format!("/go/?{query}")),
            "/go/" => to(query[2..].into()),
            _ => "here".into_response(),
        },
        at("/go?u=/x"),
    )
    .await;
    assert_eq!(outcome.address(), "/go/?u=/x");
    assert!(outcome.is_followed());
}

#[tokio::test]
async fn a_parameter_with_another_name_is_asked_for() {
    let renamed: Answer = |path, query, _| match path {
        "/s" => to(format!("/find?query={}", &query[2..])),
        _ => "here".into_response(),
    };
    let outcome = follow(renamed, at("/s?q=abc")).await;
    assert_eq!(outcome.address(), "/find?query=abc");
    assert_eq!(outcome.requests, 3);

    let in_path: Answer = |path, query, _| match path {
        "/tag" => to(format!("/tags/{}", &query[2..])),
        _ => "here".into_response(),
    };
    let outcome = follow(in_path, at("/tag?t=abc")).await;
    assert_eq!(outcome.address(), "/tags/abc");
}

#[tokio::test]
async fn another_page_is_not_followed() {
    let elsewhere: [(Answer, &str); 5] = [
        // The parameters are gone.
        (|_, _, _| to("/home".into()), "/a?q=abc"),
        // To the login, that it knows where to go back to.
        (|_, query, _| to(format!("/login?{query}")), "/a?q=abc"),
        (|_, _, _| to("/oauth/start".into()), "/admin"),
        // The value is the address.
        (
            |path, query, _| match path {
                "/go" => to(query[2..].into()),
                _ => "here".into_response(),
            },
            "/go?u=/x",
        ),
        (
            |_, query, _| to(format!("http://other.test/?{query}")),
            "/a?q=abc",
        ),
    ];
    for (answer, address) in elsewhere {
        let outcome = follow(answer, at(address)).await;
        assert_eq!(outcome.address(), address);
        let redirect = outcome.redirect.expect("it is told");
        assert!(!redirect.is_followed, "{address}: {redirect:?}");
    }
}

#[tokio::test]
async fn a_target_without_parameters_goes_where_it_is_sent() {
    let outcome = follow(
        |path, _, _| match path {
            "/" => to("/en/".into()),
            _ => "here".into_response(),
        },
        |_, _| {},
    )
    .await;
    assert_eq!(outcome.address(), "/en/");
}

#[tokio::test]
async fn the_scope_holds_for_the_new_address() {
    let answer: Answer = |path, query, _| match path {
        "/a" => to(format!("/admin/a?{query}")),
        _ => "here".into_response(),
    };
    let outcome = follow(answer, |target, args| {
        target.url = target.url.join("/a?q=1").unwrap();
        args.exclude_url = vec!["/admin/".to_string()];
    })
    .await;
    assert!(!outcome.is_followed());

    let from = Url::parse("http://shop.test/a").unwrap();
    let in_scope = |to: &str, out_of_scope: &[&str]| {
        let args = ScanArgs {
            out_of_scope: out_of_scope.iter().map(|d| d.to_string()).collect(),
            ..ScanArgs::default()
        };
        is_in_scope(&args, &from, &Url::parse(to).unwrap())
    };
    assert!(in_scope("https://shop.test/a", &[]));
    assert!(in_scope("https://www.shop.test/a", &[]));
    assert!(!in_scope("https://www.shop.test/a", &["www.shop.test"]));
    assert!(!in_scope("http://m.shop.test/a", &[]));
    assert!(!in_scope("http://shop.test:8080/a", &[]));
    assert!(!in_scope("ftp://shop.test/a", &[]));
    // Nobody can listen to what goes over TLS.
    let tls = Url::parse("https://shop.test/a").unwrap();
    assert!(!is_in_scope(&ScanArgs::default(), &tls, &from));
}

#[tokio::test]
async fn a_page_that_wants_its_cookie_back_gets_it() {
    let answer: Answer = |_, query, headers| match headers.get("cookie") {
        Some(_) => "here".into_response(),
        None => {
            let mut response = to(format!("/a?{query}"));
            let cookie = "seen=1; Path=/".parse().unwrap();
            response.headers_mut().insert(SET_COOKIE, cookie);
            response
        }
    };
    let outcome = follow(answer, at("/a?q=1")).await;
    assert_eq!(outcome.body, "here");
    assert!(outcome.is_followed());
    let cookie = ("seen".to_string(), "1".to_string());
    assert_eq!(outcome.target.cookies, [cookie]);
    // What it answers a payload with is not followed because of it.
    assert!(!outcome.target.follow_redirects);
    // It is no login of the operator.
    let args = ScanArgs::default();
    assert!(!super::super::session::monitoring_enabled(
        &args,
        &outcome.target
    ));

    // The operator may follow redirects from the start.
    let outcome = follow(answer, |target, _| {
        target.url = target.url.join("/a?q=1").unwrap();
        target.follow_redirects = true;
    })
    .await;
    assert_eq!(outcome.body, "here");

    // One that never goes on is left as it is.
    let outcome = follow(
        |_, query, _| {
            let mut response = to(format!("/a?{query}"));
            let cookie = "seen=1".parse().unwrap();
            response.headers_mut().insert(SET_COOKIE, cookie);
            response
        },
        at("/a?q=1"),
    )
    .await;
    assert!(outcome.target.cookies.is_empty());
    assert!(!outcome.is_followed());
}

#[tokio::test]
async fn the_state_file_knows_the_target_as_it_was_given() {
    use crate::cmd::scan::state_file::{CliCredentials, target_identity};
    let answer: Answer = |path, query, _| match path {
        "/a/" => "here".into_response(),
        _ => to(format!("/a/?{query}")),
    };
    let outcome = follow(answer, at("/a?q=1")).await;
    let given = Target::for_url(Url::parse(&format!("{}/a?q=1", outcome.base)).unwrap());
    let cli = CliCredentials::default();
    assert_eq!(
        target_identity(&outcome.target, &cli),
        target_identity(&given, &cli)
    );
}

#[tokio::test]
async fn a_submission_moves_only_with_its_path() {
    let post = |path: &'static str| {
        move |target: &mut Target, _: &mut ScanArgs| {
            target.url = target.url.join(path).unwrap();
            target.method = "POST".to_string();
            target.data = Some("q=1".to_string());
        }
    };
    let with_slash: Answer = |path, _, _| match path {
        "/a" => (StatusCode::PERMANENT_REDIRECT, [("location", "/a/")]).into_response(),
        _ => "here".into_response(),
    };
    assert_eq!(follow(with_slash, post("/a")).await.address(), "/a/");
    // A browser would make a GET of it, and who only looks is sent to the form.
    for answer in [
        (|path, _, _| match path {
            "/a" => to("/a/".into()),
            _ => "here".into_response(),
        }) as Answer,
        |path, _, _| match path {
            "/a" => (StatusCode::TEMPORARY_REDIRECT, [("location", "/form")]).into_response(),
            _ => "here".into_response(),
        },
    ] {
        let outcome = follow(answer, post("/a")).await;
        assert_eq!(outcome.address(), "/a");
        assert_eq!(outcome.redirect, None);
    }
}

#[tokio::test]
async fn no_page_is_scanned_for_two_targets() {
    let (base, _) = serve(|path, query, _| match path {
        "/a/" => "here".into_response(),
        _ => to(format!("/a/?{query}")),
    })
    .await;
    let target = |path: &str| Target::for_url(Url::parse(&format!("{base}{path}")).unwrap());
    let targets = [
        target("/a?q=1"),
        target("/a/?q=1"),
        target("/b?q=2"),
        target("/c?q=2"),
    ];
    let moves = Moves::of(targets.iter().map(Target::state_key));
    let mut followed = Vec::new();
    for mut target in targets {
        let client = target.build_client().unwrap();
        let page = fetch_landing_page(&client, &target, PREFLIGHT_BODY_BYTES, 1);
        let page = page.await.unwrap();
        moves
            .follow(&client, &mut target, page, &ScanArgs::default())
            .await;
        let redirect = moves.redirect_of(&target.state_key());
        followed.push(redirect.is_some_and(|r| r.is_followed));
    }
    assert_eq!(followed, [false, false, true, false]);
}
