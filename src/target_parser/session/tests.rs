use super::*;

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

fn absorb(jar: &CookieJar, target: &str, from: &str, cookies: &[&str]) {
    let values: Vec<HeaderValue> = cookies
        .iter()
        .map(|c| HeaderValue::from_str(c).unwrap())
        .collect();
    jar.absorb(&url(target), &url(from), &values);
}

fn cookies(jar: &CookieJar, target: &str, to: &str, own: &str) -> Option<String> {
    jar.cookies_for(&url(target), &url(to), own)
}

const T: &str = "http://app.test/a/page";

#[test]
fn a_set_cookie_comes_back_until_the_server_deletes_it() {
    let jar = CookieJar::default();
    absorb(&jar, T, T, &["sid=1; Path=/; HttpOnly", "lang=en; Path=/"]);
    assert_eq!(cookies(&jar, T, T, "").unwrap(), "sid=1; lang=en");
    absorb(&jar, T, T, &["sid=2; Path=/"]);
    assert_eq!(cookies(&jar, T, T, "").unwrap(), "sid=2; lang=en");
    for deletion in [
        "sid=; Path=/; Max-Age=0",
        "sid=x; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT",
    ] {
        absorb(&jar, T, T, &["sid=2; Path=/", deletion]);
        assert_eq!(cookies(&jar, T, T, "").unwrap(), "lang=en");
    }
    // `Max-Age` outranks `Expires`, whichever comes first.
    absorb(
        &jar,
        T,
        T,
        &["sid=3; Path=/; Max-Age=60; Expires=Thu, 01 Jan 1970 00:00:00 GMT"],
    );
    assert_eq!(cookies(&jar, T, T, "").unwrap(), "lang=en; sid=3");
}

#[test]
fn the_operators_cookie_and_the_payload_win_over_a_kept_one() {
    let jar = CookieJar::default();
    absorb(&jar, T, T, &["sid=server; Path=/", "csrftoken=c; Path=/"]);
    assert_eq!(
        cookies(&jar, T, T, "a=1; sid=operator").unwrap(),
        "csrftoken=c"
    );
    assert_eq!(cookies(&jar, T, T, "sid=<svg>; csrftoken=x"), None);
}

#[test]
fn cookies_stay_on_the_origin_path_and_transport_they_belong_to() {
    let jar = CookieJar::default();
    absorb(&jar, T, "http://other.test/", &["evil=1; Path=/"]);
    absorb(&jar, T, "http://app.test:8080/", &["port=1; Path=/"]);
    assert_eq!(cookies(&jar, T, T, ""), None);

    absorb(
        &jar,
        T,
        T,
        &["root=1; Path=/", "dir=1", "admin=1; Path=/admin"],
    );
    assert_eq!(cookies(&jar, T, T, "").unwrap(), "dir=1; root=1");
    assert_eq!(
        cookies(&jar, T, "http://app.test/abc", "").unwrap(),
        "root=1"
    );
    assert_eq!(cookies(&jar, T, "http://other.test/a/page", ""), None);

    // The one allowed scheme change is http to https, and a `Secure` cookie does
    // not travel back over it.
    let upgraded = CookieJar::default();
    absorb(
        &upgraded,
        T,
        "https://app.test/",
        &["s=1; Path=/; Secure", "p=1; Path=/"],
    );
    assert_eq!(
        cookies(&upgraded, T, "https://app.test/", "").unwrap(),
        "s=1; p=1"
    );
    assert_eq!(cookies(&upgraded, T, T, "").unwrap(), "p=1");
}

#[test]
fn a_hostile_server_cannot_grow_the_cookies_without_bound() {
    let jar = CookieJar::default();
    let long = format!("big={}; Path=/", "x".repeat(MAX_COOKIE_BYTES));
    absorb(&jar, T, T, &[&long, "=novalue", "noequals"]);
    assert_eq!(cookies(&jar, T, T, ""), None);
    for i in 0..MAX_COOKIES * 2 {
        absorb(&jar, T, T, &[&format!("c{i}=1; Path=/")]);
    }
    assert_eq!(lock(&jar.0).len(), MAX_COOKIES);
}

fn record(session: &TargetSession, endpoint: &str, fields: &[&str], status: u16, text: &str) {
    session.record_submission(&url(endpoint), fields.iter().copied(), status, text);
}

#[test]
fn only_an_endpoint_that_refused_everything_is_reported() {
    let session = TargetSession::default();
    record(
        &session,
        "http://u:secret@app.test/save?next=1",
        &["a"],
        403,
        "no",
    );
    record(
        &session,
        "http://u:secret@app.test/save?next=2",
        &["a"],
        419,
        "no",
    );
    record(&session, "http://app.test/mixed", &["a"], 403, "no");
    record(&session, "http://app.test/mixed", &["a"], 200, "no");
    // Form validation answers the marker with these; the form was processed.
    record(&session, "http://app.test/invalid", &["a"], 422, "no");
    record(&session, "http://app.test/invalid", &["a"], 400, "no");
    // Wrong credentials, and an error page the payloads do reach.
    record(
        &session,
        "http://app.test/login",
        &["user", "Password"],
        401,
        "no",
    );
    let login = "http://app.test/login2";
    record(&session, login, &["user", "Password"], 403, "no");
    let echo = crate::scanning::markers::bracketed_marker();
    record(&session, "http://app.test/echo", &["a"], 403, echo);
    assert_eq!(
        session.refused_submissions(),
        ["http://app.test/save (419)"]
    );

    record(&session, "http://app.test/api", &["a"], 401, "log in");
    assert_eq!(session.refused_submissions().len(), 2);
}

#[test]
fn a_page_cannot_flood_the_refusal_report() {
    let session = TargetSession::default();
    for i in 0..100 {
        let endpoint = format!("http://app.test/{i}/{}", "x".repeat(30_000));
        record(&session, &endpoint, &["a"], 403, "no");
    }
    let listed = session.refused_submissions();
    assert_eq!(listed.last().unwrap(), "95 more");
    assert!(listed.join(", ").len() < 2000);
}

#[test]
fn targets_that_read_a_site_alike_share_its_files() {
    let target = |address: &str| crate::target_parser::parse_target(address).unwrap();
    let one = target("https://site.example/a");
    let files = one.session.files(&one);
    let shares = |other: &Target| Arc::ptr_eq(files, other.session.files(other));
    assert!(shares(&target("https://site.example/b?q=1")));
    assert!(!shares(&target("https://other.example/a")));
    let mut other = target("https://site.example/a");
    other.user_agent = Some("other".to_string());
    assert!(!shares(&other));
    let mut other = target("https://site.example/a");
    other.insecure = !one.insecure;
    assert!(!shares(&other));
}
