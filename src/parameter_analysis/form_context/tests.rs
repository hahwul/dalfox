use super::*;

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

fn form(fields: &[(&str, &str)], tokens: &[&str]) -> FormContext {
    let target = crate::target_parser::parse_target("http://app.test/edit").unwrap();
    FormContext::discovered(
        &target,
        url("http://app.test/save"),
        fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string(), tokens.contains(k))),
        false,
    )
}

/// The body the scan would send for `body`, as discovery wrote it.
const BODY: &str = "t_token=old&name=a%20b%26c";

#[test]
fn token_fields_are_told_from_ordinary_hidden_ones() {
    for (name, value) in [
        ("csrf_token", "a"),
        ("csrfmiddlewaretoken", "Zx"),
        ("__RequestVerificationToken", "Cf"),
        ("authenticity_token", "x=="),
        ("_wpnonce", "0a1b"),
        ("form_build_id", "form-0ae3Jd93kQpLw8"),
    ] {
        assert!(is_token_field(name, value), "{name}");
    }
    for (name, value) in [
        ("csrf_token", ""),
        ("id", "42"),
        ("return_to", "https://app.test/a1b2c3d4e5"),
        ("title", "a long title with 1 digit"),
    ] {
        assert!(!is_token_field(name, value), "{name}");
    }
}

#[test]
fn the_token_is_taken_from_the_form_with_the_same_action() {
    let form = form(&[("t_token", "old"), ("name", "a b&c")], &["t_token"]);
    let html = r#"
        <form method=get action="/save"><input type=hidden name=t_token value=get></form>
        <form method=post action="/logout"><input type=hidden name=t_token value=logout></form>
        <form method=POST action="/save"><input type=HIDDEN name=t_token value="n&amp;w">
          <input name=name value=changed></form>"#;
    assert_eq!(form.adopt(html), Some(true));
    // Only the token is taken over; the rest stays as discovered.
    assert_eq!(form.with_tokens(BODY), "t_token=n%26w&name=a%20b%26c");

    // The action moved: any form with the token will do.
    let moved =
        r#"<form method=post action="/save/2"><input type=hidden name=t_token value=x></form>"#;
    assert_eq!(form.adopt(moved), Some(true));
    assert_eq!(form.adopt(moved), Some(false), "the same token again");
    assert_eq!(form.with_tokens(BODY), "t_token=x&name=a%20b%26c");
    // No such form (a login page): keep what there is.
    let login = "<form method=post><input type=hidden name=other value=1></form>";
    assert_eq!(form.adopt(login), None);
    assert_eq!(form.with_tokens(BODY), "t_token=x&name=a%20b%26c");
}

#[test]
fn a_captured_multipart_body_changes_in_the_token_part_only() {
    let raw = "--B\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nold\r\n\
               --B\r\nContent-Disposition: form-data; name=\"token\"\r\n\r\nold\r\n\
               --B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.svg\"\r\n\
               Content-Type: image/svg+xml\r\n\r\n<svg/>\r\n--B--\r\n";
    let mut body = raw.to_string();
    set_raw_part(&mut body, "token", "brand-new");
    assert_eq!(
        body,
        raw.replace(
            "name=\"token\"\r\n\r\nold",
            "name=\"token\"\r\n\r\nbrand-new"
        )
    );
    let before = body.clone();
    set_raw_part(&mut body, "f", "x");
    set_raw_part(&mut body, "absent", "x");
    assert_eq!(body, before);
}

/// WordPress and Drupal post every form to one URL and tell them apart by a
/// hidden field. The token of one is refused with the fields of another.
#[test]
fn the_token_is_taken_from_the_right_one_of_several_forms() {
    let html = r#"
        <form method=post action="/save"><input type=hidden name=action value=subscribe>
          <input type=hidden name=_nonce value=first><input name=email></form>
        <form method=post action="/save"><input type=hidden name=action value=feedback>
          <input type=hidden name=_nonce value=second><input name=msg></form>"#;
    for (action, field, nonce) in [
        ("subscribe", "email", "first"),
        ("feedback", "msg", "second"),
    ] {
        let form = form(
            &[("action", action), ("_nonce", "old"), (field, "")],
            &["_nonce"],
        );
        assert_eq!(form.adopt(html), Some(true));
        assert_eq!(
            form.with_tokens(&format!("action={action}&_nonce=old&{field}=")),
            format!("action={action}&_nonce={nonce}&{field}=")
        );
    }
}

/// Django shows another spelling of one token on every load. That is no reason
/// to load the page for each payload.
#[test]
fn a_masked_token_does_not_count_as_a_new_one() {
    let form = form(
        &[("csrfmiddlewaretoken", "a"), ("name", "")],
        &["csrfmiddlewaretoken"],
    );
    let page = |token: &str| {
        format!(
            "<form method=post action=/save>\
             <input type=hidden name=csrfmiddlewaretoken value={token}></form>"
        )
    };
    assert_eq!(form.adopt(&page("b")), Some(false));
    assert_eq!(
        form.with_tokens("csrfmiddlewaretoken=a&name="),
        "csrfmiddlewaretoken=b&name="
    );
}

/// A server with session files handles one request per session at a time.
#[test]
fn a_form_without_a_token_needs_no_session() {
    let page = url("http://app.test/");
    let visitor = CookieJar::default();
    let sid = reqwest::header::HeaderValue::from_static("sid=1");
    visitor.absorb(&page, &page, [&sid]);
    let plain = form(&[("name", "")], &[]);
    plain.join_session(&visitor);
    assert!(plain.cookies.is_none());
    let protected = form(&[("t_token", "a")], &["t_token"]);
    protected.join_session(&visitor);
    let jar = protected.cookies.as_ref().unwrap();
    assert_eq!(jar.cookies_for(&page, &page, ""), Some("sid=1".into()));
}

/// Submissions queue up behind a token. When the scan is told to stop, a slow
/// server must not get the whole queue one after another.
#[tokio::test]
async fn a_cancelled_scan_does_not_queue_for_the_token() {
    let mut target = crate::target_parser::parse_target("http://127.0.0.1:9/").unwrap();
    target.timeout = 1;
    let fields = vec![("t_token".to_string(), "a".to_string(), true)];
    let action = target.url.clone();
    let form = FormContext::discovered(&target, action, fields, false);
    let client = target.build_client_or_default();
    let first = form.turn(&client, &target, "x").await;
    assert!(matches!(first._guard, Some(Guard::Alone(_))));
    target.session.stop_on(Arc::new(AtomicBool::new(true)));
    let second = async {
        let queued = form.turn(&client, &target, "x");
        let third = form.turn(&client, &target, "x");
        tokio::join!(queued, third)
    };
    drop(first);
    let (second, third) = second.await;
    assert!(second._guard.is_none() && third._guard.is_none());
}

/// The rest of an operator's body goes out as it was written.
#[test]
fn only_the_token_of_a_body_is_written_anew() {
    let form = form(&[("a[t_token]", "n&w")], &["a[t_token]"]);
    let body = "x=1+2&a%5Bt_token%5D=old&flag&y=%7e&a[t_token]";
    assert_eq!(
        form.with_tokens(body),
        "x=1+2&a%5Bt_token%5D=n%26w&flag&y=%7e&a[t_token]=n%26w"
    );
}

#[test]
fn a_page_cannot_make_every_payload_carry_megabytes() {
    let names: Vec<String> = (0..MAX_TOKENS * 2).map(|i| format!("token{i}")).collect();
    let mut fields: Vec<(&str, &str)> = names.iter().map(|n| (&**n, "old")).collect();
    // The one that matters may come last.
    fields.insert(0, ("item", "SKU1234567890abcd"));
    let tokens: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
    let form = form(&fields, &tokens);
    assert_eq!(form.tokens().len(), MAX_TOKENS);
    assert!(!form.is_token("item"));

    let page = |value: &str| {
        let input = |name| format!("<input type=hidden name={name} value={value}>");
        let inputs: String = names.iter().map(input).collect();
        format!("<form method=post>{inputs}</form>")
    };
    form.adopt(&page(&"x".repeat(MAX_TOKEN_BYTES / 3)));
    let size = |form: &FormContext| form.tokens().iter().map(|(_, v)| v.len()).sum::<usize>();
    assert!((MAX_TOKEN_BYTES / 3..=MAX_TOKEN_BYTES).contains(&size(&form)));
    form.adopt(&page("new"));
    assert_eq!(size(&form), 3 * MAX_TOKENS);
}

/// A REST or MCP caller writes the body. Every request used to go through it once
/// per field that looked like a token, which no timeout or cancel interrupts.
#[tokio::test]
async fn a_body_of_tokens_does_not_slow_every_request() {
    let names: Vec<String> = (0..3000).map(|i| format!("token{i}")).collect();
    let input = |name: &String| format!("<input type=hidden name={name} value=new>");
    let inputs: String = names.iter().map(input).collect();
    let page = format!("<form method=post>{inputs}</form>");
    let app = axum::Router::new().fallback(move || std::future::ready(page.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let mut target = crate::target_parser::parse_target(&url).unwrap();
    let part =
        |name| format!("--B\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\nold\r\n");
    let body = names.iter().map(part).collect::<String>() + "--B--\r\n";
    target.data = Some(body.clone());
    let args = crate::cmd::scan::ScanArgs::default();
    let args = crate::engine_options::EngineOptions::from(&args);
    let form = FormContext::of_request_body(&target, &args).await.unwrap();
    assert_eq!(form.tokens().len(), MAX_TOKENS);
    let sent = form.with_tokens(&body);
    assert_eq!(sent.matches("\r\n\r\nnew").count(), MAX_TOKENS);
}

/// A small form is also tried as JSON. Its token goes along there as well.
#[test]
fn a_json_body_gets_the_token() {
    let form = form(&[("t_token", "a\"b"), ("name", "")], &["t_token"]);
    assert_eq!(
        form.with_tokens(r#"{"name":"t_token=1&x","t_token":"old"}"#),
        r#"{"name":"t_token=1&x","t_token":"a\"b"}"#
    );
}

/// Everything sent with one login is one visitor, whichever target it is for.
#[tokio::test]
async fn targets_behind_one_login_wait_for_each_other() {
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let seen = hits.clone();
    let app = axum::Router::new().fallback(move || {
        seen.fetch_add(1, Relaxed);
        std::future::ready("page")
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });

    let target = |url: &str, cookie: &str| {
        let mut target = crate::target_parser::parse_target(url).unwrap();
        target.cookies = vec![("sid".to_string(), cookie.to_string())];
        target
    };
    let a = target(&format!("{base}/a"), "me");
    let b = target(&format!("{base}/b"), "me");
    let field = ("t_token".to_string(), "a".to_string(), true);
    let form = FormContext::discovered(&b, b.url.clone(), [field], false);
    let client = b.build_client_or_default();

    let turn = a.session.visit(&a).write_owned().await;
    let is_free = |target: Target| target.session.visit(&target).try_read().is_ok();
    assert!(!is_free(b.clone()));
    assert!(is_free(target(&format!("{base}/b"), "you")));
    assert!(is_free(target("http://other.test/a", "me")));

    let requests = async {
        tokio::join!(
            form.see_if_token_lasts(&client, &b),
            crate::job::send_reachability_probe(&b),
            crate::utils::http::fetch_landing_page(&client, &b, 8192, 1),
        )
    };
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert_eq!(hits.load(Relaxed), 0);
        drop(turn);
    };
    let ((_, reachable, page), _) = tokio::join!(requests, release);
    assert!(reachable);
    assert_eq!(page.unwrap().body(), Some("page"));
    assert_eq!(hits.load(Relaxed), 3);
    assert!(is_free(b));
}
