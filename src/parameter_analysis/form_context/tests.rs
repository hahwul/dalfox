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
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        tokens.iter().map(|t| t.to_string()).collect(),
        false,
    )
}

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
    assert_eq!(form.body(), "t_token=n%26w&name=a%20b%26c");

    // The action moved: any form with the token will do.
    let moved =
        r#"<form method=post action="/save/2"><input type=hidden name=t_token value=x></form>"#;
    assert_eq!(form.adopt(moved), Some(true));
    assert_eq!(form.adopt(moved), Some(false), "the same token again");
    assert_eq!(form.body(), "t_token=x&name=a%20b%26c");
    // No such form (a login page): keep what there is.
    let login = "<form method=post><input type=hidden name=other value=1></form>";
    assert_eq!(form.adopt(login), None);
    assert_eq!(form.body(), "t_token=x&name=a%20b%26c");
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
            form.body(),
            format!("action={action}&_nonce={nonce}&{field}=")
        );
    }
}

/// Django shows another spelling of one token on every load. That is no reason
/// to load the page for each payload, until the server is seen to refuse one.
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
    assert_eq!(form.body(), "csrfmiddlewaretoken=b&name=");
    form.masks.store(false, Relaxed);
    assert_eq!(form.adopt(&page("c")), Some(true));
}

/// A server with session files handles one request per session at a time.
#[test]
fn a_form_without_a_token_needs_no_session() {
    let cookies = [HeaderValue::from_static("sid=1")];
    let plain = form(&[("name", "")], &[]);
    plain.join_session(&cookies);
    assert!(plain.cookies.is_none());
    let protected = form(&[("t_token", "a")], &["t_token"]);
    protected.join_session(&cookies);
    let jar = protected.cookies.as_ref().unwrap();
    let page = url("http://app.test/");
    assert_eq!(jar.cookies_for(&page, &page, ""), Some("sid=1".into()));
}

/// Submissions queue up behind a token. When the scan is told to stop, a slow
/// server must not get the whole queue one after another.
#[tokio::test]
async fn a_cancelled_scan_does_not_queue_for_the_token() {
    let mut target = crate::target_parser::parse_target("http://127.0.0.1:9/").unwrap();
    target.timeout = 1;
    let fields = vec![("t_token".to_string(), "a".to_string())];
    let tokens = vec!["t_token".to_string()];
    let action = target.url.clone();
    let form = FormContext::discovered(&target, action, fields, tokens, false);
    let client = Client::new();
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

#[test]
fn untouched_fields_submit_what_a_browser_would() {
    let page = scraper::Html::parse_document(
        "<form><input value=v><input><textarea>\nline &amp; more</textarea>\
         <select><option value=1>one<option value=2 selected>two</select>\
         <select><optgroup label=g><option> first <option value=x>second</optgroup></select>\
         <select></select></form>",
    );
    let values: Vec<String> = page
        .select(crate::scanning::selectors::input_textarea_select())
        .map(|field| default_value(&field))
        .collect();
    assert_eq!(values, ["v", "", "line & more", "2", "first", ""]);
}

#[test]
fn a_page_cannot_make_every_payload_carry_megabytes() {
    let huge = "x".repeat(MAX_FORM_BYTES + 1);
    let mut fields = vec![("a", "1"), ("huge", huge.as_str())];
    fields.resize(MAX_FORM_BYTES, ("name", "value"));
    let body = form(&fields, &[]).body();
    assert!(body.starts_with("a=1&name=value"));
    assert!(body.len() < MAX_FORM_BYTES * 2, "{}", body.len());
}
