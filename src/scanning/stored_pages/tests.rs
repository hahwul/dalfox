use super::*;

fn target() -> Target {
    crate::target_parser::parse_target("https://a.test/board/write").unwrap()
}

fn options() -> EngineOptions {
    EngineOptions::from(&crate::cmd::scan::ScanArgs::default())
}

/// The paths `html` leads to from `/board/write`, in the order they are found.
fn paths(html: &str) -> Vec<String> {
    let (target, args) = (target(), options());
    let scope = Scope::new(&target, &args);
    let links = scope.links(html, &target.url);
    links
        .iter()
        .map(|link| link.url[url::Position::BeforePath..].to_string())
        .collect()
}

fn url(path: &str) -> Url {
    target().url.join(path).unwrap()
}

fn param_shown_on(stored: StoredPages) -> Param {
    let mut param = Param::new("q", "", Location::Body);
    param.stored = Some(Arc::new(stored));
    param
}

#[test]
fn an_address_that_does_something_is_told_by_its_words() {
    for path in [
        "/logout",
        "/user/log-out",
        "/account/signOut.php",
        "/sign_out",
        "/post/3/delete",
        "/index.php?act=DELETE&id=3",
        "/index.php?do=%64elete",
        "/cart/removeItem/2",
        "/deletepost.php?id=3",
        "/userdelete.php",
        "/comment.php?c=3&action=trashcomment",
        "/member/logoutProc.do",
        // EUC-KR.
        "/logout?msg=%B7%CE",
    ] {
        assert!(acts_when_loaded(&url(path)), "{path}");
    }
    for path in [
        "/board",
        "/delivery",
        "/clearance",
        "/blockchain",
        "/blog/outlook",
        "/login",
        "/sign/up",
        "/payment-terms",
        "/post/3?page=2",
    ] {
        assert!(!acts_when_loaded(&url(path)), "{path}");
    }
}

#[test]
fn the_end_of_a_session_goes_by_a_few_names() {
    for text in [
        "logout",
        "sign_out",
        "LogOff",
        "userLogout",
        "logout.php",
        "logoutProc",
        "Log out",
        "Log out now",
    ] {
        assert!(names_logout(text), "{text}");
    }
    for text in [
        "blog-outline",
        "log_output",
        "logoutput.php",
        "Log outage",
        "sign outgoing",
        "login",
        "delete",
        "checkout",
        "signup",
        "outlook",
    ] {
        assert!(!names_logout(text), "{text}");
    }
}

#[test]
fn files_that_show_no_value_are_known_by_their_extension() {
    for path in ["/a.css", "/x/App.JS", "/logo.svg?v=3", "/feed.xml"] {
        assert!(is_static_file(&url(path)), "{path}");
    }
    for path in ["/list.php", "/list.do", "/v1.2/list", "/list", "/"] {
        assert!(!is_static_file(&url(path)), "{path}");
    }
}

#[test]
fn links_are_taken_from_all_that_leads_to_a_page() {
    let html = r##"<base href="/forum/">
        <a href="list">a</a> <a href="list#top">again</a> <a href="#top">here</a>
        <iframe src="/frame"></iframe>
        <a href="mailto:a@a.test">b</a> <a href="javascript:go()">c</a>
        <a href="https://b.test/other">d</a> <a href="/logo.png">e</a>
        <a href="/a" data-method="post">f</a> <a href="/b" data-confirm="Sure?">g</a>
        <a href="/c" onclick="return confirm('Sure?')">h</a> <a href="/d" download>i</a>
        <a href="/e" data-method="get">j</a>
        <script>location.href = "/by-script"; location.replace('/by-replace');</script>"##;
    assert_eq!(
        paths(html),
        ["/by-script", "/by-replace", "/forum/list", "/frame", "/e"]
    );
    assert_eq!(
        paths(r#"<a itemprop="url" content="Board" href="/board">Board</a>"#),
        ["/board"]
    );
    assert_eq!(
        paths(r#"<meta http-equiv="refresh" content="1; url='/next'">"#),
        ["/next"]
    );
}

#[test]
fn links_out_of_scope_are_left_out() {
    let mut args = options();
    args.exclude_url = vec!["https://a.test/private".to_string()];
    let target = target();
    let scope = Scope::new(&target, &args);
    assert!(scope.page(&target.url, "/public").is_some());
    assert!(scope.page(&target.url, "/private/1").is_none());
    assert!(scope.page(&target.url, "//a.test:8443/public").is_none());
    let long = format!("/{}", "a".repeat(MAX_URL_LEN));
    assert!(scope.page(&target.url, &long).is_none());
}

/// Of the links that differ only in numbers, in the order `newest` takes them.
fn newest_of(paths: &[&str]) -> Vec<String> {
    let links = ranked(paths.iter().map(|path| (url(path), false)).collect());
    let links = Seen::default().take_new(links);
    newest(links).map(|url| url.path().to_string()).collect()
}

#[test]
fn a_timestamp_in_every_link_makes_no_new_page() {
    let seen = Seen::default();
    let new = |paths: &[&str]| {
        let links = ranked(paths.iter().map(|path| (url(path), false)).collect());
        let new = newest(seen.take_new(links));
        new.map(|url| url.path().to_string()).collect::<Vec<_>>()
    };
    new(&["/home?t=1", "/about?t=1", "/help?t=1", "/faq?t=1"]);
    let after = ["/home?t=2", "/about?t=2", "/help?t=2", "/post/31?t=2"];
    assert_eq!(new(&after)[0], "/post/31");
    assert!(new(&after).is_empty());
}

#[test]
fn only_the_numbers_of_this_search_mark_a_link() {
    let (target, args) = (target(), options());
    let marker = Marker { base: 42 };
    let scope = Scope {
        marker: Some(marker),
        ..Scope::new(&target, &args)
    };
    let html = format!(
        "<a href=/item/9123456780>a</a><a href=/p/1>{}</a><a href=/{}>b</a>",
        marker.number(3),
        marker.number(4)
    );
    let links = scope.links(&html, &target.url);
    let marked: Vec<bool> = links.iter().map(|link| link.marked).collect();
    assert_eq!(marked, [false, true, true]);
}

#[test]
fn the_newest_entry_is_the_one_with_the_highest_number() {
    assert_eq!(
        newest_of(&["/p/8", "/p/9", "/p/11", "/p/10"]),
        ["/p/11", "/p/10", "/p/9"]
    );
    // Ids without an order: the newest is at one end of the list.
    let ids = ["a", "b", "c", "d", "e"].map(|c| format!("/p/{}", c.repeat(32)));
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    assert_eq!(newest_of(&ids)[..2], [ids[0], ids[4]]);
    // One of each kind before the second of any.
    assert_eq!(
        newest_of(&["/p/1", "/p/2", "/q/1"]),
        ["/p/2", "/q/1", "/p/1"]
    );
}

#[test]
fn numbers_are_told_apart() {
    let (marker, other) = (Marker { base: 42 }, Marker { base: 43 });
    let text = format!(
        "<p>{}</p>{0}<a href=/{}>x</a> {} 900042",
        marker.number(7),
        marker.number(512),
        other.number(1)
    );
    assert_eq!(marker.number(7), "9000420007");
    assert_eq!(marker.count(&text), HashMap::from([(7, 2), (512, 1)]));
}

#[test]
fn numbers_go_into_the_fields_of_their_name() {
    let numbers = HashMap::from([("a%20b".to_string(), "1".to_string())]);
    assert_eq!(
        with_numbers("a%20b=x&a=b&a%20b", &numbers),
        "a%20b=1&a=b&a%20b=1"
    );
}

#[test]
fn a_value_is_escaped_everywhere_only_if_every_known_page_escapes_it() {
    let (board, me, new) = (url("/board"), url("/me"), url("/post/9"));
    let on = |stored: StoredPages, escaped_on: &[&Url], in_answer: bool| {
        let escaped_on: Vec<Url> = escaped_on.iter().map(|&url| url.clone()).collect();
        is_escaped_everywhere(
            &param_shown_on(stored),
            &escaped_on,
            std::slice::from_ref(&new),
            || in_answer,
        )
    };
    let two = || StoredPages {
        pages: vec![board.clone()],
        others: vec![me.clone()],
        ..Default::default()
    };
    assert!(on(two(), &[&board, &me], false));
    assert!(!on(two(), &[&board], false));
    assert!(!on(two(), &[], false));

    let made = || StoredPages {
        from_answer: true,
        ..Default::default()
    };
    assert!(on(made(), &[&new], false));
    assert!(!on(made(), &[&board], false));

    let in_answer = || StoredPages {
        pages: vec![board.clone()],
        in_answer: true,
        ..Default::default()
    };
    assert!(on(in_answer(), &[&board], true));
    assert!(!on(in_answer(), &[&board], false));

    // Nothing is known about where it shows up, as with `--sxss-url`.
    assert!(!on(StoredPages::default(), &[&board], true));
}

/// A page without the harmless value is read for the first payloads. If one of them
/// is on it, it stays.
#[test]
fn a_silent_page_is_given_up_after_a_while() {
    let (board, me) = (url("/board"), url("/me"));
    for wakes in [false, true] {
        let param = param_shown_on(StoredPages::default());
        note_probed(
            &param,
            Probed {
                in_answer: true,
                silent: vec![me.clone()],
                ..Probed::new()
            },
        );
        note_shown(&param, None);
        assert!(!is_silent(&param, &me) && !is_only_in_answer(&param));
        if wakes {
            note_shown(&param, Some(&me));
        }
        for _ in 0..crate::scanning::ESCAPED_PAYLOAD_BUDGET {
            note_shown(&param, None);
        }
        assert_eq!(is_silent(&param, &me), !wakes);
        assert_eq!(is_only_in_answer(&param), !wakes);
        assert!(!is_silent(&param, &board));
    }
}

/// One that had the value before the probe as well may be this parameter's.
#[test]
fn an_unsure_page_has_to_escape_the_value_too() {
    let (board, me) = (url("/board"), url("/me"));
    let param = param_shown_on(StoredPages::default());
    note_probed(
        &param,
        Probed {
            pages: vec![board.clone()],
            unsure: vec![me.clone()],
            ..Probed::new()
        },
    );
    let only_board = std::slice::from_ref(&board);
    assert!(!is_escaped_everywhere(&param, only_board, &[], || false));
    assert!(is_escaped_everywhere(&param, &[board, me], &[], || false));
}

#[test]
fn a_reported_page_has_no_password_in_it() {
    let param = param_shown_on(StoredPages::default());
    note_shown(
        &param,
        Some(&"https://me:secret@a.test/board".parse().unwrap()),
    );
    assert_eq!(shown_on(&param).as_deref(), Some("https://a.test/board"));
    note_shown(&param, None);
    assert_eq!(shown_on(&param), None);
}
