use super::*;

const PAGE: &str = "https://site.example/dir/page?q=1";

fn url(address: &str) -> Url {
    Url::parse(PAGE).unwrap().join(address).unwrap()
}

/// Files with this `code`, each of which a page has.
fn files(code: &[(&str, &str)]) -> PageFiles {
    let files = PageFiles::default();
    for (address, code) in code {
        files.note(&url(address), &url(""), code, address.contains("mod"));
    }
    files
}

fn inlined(files: &PageFiles, page: &str) -> String {
    files.inline(page, &url("")).into_owned()
}

#[test]
fn the_tags_of_a_page_are_read_as_a_browser_reads_them() {
    let sources = |page: &str| -> Vec<String> {
        let tags = tags_of(page, &url("")).into_iter();
        tags.map(|tag| tag.src.to_string()).collect()
    };
    for (page, wanted) in [
        ("<script src=/a.js></script>", "https://site.example/a.js"),
        (
            "<script src='a.js?v=1&amp;w=2#x'></script >",
            "https://site.example/dir/a.js?v=1&w=2",
        ),
        (
            "<SCRIPT\n data-x=\"a>b\" SRC=\"/a.js\">\n</SCRIPT>",
            "https://site.example/a.js",
        ),
        (
            "<base target=x href=\"/b/\"><script src=a.js></script>",
            "https://site.example/b/a.js",
        ),
        (
            "<base href=\"//cdn.example/\"><script src=a.js></script>",
            "https://cdn.example/a.js",
        ),
        (
            "<!-- x --><script type=\"text/javascript\" src=/a.js></script>",
            "https://site.example/a.js",
        ),
    ] {
        assert_eq!(sources(page), [wanted], "{page}");
    }
    for page in [
        "<script>var a=1</script>",
        "<script src></script>",
        "<script src=\"\"></script>",
        "<!-- <script src=/a.js></script> -->",
        "<script nomodule src=/a.js></script>",
        "<script type=\"text/template\" src=/a.js></script>",
        "<scripts src=/a.js></scripts>",
    ] {
        assert!(sources(page).is_empty(), "{page}");
    }
}

#[test]
fn a_comment_ends_before_the_next_tag() {
    let page = "<!-- <script src=/a.js></script> <script src=/b.js></script> -->\
                <script src=/c.js></script><!--><script src=/d.js></script>";
    let tags = tags_of(page, &url(""));
    let found: Vec<&str> = tags.iter().map(|tag| tag.src.path()).collect();
    // `<!-->` is a whole comment.
    assert_eq!(found, ["/c.js", "/d.js"]);
}

#[test]
fn code_stands_where_its_tag_was() {
    let files = files(&[("/a.js", "A"), ("/b.js", "B"), ("/mod.js", "M")]);
    for (page, wanted) in [
        (
            "<script src=/a.js data-q=1></script><p>x</p>",
            "<script data-q=1>A</script><p>x</p>",
        ),
        // One that waits for the page runs behind the others.
        (
            "<script defer src=/a.js></script><script src=/b.js></script><p>",
            "<script>B</script><p><script>A</script>",
        ),
        (
            "<script async src=/a.js></script><p>",
            "<p><script>A</script>",
        ),
        (
            "<script type=module src=/mod.js></script><p>",
            "<script type=module>M</script><p>",
        ),
        // Nobody has read that one.
        (
            "<script src=/a.js></script><script src=/c.js></script>",
            "<script>A</script><script src=/c.js></script>",
        ),
    ] {
        assert_eq!(inlined(&files, page), wanted, "{page}");
    }
    // One that a page has again and again does not make it large.
    let code = "x".repeat(1000);
    let large = files_of(&code);
    let many = "<script src=/a.js></script>".repeat(5000);
    assert!(inlined(&large, &many).len() < many.len() + MAX_CODE);
    let nothing = "<script src=/c.js></script>";
    assert!(matches!(files.inline(nothing, &url("")), Cow::Borrowed(_)));
    let none = PageFiles::default();
    let page = "<script src=/a.js></script>";
    assert!(matches!(none.inline(page, &url("")), Cow::Borrowed(_)));
}

#[test]
fn a_module_has_what_it_imports_in_front_of_it() {
    let files = files(&[
        ("/mod.js", "import {go} from './mod-b.js'; go()"),
        (
            "/mod-b.js",
            "import './mod-c.js'; import './mod.js'; export function go(){}",
        ),
        ("/mod-c.js", "import './mod-d.js'; C"),
        ("/mod-d.js", "D"),
    ]);
    let whole = inlined(&files, "<script type=module src=/mod.js></script>");
    let at = |code: &str| whole.find(code);
    assert!(at("C</script>") < at("export function go"), "{whole}");
    assert!(at("export function go") < at("go()</script>"), "{whole}");
    // Each of them is there once, and none that is too deep.
    assert_eq!(whole.matches("<script").count(), 3, "{whole}");
    assert!(at("D</script>").is_none(), "{whole}");
    // Nor does one run again for another tag.
    let both =
        "<script type=module src=/mod.js></script><script type=module src=/mod-b.js></script>";
    let whole = inlined(&files, both);
    assert_eq!(whole.matches("function go").count(), 1, "{whole}");
}

#[test]
fn code_does_not_end_the_element_it_is_put_into() {
    let files = files(&[("/a.js", "var a='</script><!--',b=/<\\/SCRIPT>/")]);
    let whole = inlined(&files, "<script src=/a.js></script>");
    assert_eq!(
        whole,
        "<script>var a='\\x3c/script>\\x3c!--',b=/<\\/SCRIPT>/</script>"
    );
}

#[test]
fn a_file_that_is_no_code_of_the_site_is_left_out() {
    let large = "x".repeat(MAX_FILE + 1);
    let files = files(&[
        ("/error.js", " <!doctype html><p>Not found"),
        ("/app.js", "/*! jQuery v3.7.1 | (c) OpenJS */"),
        ("/large.js", &large),
        ("/lib/jquery.min.js", "J"),
        ("/own.js", "O"),
    ]);
    let known = files.lock();
    assert!(known[url("/error.js").as_str()].is_none());
    assert!(known[url("/app.js").as_str()].is_none());
    assert!(known[url("/large.js").as_str()].is_none());
    assert!(!known.contains_key(url("/lib/jquery.min.js").as_str()));
    assert!(known[url("/own.js").as_str()].is_some());
}

#[test]
fn a_site_has_a_limit() {
    let files = PageFiles::default();
    for at in 0..2 * MAX_FILES_OF_SITE {
        files.note(&url(&format!("/{at}.js")), &url(""), "x", false);
    }
    assert_eq!(files.lock().len(), MAX_FILES_OF_SITE);
}

/// What is left out is the largest file: a page may load a framework under any name.
#[test]
fn small_files_come_first() {
    let large = "l".repeat(MAX_CODE - 10);
    let files = files(&[
        ("/large.js", &large),
        ("/a.js", "AAAAAAAAAA"),
        ("/b.js", "B"),
    ]);
    let page =
        "<script src=/large.js></script><script src=/a.js></script><script src=/b.js></script>";
    assert_eq!(
        inlined(&files, page),
        "<script src=/large.js></script><script>AAAAAAAAAA</script><script>B</script>"
    );
    let page = "<script src=/large.js></script><script src=/a.js></script>";
    assert!(inlined(&files, page).len() > MAX_CODE);
    let huge = files_of(&"a".repeat(MAX_CODE));
    assert!(inlined(&huge, "<script src=/a.js></script>").len() > MAX_CODE);
}

fn files_of(code: &str) -> PageFiles {
    files(&[("/a.js", code)])
}

#[test]
fn a_library_is_known_by_its_name() {
    for name in [
        "jquery.js",
        "jquery-3.7.1.min.js",
        "jquery.validate.min.js",
        "bootstrap.bundle.min.js",
        "vue.global.prod.js",
        "vendors~0a1b2c3d.js",
        "polyfills-0a1b2c3d.js",
        "gtm.js",
        "react-dom.production.min.js",
    ] {
        assert!(is_library(&url(&format!("/static/{name}?v=1"))), "{name}");
    }
    for name in [
        "app.js",
        "main.0a1b2c3d.js",
        "jquery-cart.js",
        "vue-app.js",
        "chart-page.js",
        "search.php",
        "",
    ] {
        assert!(!is_library(&url(&format!("/static/{name}"))), "{name}");
    }
}

#[test]
fn a_script_may_get_at_some_places_only() {
    let file = "<script src=/app.js></script>";
    let page = |place: &str| place.to_string() + file;
    for place in [
        "<a href=\"/x?q=MARK\">x</a>",
        "<script>var q='MARK'</script>",
        "<script>if(1<2)q='<b>MARK'</script>",
        "<p id=q>MARK</p>",
        "<p class='a b'>MARK</p>",
    ] {
        assert!(may_have_value(&page(place), "MARK"), "{place}");
        // No script is in a file, or only a library.
        assert!(!may_have_value(place, "MARK"), "{place}");
        let library = place.to_string() + "<script src=/jquery.min.js></script>";
        assert!(!may_have_value(&library, "MARK"), "{place}");
    }
    for place in [
        "<p>MARK</p>",
        "<p id=q>x</p>",
        "<script></script><p>MARK</p>",
        "MARK",
    ] {
        assert!(!may_have_value(&page(place), "MARK"), "{place}");
    }
}

#[test]
fn the_time_in_an_address_makes_no_other_file() {
    let files = files(&[("/a.js?_=1767000001&v=2", "a()"), ("/b.js?v=2", "b()")]);
    for (address, code) in [
        ("/a.js?_=1767000001&v=2", "a()"),
        ("/a.js?_=1767000999&v=2", "a()"),
        ("/a.js?_=1767000999123&v=2", "a()"),
        ("/b.js?v=2", "b()"),
    ] {
        let page = format!("<script src=\"{address}\"></script>");
        assert_eq!(inlined(&files, &page), format!("<script>{code}</script>"));
    }
    for address in [
        "/a.js?_=1767000001&v=3",
        "/a.js",
        "/b.js?v=3",
        "/b.js?v=1767000001",
    ] {
        let page = format!("<script src=\"{address}\"></script>");
        assert_eq!(inlined(&files, &page), page);
    }
}

/// A site with the files `/0.js`, `/1.js`…, a target there and what was asked for.
async fn site() -> (Target, Arc<Mutex<Vec<String>>>) {
    let asked: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&asked);
    let app = axum::Router::new().fallback(move |uri: axum::http::Uri| {
        log.lock().unwrap().push(uri.path().to_string());
        async { "a()" }
    });
    let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = format!("http://{}/", listener.local_addr().unwrap());
    crate::spawn_test_server(listener, app);
    (crate::target_parser::parse_target(&address).unwrap(), asked)
}

async fn read_files(files: &PageFiles, target: &Target, count: usize) {
    let page: String = (0..count)
        .map(|at| format!("<script src=/{at}.js></script>"))
        .collect();
    let (client, args) = (target.build_client().unwrap(), EngineOptions::default());
    let budget = tokio::sync::Semaphore::new(4);
    let from = (target, &target.url);
    files.read(&client, from, &page, &args, &budget).await;
}

#[tokio::test]
async fn a_page_has_its_last_files() {
    let (target, asked) = site().await;
    let files = PageFiles::default();
    // The second parameter of the page gets no others.
    for _ in 0..2 {
        read_files(&files, &target, MAX_FILES + 3).await;
    }
    let mut asked = asked.lock().unwrap().clone();
    asked.sort_by_key(|path| path[1..path.len() - 3].parse::<usize>().unwrap());
    let last: Vec<String> = (3..MAX_FILES + 3).map(|at| format!("/{at}.js")).collect();
    assert_eq!(asked, last);
}

#[tokio::test]
async fn a_scan_that_is_to_stop_asks_for_no_more_files() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (mut target, asked) = site().await;
    target.delay = 200;
    let stop = Arc::new(AtomicBool::new(false));
    target.session.stop_on(Arc::clone(&stop));
    let files = PageFiles::default();
    let later = async {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        stop.store(true, Ordering::Relaxed);
    };
    let started = std::time::Instant::now();
    tokio::join!(read_files(&files, &target, 10), later);
    assert!(started.elapsed().as_millis() < 1500);
    let asked = asked.lock().unwrap().len();
    assert!(asked < 5, "{asked}");
    // Another scan of the site may ask for the rest.
    assert!(files.lock().len() <= asked);
    // Nor does it wait for one that is still at it.
    let _reading = files.reading.lock().await;
    let waited = read_files(&files, &target, 10);
    let waited = tokio::time::timeout(std::time::Duration::from_secs(5), waited).await;
    assert!(waited.is_ok());
}
