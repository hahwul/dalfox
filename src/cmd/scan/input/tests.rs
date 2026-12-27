//! Tests for target input resolution (`resolve_targets`) and its helpers.
//!
//! Every case pins an explicit `--input-type` so the resolver never touches
//! stdin — under `cargo test` stdin is not a TTY, and an `auto` path could
//! otherwise block or read the harness's stream. The `url`/`file`/`raw-http`/
//! `har` branches with explicit targets are entirely file/literal-driven.

use super::*;
use clap::Parser;

#[derive(Parser)]
struct TestCli {
    #[command(flatten)]
    scan: ScanArgs,
}

/// Parse a `ScanArgs` from a CLI-style token list (the leading binary name is
/// prepended for you).
fn args_from(argv: &[&str]) -> ScanArgs {
    let mut full = Vec::with_capacity(argv.len() + 1);
    full.push("dalfox");
    full.extend_from_slice(argv);
    TestCli::try_parse_from(full)
        .expect("test args should parse")
        .scan
}

/// Write `contents` to a uniquely named temp file and return its path.
fn tmp_file(name: &str, contents: &str) -> std::path::PathBuf {
    // A counter, not the clock: `SystemTime` ticks once a microsecond, and
    // tests that start together and pass the same name shared one file.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut p = std::env::temp_dir();
    p.push(format!(
        "dalfox-input-test-{}-{}-{}",
        std::process::id(),
        seq,
        name
    ));
    std::fs::write(&p, contents).expect("write temp file");
    p
}

const SAMPLE_HAR_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.har");

/// [`resolve_targets`] reduced to just the target list, for the cases that
/// don't assert on dedup statistics.
async fn resolve(args: &ScanArgs) -> std::result::Result<Vec<Target>, ScanOutcome> {
    resolve_targets(args).await.map(|r| r.targets)
}

// ── resolve_targets: url mode ───────────────────────────────────────

#[tokio::test]
async fn url_mode_parses_single_target() {
    let args = args_from(&["-i", "url", "-S", "https://example.com/?q=1"]);
    let targets = resolve(&args).await.expect("one URL resolves");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.as_str(), "https://example.com/?q=1");
}

#[tokio::test]
async fn url_mode_dedupes_identical_targets() {
    // Same URL twice collapses to one (URL+method dedup), e.g. a noisy pipe.
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "https://example.com/?q=1",
        "https://example.com/?q=1",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    assert_eq!(targets.len(), 1, "duplicate URL must be deduped");
}

#[tokio::test]
async fn url_mode_applies_method_and_header_overrides() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "-X",
        "POST",
        "-H",
        "X-Test: v1",
        "--user-agent",
        "DalfoxTest/1.0",
        "https://example.com/",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    assert_eq!(targets.len(), 1);
    let t = &targets[0];
    assert_eq!(t.method, "POST");
    assert!(t.headers.iter().any(|(k, v)| k == "X-Test" && v == "v1"));
    assert_eq!(t.user_agent.as_deref(), Some("DalfoxTest/1.0"));
}

#[tokio::test]
async fn invalid_input_type_is_an_error() {
    // clap rejects this at the CLI now, but a `ScanArgs` built in code skips
    // clap, so the runtime branch must still refuse it.
    let mut args = args_from(&["-S", "https://example.com/"]);
    args.input_type = "bogus".to_string();
    assert!(resolve(&args).await.is_err());
}

// ── resolve_targets: auto mode (no stdin data) ──────────────────────
//
// Under `cargo test` stdin is `/dev/null` (CI) or a TTY (local): the auto
// path either reads an immediately-empty stream or skips it, so these stay
// deterministic and never block. They exercise the positional-input
// classification that the explicit-type cases bypass.

#[tokio::test]
async fn auto_mode_classifies_url_literal() {
    let args = args_from(&["-i", "auto", "-S", "https://auto.example/?q=1"]);
    let targets = resolve(&args).await.expect("auto URL resolves");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.host_str(), Some("auto.example"));
}

#[tokio::test]
async fn auto_mode_reads_url_list_file() {
    // A positional arg that is a readable file of URLs is classified as a
    // target list and expanded line by line.
    let p = tmp_file(
        "auto-list",
        "https://one.example/\n# comment\nhttps://two.example/\n",
    );
    let args = args_from(&["-i", "auto", "-S", p.to_str().unwrap()]);
    let targets = resolve(&args).await.expect("auto file resolves");
    let _ = std::fs::remove_file(&p);
    let hosts: Vec<Option<&str>> = targets.iter().map(|t| t.url.host_str()).collect();
    assert_eq!(hosts, vec![Some("one.example"), Some("two.example")]);
}

// ── resolve_targets: file mode ──────────────────────────────────────

#[tokio::test]
async fn file_mode_reads_lines_and_skips_comments_and_blanks() {
    let p = tmp_file(
        "targets",
        "https://a.example/?x=1\n# a comment\n\n  https://b.example/?y=2  \n",
    );
    let args = args_from(&["-i", "file", "-S", p.to_str().unwrap()]);
    let targets = resolve(&args).await.expect("file resolves");
    let _ = std::fs::remove_file(&p);
    let urls: Vec<&str> = targets.iter().map(|t| t.url.as_str()).collect();
    assert_eq!(
        urls,
        vec!["https://a.example/?x=1", "https://b.example/?y=2"]
    );
}

#[tokio::test]
async fn file_mode_without_path_is_an_error() {
    let args = args_from(&["-i", "file", "-S"]);
    assert!(resolve(&args).await.is_err());
}

#[tokio::test]
async fn file_mode_missing_file_is_an_error() {
    let args = args_from(&["-i", "file", "-S", "/dalfox/no/such/target/list/xyz.txt"]);
    assert!(resolve(&args).await.is_err());
}

// ── resolve_targets: scope filters ──────────────────────────────────

#[tokio::test]
async fn include_url_keeps_only_matching_targets() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--include-url",
        ".*/api/.*",
        "https://example.com/api/users",
        "https://example.com/page",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    assert_eq!(targets.len(), 1);
    assert!(targets[0].url.as_str().contains("/api/"));
}

#[tokio::test]
async fn exclude_url_drops_matching_targets() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--exclude-url",
        ".*/admin.*",
        "https://example.com/admin/panel",
        "https://example.com/ok",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    assert_eq!(targets.len(), 1);
    assert!(targets[0].url.as_str().ends_with("/ok"));
}

#[tokio::test]
async fn invalid_scope_regex_is_skipped_not_fatal() {
    // The resolver itself stays lenient: an unparseable --include-url is warned
    // about and dropped, and with no other valid pattern the target survives.
    // `startup::prepare_and_validate` rejects it before this runs in `run_scan`
    // (see `test_e2e_invalid_scope_regex_is_fatal`).
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--include-url",
        "(unbalanced",
        "https://example.com/",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    assert_eq!(targets.len(), 1);
}

// ── resolve_targets: out-of-scope domain filters ────────────────────

#[tokio::test]
async fn out_of_scope_domain_is_excluded() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--out-of-scope",
        "evil.example",
        "https://evil.example/",
        "https://good.example/",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.host_str(), Some("good.example"));
}

#[tokio::test]
async fn out_of_scope_file_domains_are_excluded() {
    let p = tmp_file("oos", "\u{feff}evil.example\n# skip me\n\n");
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--out-of-scope-file",
        p.to_str().unwrap(),
        "https://evil.example/",
        "https://good.example/",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    let _ = std::fs::remove_file(&p);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.host_str(), Some("good.example"));
}

#[tokio::test]
async fn all_targets_filtered_out_is_an_error() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--out-of-scope",
        "example.com",
        "https://example.com/",
    ]);
    assert!(resolve(&args).await.is_err());
}

// ── resolve_targets: raw-http + har modes ───────────────────────────

#[tokio::test]
async fn raw_http_literal_is_parsed() {
    // A raw request pasted as a positional literal (not a path on disk).
    let raw = "GET /search?q=1 HTTP/1.1\r\nHost: raw.example\r\n\r\n";
    let args = args_from(&["-i", "raw-http", "-S", raw]);
    let targets = resolve(&args).await.expect("raw http resolves");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.host_str(), Some("raw.example"));
    assert_eq!(targets[0].method, "GET");
}

#[tokio::test]
async fn raw_http_from_file_is_parsed() {
    let p = tmp_file(
        "raw",
        "POST /login HTTP/1.1\r\nHost: file.example\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nu=a",
    );
    let args = args_from(&["-i", "raw-http", "-S", p.to_str().unwrap()]);
    let targets = resolve(&args).await.expect("raw http file resolves");
    let _ = std::fs::remove_file(&p);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].method, "POST");
    assert_eq!(targets[0].url.host_str(), Some("file.example"));
}

#[tokio::test]
async fn raw_http_invalid_is_an_error() {
    let args = args_from(&["-i", "raw-http", "-S", "not a real http request"]);
    assert!(resolve(&args).await.is_err());
}

#[tokio::test]
async fn har_fixture_expands_to_multiple_targets() {
    let args = args_from(&["-i", "har", "-S", SAMPLE_HAR_PATH]);
    let targets = resolve(&args).await.expect("HAR resolves");
    assert_eq!(targets.len(), 2, "fixture has a GET and a POST entry");
    assert!(targets.iter().any(|t| t.method == "GET"));
    assert!(targets.iter().any(|t| t.method == "POST"));
}

#[tokio::test]
async fn har_invalid_document_is_an_error() {
    let args = args_from(&["-i", "har", "-S", "{ not valid har }"]);
    assert!(resolve(&args).await.is_err());
}

// ── resolve_targets: openapi + postman modes ────────────────────────

const SPEC_YAML: &str = "openapi: 3.0.0
servers: [{url: /api}]
paths:
  /items/{id}:
    get:
      parameters:
        - {name: id, in: path, schema: {type: integer}}
        - {name: q, in: query, example: hi}
    post:
      requestBody:
        content:
          application/json:
            schema: {type: object, properties: {name: {type: string}}}
  /other:
    get:
      servers: [{url: 'https://other.example.com'}]
  /broken:
    get:
      servers: [{url: 'https://{tenant}.example.com'}]
";

#[tokio::test]
async fn openapi_spec_expands_through_the_full_input_pipeline() {
    let path = tmp_file("spec.yaml", SPEC_YAML);
    let spec = path.to_str().unwrap();
    let show = |targets: &[Target]| {
        let mut v: Vec<String> = targets
            .iter()
            .map(|t| {
                format!(
                    "{} {} {}",
                    t.method,
                    t.url,
                    t.data.as_deref().unwrap_or("-")
                )
            })
            .collect();
        v.sort();
        v
    };

    // --base-url supplies the origin for every operation (the relative root
    // server, the absolute operation-level one, and the one whose host has an
    // undeclared variable — that host is discarded anyway); `-H` rides on
    // every operation.
    let args = args_from(&[
        "-i",
        "openapi",
        "--base-url",
        "http://127.0.0.1:9000",
        "-H",
        "Authorization: Bearer t",
        "-S",
        spec,
    ]);
    let targets = resolve(&args).await.expect("spec resolves");
    assert_eq!(
        show(&targets),
        vec![
            "GET http://127.0.0.1:9000/api/items/1?q=hi -",
            "GET http://127.0.0.1:9000/broken -",
            "GET http://127.0.0.1:9000/other -",
            r#"POST http://127.0.0.1:9000/api/items/1 {"name":"test"}"#,
        ]
    );
    assert!(targets.iter().all(|t| {
        t.headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v == "Bearer t")
    }));

    // Without it, the relative-server operations can't be aimed anywhere and
    // are skipped; the absolute operation-level server still resolves.
    let args = args_from(&["-i", "openapi", "-S", spec]);
    let targets = resolve(&args).await.expect("spec resolves");
    assert_eq!(
        show(&targets),
        vec!["GET https://other.example.com/other -"]
    );

    // --out-of-scope applies to the expanded targets.
    let args = args_from(&[
        "-i",
        "openapi",
        "--out-of-scope",
        "other.example.com",
        "-S",
        spec,
    ]);
    assert!(resolve(&args).await.is_err(), "every target excluded");
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn postman_collection_resolves_with_cli_overrides() {
    let collection = r#"{"info":{"name":"c"},
      "variable":[{"key":"base","value":"https://api.example.com"}],
      "item":[{"name":"f","item":[
        {"name":"a","request":{"method":"PUT","url":"{{base}}/a",
          "body":{"mode":"raw","raw":"{\"x\":1}","options":{"raw":{"language":"json"}}}}},
        {"name":"b","request":{"url":"{{unset}}/b"}}
      ]}]}"#;
    let path = tmp_file("c.postman_collection.json", collection);
    let args = args_from(&["-i", "postman", "-X", "PATCH", "-S", path.to_str().unwrap()]);
    let targets = resolve(&args).await.expect("collection resolves");
    let _ = std::fs::remove_file(&path);
    assert_eq!(targets.len(), 1, "unresolved-host request skipped");
    assert_eq!(targets[0].url.as_str(), "https://api.example.com/a");
    assert_eq!(targets[0].method, "PATCH", "explicit -X wins");
    assert_eq!(targets[0].data.as_deref(), Some(r#"{"x":1}"#));
}

#[tokio::test]
async fn spec_skip_count_survives_the_capped_reason_sample() {
    let bad = vec![r#"{"request":1}"#; 40].join(",");
    let collection = format!(r#"{{"item":[{bad},{{"name":"ok","request":"https://h/ok"}}]}}"#);
    let path = tmp_file("skips.postman_collection.json", &collection);
    let args = args_from(&["-i", "postman", "-S", path.to_str().unwrap()]);
    let resolved = resolve_targets(&args).await.expect("collection resolves");
    let _ = std::fs::remove_file(&path);
    assert_eq!(resolved.unparsable_lines, 40);
}

#[tokio::test]
async fn openapi_missing_file_is_a_file_read_error() {
    let args = args_from(&["-i", "openapi", "-S", "./no-such-spec.yaml"]);
    assert!(resolve(&args).await.is_err());
}

// ── resolve_targets: cookie-from-raw ────────────────────────────────

#[tokio::test]
async fn cookie_from_raw_appends_cookies_to_targets() {
    let p = tmp_file(
        "cookies",
        "GET / HTTP/1.1\r\nHost: x\r\nCookie: a=1; b=2\r\n\r\n",
    );
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--cookie-from-raw",
        p.to_str().unwrap(),
        "https://example.com/",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    let _ = std::fs::remove_file(&p);
    assert_eq!(targets.len(), 1);
    let cookies = &targets[0].cookies;
    assert!(cookies.iter().any(|(k, v)| k == "a" && v == "1"));
    assert!(cookies.iter().any(|(k, v)| k == "b" && v == "2"));
}

/// Appending a name the target already carries put two values on the wire
/// (`sid=old; sid=new`), and first-value servers kept the stale one.
#[tokio::test]
async fn cookie_from_raw_replaces_same_name_cookies() {
    let p = tmp_file(
        "cookies-replace",
        "GET / HTTP/1.1\r\nHost: x\r\nCookie: sid=new\r\n\r\n",
    );
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--cookies",
        "sid=old; keep=1",
        "--cookie-from-raw",
        p.to_str().unwrap(),
        "https://example.com/",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    let _ = std::fs::remove_file(&p);
    assert_eq!(
        targets[0].cookies,
        vec![
            ("keep".to_string(), "1".to_string()),
            ("sid".to_string(), "new".to_string())
        ]
    );
}

/// A `--cookie-from-raw` the operator supplied but that cannot be read must
/// stop the run. Continuing means scanning *logged out*: the scan reports
/// `0 XSS` and exits 0, which the CI gate that asked for the credentials
/// cannot tell apart from a clean target. Note `-S` (silence) is set here —
/// this used to print nothing at all in that mode.
#[tokio::test]
async fn cookie_from_raw_unreadable_file_is_fatal() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--cookie-from-raw",
        "/nonexistent/dalfox-cookie-file",
        "https://example.com/",
    ]);
    assert!(
        resolve(&args).await.is_err(),
        "an unreadable --cookie-from-raw must not fall through to a logged-out scan"
    );
}

/// The quieter half of the same failure: the file reads fine but carries no
/// `Cookie:` header, so zero cookies are attached. That produced no message at
/// any verbosity and scanned logged out.
#[tokio::test]
async fn cookie_from_raw_without_cookie_header_is_fatal() {
    let p = tmp_file(
        "nocookie",
        "GET / HTTP/1.1\r\nHost: x\r\nAccept: */*\r\n\r\n",
    );
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--cookie-from-raw",
        p.to_str().unwrap(),
        "https://example.com/",
    ]);
    let outcome = resolve(&args).await;
    let _ = std::fs::remove_file(&p);
    assert!(
        outcome.is_err(),
        "a --cookie-from-raw file with no Cookie: header must not scan logged out"
    );
}

// ── load_request_source ─────────────────────────────────────────────

#[test]
fn load_request_source_reads_existing_file() {
    let p = tmp_file("src", "raw body contents");
    let args = args_from(&["-i", "url", "-S", "https://e.example/"]);
    let mut target_files = Vec::new();
    let out = load_request_source(
        p.to_str().unwrap(),
        &args,
        &mut target_files,
        DocumentKind::RawHttp,
    )
    .expect("existing file reads");
    let _ = std::fs::remove_file(&p);
    assert_eq!(out, "raw body contents");
    assert_eq!(target_files, [p]);
}

#[test]
fn load_request_source_treats_non_path_as_literal() {
    let args = args_from(&["-i", "url", "-S", "https://e.example/"]);
    let literal = "GET / HTTP/1.1\r\nHost: literal.example\r\n\r\n";
    let mut target_files = Vec::new();
    let out = load_request_source(literal, &args, &mut target_files, DocumentKind::RawHttp)
        .expect("literal passes through");
    assert_eq!(out, literal);
    assert!(target_files.is_empty());
}

// ── apply_request_cli_overrides ─────────────────────────────────────

#[test]
fn apply_request_cli_overrides_only_overrides_explicit_flags() {
    let mut target =
        crate::target_parser::parse_raw_http_request("GET /p HTTP/1.1\r\nHost: ov.example\r\n\r\n")
            .expect("raw request parses");

    let args = args_from(&[
        "-i",
        "raw-http",
        "-S",
        "-X",
        "POST",
        "-d",
        "k=v",
        "-H",
        "X-Extra: yes",
        "-H",
        "User-Agent: Header/7",
        "--user-agent",
        "Agent/9",
        "--cookies",
        "sid=abc",
        "ignored.example",
    ]);

    apply_request_cli_overrides(&mut target, &args);

    assert_eq!(target.method, "POST");
    assert_eq!(target.data.as_deref(), Some("k=v"));
    assert!(
        target
            .headers
            .iter()
            .any(|(k, v)| k == "X-Extra" && v == "yes")
    );
    assert!(
        target
            .headers
            .iter()
            .any(|(k, v)| k == "User-Agent" && v == "Agent/9")
    );
    assert_eq!(target.user_agent.as_deref(), Some("Agent/9"));
    assert_eq!(target.effective_user_agent(), Some("Agent/9"));
    assert!(target.cookies.iter().any(|(k, v)| k == "sid" && v == "abc"));
}

#[test]
fn apply_request_cli_overrides_replace_same_named_imported_headers_and_cookies() {
    // A spec placeholder / stale captured value must not stay first on the
    // wire next to the operator's credential.
    let mut target = crate::target_parser::parse_raw_http_request(
        "GET /p HTTP/1.1\r\nHost: h\r\nauthorization: Bearer placeholder\r\n\
         X-Keep: 1\r\nCookie: sid=old; theme=dark\r\n\r\n",
    )
    .expect("raw request parses");
    let args = args_from(&[
        "-i",
        "raw-http",
        "-S",
        "-H",
        "Authorization: Bearer real",
        "--cookies",
        "sid=new",
        "x",
    ]);
    apply_request_cli_overrides(&mut target, &args);
    let auth: Vec<&str> = target
        .headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str())
        .collect();
    assert_eq!(auth, vec!["Bearer real"]);
    assert!(target.headers.iter().any(|(k, _)| k == "X-Keep"));
    let mut cookies = target.cookies.clone();
    cookies.sort();
    assert_eq!(
        cookies,
        vec![
            ("sid".to_string(), "new".to_string()),
            ("theme".to_string(), "dark".to_string())
        ]
    );
}

#[test]
fn exact_dedup_keeps_same_url_requests_with_different_bodies() {
    let mk = |body: &str| {
        let mut t = target_at("https://h/graphql");
        t.method = "POST".to_string();
        t.data = Some(body.to_string());
        t
    };
    let mut targets = vec![
        mk("{\"query\":\"a\"}"),
        mk("{\"query\":\"b\"}"),
        mk("{\"query\":\"a\"}"),
    ];
    let stats = dedup_targets(&mut targets, "exact");
    assert_eq!(targets.len(), 2);
    assert_eq!(stats.collapsed, 1);
}

#[test]
fn apply_request_cli_header_overrides_imported_user_agent() {
    let mut target = crate::target_parser::parse_raw_http_request(
        "GET /p HTTP/1.1\r\nHost: ov.example\r\nUser-Agent: captured-agent\r\n\r\n",
    )
    .expect("raw request parses");
    let args = args_from(&[
        "-i",
        "raw-http",
        "-S",
        "-H",
        "User-Agent: cli-agent",
        "ignored.example",
    ]);

    apply_request_cli_overrides(&mut target, &args);

    assert_eq!(target.effective_user_agent(), Some("cli-agent"));
}

#[test]
fn apply_request_cli_overrides_replace_same_name_header_and_cookie() {
    // A kept stale `Authorization` / `sess=OLD` goes out first and wins on the
    // server, so a refreshed credential on an old capture was silently ignored.
    let mut target = crate::target_parser::parse_raw_http_request(
        "GET /p HTTP/1.1\r\nHost: ov.example\r\nAuthorization: Bearer OLD\r\nX-Keep: k\r\nCookie: sess=OLD; keep=1\r\n\r\n",
    )
    .expect("raw request parses");
    let args = args_from(&[
        "-i",
        "raw-http",
        "-S",
        "-H",
        "authorization: Bearer NEW",
        "-H",
        "X-Multi: a",
        "-H",
        "X-Multi: b",
        "--cookies",
        "sess=NEW",
        "ignored.example",
    ]);

    apply_request_cli_overrides(&mut target, &args);

    let named = |n: &str| -> Vec<&str> {
        target
            .headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(n))
            .map(|(_, v)| v.as_str())
            .collect()
    };
    assert_eq!(named("authorization"), ["Bearer NEW"]);
    assert_eq!(named("x-keep"), ["k"]);
    assert_eq!(named("x-multi"), ["a", "b"], "repeated CLI -H all survive");
    let sess: Vec<_> = target.cookies.iter().filter(|(k, _)| k == "sess").collect();
    assert_eq!(sess.len(), 1);
    assert_eq!(sess[0].1, "NEW");
    assert!(target.cookies.iter().any(|(k, v)| k == "keep" && v == "1"));
}

#[test]
fn apply_request_cli_cookie_header_replaces_captured_cookies_per_cookie() {
    let mut target = crate::target_parser::parse_raw_http_request(
        "GET /p HTTP/1.1\r\nHost: ov.example\r\nCookie: old=1\r\n\r\n",
    )
    .expect("raw request parses");
    let args = args_from(&[
        "-i",
        "raw-http",
        "-S",
        "-H",
        "Cookie: other=1; sid=abc",
        "--cookies",
        "dropped=1",
        "ignored.example",
    ]);

    apply_request_cli_overrides(&mut target, &args);

    // Replaces the captured cookies and `--cookies` outright (documented), but
    // as per-cookie params, not a literal header.
    assert_eq!(
        target.cookies,
        vec![
            ("other".to_string(), "1".to_string()),
            ("sid".to_string(), "abc".to_string())
        ]
    );
    assert!(
        !target
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("cookie"))
    );
}

#[test]
fn apply_request_cli_overrides_keeps_request_method_without_flag() {
    let mut target = crate::target_parser::parse_raw_http_request(
        "DELETE /thing HTTP/1.1\r\nHost: keep.example\r\n\r\n",
    )
    .expect("raw request parses");

    // No -X flag: the captured request's own method (DELETE) must survive
    // rather than being clobbered with the GET default.
    let args = args_from(&["-i", "raw-http", "-S", "keep.example"]);
    apply_request_cli_overrides(&mut target, &args);
    assert_eq!(target.method, "DELETE");
}

#[test]
fn apply_request_cli_overrides_data_replaces_an_imported_multipart_body() {
    // `-d` is the operator's own body: the imported multipart flag described
    // the body it replaced, and kept on it the new body was mined and sent
    // as multipart fields.
    let mut target = crate::target_parser::parse_target_with_method("https://h/up").unwrap();
    target.data = Some("file=test&note=hi".to_string());
    target.multipart = true;

    let args = args_from(&["-S", "-d", r#"{"q":"x"}"#, "h"]);
    apply_request_cli_overrides(&mut target, &args);
    assert_eq!(target.data.as_deref(), Some(r#"{"q":"x"}"#));
    assert!(!target.multipart);

    // Without `-d` the imported multipart body stays as it was.
    let mut target = crate::target_parser::parse_target_with_method("https://h/up").unwrap();
    target.multipart = true;
    apply_request_cli_overrides(&mut target, &args_from(&["-S", "h"]));
    assert!(target.multipart);
}

// ── dedup_targets: --dedup-urls exact / signature / off ─────────────

/// Parse `url` into a Target the way the non-request input paths do.
fn target_at(url: &str) -> Target {
    crate::target_parser::parse_target_with_method(url).expect("target parses")
}

/// Signature key of a URL scanned with `method` and an optional body.
fn sig(url: &str, method: &str, data: Option<&str>, headers: &[(&str, &str)]) -> String {
    let mut t = target_at(url);
    t.method = method.to_string();
    t.data = data.map(ToString::to_string);
    t.headers = headers
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    target_signature_key(&t)
}

#[test]
fn exact_mode_only_collapses_identical_urls() {
    let mut targets = vec![
        target_at("https://ex.example/p?id=1"),
        target_at("https://ex.example/p?id=1"),
        target_at("https://ex.example/p?id=2"),
    ];
    let stats = dedup_targets(&mut targets, "exact");
    assert_eq!(stats.mode, "exact");
    assert_eq!(stats.collapsed, 1);
    assert_eq!(targets.len(), 2, "differing values stay distinct targets");
}

#[test]
fn signature_mode_collapses_value_only_variants() {
    // The `gau`/`katana` shape: one endpoint, one parameter, many harvested
    // values. All of them are one injection point.
    let mut targets: Vec<Target> = (1..=50)
        .map(|i| target_at(&format!("https://ex.example/p?id={i}")))
        .collect();
    let stats = dedup_targets(&mut targets, "signature");
    assert_eq!(stats.mode, "signature");
    assert_eq!(stats.collapsed, 49);
    assert_eq!(targets.len(), 1);
    assert_eq!(
        targets[0].url.as_str(),
        "https://ex.example/p?id=1",
        "the first listed URL is the surviving representative"
    );
    assert_eq!(
        stats.sample.len(),
        DEDUP_SAMPLE_LIMIT,
        "the log line quotes a bounded sample of what was dropped"
    );
    assert_eq!(stats.sample[0], "https://ex.example/p?id=2");
}

#[test]
fn signature_mode_keeps_distinct_endpoints_and_param_sets() {
    let mut targets = vec![
        target_at("https://ex.example/p?id=1"),
        target_at("https://ex.example/p?id=2&debug=1"), // extra param name
        target_at("https://ex.example/other?id=1"),     // other path
        target_at("https://other.example/p?id=1"),      // other host
        target_at("http://ex.example/p?id=1"),          // other scheme
    ];
    let stats = dedup_targets(&mut targets, "signature");
    assert_eq!(stats.collapsed, 0);
    assert_eq!(targets.len(), 5);
}

#[test]
fn signature_mode_ignores_param_order_and_default_port() {
    assert_eq!(
        sig("https://ex.example/p?a=1&b=2", "GET", None, &[]),
        sig("https://ex.example/p?b=9&a=8", "GET", None, &[]),
        "same name set in a different order is the same endpoint"
    );
    assert_eq!(
        sig("https://ex.example/p?a=1", "GET", None, &[]),
        sig("https://ex.example:443/p?a=1", "GET", None, &[]),
        "the scheme's default port must not split a signature"
    );
    assert_ne!(
        sig("https://ex.example/p?a=1", "GET", None, &[]),
        sig("https://ex.example:8443/p?a=1", "GET", None, &[]),
        "a non-default port is a different endpoint"
    );
    assert_ne!(
        sig("https://ex.example/p?a=1", "GET", None, &[]),
        sig("https://ex.example/p?a=1", "POST", None, &[]),
        "method is part of the signature"
    );
}

#[test]
fn signature_mode_counts_body_param_names() {
    // form-urlencoded: values differ, names don't.
    assert_eq!(
        sig("https://ex.example/p", "POST", Some("user=a&pw=1"), &[]),
        sig("https://ex.example/p", "POST", Some("user=b&pw=2"), &[]),
    );
    assert_ne!(
        sig("https://ex.example/p", "POST", Some("user=a"), &[]),
        sig("https://ex.example/p", "POST", Some("user=a&pw=1"), &[]),
        "an extra body param is an extra injection point"
    );
    // JSON: the fields that the JSON body miner probes.
    assert_eq!(
        sig("https://ex.example/p", "POST", Some(r#"{"q":"a"}"#), &[]),
        sig("https://ex.example/p", "POST", Some(r#"{"q":"zzz"}"#), &[]),
    );
    assert_ne!(
        sig("https://ex.example/p", "POST", Some(r#"{"q":"a"}"#), &[]),
        sig("https://ex.example/p", "POST", Some(r#"{"r":"a"}"#), &[]),
    );
    let json = |body| sig("https://ex.example/p", "POST", Some(body), &[]);
    let one = json(r#"{"user":{"name":"a","tags":["b"]}}"#);
    assert_eq!(one, json(r#"{"user":{"name":"c","tags":["d","e","f"]}}"#));
    assert_ne!(one, json(r#"{"user":{"mail":"a","tags":["b"]}}"#));
    assert_ne!(
        json(r#"{"fields":{"101":"a"}}"#),
        json(r#"{"fields":{"202":"a"}}"#)
    );
    // multipart: field names off the Content-Disposition lines.
    let multipart = |v: &str| {
        format!("--X\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\n{v}\r\n--X--\r\n")
    };
    let ct = [("Content-Type", "multipart/form-data; boundary=X")];
    assert_eq!(
        sig("https://ex.example/p", "POST", Some(&multipart("a")), &ct),
        sig("https://ex.example/p", "POST", Some(&multipart("b")), &ct),
    );
    assert!(
        sig("https://ex.example/p", "POST", Some(&multipart("a")), &ct).ends_with("|note"),
        "the multipart field name lands in the signature"
    );
}

#[test]
fn off_mode_keeps_every_input_line() {
    let mut targets = vec![
        target_at("https://ex.example/p?id=1"),
        target_at("https://ex.example/p?id=1"),
    ];
    let stats = dedup_targets(&mut targets, "off");
    assert_eq!(stats.mode, "off");
    assert_eq!(stats.collapsed, 0);
    assert_eq!(targets.len(), 2, "off must not drop even exact duplicates");
}

#[tokio::test]
async fn dedup_urls_signature_flows_through_resolve_targets() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--dedup-urls",
        "signature",
        "https://ex.example/p?id=1",
        "https://ex.example/p?id=2",
        "https://ex.example/q?id=1",
    ]);
    let resolved = resolve_targets(&args).await.expect("resolves");
    assert_eq!(resolved.targets.len(), 2);
    assert_eq!(resolved.dedup.mode, "signature");
    assert_eq!(resolved.dedup.collapsed, 1);
}

#[test]
fn exact_dedup_keeps_requests_that_differ_only_in_body() {
    // HAR / raw-http entries to one URL: the second POST's body parameters
    // were dropped before discovery, so `b` was never scanned.
    let post = |body: &str| {
        let mut t = target_at("http://h.example/api");
        t.method = "POST".to_string();
        t.data = Some(body.to_string());
        t
    };
    let mut targets = vec![post("a=1"), post("b=2"), post("a=1")];
    let stats = dedup_targets(&mut targets, "exact");
    assert_eq!(
        targets.len(),
        2,
        "different bodies stay, identical collapse"
    );
    assert_eq!(stats.collapsed, 1);

    // Drifting cookies / headers (a browser HAR repeating one URL) are not a
    // different request: they must not defeat the collapse.
    let mut with_cookie = post("a=1");
    with_cookie.cookies.push(("s".into(), "x".into()));
    let mut with_header = post("a=1");
    with_header.headers.push(("X-T".into(), "y".into()));
    let mut targets = vec![post("a=1"), with_cookie, with_header];
    dedup_targets(&mut targets, "exact");
    assert_eq!(targets.len(), 1);
}

#[tokio::test]
async fn dedup_urls_defaults_to_exact() {
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "https://ex.example/p?id=1",
        "https://ex.example/p?id=2",
    ]);
    let resolved = resolve_targets(&args).await.expect("resolves");
    assert_eq!(resolved.dedup.mode, "exact");
    assert_eq!(resolved.dedup.collapsed, 0);
    assert_eq!(
        resolved.targets.len(),
        2,
        "the default must keep the historical behavior"
    );
}

#[test]
fn signature_mode_prefers_a_representative_with_values() {
    // Recon dumps commonly list the stale valueless form first; that URL often
    // 404s, and letting it stand in for the family reports everything clean.
    let mut targets = vec![
        target_at("https://ex.example/p?id="),
        target_at("https://ex.example/p?id=42"),
        target_at("https://ex.example/p?id=43"),
    ];
    let stats = dedup_targets(&mut targets, "signature");
    assert_eq!(stats.collapsed, 2);
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].url.as_str(), "https://ex.example/p?id=42");
    assert!(
        stats
            .sample
            .contains(&"https://ex.example/p?id=".to_string()),
        "the demoted placeholder is reported as dropped: {:?}",
        stats.sample
    );
}

#[test]
fn signature_mode_keeps_a_valueless_representative_when_thats_all_there_is() {
    let mut targets = vec![
        target_at("https://ex.example/p?id="),
        target_at("https://ex.example/p?id="),
    ];
    let stats = dedup_targets(&mut targets, "signature");
    assert_eq!(stats.collapsed, 1);
    assert_eq!(targets[0].url.as_str(), "https://ex.example/p?id=");
}

#[test]
fn signature_mode_ignores_non_form_bodies() {
    // Running the form parser over XML would return the whole document as one
    // pseudo-name: no collapse, and a multi-KiB dedup key.
    let xml = |v: &str| format!("<order><item>{v}</item></order>");
    let ct = [("Content-Type", "application/xml")];
    assert_eq!(
        sig("https://ex.example/p", "POST", Some(&xml("a")), &ct),
        sig("https://ex.example/p", "POST", Some(&xml("b")), &ct),
        "an unparseable body contributes no names, so the endpoint decides"
    );
    assert!(
        sig("https://ex.example/p", "POST", Some(&xml("a")), &ct).ends_with('|'),
        "no body names in the key"
    );
}

#[test]
fn multipart_field_name_is_not_confused_by_filename() {
    let body = |name: &str| {
        format!(
            "--X\r\nContent-Disposition: form-data; filename=\"report.txt\"; name=\"{name}\"\r\n\r\nx\r\n--X--\r\n"
        )
    };
    let ct = [("Content-Type", "multipart/form-data; boundary=X")];
    let key = sig("https://ex.example/p", "POST", Some(&body("upload")), &ct);
    assert!(
        key.ends_with("|upload"),
        "the field name, not the filename, belongs in the key: {key}"
    );
    assert_ne!(
        key,
        sig("https://ex.example/p", "POST", Some(&body("avatar")), &ct),
        "different field names must not collapse"
    );
}

#[tokio::test]
async fn scope_filters_run_before_signature_dedup() {
    // The include filter must get to rule family members out first: otherwise
    // the representative picked here (`q=user`) is excluded afterwards and the
    // whole family — including the `q=admin` the operator asked for — is gone.
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--dedup-urls",
        "signature",
        "--include-url",
        "q=admin",
        "https://ex.example/p?q=user",
        "https://ex.example/p?q=admin",
    ]);
    let resolved = resolve_targets(&args).await.expect("resolves");
    assert_eq!(resolved.targets.len(), 1);
    assert_eq!(
        resolved.targets[0].url.as_str(),
        "https://ex.example/p?q=admin"
    );
    assert_eq!(
        resolved.dedup.collapsed, 0,
        "only one member survived scope"
    );
}

#[tokio::test]
async fn explicit_dedup_urls_flag_beats_an_unset_default() {
    // `dedup_urls` is an Option so config precedence can tell "unset" from an
    // explicit choice; the effective mode is read through `dedup_urls_mode`.
    let args = args_from(&["-i", "url", "-S", "https://ex.example/p?id=1"]);
    assert_eq!(args.dedup_urls, None);
    assert_eq!(args.dedup_urls_mode(), "exact");

    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--dedup-urls",
        "exact",
        "https://ex.example/p?id=1",
    ]);
    assert_eq!(args.dedup_urls.as_deref(), Some("exact"));
}

// ── target-list line shape (`target_list_lines`) ────────────────────

#[test]
fn target_list_lines_skips_blanks_and_comments() {
    let content = "https://a.example/\n\n   \n# a comment\n  https://b.example/  \n";
    assert_eq!(
        target_list_lines(content).collect::<Vec<_>>(),
        vec!["https://a.example/", "https://b.example/"]
    );
}

#[test]
fn target_list_lines_strips_a_leading_utf8_bom() {
    // `str::trim` leaves U+FEFF alone (it is not `White_Space`), so without an
    // explicit strip the first entry reaches the target parser as
    // `\u{feff}https://…` — a string with no parseable scheme.
    let content = "\u{feff}https://a.example/\nhttps://b.example/\n";
    assert_eq!(
        target_list_lines(content).collect::<Vec<_>>(),
        vec!["https://a.example/", "https://b.example/"]
    );
}

#[tokio::test]
async fn file_mode_ignores_a_leading_utf8_bom_in_the_list() {
    // A URL list saved by Notepad / Excel / PowerShell `Out-File` starts with a
    // BOM. It used to corrupt the *first* target only: the byte defeated the
    // scheme check, the fallback re-prefixed the whole string, and dalfox
    // scanned `http://http//a.example/…`. Every later line was fine, so the run
    // still exited 0 and the operator never heard that the first target was
    // never reached.
    let p = tmp_file(
        "bom-list",
        "\u{feff}https://a.example/?q=1\r\nhttps://b.example/?q=2\r\n",
    );
    let args = args_from(&["-i", "file", "-S", p.to_str().unwrap()]);
    let targets = resolve(&args).await.expect("resolves");
    let _ = std::fs::remove_file(&p);

    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].url.as_str(), "https://a.example/?q=1");
    assert_eq!(targets[1].url.as_str(), "https://b.example/?q=2");
}

// ── `-X/--method` against a target that carries its own method ──────

/// Like [`args_from`], but also records which flags the operator actually
/// typed, the way `main.rs` does from clap's `ArgMatches`. Needed by anything
/// that reads [`ScanArgs::was_explicit`]: the plain derive parse leaves
/// `explicit` empty (it is an `#[arg(skip)]` field), so a test built with
/// `args_from` can never tell an explicit flag from its default.
fn args_from_explicit(argv: &[&str]) -> ScanArgs {
    use clap::{CommandFactory, FromArgMatches};
    let mut full = Vec::with_capacity(argv.len() + 1);
    full.push("dalfox");
    full.extend_from_slice(argv);
    let matches = TestCli::command()
        .try_get_matches_from(full)
        .expect("test args should parse");
    let mut args = TestCli::from_arg_matches(&matches)
        .expect("test args should map")
        .scan;
    args.explicit = crate::cmd::scan::ExplicitArgs::from_matches(&matches);
    args
}

#[tokio::test]
async fn explicit_get_overrides_a_captured_raw_http_method() {
    // `-X GET` is the one method a `ScanArgs` also holds by default, so the old
    // `args.method != DEFAULT_METHOD` guard read it as "the operator said
    // nothing" and kept replaying the captured POST — writing to an endpoint the
    // operator explicitly asked to only read.
    let raw = "POST /login HTTP/1.1\r\nHost: raw.example\r\n\r\nu=a";
    let args = args_from_explicit(&["-i", "raw-http", "-S", "-X", "GET", raw]);
    let targets = resolve(&args).await.expect("raw http resolves");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].method, "GET");
}

#[tokio::test]
async fn explicit_get_overrides_a_method_embedded_in_the_target_line() {
    let args = args_from_explicit(&[
        "-i",
        "url",
        "-S",
        "-X",
        "GET",
        "POST https://example.com/?q=1",
    ]);
    let targets = resolve(&args).await.expect("resolves");
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].method, "GET");
}

#[tokio::test]
async fn absent_method_flag_keeps_a_captured_raw_http_method() {
    // The other half of the contract: without `-X`, an imported request keeps
    // the method it was captured with.
    let raw = "POST /login HTTP/1.1\r\nHost: raw.example\r\n\r\nu=a";
    let args = args_from_explicit(&["-i", "raw-http", "-S", raw]);
    let targets = resolve(&args).await.expect("raw http resolves");
    assert_eq!(targets[0].method, "POST");
}

#[tokio::test]
async fn non_cli_scan_args_still_override_with_a_non_default_method() {
    // Server / MCP build `ScanArgs` directly, so `explicit` is empty there. The
    // `!= DEFAULT_METHOD` half of the guard is what keeps their `method: "PUT"`
    // applying, and must not regress.
    let raw = "POST /login HTTP/1.1\r\nHost: raw.example\r\n\r\nu=a";
    let args = ScanArgs {
        input_type: "raw-http".to_string(),
        method: "PUT".to_string(),
        silence: true,
        targets: vec![raw.to_string()],
        ..Default::default()
    };
    assert!(args.explicit.is_empty());
    let targets = resolve(&args).await.expect("raw http resolves");
    assert_eq!(targets[0].method, "PUT");
}

// ── resolve_targets: unparsable target-list lines ───────────────────

#[tokio::test]
async fn file_mode_skips_unparsable_lines_and_keeps_the_rest() {
    // A recon dump (`gau`, `katana`, `waybackurls`) routinely carries a
    // `mailto:` / `android-app://` / truncated line next to the URLs. One of
    // those used to abort the whole run, so a 50k-URL list scanned nothing.
    let p = tmp_file(
        "mixed",
        "https://a.example/1\nftp://bad.example/x\nmailto:who@a.example\nhttps://a.example/2\n",
    );
    let args = args_from(&["-i", "file", "-S", p.to_str().unwrap()]);
    let resolved = resolve_targets(&args).await.expect("resolves");
    let _ = std::fs::remove_file(&p);
    assert_eq!(resolved.targets.len(), 2);
    assert_eq!(resolved.unparsable_lines, 2);
}

#[tokio::test]
async fn file_mode_with_only_unparsable_lines_is_a_parse_error() {
    // Nothing usable came out of the list: that is a malformed input file, not
    // an empty one, so it must not be reported as "No targets specified".
    let p = tmp_file("all-bad", "ftp://bad.example/x\nmailto:who@a.example\n");
    let args = args_from(&["-i", "file", "-S", p.to_str().unwrap()]);
    let err = resolve_targets(&args).await.err();
    let _ = std::fs::remove_file(&p);
    assert!(matches!(err, Some(ScanOutcome::Error)));
}

#[tokio::test]
async fn a_typed_target_that_does_not_parse_is_still_fatal() {
    // The leniency is for harvested list lines only. A target the operator
    // typed is the one thing they asked for; silently skipping it would report
    // a clean scan of nothing.
    let args = args_from(&["-i", "url", "-S", "ftp://bad.example/x"]);
    assert!(resolve(&args).await.is_err());
}

#[tokio::test]
async fn auto_mode_skips_unparsable_lines_from_a_list_file() {
    let p = tmp_file(
        "auto-mixed.txt",
        "https://a.example/1\nftp://bad.example/x\n",
    );
    let args = args_from(&["-S", p.to_str().unwrap()]);
    let resolved = resolve_targets(&args).await.expect("resolves");
    let _ = std::fs::remove_file(&p);
    assert_eq!(resolved.targets.len(), 1);
    assert_eq!(resolved.unparsable_lines, 1);
}

// ── resolve_targets: a path-shaped argument that isn't there ────────

#[tokio::test]
async fn auto_mode_missing_target_list_is_an_error_not_a_hostname() {
    // `parse_target` turns `./urls.txt` into `http://./urls.txt/`: the run
    // records one DNS failure as `skipped` and — with any other target
    // resolving — exits 0, reading as a clean scan of a list never opened.
    for arg in ["./does-not-exist.txt", "/tmp/dalfox-no-such-list.txt"] {
        let args = args_from(&["-S", "https://ok.example/", arg]);
        assert!(
            resolve(&args).await.is_err(),
            "{arg} should fail as a missing file"
        );
    }
}

#[tokio::test]
async fn auto_mode_missing_list_extension_is_an_error() {
    // No `./` prefix, but a known target-list extension and nothing on disk.
    // None of those extensions is a real TLD, so this can only be a typo.
    let args = args_from(&["-S", "dalfox-no-such-list.txt"]);
    assert!(resolve(&args).await.is_err());
}

#[tokio::test]
async fn auto_mode_bare_host_without_a_matching_file_stays_a_url() {
    // The guard must not swallow the ordinary `dalfox scan example.com` and
    // `dalfox scan example.com/a?b=1` forms.
    // `example.com/robots.txt` and `localhost/admin` carry a path separator
    // without a path *prefix*: there is no way to tell them from a relative
    // `lists/urls.txt` without guessing, so they keep the URL reading.
    for arg in [
        "example.com",
        "example.com/a?b=1",
        "127.0.0.1:8080",
        "example.com/robots.txt",
        "localhost/admin",
        // `.log` is a delegated gTLD as well as a list extension.
        "status.log",
    ] {
        let args = args_from(&["-S", arg]);
        let targets = resolve(&args).await.expect("host literal resolves");
        assert_eq!(targets.len(), 1, "{arg}");
        assert!(targets[0].url.host_str().is_some(), "{arg}");
    }
}

#[tokio::test]
async fn auto_mode_directory_named_like_a_host_stays_a_url() {
    // `wget -r example.com` / recon dumps leave `./example.com/` behind; that
    // directory is not a target list and must not turn the host into a fatal
    // "is not a regular file". Relative to the cwd, like the real invocation.
    let name = format!("dalfoxdirhost{}", std::process::id());
    std::fs::create_dir(&name).expect("create host-named dir");
    let args = args_from(&["-S", &name]);
    let got = resolve(&args).await;
    // A path-shaped directory argument keeps the explicit error.
    let tmp = std::env::temp_dir();
    let path_args = args_from(&["-S", tmp.to_str().unwrap()]);
    let path_got = resolve(&path_args).await;
    std::fs::remove_dir(&name).ok();
    assert_eq!(got.expect("bare-name dir resolves as a host").len(), 1);
    assert!(
        path_got.is_err(),
        "an absolute directory path stays an error"
    );
}

#[test]
fn stdin_is_only_skipped_for_cargo_test_binaries() {
    use std::path::Path;
    // Whatever layout the cargo that built this binary uses.
    let this = std::env::current_exe().expect("test binary path");
    assert!(is_test_harness_exe(Some(&this)), "{}", this.display());
    // cargo test binaries must not read the harness's stdin; a renamed or
    // symlinked dalfox must.
    for exe in [
        "/w/target/debug/deps/dalfox-1a2b3c",
        "/w/target/debug/build/dalfox/1a2b3c/out/dalfox-1a2b3c",
        "/w/target/debug/build/dalfox/1a2b3c/out/dalfox-1a2b3c.exe",
    ] {
        assert!(is_test_harness_exe(Some(Path::new(exe))), "{exe}");
    }
    for exe in [
        "/usr/local/bin/dx",
        "/w/target/debug/dalfox",
        "/opt/dalfox-linux-amd64",
        "/w/target/debug/build/dalfox/1a2b3c/out/dalfox",
        "/home/u/build/dalfox/3.3.0/out/dalfox",
        "/home/u/build/dalfox/3.3.0/out/dalfox-linux",
    ] {
        assert!(!is_test_harness_exe(Some(Path::new(exe))), "{exe}");
    }
    assert!(!is_test_harness_exe(None));
}

// ── --out-of-scope-file ─────────────────────────────────────────────

#[tokio::test]
async fn out_of_scope_file_that_cannot_be_read_is_fatal() {
    // Continuing means attacking every host the operator listed as off-limits,
    // and the old warning was invisible for json/jsonl/sarif and under -S.
    let args = args_from(&[
        "-i",
        "url",
        "-S",
        "--out-of-scope-file",
        "/tmp/dalfox-no-such-oos-file.txt",
        "https://example.com/",
    ]);
    assert!(resolve(&args).await.is_err());
}

// ── load_request_source: a missing path is not a document ───────────

#[tokio::test]
async fn har_mode_missing_file_reports_the_missing_file() {
    // Previously the path itself was handed to `parse_har`, which answered
    // "invalid HAR JSON: expected value at line 1 column 1".
    let args = args_from(&["-i", "har", "-S", "/tmp/dalfox-no-such-capture.har"]);
    assert!(resolve(&args).await.is_err());
}

#[tokio::test]
async fn raw_http_mode_missing_file_reports_the_missing_file() {
    let args = args_from(&["-i", "raw-http", "-S", "/tmp/dalfox-no-such-request.req"]);
    assert!(resolve(&args).await.is_err());
}

#[tokio::test]
async fn raw_http_literal_looser_than_the_detector_still_parses() {
    // `is_raw_http_request` wants a `HTTP/x.y` token and a known or uppercase
    // method; `parse_raw_http_request` accepts any method and treats the
    // version as optional. A multi-line value is a document either way — no
    // path carries a line break — so the missing-file guard must not reject it.
    for literal in [
        "purge /x HTTP/1.1\nHost: lit.example\n\n",
        "GET /x\nHost: lit.example\n\n",
    ] {
        let args = args_from(&["-i", "raw-http", "-S", literal]);
        let targets = resolve(&args).await.expect("literal parses");
        assert_eq!(targets.len(), 1, "{literal:?}");
        assert_eq!(targets[0].url.host_str(), Some("lit.example"));
    }
}

#[test]
fn load_request_source_rejects_a_path_that_is_neither_file_nor_document() {
    let args = args_from(&["-i", "url", "-S", "https://e.example/"]);
    assert!(
        load_request_source(
            "/tmp/dalfox-no-such-request.req",
            &args,
            &mut Vec::new(),
            DocumentKind::RawHttp,
        )
        .is_err()
    );
}

// ── file-read error codes ───────────────────────────────────────────

#[test]
fn only_a_real_cap_hit_reports_input_too_large() {
    use crate::cmd::error_codes;
    let cap = crate::utils::fs::read_bounded(std::path::Path::new("/dev/null"), 0, "target list");
    // `/dev/null` is a char device, not a regular file — a read error, not a cap.
    let not_a_file = cap.expect_err("char device is refused");
    assert_eq!(
        file_read_error_code(&not_a_file),
        error_codes::FILE_READ_ERROR
    );

    let p = tmp_file("cap", "0123456789");
    let over = crate::utils::fs::read_bounded(&p, 4, "target list")
        .expect_err("10 bytes over a 4-byte cap");
    let _ = std::fs::remove_file(&p);
    assert_eq!(file_read_error_code(&over), error_codes::INPUT_TOO_LARGE);

    let missing = crate::utils::fs::read_bounded(
        std::path::Path::new("/tmp/dalfox-no-such-file-at-all"),
        1024,
        "target list",
    )
    .expect_err("missing file");
    assert_eq!(file_read_error_code(&missing), error_codes::FILE_READ_ERROR);
}

#[test]
fn parse_errors_name_an_inline_document_instead_of_echoing_it() {
    // A piped HAR (or a raw-http literal) is the document itself: quoting it
    // back put the whole capture, credentials and terminal escapes included,
    // into the error.
    assert_eq!(
        source_name("{\"log\":{\"entries\":[]}}\n"),
        "<inline document>"
    );
    assert_eq!(source_name(&"x".repeat(600)), "<inline document>");
    assert_eq!(source_name("capture.har"), "capture.har");
}

#[test]
fn looks_like_form_urlencoded_accepts_name_value_pairs() {
    for data in ["a=1&b=2", "a="] {
        assert!(
            looks_like_form_urlencoded(data),
            "{data:?} should look like a form"
        );
    }
}

#[test]
fn looks_like_form_urlencoded_rejects_other_shapes() {
    for data in ["", "a=1&", "a=1&&b=2", "=1", "a", "a=1 b=2", "{\"a\":1}"] {
        assert!(
            !looks_like_form_urlencoded(data),
            "{data:?} should not look like a form"
        );
    }
}

// ── what an input holds is judged one by one ────────────────────────

const RAW: &str = "GET /raw?q=1 HTTP/1.1\r\nHost: raw.example\r\nAccept: */*\r\n\r\n";
const HAR: &str =
    r#"{"log":{"entries":[{"request":{"method":"GET","url":"https://har.example/?q=1"}}]}}"#;
const SPEC: &str = "openapi: 3.0.0
info:
  title: t
servers:
  - url: https://spec.example
paths:
  /pets:
    get:
      responses: {}
";
const POSTMAN: &str =
    r#"{"info":{"name":"c"},"item":[{"request":"https://postman.example/p?q=1"}]}"#;
const LIST: &str = "https://list.example/?q=1\n";

/// The hosts that `files` and `extra` arguments resolve to under `input_type`.
async fn hosts_of(input_type: &str, files: &[(&str, &str)], extra: &[&str]) -> Vec<String> {
    let paths: Vec<_> = files.iter().map(|(n, text)| tmp_file(n, text)).collect();
    let mut argv = vec!["-i", input_type, "-S"];
    argv.extend_from_slice(extra);
    argv.extend(paths.iter().map(|p| p.to_str().unwrap()));
    let got = resolve_targets(&args_from(&argv)).await;
    for p in &paths {
        let _ = std::fs::remove_file(p);
    }
    let got = got.unwrap_or_else(|_| panic!("{files:?} should resolve"));
    assert_eq!(got.unparsable_lines, 0, "{files:?}");
    assert_eq!(got.target_files, paths, "{files:?}");
    got.targets
        .iter()
        .map(|t| t.url.host_str().unwrap_or_default().to_string())
        .collect()
}

#[tokio::test]
async fn auto_and_file_mode_read_every_kind_of_document() {
    // A spec used to be read as a list: its keys became the hosts `paths`,
    // `get`, `servers`, …, and requests went to whatever answers there.
    for input_type in ["auto", "file"] {
        for (name, text, host) in [
            ("a.txt", RAW, "raw.example"),
            ("a.har", HAR, "har.example"),
            ("a.yaml", SPEC, "spec.example"),
            ("a.json", POSTMAN, "postman.example"),
            ("b.txt", LIST, "list.example"),
        ] {
            assert_eq!(
                hosts_of(input_type, &[(name, text)], &[]).await,
                [host],
                "-i {input_type} {name}"
            );
        }
    }
}

#[tokio::test]
async fn auto_mode_reads_inputs_of_different_kinds_together() {
    // One type for all arguments sent everything but the majority through the
    // list parser.
    let files = [
        ("a.har", HAR),
        ("a.txt", RAW),
        ("b.txt", LIST),
        ("a.yaml", SPEC),
        ("a.json", POSTMAN),
    ];
    assert_eq!(
        hosts_of("auto", &files, &["https://arg.example/?q=1"]).await,
        [
            "arg.example",
            "har.example",
            "raw.example",
            "list.example",
            "spec.example",
            "postman.example"
        ]
    );
}

#[tokio::test]
async fn auto_mode_reads_a_document_given_as_the_argument() {
    for (text, host) in [(RAW, "raw.example"), (HAR, "har.example")] {
        let targets = resolve(&args_from(&["-S", text])).await.expect("resolves");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url.host_str(), Some(host));
    }
}

#[tokio::test]
async fn a_list_of_request_lines_keeps_every_line() {
    let list = "GET https://a.example/?q=1 HTTP/1.1\nPOST https://b.example/ HTTP/1.1\n";
    assert_eq!(
        hosts_of("auto", &[("log.txt", list)], &[]).await,
        ["a.example", "b.example"]
    );
}

#[tokio::test]
async fn unknown_json_is_an_error_and_no_list_of_hosts() {
    // `{`, `}` and `"x"` all parse as hosts for the `url` crate.
    let p = tmp_file("pkg.json", "{\n \"a\": [\n  \"x\"\n ]\n}\n");
    let got = resolve(&args_from(&["-S", p.to_str().unwrap()])).await;
    let _ = std::fs::remove_file(&p);
    assert!(got.is_err());
}

#[tokio::test]
async fn auto_mode_method_without_its_url_is_an_error() {
    // `dalfox scan POST https://a.example/` scanned a host named `post`.
    let args = args_from(&["-S", "POST", "https://a.example/"]);
    assert!(resolve(&args).await.is_err());
}

#[tokio::test]
async fn stdin_argument_without_a_pipe_is_an_error() {
    for input_type in ["auto", "file", "raw-http", "har"] {
        let args = args_from(&["-i", input_type, "-S", "-"]);
        assert!(resolve(&args).await.is_err(), "-i {input_type} -");
    }
}

/// Files in the working directory named like a host, as `dalfox scan <name>`
/// finds them.
struct CwdFile(String);

impl CwdFile {
    fn new(ext: &str, contents: &[u8]) -> Self {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let seq = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let name = format!("dalfoxfile{}x{seq}.{ext}", std::process::id());
        std::fs::write(&name, contents).expect("write file");
        Self(name)
    }
}

impl Drop for CwdFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[tokio::test]
async fn auto_mode_host_wins_over_a_file_of_the_same_name() {
    // A binary in the way was a fatal read error, although the host was going
    // to win.
    for contents in [LIST.as_bytes(), b"\xff\xfe\x00binary"] {
        let file = CwdFile::new("example", contents);
        let targets = resolve(&args_from(&["-S", &file.0]))
            .await
            .expect("resolves");
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].url.host_str(), Some(file.0.as_str()));
    }
}

#[tokio::test]
async fn auto_mode_file_with_requests_wins_over_the_host() {
    let file = CwdFile::new("request", RAW.as_bytes());
    let targets = resolve(&args_from(&["-S", &file.0]))
        .await
        .expect("resolves");
    assert_eq!(targets[0].url.host_str(), Some("raw.example"));
    // A body that is no text: an error, not a scan of the host `….request`.
    let binary = CwdFile::new("request", &[RAW.as_bytes(), b"\xff\xfe"].concat());
    assert!(resolve(&args_from(&["-S", &binary.0])).await.is_err());
}

#[test]
fn a_missing_file_in_a_directory_that_exists_is_no_host() {
    // `src/` is there when the tests run.
    assert!(names_a_missing_file("src/no-such-urls.txt"));
    assert!(names_a_missing_file("src/cmd/no-such-urls.txt"));
    for host in [
        "no-such-dir/urls.txt",
        "src/admin",
        "example.com/robots.txt",
        "127.0.0.1:80/urls.txt",
    ] {
        assert!(!names_a_missing_file(host), "{host}");
    }
}
