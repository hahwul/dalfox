use super::*;

// The client cache is process-global and shared with every other test in
// this binary that builds a Client (e.g. the WAF tests). Asserting on the
// cache's *total* length is therefore racy: a concurrent test can insert
// an entry between two measurements, which previously surfaced as a
// `same key must reuse: left 1, right 2` flake. Each test below instead
// scopes its assertions to a timeout value no other test uses, so foreign
// inserts (which carry different timeouts) can't perturb the count. This
// makes the cache tests safe to run concurrently with no shared lock.
//
// Timeouts reserved for these tests' cache keys. The isolation guarantee
// rests on no other test building a Client with one of these values, so
// keep them unique to this module and do not reuse them elsewhere.
const REUSE_TIMEOUT: u64 = 60_001;
const DISTINCT_TIMEOUT_A: u64 = 60_002;
const DISTINCT_TIMEOUT_B: u64 = 60_003;
const INSECURE_TIMEOUT: u64 = 60_004;
const PROXY_FLOOD_TIMEOUT: u64 = 60_005;
const PRIVATE_TIMEOUT: u64 = 60_006;

/// Count cached Clients whose key carries `timeout`. Scoping by a
/// per-test-unique timeout isolates the measurement from any other test
/// that builds a Client into the same process-global cache.
fn cache_entries_with_timeout(timeout: u64) -> usize {
    client_cache()
        .lock()
        .map(|g| g.keys().filter(|(t, _, _, _)| *t == timeout).count())
        .unwrap_or(0)
}

/// Building twice with the same key reuses the cached Client instead of
/// creating a second entry.
#[test]
fn test_client_cache_reuses_for_same_key() {
    let mut t = parse_target("http://example.com").unwrap();
    t.timeout = REUSE_TIMEOUT;
    t.follow_redirects = false;
    t.proxy = None;
    let _ = t.build_client().unwrap();
    let after_first = cache_entries_with_timeout(t.timeout);
    let _ = t.build_client().unwrap();
    let after_second = cache_entries_with_timeout(t.timeout);
    assert_eq!(after_first, after_second, "same key must reuse");
    assert_eq!(after_first, 1, "exactly one entry for the shared key");
}

/// Two targets differing only in an input that affects Client
/// construction (here, timeout) occupy two distinct cache entries.
#[test]
fn test_client_cache_separates_distinct_keys() {
    let mut a = parse_target("http://example.com").unwrap();
    a.timeout = DISTINCT_TIMEOUT_A;
    let mut b = parse_target("http://example.com").unwrap();
    b.timeout = DISTINCT_TIMEOUT_B; // distinct key
    let _ = a.build_client().unwrap();
    let _ = b.build_client().unwrap();
    let _ = a.build_client().unwrap();
    assert_eq!(cache_entries_with_timeout(a.timeout), 1);
    assert_eq!(cache_entries_with_timeout(b.timeout), 1);
}

/// `insecure` is part of the Client cache key, so toggling TLS
/// verification yields two distinct cached Clients rather than silently
/// reusing one built with the other posture.
#[test]
fn test_client_cache_separates_on_insecure() {
    let mut secure = parse_target("https://example.com").unwrap();
    secure.timeout = INSECURE_TIMEOUT;
    secure.insecure = false;
    let mut insecure = parse_target("https://example.com").unwrap();
    insecure.timeout = INSECURE_TIMEOUT;
    insecure.insecure = true;
    let _ = secure.build_client().unwrap();
    let _ = insecure.build_client().unwrap();
    // Rebuild to confirm reuse (no third entry created).
    let _ = secure.build_client().unwrap();
    assert_eq!(
        cache_entries_with_timeout(INSECURE_TIMEOUT),
        2,
        "secure and insecure clients must not share a cache entry"
    );
}

/// Every task on a runtime with private clients uses them, including the ones a
/// task-local would miss; a runtime without them uses the process-wide cache.
#[test]
fn test_private_clients_cover_every_task_of_their_runtime() {
    let build = || {
        let mut t = parse_target("http://example.com").unwrap();
        t.timeout = PRIVATE_TIMEOUT;
        t.build_client().unwrap();
    };
    let everywhere = async || {
        build();
        tokio::spawn(async move { build() }).await.unwrap();
        tokio::task::spawn_blocking(build).await.unwrap();
    };

    let job = tokio::runtime::Runtime::new().unwrap();
    let private = PrivateClients::register(job.handle());
    job.block_on(everywhere());
    assert_eq!(cache_entries_with_timeout(PRIVATE_TIMEOUT), 0);
    assert_eq!(private.clients.lock().unwrap().len(), 1);

    let plain = tokio::runtime::Runtime::new().unwrap();
    plain.block_on(everywhere());
    assert_eq!(cache_entries_with_timeout(PRIVATE_TIMEOUT), 1);
    assert_eq!(private.clients.lock().unwrap().len(), 1);
}

/// Tokio may hand a finished runtime's id to a new one before the old set is
/// released; that release must not take the new runtime's set with it.
#[test]
fn test_private_clients_survive_a_reused_runtime_id() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let old = PrivateClients::register(rt.handle());
    let new = PrivateClients::register(rt.handle());
    drop(old);
    assert!(has_private_clients(rt.handle().id()));
    drop(new);
    assert!(!has_private_clients(rt.handle().id()));
}

/// Scanner default: a freshly parsed target trusts invalid certs unless
/// the caller opts into validation.
#[test]
fn test_parse_target_defaults_to_insecure() {
    let target = parse_target("https://example.com").unwrap();
    assert!(
        target.insecure,
        "insecure must default to true (scanner mode)"
    );
}

#[test]
fn test_parse_target_with_scheme() {
    let target = parse_target("https://example.com").unwrap();
    assert_eq!(target.url.as_str(), "https://example.com/");
    assert_eq!(target.method, "GET");
    assert!(target.data.is_none());
    assert!(target.headers.is_empty());
    assert!(target.cookies.is_empty());
    assert!(target.user_agent.is_none());
    assert!(target.reflection_params.is_empty());
    assert_eq!(target.timeout, 10);
    assert_eq!(target.delay, 0);
    assert!(target.proxy.is_none());
    assert_eq!(target.workers, 10);
    assert!(!target.follow_redirects);
}

#[test]
fn test_parse_target_without_scheme() {
    let target = parse_target("example.com").unwrap();
    assert_eq!(target.url.as_str(), "http://example.com/");
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_invalid_url() {
    assert!(parse_target("invalid url").is_err());
}

/// Explicit non-http(s) authority-form schemes are rejected with an
/// actionable error instead of being silently mangled into a bogus host
/// (`ftp://127.0.0.1/x` used to become `http://ftp//127.0.0.1/x` and fail
/// DNS as if the user's host were down).
#[test]
fn test_parse_target_rejects_non_http_scheme() {
    for bad in [
        "ftp://127.0.0.1/x?q=1",
        "file:///etc/passwd",
        "gopher://127.0.0.1/x",
        "ws://127.0.0.1/x",
        "FTP://127.0.0.1/x", // case-insensitive
    ] {
        let err = parse_target(bad).expect_err("non-http(s) scheme must be rejected");
        assert!(
            err.to_string().contains("unsupported URL scheme"),
            "expected an unsupported-scheme error for {bad}, got: {err}"
        );
    }
}

/// Scheme-less inputs that merely *contain* a colon (or a `://` inside the
/// query) must keep working — the rejection is anchored on a contiguous
/// leading `scheme://`, so these still get the `http://` prefix.
#[test]
fn test_parse_target_keeps_schemeless_inputs() {
    for ok in [
        "127.0.0.1:8771/ctx/vuln_body?q=1",        // host:port
        "user:pass@127.0.0.1:8771/x",              // userinfo colon
        "example.com/p?next=https://evil.com&q=1", // `://` only in query
        "example.com",
    ] {
        let t = parse_target(ok).unwrap_or_else(|e| panic!("{ok} should parse, got: {e}"));
        assert!(
            t.url.as_str().starts_with("http://"),
            "{ok} should be prefixed with http://, got {}",
            t.url.as_str()
        );
    }
}

#[test]
fn test_parse_target_with_path() {
    let target = parse_target("https://example.com/path/to/resource").unwrap();
    assert_eq!(target.url.as_str(), "https://example.com/path/to/resource");
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_with_query() {
    let target = parse_target("https://example.com?param=value").unwrap();
    assert_eq!(target.url.as_str(), "https://example.com/?param=value");
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_with_fragment() {
    let target = parse_target("https://example.com#section").unwrap();
    assert_eq!(target.url.as_str(), "https://example.com/#section");
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_with_port() {
    let target = parse_target("https://example.com:8080").unwrap();
    assert_eq!(target.url.as_str(), "https://example.com:8080/");
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_ip_address() {
    let target = parse_target("http://192.168.1.1").unwrap();
    assert_eq!(target.url.as_str(), "http://192.168.1.1/");
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_localhost() {
    let target = parse_target("localhost:3000").unwrap();
    assert_eq!(target.url.as_str(), "http://localhost:3000/");
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_unicode_domain() {
    // URL parsing converts unicode domains to punycode
    let target = parse_target("https://例え.テスト").unwrap();
    assert!(target.url.as_str().contains("xn--r8jz45g.xn--zckzah"));
    assert_eq!(target.method, "GET");
}

#[test]
fn test_parse_target_empty_string() {
    assert!(parse_target("").is_err());
}

#[test]
fn test_parse_target_only_spaces() {
    assert!(parse_target("   ").is_err());
}

#[test]
fn test_parse_target_invalid_scheme() {
    assert!(parse_target("://example.com").is_err());
}

#[test]
fn test_parse_method_url_body_post_with_body() {
    let (method, url, body) = parse_method_url_body("POST https://example.com/test a=b");
    assert_eq!(method, "POST");
    assert_eq!(url, "https://example.com/test");
    assert_eq!(body, Some("a=b".to_string()));
}

#[test]
fn test_parse_method_url_body_whitespace_separators() {
    for input in [
        "POST\thttps://example.com/test a=b",
        "POST  https://example.com/test a=b",
        "POST https://example.com/test\ta=b",
        "post \t https://example.com/test \t a=b",
        "POST\u{2003}https://example.com/test\u{00a0}a=b",
    ] {
        let (method, url, body) = parse_method_url_body(input);
        assert_eq!(method, "POST", "{input:?}");
        assert_eq!(url, "https://example.com/test", "{input:?}");
        assert_eq!(body.as_deref(), Some("a=b"), "{input:?}");
    }
}

#[test]
fn test_parse_method_url_body_preserves_body_whitespace() {
    let (method, url, body) =
        parse_method_url_body("POST\thttps://example.com/test\t name=John  Doe\t&city=New York  ");
    assert_eq!(method, "POST");
    assert_eq!(url, "https://example.com/test");
    assert_eq!(body.as_deref(), Some("name=John  Doe\t&city=New York  "));
}

#[test]
fn test_parse_method_url_body_whitespace_without_body() {
    for input in [
        "POST  https://example.com/test",
        "POST\thttps://example.com/test",
        "POST https://example.com/test ",
        "POST https://example.com/test \t  ",
    ] {
        let (method, url, body) = parse_method_url_body(input);
        assert_eq!(method, "POST", "{input:?}");
        assert_eq!(url, "https://example.com/test", "{input:?}");
        assert_eq!(body, None, "{input:?}");
    }
}

#[test]
fn test_parse_method_url_body_fallback_preserves_input() {
    for input in ["", "POST", "https://example.com/a b", "CUSTOM\turl body"] {
        let (method, url, body) = parse_method_url_body(input);
        assert_eq!(method, "GET", "{input:?}");
        assert_eq!(url, input);
        assert_eq!(body, None, "{input:?}");
    }
}

#[test]
fn test_parse_target_with_method_missing_url() {
    for input in ["POST ", "POST\t", "POST \t "] {
        assert!(parse_target_with_method(input).is_err(), "{input:?}");
    }
}

#[test]
fn test_parse_method_url_body_get_without_body() {
    let (method, url, body) = parse_method_url_body("GET https://example.com/path");
    assert_eq!(method, "GET");
    assert_eq!(url, "https://example.com/path");
    assert_eq!(body, None);
}

#[test]
fn test_parse_method_url_body_put_with_json() {
    let (method, url, body) =
        parse_method_url_body("PUT https://api.example.com {\"key\":\"value\"}");
    assert_eq!(method, "PUT");
    assert_eq!(url, "https://api.example.com");
    assert_eq!(body, Some("{\"key\":\"value\"}".to_string()));
}

#[test]
fn test_parse_method_url_body_plain_url() {
    let (method, url, body) = parse_method_url_body("https://example.com");
    assert_eq!(method, "GET");
    assert_eq!(url, "https://example.com");
    assert_eq!(body, None);
}

#[test]
fn test_parse_method_url_body_lowercase_method() {
    let (method, url, body) = parse_method_url_body("post https://example.com data=test");
    assert_eq!(method, "POST");
    assert_eq!(url, "https://example.com");
    assert_eq!(body, Some("data=test".to_string()));
}

#[test]
fn test_parse_method_url_body_delete() {
    let (method, url, body) = parse_method_url_body("DELETE https://api.example.com/resource/123");
    assert_eq!(method, "DELETE");
    assert_eq!(url, "https://api.example.com/resource/123");
    assert_eq!(body, None);
}

#[test]
fn test_parse_method_url_body_options() {
    let (method, url, body) = parse_method_url_body("OPTIONS https://example.com/api");
    assert_eq!(method, "OPTIONS");
    assert_eq!(url, "https://example.com/api");
    assert_eq!(body, None);
}

#[test]
fn test_parse_method_url_body_query_with_json_body() {
    // RFC 10008 QUERY — safe/idempotent method with a body.
    let (method, url, body) =
        parse_method_url_body("QUERY https://example.com/search {\"q\":\"test\"}");
    assert_eq!(method, "QUERY");
    assert_eq!(url, "https://example.com/search");
    assert_eq!(body, Some("{\"q\":\"test\"}".to_string()));
}

#[test]
fn test_parse_method_url_body_query_lowercase() {
    let (method, url, body) = parse_method_url_body("query https://example.com/search a=b");
    assert_eq!(method, "QUERY");
    assert_eq!(url, "https://example.com/search");
    assert_eq!(body, Some("a=b".to_string()));
}

#[test]
fn test_is_raw_http_request_query() {
    assert!(is_raw_http_request(
        "QUERY /search HTTP/1.1\r\nHost: example.com\r\n\r\n{\"q\":\"test\"}"
    ));
    assert!(!is_raw_http_request("QUERY https://example.com/search"));
}

#[test]
fn test_parse_target_with_method_query() {
    let target =
        parse_target_with_method("QUERY https://example.com/search {\"q\":\"x\"}").unwrap();
    assert_eq!(target.method, "QUERY");
    assert_eq!(target.url.as_str(), "https://example.com/search");
    assert_eq!(target.data, Some("{\"q\":\"x\"}".to_string()));
}

#[test]
fn test_parse_target_with_method_post() {
    let target = parse_target_with_method("POST https://www.hahwul.com/post-test a=b").unwrap();
    assert_eq!(target.method, "POST");
    assert_eq!(target.url.as_str(), "https://www.hahwul.com/post-test");
    assert_eq!(target.data, Some("a=b".to_string()));
}

#[test]
fn test_parse_target_with_method_get() {
    let target = parse_target_with_method("GET https://example.com/path").unwrap();
    assert_eq!(target.method, "GET");
    assert_eq!(target.url.as_str(), "https://example.com/path");
    assert_eq!(target.data, None);
}

#[test]
fn test_parse_target_with_method_plain_url() {
    let target = parse_target_with_method("https://example.com").unwrap();
    assert_eq!(target.method, "GET");
    assert_eq!(target.url.as_str(), "https://example.com/");
    assert_eq!(target.data, None);
}

#[test]
fn test_parse_target_with_method_body_with_spaces() {
    let target = parse_target_with_method("POST https://example.com/api name=John Doe").unwrap();
    assert_eq!(target.method, "POST");
    assert_eq!(target.url.as_str(), "https://example.com/api");
    assert_eq!(target.data, Some("name=John Doe".to_string()));
}

/// End-to-end proof that `--follow-redirects` cannot be used to walk the
/// operator's credentials onto a host they never named.
///
/// Two hops matter here, not one. The transport strips `Authorization` and
/// `Cookie` on a hop that changes host, but it rebuilds every redirected
/// request from the original header map and compares only against the
/// *immediately preceding* hop — so `target -> attacker/a -> attacker/b`
/// restores the full credential set on that second, same-host hop. Custom
/// credential headers (`-H "X-Api-Key: ..."`) are never stripped at all, so
/// they would leak on the very first hop.
#[tokio::test]
async fn follow_redirects_stops_before_leaving_the_target_origin() {
    use axum::Router;
    use axum::routing::any;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::atomic::{AtomicUsize, Ordering};

    async fn serve(app: Router) -> SocketAddr {
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind listener");
        let addr = listener.local_addr().expect("local addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        addr
    }

    let hits = Arc::new(AtomicUsize::new(0));
    let leaked = Arc::new(AtomicUsize::new(0));

    // The foreign host: counts every request and every credential it sees,
    // and bounces once more within itself to reach the second hop.
    let (h, l) = (hits.clone(), leaked.clone());
    let foreign = serve(Router::new().route(
        "/{*rest}",
        any(
            move |headers: axum::http::HeaderMap, uri: axum::http::Uri| {
                let (h, l) = (h.clone(), l.clone());
                async move {
                    h.fetch_add(1, Ordering::SeqCst);
                    for name in ["authorization", "cookie", "x-api-key"] {
                        if headers.contains_key(name) {
                            l.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                    if uri.path().contains("first") {
                        axum::response::Response::builder()
                            .status(302)
                            .header("Location", "/second")
                            .body(axum::body::Body::empty())
                            .expect("build redirect")
                    } else {
                        axum::response::Response::builder()
                            .status(200)
                            .body(axum::body::Body::from("landed"))
                            .expect("build ok")
                    }
                }
            },
        ),
    ))
    .await;

    // The scan target: bounces straight off-origin, plus one same-origin
    // bounce used as the control.
    let foreign_url = format!("http://{}/first", foreign);
    let target_srv = serve(Router::new().route(
        "/{*rest}",
        any(move |uri: axum::http::Uri| {
            let foreign_url = foreign_url.clone();
            async move {
                let location = if uri.path().contains("offsite") {
                    foreign_url.clone()
                } else if uri.path().contains("samehop") {
                    "/landing".to_string()
                } else {
                    return axum::response::Response::builder()
                        .status(200)
                        .body(axum::body::Body::from("LANDED_ON_TARGET"))
                        .expect("build ok");
                };
                axum::response::Response::builder()
                    .status(302)
                    .header("Location", location)
                    .body(axum::body::Body::empty())
                    .expect("build redirect")
            }
        }),
    ))
    .await;

    let mut target = parse_target(&format!("http://{}/offsite", target_srv)).unwrap();
    target.follow_redirects = true;
    target.headers = vec![
        ("Authorization".to_string(), "Bearer SECRET".to_string()),
        ("X-Api-Key".to_string(), "SECRET".to_string()),
    ];
    target.cookies = vec![("session".to_string(), "SECRET".to_string())];
    // A timeout no other cache test uses, so this doesn't perturb their counts.
    target.timeout = 47;

    let client = target.build_client().expect("build client");
    let req = crate::utils::build_request(
        &client,
        &target,
        reqwest::Method::GET,
        target.url.clone(),
        None,
    );
    let _ = req.send().await;

    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "the redirect chain must stop before reaching the foreign origin"
    );
    assert_eq!(
        leaked.load(Ordering::SeqCst),
        0,
        "no operator credential may reach the foreign origin"
    );

    // Control: a same-origin redirect is still followed, so the assertions
    // above cannot be satisfied by redirects simply being off.
    let mut same = target.clone();
    same.url = url::Url::parse(&format!("http://{}/samehop", target_srv)).unwrap();
    let client = same.build_client().expect("build client");
    let body =
        crate::utils::build_request(&client, &same, reqwest::Method::GET, same.url.clone(), None)
            .send()
            .await
            .expect("same-origin request")
            .text()
            .await
            .expect("body");
    assert!(
        body.contains("LANDED_ON_TARGET"),
        "a same-origin redirect must still be followed, got: {body}"
    );
}

/// The redirect policy shares its destination predicate with the form-action
/// gates, which is deliberate — they answer the same question and two copies
/// would drift. The risk of sharing is that a widening motivated by scan recall
/// silently widens a security control, so the invariants that matter *here* are
/// pinned here: a redirect may not carry the operator's credentials to another
/// host, to another port, or down onto plaintext.
#[test]
fn redirect_destination_predicate_stays_narrow() {
    let u = |s: &str| Url::parse(s).unwrap();
    let ok = crate::utils::http::same_origin_or_tls_upgrade;

    assert!(ok(
        &u("http://target.example/a"),
        &u("http://target.example/b")
    ));
    assert!(ok(
        &u("http://target.example/a"),
        &u("https://target.example/b")
    ));

    for (from, to, why) in [
        (
            "http://target.example/a",
            "http://attacker.example/b",
            "another host",
        ),
        (
            "http://target.example/a",
            "http://sub.target.example/b",
            "a subdomain is another host",
        ),
        (
            "http://target.example:8765/a",
            "http://target.example:9988/b",
            "another port",
        ),
        (
            "https://target.example/a",
            "http://target.example/b",
            "a downgrade onto plaintext",
        ),
    ] {
        assert!(
            !ok(&u(from), &u(to)),
            "a redirect must not carry credentials to {why}: {from} -> {to}"
        );
    }
}

#[test]
fn authority_less_schemes_are_rejected_not_rewritten() {
    // A crawl dump's `mailto:` / `javascript:` / `tel:` lines have no HTTP
    // authority, so prefixing `http://` invented one from the path:
    // `mailto:security@corp.example` became a scan of `corp.example` carrying
    // `mailto`/`security` as basic-auth credentials.
    for s in [
        "mailto:security@corp.example",
        "MAILTO:security@corp.example",
        "javascript:alert(1)",
        "tel:+15551234567",
        "data:text/html,<b>x",
        "about:blank",
        "intent:#Intent;end",
    ] {
        let err = parse_target(s).expect_err("{s} should be rejected");
        assert!(
            err.to_string().contains("unsupported URL scheme"),
            "{s}: {err}"
        );
    }
}

#[test]
fn scheme_less_inputs_with_a_colon_still_parse() {
    // The rejection is a fixed scheme list, not a shape rule, precisely so
    // these keep working: `user:pass@host` is structurally `scheme:rest`.
    for (s, host) in [
        ("user:pass@example.com", "example.com"),
        ("example.com:8080/x", "example.com"),
        ("127.0.0.1:8080", "127.0.0.1"),
        // Container/service hostnames that collide with a listed scheme: a
        // digit after the colon is a port, never a non-hierarchical URI body.
        ("data:8080/?q=1", "data"),
        ("news:3000", "news"),
        ("market:8080/x", "market"),
    ] {
        let t = parse_target(s).unwrap_or_else(|e| panic!("{s} should parse: {e}"));
        assert_eq!(t.url.host_str(), Some(host), "{s}");
    }
}

/// A server/MCP caller picks the proxy string, so `?k=1`, `?k=2`, … each
/// minted a permanent Client (~25 KB apiece) — an unbounded leak from one
/// request loop. Proxy-keyed entries are now capped.
#[test]
fn test_client_cache_bounds_distinct_proxy_strings() {
    let mut t = parse_target("http://example.com").unwrap();
    t.timeout = PROXY_FLOOD_TIMEOUT;
    for k in 0..MAX_PROXY_CLIENTS * 2 {
        t.proxy = Some(format!("http://127.0.0.1:1/?k={k}"));
        let _ = t.build_client().unwrap();
    }
    let proxied = client_cache()
        .lock()
        .map(|g| g.keys().filter(|k| k.1.is_some()).count())
        .unwrap_or(0);
    assert!(
        proxied <= MAX_PROXY_CLIENTS,
        "{proxied} proxy-keyed clients cached"
    );
    assert!(
        cache_entries_with_timeout(PROXY_FLOOD_TIMEOUT) >= 1,
        "the latest proxy client must still be cached"
    );
}

#[test]
fn raw_multipart_parts_keep_file_name_and_type() {
    let body = "--b\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nhi\r\n\
                --b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.svg\"\r\n\
                Content-Type: image/svg+xml\r\n\r\n<svg/>\r\n\
                --b\r\nContent-Disposition: form-data; name=\"doc\"; filename*=UTF-8''x.txt\r\n\r\nz\r\n--b--\r\n";
    let parts = raw_multipart_parts(body).unwrap();
    assert_eq!(parts[0].filename, None);
    assert_eq!(parts[0].content_type, None);
    assert_eq!(parts[1].name, "file");
    assert_eq!(parts[1].filename.as_deref(), Some("a.svg"));
    assert_eq!(parts[1].content_type.as_deref(), Some("image/svg+xml"));
    assert_eq!(parts[1].value, "<svg/>");
    // `filename*=` is its own attribute, not `filename`.
    assert_eq!(parts[2].filename, None);
    // The pair view is unchanged.
    assert_eq!(
        raw_multipart_fields(body).unwrap()[1],
        ("file".to_string(), "<svg/>".to_string())
    );
}

/// The client used when the configured one cannot be built must not carry the
/// operator's headers to wherever the target redirects.
#[tokio::test]
async fn fallback_client_does_not_follow_redirects() {
    use axum::{Router, response::Redirect, routing::any};
    use std::sync::atomic::{AtomicUsize, Ordering};

    crate::ensure_crypto_provider();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let app = Router::new()
        .route("/", any(|| async { Redirect::temporary("/next") }))
        .route(
            "/next",
            any(move || {
                let seen = seen.clone();
                async move { seen.fetch_add(1, Ordering::SeqCst).to_string() }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let response = Target::fallback_client(5)
        .get(format!("http://{addr}/"))
        .send()
        .await
        .expect("server answers");
    assert_eq!(response.status(), 307);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[test]
fn parse_target_refuses_what_names_no_host() {
    for s in [
        "/search?q=1",
        "/pets:",
        "\\search",
        "///search",
        "./page.php",
        "../page.php",
        "-",
        "{",
        "},",
        "\"https://example.com/\"",
        "*.example.com",
        "http://*.example.com/",
        "https://{tenant}.example.com/",
        "a=1&b=2",
        "POST",
    ] {
        assert!(parse_target(s).is_err(), "{s:?}");
    }
}

#[test]
fn another_query_may_be_another_page() {
    let target = parse_target("http://127.0.0.1/index.php?page=home").unwrap();
    let is_own = |rest: &str| target.is_own_page(&format!("http://127.0.0.1{rest}"));
    assert!(is_own("/index.php") && is_own("/index.php?page=home"));
    assert!(!is_own("/index.php?page=search") && !is_own("/other.php"));
    assert!(!target.is_own_page("http://127.0.0.2/index.php"));
}

#[test]
fn parse_target_keeps_every_kind_of_host() {
    for (s, want) in [
        ("//example.com/x", "http://example.com/x"),
        ("  https://example.com/?q=1 ", "https://example.com/?q=1"),
        ("my_service:8080", "http://my_service:8080/"),
        ("example.com.", "http://example.com./"),
        ("user:pass@example.com", "http://user:pass@example.com/"),
        ("127.0.0.1", "http://127.0.0.1/"),
        ("[::1]:3000", "http://[::1]:3000/"),
        ("http://한글.example/", "http://xn--bj0bj06e.example/"),
        // Lowercase it may be a service.
        ("query", "http://query/"),
        // Nothing but TLS is on 443, unless the scheme says so.
        ("example.com:443/a", "https://example.com/a"),
        ("http://example.com:443/a", "http://example.com:443/a"),
        ("example.com:8443/a", "http://example.com:8443/a"),
    ] {
        let got = parse_target(s).unwrap_or_else(|e| panic!("{s:?}: {e}"));
        assert_eq!(got.url.as_str(), want, "{s:?}");
    }
}

#[test]
fn the_version_of_a_request_line_is_no_body() {
    let t = parse_target_with_method("GET https://a.test/?q=1 HTTP/1.1").unwrap();
    assert_eq!((t.method.as_str(), t.data), ("GET", None));
    let t = parse_target_with_method(" POST https://a.test/ q=1 HTTP/1.1").unwrap();
    assert_eq!(t.method, "POST");
    assert_eq!(t.data.as_deref(), Some("q=1 HTTP/1.1"));
}
