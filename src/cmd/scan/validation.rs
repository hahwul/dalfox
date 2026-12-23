//! Argument range-checking and input-shape heuristics: numeric arg
//! validation, the URL-vs-file-path tiebreak, target-list extension
//! detection, and out-of-scope domain matching. Pure functions, no I/O.

use super::args::{
    CLI_MAX_DELAY_MS, CLI_MAX_RATE_LIMIT, CLI_MAX_RETRIES, CLI_MAX_RETRY_DELAY_MS,
    CLI_MAX_SCAN_TIMEOUT_SECS, CLI_MAX_TIMEOUT_SECS, CLI_MAX_WORKERS, ScanArgs,
};

/// Check if a domain matches an out-of-scope pattern. `*` matches any run of
/// characters (`127.0.0.*`, `*.example.*`); a leading `*.` also matches the
/// bare apex, so `*.example.com` covers `example.com` and every subdomain but
/// not `notexample.com`. Matching a `*` literally would make such a pattern
/// exclude nothing, and the scan would hit the hosts it names.
///
/// Both sides drop one trailing `.` and IPv6 brackets first, since
/// `Url::host_str()` keeps them (`localhost.`, `[::1]`).
pub(crate) fn domain_matches_pattern(host: &str, pattern: &str) -> bool {
    let host = normalize_host(host);
    let pattern = normalize_host(pattern);
    glob_match(&host, &pattern)
        || pattern
            .strip_prefix("*.")
            .is_some_and(|apex| glob_match(&host, apex))
}

fn normalize_host(s: &str) -> String {
    let s = s.strip_suffix('.').unwrap_or(s);
    let s = s
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(s);
    // Compare through `Url`'s own host serializer, so every spelling of one
    // host meets: IPv6 (`0:0:0:0:0:0:0:1` → `::1`, mapped `::ffff:7f00:1` in
    // hex), IPv4 shorthand (`127.1`, `0x7f.0.0.1`) and IDNA (`bücher` →
    // `xn--bcher-kva`). A glob is not a host, so it is only lowercased.
    if !s.contains('*') {
        let bracketed = if s.contains(':') {
            format!("[{s}]")
        } else {
            s.to_string()
        };
        if let Ok(host) = url::Host::parse(&bracketed) {
            let h = host.to_string();
            return h.trim_start_matches('[').trim_end_matches(']').to_string();
        }
    }
    s.to_lowercase()
}

/// `*`-only glob: `*` matches any run of characters, everything else itself.
fn glob_match(text: &str, pattern: &str) -> bool {
    let mut parts = pattern.split('*');
    let Some(mut rest) = text.strip_prefix(parts.next().unwrap_or_default()) else {
        return false;
    };
    let mut parts: Vec<&str> = parts.collect();
    // No `*` at all: the prefix must have been the whole text.
    let Some(last) = parts.pop() else {
        return rest.is_empty();
    };
    for part in parts {
        match rest.find(part) {
            Some(i) => rest = &rest[i + part.len()..],
            None => return false,
        }
    }
    rest.ends_with(last)
}

/// Range-check numeric scan args before launching any network work.
///
/// The original failure mode was a config file or CLI flag carrying a
/// nonsense value (e.g. `workers: 0`, `max_targets_per_host: 0`,
/// `timeout: 9999999`) that produced cryptic mid-scan failures —
/// truncating the entire target group, deadlocking on a 0-permit
/// semaphore, or hanging on an absurd timeout — long after the user
/// had already invested time in mining/discovery.
///
/// Returns `Err(message)` when invalid; the caller emits it as an
/// `INVALID_INPUT_TYPE` error and exits.
pub(crate) fn validate_numeric_args(args: &ScanArgs) -> std::result::Result<(), String> {
    if args.workers == 0 {
        return Err("--workers must be at least 1".to_string());
    }
    if args.workers > CLI_MAX_WORKERS {
        return Err(format!(
            "--workers must be at most {} (got {})",
            CLI_MAX_WORKERS, args.workers
        ));
    }
    if args.timeout == 0 {
        return Err("--timeout must be at least 1 second".to_string());
    }
    if args.timeout > CLI_MAX_TIMEOUT_SECS {
        return Err(format!(
            "--timeout must be at most {} seconds (got {})",
            CLI_MAX_TIMEOUT_SECS, args.timeout
        ));
    }
    if args.delay > CLI_MAX_DELAY_MS {
        return Err(format!(
            "--delay must be at most {} ms (got {})",
            CLI_MAX_DELAY_MS, args.delay
        ));
    }
    // `--scan-timeout` (0 = disabled) feeds `Instant::now() + Duration::from_secs`
    // in the per-target cap; an unbounded value can overflow that add and panic
    // the scan task. Range-check it like every other duration arg so an absurd
    // value fails fast with a clear message instead of a mid-scan panic.
    if args.scan_timeout > CLI_MAX_SCAN_TIMEOUT_SECS {
        return Err(format!(
            "--scan-timeout must be at most {} seconds (got {}); use 0 to disable",
            CLI_MAX_SCAN_TIMEOUT_SECS, args.scan_timeout
        ));
    }
    // The rate-limit / retry caps below intentionally reuse
    // `INVALID_INPUT_TYPE`, the same code every other numeric range check in
    // this function emits (workers, timeout, delay, …). Keeping one code for
    // "a numeric arg was out of range" means structured-output (JSON/JSONL/
    // SARIF) consumers can match a single, stable category for all of them
    // rather than a per-flag taxonomy; the human-facing message carries the
    // specific flag and bound.
    if args.rate_limit > CLI_MAX_RATE_LIMIT {
        return Err(format!(
            "--rate-limit must be at most {} req/sec (got {}); use 0 for unlimited",
            CLI_MAX_RATE_LIMIT, args.rate_limit
        ));
    }
    if args.retries > CLI_MAX_RETRIES {
        return Err(format!(
            "--retries must be at most {} (got {})",
            CLI_MAX_RETRIES, args.retries
        ));
    }
    if args.sxss_retries > crate::cmd::scan::CLI_MAX_SXSS_RETRIES {
        return Err(format!(
            "--sxss-retries must be at most {} (got {}); the re-check backoff is 500ms × attempt, so the total wait grows quadratically",
            crate::cmd::scan::CLI_MAX_SXSS_RETRIES,
            args.sxss_retries
        ));
    }
    if let Some(wait) = args.oob.blind_oob_wait
        && wait > crate::cmd::scan::CLI_MAX_BLIND_OOB_WAIT_SECS
    {
        return Err(format!(
            "--blind-oob-wait must be at most {} seconds (got {}); use 0 for no end-of-scan wait",
            crate::cmd::scan::CLI_MAX_BLIND_OOB_WAIT_SECS,
            wait
        ));
    }
    if args.retry_delay > CLI_MAX_RETRY_DELAY_MS {
        return Err(format!(
            "--retry-delay must be at most {} ms (got {})",
            CLI_MAX_RETRY_DELAY_MS, args.retry_delay
        ));
    }
    if args.max_concurrent_targets == 0 {
        return Err("--max-concurrent-targets must be at least 1".to_string());
    }
    if args.max_targets_per_host == 0 {
        return Err("--max-targets-per-host must be at least 1".to_string());
    }
    if !(0.0..=1.0).contains(&args.waf_min_confidence) || args.waf_min_confidence.is_nan() {
        return Err(format!(
            "--waf-min-confidence must be in 0.0..=1.0 (got {})",
            args.waf_min_confidence
        ));
    }
    // `--ignore-return` is an exact match against the response status, so a
    // value outside the HTTP status range (a typo like `4040`, or `0`) is
    // accepted and silently never matches. Runs after the config merge, so
    // this also covers the `ignore_return` config key.
    if let Some(code) = args
        .ignore_return
        .iter()
        .find(|c| !(100..=599).contains(*c))
    {
        return Err(format!(
            "--ignore-return {} is not an HTTP status code (100-599)",
            code
        ));
    }
    Ok(())
}

/// Proxy URL schemes reqwest can actually route through.
///
/// `reqwest::Proxy::all` accepts *any* string that parses as a URL with a host,
/// but hyper-util's proxy matcher silently drops every scheme outside this set
/// at request time — so an `ftp://`, `gopher://`, `socks6://`, or `file://`
/// value passes `Proxy::all` yet sends every request DIRECT to the target.
/// Gating on this list turns that silent scope hazard into a fast, clear
/// rejection.
pub(crate) const SUPPORTED_PROXY_SCHEMES: &[&str] =
    &["http", "https", "socks4", "socks4a", "socks5", "socks5h"];

/// Shape + routability check for a proxy URL that is already trimmed and
/// non-empty. Shared by the CLI (`validate_proxy_url`, empty is an error) and
/// the REST/MCP normalizer (`normalize_proxy`, empty means "no proxy").
///
/// `name` is the option as the caller knows it (`--proxy` on the CLI, `proxy`
/// on REST/MCP) so the message names the field without echoing the value —
/// a proxy carrying embedded credentials (`http://user:pass@host`) must not
/// leak into stderr/CI logs, and a value with a stray newline must not forge
/// a log line.
pub(crate) fn check_routable_proxy(value: &str, name: &str) -> Result<(), String> {
    let scheme = match url::Url::parse(value) {
        Ok(u) => u.scheme().to_ascii_lowercase(),
        Err(_) => return Err(proxy_shape_hint(name)),
    };
    if !SUPPORTED_PROXY_SCHEMES.contains(&scheme.as_str()) {
        return Err(format!(
            "{name} scheme '{scheme}' is not routable — reqwest silently drops it and would scan DIRECT; use one of: {}",
            SUPPORTED_PROXY_SCHEMES.join(", ")
        ));
    }
    // Belt-and-suspenders: reject anything `reqwest::Proxy::all` itself won't
    // accept, so whatever passes here is exactly what the client will use.
    if reqwest::Proxy::all(value).is_err() {
        return Err(proxy_shape_hint(name));
    }
    Ok(())
}

fn proxy_shape_hint(name: &str) -> String {
    format!(
        "{name} is not a usable proxy URL (expected e.g. http://127.0.0.1:8080 or socks5h://127.0.0.1:9050)"
    )
}

/// Validate a `--proxy` value the way the scan will actually use it: non-empty,
/// a scheme reqwest routes through, and accepted by the same
/// `reqwest::Proxy::all` the shared client builder
/// ([`crate::target_parser::Target::build_client`]) calls.
///
/// Empty is an error here because a blank CLI flag / config field is how the
/// operator asked for a proxy and would otherwise scan DIRECT. REST/MCP treat
/// empty as absent instead — see [`crate::job::normalize_proxy`].
pub(crate) fn validate_proxy_url(value: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(
            "--proxy is empty (omit the flag entirely to scan without a proxy)".to_string(),
        );
    }
    check_routable_proxy(trimmed, "--proxy")
}

/// Validate an HTTP(S) URL flag (`--sxss-url`, `--session-check-url`): non-empty,
/// absolute, and an `http`/`https` scheme.
///
/// `url::Url::parse` alone accepts `mailto:`, `javascript:`, `file:` and other
/// non-fetchable schemes, which would pass the old parse-only check and then
/// silently degrade at request time (the value can never be fetched). Requiring
/// an HTTP scheme closes that. `flag` names the offending flag in the message;
/// the value is not echoed, so an operator-supplied string can't inject into the
/// log line.
pub(crate) fn validate_http_url(value: &str, flag: &str) -> Result<(), String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Err(format!("{flag} is empty (omit the flag to leave it unset)"));
    }
    match url::Url::parse(trimmed) {
        Ok(u) if matches!(u.scheme(), "http" | "https") => Ok(()),
        Ok(u) => Err(format!(
            "{flag} scheme '{}' is not fetchable; use an absolute http:// or https:// URL",
            u.scheme()
        )),
        Err(_) => Err(format!(
            "{flag} is not a valid absolute http:// or https:// URL"
        )),
    }
}

/// Validate an `--include-url` / `--exclude-url` pattern. A pattern that does
/// not compile is dropped by `apply_url_scope_filters`, so an all-invalid
/// `--exclude-url` excludes nothing and the scan attacks the URLs the operator
/// scoped out; refuse it up front instead. Config-file values reach here too.
pub(crate) fn validate_scope_regex(pattern: &str, flag: &str) -> Result<(), String> {
    regex::Regex::new(pattern).map(|_| ()).map_err(|e| {
        format!("{flag} {pattern:?} is not a valid regex: {e} (hint: it takes a regex like '.*/api/.*', not a shell glob)")
    })
}

/// Does this positional argument *look* like a URL or host rather than
/// a file path? Used to break the "input is both a domain and a local
/// file" tie in favour of the URL, instead of silently slurping the
/// file. Conservative — anything starting with an explicit path prefix
/// (`./`, `../`, `/`, `~`) or containing whitespace is never URL-like.
pub(crate) fn looks_like_url_input(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    if s.contains("://") {
        return true;
    }
    // Explicit path prefixes the user typed to *mean* "this is a file".
    if s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with('/')
        || s.starts_with('~')
        || s.contains(char::is_whitespace)
    {
        return false;
    }
    // Host with port: "example.com:8080", "127.0.0.1:8080", "[::1]:80".
    // The brace form is a literal IPv6 host. A bare colon followed by
    // digits is the port separator — strong URL signal regardless of
    // what's left.
    if s.starts_with('[') && s.contains("]:") {
        return true;
    }
    if let Some((host, after)) = s.split_once(':')
        && after.chars().next().is_some_and(|c| c.is_ascii_digit())
        && !host.is_empty()
        && !host.contains('/')
    {
        return true;
    }
    // Host-only form: at least one dot, no path separators before it,
    // and every dot-segment is a non-empty DNS label. This catches
    // `example.com`, `api.target.app/foo`, `127.0.0.1`, while filtering
    // out garbage like `..` or `.config`.
    let host_part = s.split_once('/').map_or(s, |(h, _)| h);
    if !host_part.contains('.') {
        return false;
    }
    host_part
        .split('.')
        .all(|seg| !seg.is_empty() && seg.chars().all(|c| c.is_ascii_alphanumeric() || c == '-'))
}

/// Known target-list file extensions. When an input matches one of
/// these, the file interpretation always wins over URL even if the
/// name *also* satisfies `looks_like_url_input` (e.g. `urls.txt`
/// passes both: it has a dot, all labels are alnum). This keeps the
/// long-standing `dalfox scan urls.txt` workflow silent and ambiguity-
/// free, while still routing the genuinely ambiguous case
/// (`dalfox scan example.com` with a same-named file in cwd) into
/// the warn-and-prefer-URL branch.
pub(crate) fn looks_like_target_list_filename(s: &str) -> bool {
    const EXTS: &[&str] = &[
        "txt", "list", "lst", "csv", "tsv", "log", "json", "jsonl", "ndjson", "yaml", "yml",
        "conf", "cfg", "ini", "req", "raw", "http", "har",
    ];
    s.rsplit('.')
        .next()
        .map(|ext| {
            let lower = ext.to_ascii_lowercase();
            EXTS.iter().any(|e| *e == lower)
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod input_shape_tests {
    use super::*;

    #[test]
    fn domain_matches_exact_and_case_insensitive() {
        assert!(domain_matches_pattern("evil.com", "evil.com"));
        assert!(domain_matches_pattern("EVIL.com", "evil.COM"));
        assert!(!domain_matches_pattern("notevil.com", "evil.com"));
    }

    #[test]
    fn domain_matches_wildcard_subdomain_boundary() {
        assert!(domain_matches_pattern("sub.example.com", "*.example.com"));
        assert!(domain_matches_pattern("a.b.example.com", "*.example.com"));
        // Bare apex also matches the `*.` form.
        assert!(domain_matches_pattern("example.com", "*.example.com"));
        // Must respect the label boundary — `notexample.com` is not a subdomain.
        assert!(!domain_matches_pattern("notexample.com", "*.example.com"));
    }

    #[test]
    fn domain_matches_wildcard_anywhere() {
        assert!(domain_matches_pattern("127.0.0.1", "127.0.0.*"));
        assert!(!domain_matches_pattern("127.0.1.1", "127.0.0.*"));
        assert!(domain_matches_pattern("api.example.co.uk", "*.example.*"));
        assert!(domain_matches_pattern("example.co.uk", "*.example.*"));
        assert!(!domain_matches_pattern("notexample.com", "*.example.*"));
        assert!(domain_matches_pattern(
            "dev-api.example.com",
            "dev-*.example.com"
        ));
        assert!(!domain_matches_pattern(
            "api.example.com",
            "dev-*.example.com"
        ));
        assert!(domain_matches_pattern("ab", "a*b"));
        assert!(!domain_matches_pattern("aXbX", "a*b"));
        assert!(domain_matches_pattern("anything", "*"));
    }

    #[test]
    fn domain_matches_trailing_dot_and_ipv6_brackets() {
        assert!(domain_matches_pattern("localhost.", "localhost"));
        assert!(domain_matches_pattern("localhost", "localhost."));
        assert!(domain_matches_pattern("[::1]", "::1"));
        assert!(domain_matches_pattern("[::1]", "[::1]"));
        assert!(domain_matches_pattern("example.com.", "*.example.com"));
        assert!(domain_matches_pattern("sub.example.com.", "*.example.com"));
        assert!(!domain_matches_pattern("notexample.com.", "*.example.com"));
        assert!(!domain_matches_pattern("[::2]", "::1"));
        assert!(domain_matches_pattern("[::1]", "0:0:0:0:0:0:0:1"));
        assert!(domain_matches_pattern(
            "[::ffff:7f00:1]",
            "::FFFF:127.0.0.1"
        ));
        // IPv4 shorthand and IDNA spellings name the canonical host.
        assert!(domain_matches_pattern("127.0.0.1", "127.1"));
        assert!(domain_matches_pattern("127.0.0.1", "0x7f.0.0.1"));
        assert!(domain_matches_pattern(
            "xn--bcher-kva.example",
            "bücher.example"
        ));
        // Globs over the hex form `Url` prints still match a mapped host.
        assert!(domain_matches_pattern("[::ffff:7f00:1]", "::ffff:7f00:*"));
    }

    #[test]
    fn normalize_host_canonicalizes_each_spelling() {
        // Case and one trailing dot.
        assert_eq!(normalize_host("Example.COM."), "example.com");
        // IPv6: brackets dropped, long form compressed.
        assert_eq!(normalize_host("[::1]"), "::1");
        assert_eq!(normalize_host("0:0:0:0:0:0:0:1"), "::1");
        // IPv4 shorthand and hex octets.
        assert_eq!(normalize_host("127.1"), "127.0.0.1");
        assert_eq!(normalize_host("0x7f.0.0.1"), "127.0.0.1");
        // IDNA.
        assert_eq!(normalize_host("bücher.de"), "xn--bcher-kva.de");
        // A glob is not a host, so it is only lowercased.
        assert_eq!(normalize_host("*.Example.COM"), "*.example.com");
    }

    #[test]
    fn glob_match_anchors_both_ends() {
        assert!(glob_match("example.com", "example.com"));
        // No `*`: the pattern must be the whole text, not a prefix of it.
        assert!(!glob_match("example.com.evil", "example.com"));
        assert!(glob_match("127.0.0.5", "127.0.0.*"));
        assert!(glob_match("aXbYc", "a*b*c"));
        assert!(!glob_match("abc", "*d"));
        // The prefix and the suffix must not share a character.
        assert!(!glob_match("a", "a*a"));
    }

    #[test]
    fn url_input_recognizes_schemes_and_hosts() {
        assert!(looks_like_url_input("https://example.com/x"));
        assert!(looks_like_url_input("example.com"));
        assert!(looks_like_url_input("api.target.app/foo"));
        assert!(looks_like_url_input("127.0.0.1"));
        assert!(looks_like_url_input("example.com:8080"));
        assert!(looks_like_url_input("[::1]:80"));
    }

    #[test]
    fn url_input_rejects_paths_and_garbage() {
        assert!(!looks_like_url_input(""));
        assert!(!looks_like_url_input("./local"));
        assert!(!looks_like_url_input("../local"));
        assert!(!looks_like_url_input("/etc/hosts"));
        assert!(!looks_like_url_input("~/list"));
        assert!(!looks_like_url_input("has space.com"));
        assert!(!looks_like_url_input("nodot"));
        assert!(!looks_like_url_input(".."));
        assert!(!looks_like_url_input(".config"));
    }

    #[test]
    fn proxy_url_accepts_routable_schemes() {
        for p in [
            "http://127.0.0.1:8080",
            "https://proxy.corp:3128",
            "socks5://127.0.0.1:9050",
            "socks5h://127.0.0.1:9050",
            "socks4://127.0.0.1:1080",
            // Leading/trailing whitespace is trimmed, not rejected.
            "  http://127.0.0.1:8080  ",
        ] {
            assert!(validate_proxy_url(p).is_ok(), "{p} should be accepted");
        }
    }

    #[test]
    fn proxy_url_rejects_unroutable_schemes_that_parse_fine() {
        // These all parse as URLs and pass `reqwest::Proxy::all`, but reqwest
        // silently drops them at request time — the DIRECT-scan hazard.
        for p in [
            "ftp://127.0.0.1:8080",
            "gopher://burp:8080",
            "socks6://127.0.0.1:1080",
            "file:///etc/passwd",
        ] {
            let err = validate_proxy_url(p).unwrap_err();
            assert!(
                err.contains("not routable"),
                "{p} should be rejected as unroutable, got: {err}"
            );
        }
    }

    #[test]
    fn scope_regex_rejects_a_glob_and_accepts_a_regex() {
        assert!(validate_scope_regex(".*/admin.*", "--exclude-url").is_ok());
        let err = validate_scope_regex("*/admin*", "--exclude-url").unwrap_err();
        assert!(err.contains("--exclude-url") && err.contains("not a shell glob"));
    }

    #[test]
    fn proxy_url_rejects_empty_and_garbage() {
        assert!(validate_proxy_url("").unwrap_err().contains("empty"));
        assert!(validate_proxy_url("   ").unwrap_err().contains("empty"));
        assert!(validate_proxy_url("::not a url::").is_err());
    }

    #[test]
    fn proxy_url_error_never_echoes_credentials() {
        // A password in the proxy URL must not appear in the error text.
        let err = validate_proxy_url("ftp://user:S3cr3t@host:8080").unwrap_err();
        assert!(!err.contains("S3cr3t"), "error leaked credentials: {err}");
    }

    #[test]
    fn http_url_accepts_absolute_http_and_https() {
        assert!(validate_http_url("http://app.example/me", "--sxss-url").is_ok());
        assert!(validate_http_url("https://app.example/me", "--sxss-url").is_ok());
        assert!(validate_http_url("  https://app.example/me  ", "--sxss-url").is_ok());
    }

    #[test]
    fn http_url_rejects_non_fetchable_schemes_and_relatives() {
        for u in [
            "mailto:x@y",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "/relative/path",
            "app.example/me",
            "",
        ] {
            assert!(
                validate_http_url(u, "--sxss-url").is_err(),
                "{u} should be rejected"
            );
        }
    }

    #[test]
    fn target_list_filename_detects_known_extensions() {
        assert!(looks_like_target_list_filename("urls.txt"));
        assert!(looks_like_target_list_filename("data.csv"));
        assert!(looks_like_target_list_filename("out.JSONL"));
        assert!(looks_like_target_list_filename("req.HTTP"));
        assert!(looks_like_target_list_filename("capture.har"));
        // A bare host has no recognized list extension.
        assert!(!looks_like_target_list_filename("example.com"));
        assert!(!looks_like_target_list_filename("noext"));
    }
}
