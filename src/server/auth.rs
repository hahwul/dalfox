//! Request authorization for the HTTP API: API-key authentication plus the
//! browser-origin / `Host` gate.
//!
//! Both controls live here so a new route picks up all of them through a
//! single [`authorize_request`] call rather than remembering to copy two
//! separate checks.

use super::*;
use axum::{
    extract::{MatchedPath, Request},
    middleware::Next,
    response::Response,
};

pub(super) fn load_api_key(cli_key: Option<String>) -> Result<Option<String>, String> {
    let (key, source) = match cli_key {
        Some(key) => (key, "--api-key"),
        None => match std::env::var("DALFOX_API_KEY") {
            Ok(key) => (key, "DALFOX_API_KEY"),
            Err(std::env::VarError::NotPresent) => return Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => {
                return Err("DALFOX_API_KEY must be valid UTF-8".to_string());
            }
        },
    };
    validate_configured_key(&key).map_err(|message| format!("{source} {message}"))?;
    Ok(Some(key))
}

fn validate_configured_key(key: &str) -> Result<(), &'static str> {
    // HTTP parsers strip whitespace at the edges. Validate against the same
    // header representation read by presented_api_key so accepted keys can
    // reach the byte-for-byte comparison.
    let valid_header =
        axum::http::HeaderValue::from_str(key).is_ok_and(|value| value.to_str().is_ok());
    if key.trim() != key || !valid_header {
        return Err("must be an ASCII HTTP header value without leading or trailing whitespace");
    }
    Ok(())
}

/// Constant-time byte comparison. Returns false for differing lengths
/// without iterating, which leaks length only — never the contents. Used
/// for the API-key check so an attacker can't recover the key byte-by-byte
/// from response-time differences.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// The key a request presents: `X-API-KEY`, or `Authorization: Bearer <key>`
/// for clients and gateways that only speak the standard header (the default
/// `--cors-allow-headers` has always advertised `Authorization`). `X-API-KEY`
/// wins when both are sent, so a wrong one is never rescued by the other.
fn presented_api_key(headers: &HeaderMap) -> Option<&str> {
    let keys = headers.get_all("X-API-KEY");
    let mut keys = keys.iter();
    if let Some(key) = keys.next() {
        return key.to_str().ok().filter(|_| keys.next().is_none());
    }
    let authorization = headers.get_all(axum::http::header::AUTHORIZATION);
    let mut authorization = authorization.iter();
    let bearer = authorization.next()?.to_str().ok()?;
    if authorization.next().is_some() {
        return None;
    }
    let (scheme, token) = bearer.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

pub(crate) fn check_api_key(state: &AppState, headers: &HeaderMap) -> bool {
    match &state.api_key {
        Some(required) if !required.is_empty() => presented_api_key(headers)
            .is_some_and(|v| constant_time_eq(v.as_bytes(), required.as_bytes())),
        _ => true, // no API key set -> allow all
    }
}

/// Why a request was refused. Kept as a value so the handler can derive the
/// status code, the client-facing message, and the log line from one place
/// instead of each route spelling out its own 401 body.
pub(crate) enum Denied {
    /// API key missing or wrong.
    Unauthorized,
    /// Keep only a fixed reason. The same text goes to the client and the
    /// operator log, so neither should contain untrusted header values.
    CrossSite(&'static str),
    /// `GET /scan` from a browser that cannot prove who asked for it. See
    /// [`check_scan_navigation`].
    BrowserNavigation,
    /// A present `Host` header did not contain one valid authority.
    MalformedHost,
    /// The `Host` header names something that isn't this server, which is what
    /// a DNS-rebinding attack looks like.
    UntrustedHost,
}

impl Denied {
    pub(crate) fn status(&self) -> StatusCode {
        match self {
            Denied::Unauthorized => StatusCode::UNAUTHORIZED,
            Denied::MalformedHost => StatusCode::BAD_REQUEST,
            Denied::CrossSite(_) | Denied::BrowserNavigation | Denied::UntrustedHost => {
                StatusCode::FORBIDDEN
            }
        }
    }

    /// Client-facing message. The cross-site and untrusted-host cases name the
    /// flag that permits the request, because the legitimate hits are an
    /// operator wiring up a web UI or fronting the server with a reverse proxy
    /// — both need to know which knob to turn.
    fn message(&self) -> String {
        match self {
            Denied::Unauthorized => "unauthorized".to_string(),
            Denied::MalformedHost => "expected one valid Host header".to_string(),
            Denied::CrossSite(signal) => format!(
                "refused: cross-site browser request ({}). This API can start scans and POST \
                 their results to any callback_url, so requests driven by another web page are \
                 rejected. Allow a specific web UI with --allowed-origins.",
                signal
            ),
            Denied::BrowserNavigation => "refused: a scan cannot be started by opening a URL in \
                 a browser, because any page can redirect or link there. Use a non-browser client, \
                 send POST /scan, or set --api-key."
                .to_string(),
            Denied::UntrustedHost => "refused: untrusted Host header. This blocks DNS rebinding, \
                 where a hostname the attacker controls resolves to this machine. Add the \
                 hostname with --allowed-hosts if you front this server with a proxy."
                .to_string(),
        }
    }

    pub(crate) fn api_response(&self) -> ApiResponse<serde_json::Value> {
        ApiResponse::<serde_json::Value> {
            code: self.status().as_u16() as i32,
            msg: self.message(),
            data: None,
        }
    }

    pub(crate) fn log_message(&self, route: &str) -> String {
        match self {
            Denied::Unauthorized => format!("Unauthorized access to {}", route),
            Denied::MalformedHost => format!("blocked request to {} with malformed Host", route),
            Denied::CrossSite(signal) => {
                format!(
                    "blocked cross-site browser request to {} ({})",
                    route, signal
                )
            }
            Denied::BrowserNavigation => {
                format!("blocked browser navigation to {}", route)
            }
            Denied::UntrustedHost => {
                format!("blocked request to {} with untrusted Host", route)
            }
        }
    }
}

/// Fetch-metadata + `Origin` gate. Only browsers send these headers, so a
/// curl / CLI / agent client (which sends neither) is unaffected.
///
/// The threat is a web page the operator merely *visits*: `GET /scan` starts a
/// scan from query parameters alone, and `callback_url` ships the results
/// straight to the attacker, so the same-origin policy never gets a say — the
/// attacker never needs to read our response. Binding to loopback does not
/// help, because the victim's browser is already inside that boundary.
fn check_cross_site(state: &AppState, headers: &HeaderMap) -> Result<(), Denied> {
    // JSONP exists to be loaded cross-origin by `<script src>`, which carries
    // no `Origin` to validate — enforcing the gate would make the flag inert.
    // Enabling it is therefore an explicit decision to let any site read this
    // API, and `run_server` warns loudly at startup when it is on without auth.
    // `--allowed-origins '*'` is the same kind of explicit opt-in.
    if state.jsonp_enabled || state.allow_all_origins {
        return Ok(());
    }

    // `Origin` first: a configured web UI is cross-site by definition, and must
    // keep working even though the fetch-metadata check below would reject it.
    if let Some(origin) =
        request_origin(headers).map_err(|()| Denied::CrossSite("malformed Origin"))?
    {
        return if origin_allowed(state, origin) {
            Ok(())
        } else {
            Err(Denied::CrossSite("untrusted Origin"))
        };
    }

    // No `Origin` (a `<img>` / `<script>` / form GET sends none), so fall back
    // to fetch metadata. `same-origin` is a page served by us — we serve no
    // HTML, but it costs nothing to allow. `none` is a user-initiated
    // navigation, which is fine for a read (no page can see the response) but
    // not for `GET /scan`: see `check_scan_navigation`.
    let sites = headers.get_all("Sec-Fetch-Site");
    let mut sites = sites.iter();
    if let Some(site) = sites.next() {
        let site = site
            .to_str()
            .ok()
            .filter(|_| sites.next().is_none())
            .ok_or(Denied::CrossSite("malformed Sec-Fetch-Site"))?
            .trim();
        if !(site.eq_ignore_ascii_case("same-origin") || site.eq_ignore_ascii_case("none")) {
            return Err(Denied::CrossSite("disallowed Sec-Fetch-Site"));
        }
    }

    Ok(())
}

/// The extra gate on `GET /scan`, the one GET that changes state.
///
/// [`check_cross_site`] trusts what a browser says about the request's origin,
/// and two navigations get past it:
///
/// - `Sec-Fetch-Site: none` survives redirects. The operator opens an ordinary
///   link, the site answers `302 -> http://127.0.0.1:6664/scan?...`, and the
///   request still reads as typed by the operator.
/// - Browsers send no fetch metadata to an origin they do not consider
///   trustworthy, which is every plain-http address except loopback.
///
/// So a browser may only start a scan here with an allowed `Origin`, as
/// `same-origin`, or as an extension's `fetch` (`none` with mode `cors`, which
/// no page or redirect can produce). A page cannot change the `User-Agent` of a
/// request it sends without an `Origin`, and every current browser's starts
/// with `Mozilla/`. So does Windows PowerShell's, which is not a browser.
///
/// With an API key the request already proved itself: no page can attach one.
pub(crate) fn check_scan_navigation(state: &AppState, headers: &HeaderMap) -> Result<(), Denied> {
    if state.jsonp_enabled
        || state.allow_all_origins
        || state.api_key.as_deref().is_some_and(|key| !key.is_empty())
        || headers.contains_key(axum::http::header::ORIGIN)
    {
        return Ok(());
    }
    let header = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    let allowed = match header("Sec-Fetch-Site").map(str::trim) {
        Some(site) if site.eq_ignore_ascii_case("same-origin") => true,
        Some(_) => header("Sec-Fetch-Mode").is_some_and(|m| m.trim().eq_ignore_ascii_case("cors")),
        None => {
            let agent = header("User-Agent").unwrap_or_default();
            !headers.contains_key("Upgrade-Insecure-Requests")
                && (!agent.starts_with("Mozilla/") || agent.contains("PowerShell/"))
        }
    };
    if allowed {
        Ok(())
    } else {
        Err(Denied::BrowserNavigation)
    }
}

/// Extract the host portion of an authority, dropping the port and the
/// brackets around an IPv6 literal (`[::1]:6664` -> `::1`).
fn host_name_of(authority: &axum::http::uri::Authority) -> Option<&str> {
    let raw = authority.as_str();
    // URI authorities also allow userinfo. A Host header cannot contain it.
    if raw.contains('@') {
        return None;
    }
    let host = authority.host();
    let suffix = &raw[host.len()..];
    if host.is_empty()
        || (!suffix.is_empty()
            && !suffix.strip_prefix(':').is_some_and(|port| {
                port.bytes().all(|byte| byte.is_ascii_digit()) && port.parse::<u16>().is_ok()
            }))
    {
        return None;
    }
    if let Some(ip) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        return ip.parse::<std::net::Ipv6Addr>().ok().map(|_| ip);
    }
    Some(host)
}

/// `Host` allow-list, which is what stops DNS rebinding. Rebinding needs a
/// *name* the attacker controls (evil.com re-resolved to 127.0.0.1) — after
/// which the browser considers the request same-origin and sends no `Origin`,
/// slipping past [`check_cross_site`]. An IP-literal `Host` cannot be rebound,
/// so it is accepted; a name must be `localhost` or explicitly allowed.
///
/// The exceptions are the literals that reach a loopback listener without
/// looking like loopback: `0.0.0.0`, `[::]` and `[::ffff:127.0.0.1]`. Browsers
/// send no fetch metadata to them, so a page could use one to hide from
/// [`check_cross_site`]. Nobody needs them unless they bound to one, and then
/// `allowed_hosts` has it.
fn check_host(state: &AppState, headers: &HeaderMap) -> Result<(), Denied> {
    let all_hosts = headers.get_all(axum::http::header::HOST);
    let mut hosts = all_hosts.iter();
    let Some(value) = hosts.next() else {
        // Absent `Host` can't be evaluated: HTTP/2 carries the authority in the
        // pseudo-header instead, and non-browser clients may omit it entirely.
        return Ok(());
    };
    if hosts.next().is_some() {
        return Err(Denied::MalformedHost);
    }
    let authority = value
        .to_str()
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or(Denied::MalformedHost)?;
    let name = host_name_of(&authority).ok_or(Denied::MalformedHost)?;
    let ip_of = |host: &str| host.parse::<std::net::IpAddr>().ok();
    let ip = ip_of(name);
    // An operator may have written the address in brackets or in full.
    let listed = |host: &String| {
        host.eq_ignore_ascii_case(name)
            || (ip.is_some() && ip_of(host.trim_matches(['[', ']'])) == ip)
    };
    if ip.is_some_and(|ip| !ip.is_unspecified() && ip.to_canonical() == ip)
        || name.eq_ignore_ascii_case("localhost")
        || state.allowed_hosts.iter().any(listed)
    {
        return Ok(());
    }
    Err(Denied::UntrustedHost)
}

/// Source checks that apply to every route, including the ones that need no
/// API key. `/health` uses this directly: it stays open to unauthenticated
/// callers by design, but a malicious page must not be able to use it to probe
/// whether a dalfox server is running on the operator's machine.
pub(crate) fn check_request_source(state: &AppState, headers: &HeaderMap) -> Result<(), Denied> {
    check_host(state, headers)?;
    check_cross_site(state, headers)
}

/// Full authorization for a route: request source, then the API key.
pub(crate) fn authorize_request(state: &AppState, headers: &HeaderMap) -> Result<(), Denied> {
    check_request_source(state, headers)?;
    if check_api_key(state, headers) {
        Ok(())
    } else {
        Err(Denied::Unauthorized)
    }
}

/// Check authorization and declared size before the JSON extractor polls the body.
pub(crate) async fn check_json_request_head(
    State((state, max_body_bytes)): State<(AppState, usize)>,
    path: MatchedPath,
    request: Request,
    next: Next,
) -> Response {
    let headers = request.headers();
    let authorization = authorize_request(&state, headers);
    let oversized = headers
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        .is_some_and(|length| length > max_body_bytes as u64);
    if authorization.is_ok() && !oversized {
        return next.run(request).await;
    }
    let Query(params) = match Query::try_from_uri(request.uri()) {
        Ok(query) => query,
        Err(rejection) => return rejection.into_response(),
    };
    let reply = Reply::new(&state, headers, &params);
    match authorization {
        Err(denied) => reply.deny(&denied, path.as_str()),
        Ok(()) => reply.err(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("invalid request body: exceeds the {max_body_bytes}-byte limit"),
        ),
    }
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::{host_name_of, validate_configured_key};

    #[test]
    fn configured_key_must_survive_http_header_parsing() {
        for valid in ["", "plain-key", "two words", "a\tb"] {
            assert!(validate_configured_key(valid).is_ok());
        }
        for invalid in [" leading", "trailing\t", "line\nbreak", "café"] {
            assert!(validate_configured_key(invalid).is_err());
        }
    }

    #[test]
    fn host_name_of_drops_the_port() {
        assert_eq!(
            host_name_of(&"localhost:6664".parse().unwrap()),
            Some("localhost")
        );
        assert_eq!(
            host_name_of(&"example.com".parse().unwrap()),
            Some("example.com")
        );
    }

    #[test]
    fn host_name_of_unbrackets_an_ipv6_literal() {
        assert_eq!(host_name_of(&"[::1]:6664".parse().unwrap()), Some("::1"));
        assert_eq!(host_name_of(&"[::1]".parse().unwrap()), Some("::1"));
    }
}
