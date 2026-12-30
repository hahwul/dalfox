//! Preflight probing: the HEAD/GET content-type + CSP + WAF + tech-detect
//! pass that runs before the attack phase, plus reqwest failure
//! classification and the `--force-waf` parser. Split out of `scan.rs`.

use super::args::ScanArgs;
use crate::waf::report::{PassiveWafObservation, alibaba_block_page};
use reqwest::header::CONTENT_TYPE;
use std::time::Duration;

/// Byte budget for the preflight body fetch, sent as `Range: bytes=0-8191`.
///
/// Named rather than inlined because the session baseline is derived from this
/// same response: `session::classify` has to know how much of the page the
/// baseline could see before it compares a probe against it (see
/// `SessionBaseline::body_len`).
pub(crate) const PREFLIGHT_BODY_BYTES: usize = 8192;

/// Preflight result containing content-type, CSP, body, WAF, and tech detection info.
pub(crate) struct PreflightResult {
    pub(crate) content_type: String,
    /// See [`refuses_the_request`]: `content_type` is not the page's.
    pub(crate) content_type_unknown: bool,
    /// Content-Type of the body below: the same, or empty if only HEAD was
    /// answered.
    pub(crate) response_content_type: String,
    pub(crate) csp_header: Option<(String, String)>,
    pub(crate) response_body: Option<String>,
    /// See [`crate::utils::http::LandingPage::cut_short`].
    pub(crate) page_cut_short: bool,
    pub(crate) waf_result: crate::waf::WafDetectionResult,
    pub(crate) passive_waf_observation: Option<PassiveWafObservation>,
    pub(crate) tech_result: crate::scanning::tech_detect::TechDetectionResult,
    /// Fingerprint of the authenticated landing response, for mid-scan
    /// session-loss detection. Derived from the GET below, so it costs no
    /// extra request; `None` when this target isn't monitored (see
    /// [`crate::cmd::scan::session::monitoring_enabled`]).
    pub(crate) session_baseline: Option<super::session::SessionBaseline>,
}

/// Outcome of the `preflight_content_type` probe. We split out the
/// "couldn't get a response" case from the "got a response but no usable
/// Content-Type" case so callers can promote a hard reachability failure
/// to a skipped-target outcome (and ultimately `ScanOutcome::Error`)
/// without also skipping legitimate POST-only endpoints whose GET probe
/// returns no Content-Type.
pub(crate) enum PreflightOutcome {
    /// The landing page came with a usable Content-Type.
    WithContentType(PreflightResult),
    /// It came without one — keep scanning and carry the body through for
    /// MIME-aware initial-page analysis.
    ///
    /// The session baseline rides along rather than being dropped with the
    /// rest: the target still gets scanned, so it still has a session that can
    /// die, and with `--session-check-url` the extra baseline request has
    /// already been spent. Discarding it silently disabled monitoring the
    /// operator explicitly asked for.
    NoContentType {
        session_baseline: Option<super::session::SessionBaseline>,
        response_body: Option<String>,
        page_cut_short: bool,
        response_content_type: String,
        passive_waf_observation: Option<PassiveWafObservation>,
    },
    /// Hard reachability failure — the `&'static str` carries the
    /// specific error_code (`DNS_RESOLUTION_FAILED`,
    /// `TLS_HANDSHAKE_FAILED`, `REQUEST_TIMEOUT`, or
    /// `CONNECTION_FAILED`) so target_summary surfaces *which* layer
    /// failed instead of lumping DNS / refused / handshake together.
    Unreachable(&'static str),
}

impl PreflightOutcome {
    pub(super) fn passive_waf_observation(&self) -> Option<PassiveWafObservation> {
        match self {
            Self::WithContentType(result) => result.passive_waf_observation,
            Self::NoContentType {
                passive_waf_observation,
                ..
            } => *passive_waf_observation,
            Self::Unreachable(_) => None,
        }
    }
}

/// Which layer a connect/request failure died at, read off the error chain.
enum FailureLayer {
    Dns,
    Tls,
    Refused,
    Unknown,
}

/// Sniff the source chain for the failing layer. The walk starts at
/// `err.source()`: the top-level reqwest error's Display embeds the request URL
/// (`error sending request for url (...)`), so matching it would classify a
/// plain refused connection to `/dns/x` or `tls.example.com` as DNS / TLS.
/// Shared by the banner text and the error code so they cannot drift.
fn failure_layer(err: &reqwest::Error) -> FailureLayer {
    let mut cur = std::error::Error::source(err);
    while let Some(e) = cur {
        let s = e.to_string().to_lowercase();
        if s.contains("connection refused") {
            return FailureLayer::Refused;
        }
        if s.contains("dns")
            || s.contains("name resolution")
            || s.contains("nodename")
            || s.contains("failed to lookup")
        {
            return FailureLayer::Dns;
        }
        if s.contains("certificate")
            || s.contains("handshake")
            || s.contains("tls")
            || s.contains("ssl")
        {
            return FailureLayer::Tls;
        }
        cur = e.source();
    }
    FailureLayer::Unknown
}

/// Compact, user-facing summary of a reqwest network failure. Keeps the
/// preflight banner single-line (e.g. "TLS timeout", "connection refused",
/// "DNS error") instead of dumping the full reqwest::Error chain.
fn describe_reqwest_failure(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        return "timeout";
    }
    if err.is_redirect() {
        return "redirect loop";
    }
    if err.is_status() {
        return "bad status";
    }
    if err.is_body() {
        return "body read failed";
    }
    if err.is_decode() {
        return "decode error";
    }
    if err.is_builder() {
        return "request build error";
    }
    // For connect / request errors, tell "DNS failed" from "TLS handshake
    // failed" from "TCP refused" in the UNREACHABLE diagnostic instead of
    // lumping every layer under "connection failed".
    if err.is_connect() || err.is_request() {
        return match failure_layer(err) {
            FailureLayer::Dns => "DNS resolution failed",
            FailureLayer::Tls => "TLS handshake failed",
            FailureLayer::Refused => "connection refused",
            FailureLayer::Unknown if err.is_connect() => "connection failed",
            FailureLayer::Unknown => "request error",
        };
    }
    "network error"
}

/// Pick the right error code for a reqwest failure so target_summary
/// surfaces DNS / TLS / timeout / refused separately. reqwest doesn't
/// expose a structured "kind" enum publicly; sniff the chained source
/// for `hyper_util::client::legacy::Error` / `hickory_resolver` /
/// `rustls`-style messages. Falls back to CONNECTION_FAILED when we
/// can't classify, which preserves prior behavior.
fn classify_reqwest_error_code(err: &reqwest::Error) -> &'static str {
    if err.is_timeout() {
        return crate::cmd::error_codes::REQUEST_TIMEOUT;
    }
    match failure_layer(err) {
        FailureLayer::Dns => crate::cmd::error_codes::DNS_RESOLUTION_FAILED,
        FailureLayer::Tls => crate::cmd::error_codes::TLS_HANDSHAKE_FAILED,
        FailureLayer::Refused | FailureLayer::Unknown => crate::cmd::error_codes::CONNECTION_FAILED,
    }
}

/// Print the single-line UNREACHABLE diagnostic for a hard reachability
/// failure (TLS timeouts, connection refused, DNS, etc.) so users can tell a
/// quiet scan from an unreachable target. Suppressed by `--silence`; the debug
/// channel always carries it.
fn unreachable_outcome(
    target: &crate::target_parser::Target,
    args: &ScanArgs,
    e: &reqwest::Error,
) -> PreflightOutcome {
    let reason = describe_reqwest_failure(e);
    let origin = target.url.origin().ascii_serialization();
    crate::dbg_log!("preflight unreachable: {} ({})", origin, reason);
    if !args.silence {
        crate::ceprintln!(
            "{} {} ({})",
            crate::utils::log::log_prefix("31", "UNREACHABLE"),
            origin,
            reason
        );
    }
    PreflightOutcome::Unreachable(classify_reqwest_error_code(e))
}

/// What the server said to the first requests of a scan.
enum Landing {
    Page(crate::utils::http::LandingPage),
    /// It does not send the page, but it is there: what HEAD returned.
    HeadOnly(reqwest::StatusCode, reqwest::header::HeaderMap),
}

/// GET the landing page, twice if need be. `Err` if the server is not there.
///
/// One GET is all that a page that answers gets. A connection that breaks or
/// hangs says little about the server, so HEAD decides whether it is worth
/// going on: some pages are slow without parameters, some origins and
/// middleboxes drop one method and serve the other. A host that answers nothing
/// costs two timeouts.
async fn first_answer(
    client: &reqwest::Client,
    target: &crate::target_parser::Target,
) -> Result<Landing, reqwest::Error> {
    // ECONNREFUSED can fire against healthy servers: at high worker counts the
    // OS throttles new connections. A single short pause usually recovers.
    const PAUSE_MS: u64 = 200;
    let get = || crate::utils::http::fetch_landing_page(client, target, PREFLIGHT_BODY_BYTES, 1);
    let mut fallback = None;
    match get().await {
        Ok(page) if page.first.is_some() => return Ok(Landing::Page(page)),
        Ok(page) => {
            crate::untick_request_failure();
            fallback = Some(Landing::Page(page));
        }
        Err(e) => {
            crate::dbg_log!(
                "preflight transient {}: {} — retrying",
                describe_reqwest_failure(&e),
                target.url.origin().ascii_serialization()
            );
            if !e.is_connect() {
                let request = crate::utils::build_preflight_request(client, target, true, None);
                crate::record_outbound_request().await;
                let answer = {
                    let _aside = target.session.stand_aside(target).await;
                    request.send().await
                };
                match answer {
                    Ok(r) => fallback = Some(Landing::HeadOnly(r.status(), r.headers().clone())),
                    Err(_) if e.is_timeout() => return Err(e),
                    Err(_) => {}
                }
            }
        }
    }
    tokio::time::sleep(Duration::from_millis(target.delay.max(PAUSE_MS))).await;
    match get().await {
        Ok(page) => Ok(Landing::Page(page)),
        Err(e) => fallback.ok_or(e),
    }
}

/// Whether an answer turns down this one GET with its `Range`, and so tells
/// nothing about the type of what the target's own method gets.
fn refuses_the_request(status: reqwest::StatusCode, content_type: &str) -> bool {
    use reqwest::StatusCode as S;
    matches!(
        status,
        S::METHOD_NOT_ALLOWED | S::NOT_IMPLEMENTED | S::RANGE_NOT_SATISFIABLE
    ) || content_type
        .to_ascii_lowercase()
        .starts_with("multipart/byteranges")
}

/// Reads the page that `target` answers with. If it moved, `target` gets the new address.
pub(crate) async fn preflight_content_type(
    target: &mut crate::target_parser::Target,
    args: &ScanArgs,
    moves: &super::Moves,
) -> PreflightOutcome {
    let client = match target.build_client() {
        Ok(c) => c,
        Err(e) => {
            crate::dbg_log!(
                "preflight: failed to build HTTP client for {}: {}",
                target.url.origin().ascii_serialization(),
                e
            );
            return PreflightOutcome::Unreachable(crate::cmd::error_codes::CONNECTION_FAILED);
        }
    };

    if target.delay > 0 {
        tokio::time::sleep(Duration::from_millis(target.delay)).await;
    }
    let landing = match first_answer(&client, target).await {
        Ok(Landing::Page(page)) => {
            Landing::Page(Box::pin(moves.follow(&client, target, page, args)).await)
        }
        Ok(landing) => landing,
        Err(e) => return unreachable_outcome(target, args, &e),
    };
    let target = &*target;
    let client = target.build_client().unwrap_or(client);
    let (status, headers) = match &landing {
        Landing::Page(page) => (page.status, page.headers.clone()),
        Landing::HeadOnly(status, headers) => (*status, headers.clone()),
    };
    // Technology detection accumulator
    let mut tech_result = crate::scanning::tech_detect::TechDetectionResult::default();

    // WAF detection from the response headers (zero extra requests).
    // Detection runs unconditionally so the operator still sees `waf.detected`
    // in target_summary even with `--waf-bypass off` — that flag only
    // disables payload mutations, not fingerprinting. To suppress
    // detection too, use `--skip-waf-probe` (no provocation request)
    // or just don't read the `waf` field.
    let mut waf_result = crate::waf::fingerprint_from_response(&headers, None, status.as_u16());

    let mut response_body: Option<String> = None;
    let mut response_content_type = String::new();
    let mut passive_waf_observation = None;
    let mut session_baseline: Option<super::session::SessionBaseline> = None;
    let monitor_session = super::session::monitoring_enabled(args, target);
    let mut page_cut_short = true;
    if let Landing::Page(landing) = landing {
        page_cut_short = landing.cut_short;
        response_content_type = crate::utils::http::content_type_for_scripts(&headers).to_string();
        if let Some(first) = landing.first.as_deref() {
            if args.force_waf.is_none() {
                passive_waf_observation = alibaba_block_page(status, first)
                    .filter(|observation| observation.confidence >= args.waf_min_confidence);
            }

            // Authenticated-state fingerprint for mid-scan session-loss
            // detection. Reuses this response, so monitoring adds no request
            // to the preflight budget — except with an explicit
            // `--session-check-url`, whose baseline has to come from that same
            // endpoint (see `baseline_from_check_url`).
            if monitor_session {
                // Already validated in `run_scan`; `ok().flatten()` here just
                // avoids threading a Result through preflight for a case that
                // cannot occur.
                let check_re = super::session::compile_session_check(args).ok().flatten();
                session_baseline = match args.session_check_url.as_deref() {
                    Some(check_url) => {
                        super::session::baseline_from_check_url(
                            target,
                            check_url,
                            check_re.as_ref(),
                        )
                        .await
                    }
                    None => Some(super::session::baseline_from_preflight(
                        &target.url,
                        // Under `--follow-redirects` where the chain actually
                        // ended, the only thing a baseline can compare against.
                        &landing.url,
                        status.as_u16(),
                        &headers,
                        first,
                        check_re.as_ref(),
                    )),
                };
            }

            // The session baseline above is measured against the prefix
            // (`SessionBaseline::body_len`); everything below wants the page.
            let body = landing.body().unwrap_or(first);

            waf_result =
                crate::waf::fingerprint_from_response(&headers, Some(body), status.as_u16());

            // Technology/framework detection from GET response
            tech_result = crate::scanning::tech_detect::detect_technologies(&headers, Some(body));
        }
        response_body = landing.into_body();
    }

    // Header policy and the `<meta>` policy of the body, combined with the
    // precedence the server / MCP surfaces use (`csp_header_from_response`) — a
    // page must be analysed identically on every interface.
    let csp_header = crate::scanning::select_csp_policy(&headers, || {
        response_body
            .as_deref()
            .and_then(crate::scanning::extract_meta_csp)
    });

    // The landing page's own status is the probe's baseline: a probe that
    // merely gets the same blocking status back is not evidence of a WAF.
    let waf_result =
        finish_waf_detection(waf_result, Some(status.as_u16()), target, &client, args).await;

    let ct_opt = headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    match ct_opt {
        Some(ct) => PreflightOutcome::WithContentType(PreflightResult {
            content_type_unknown: refuses_the_request(status, &ct),
            content_type: ct,
            response_content_type,
            csp_header,
            response_body,
            page_cut_short,
            waf_result,
            passive_waf_observation,
            tech_result,
            session_baseline,
        }),
        None => PreflightOutcome::NoContentType {
            session_baseline,
            response_body,
            page_cut_short,
            response_content_type,
            passive_waf_observation,
        },
    }
}

/// Complete WAF detection from the passive fingerprints of the landing page:
/// the provocation probe, `--force-waf`, and `--waf-min-confidence`.
///
/// Shared by the CLI preflight and the server / MCP job runner
/// (`job::runner::execute_scan`). The runner used to skip WAF detection
/// entirely, so `waf_bypass` / `force_waf` / `waf_min_confidence` were accepted
/// by REST and MCP and then ignored: `compute_waf_strategy` never saw a
/// fingerprint and a job against a WAF-fronted target ran without a single
/// bypass mutation, extra encoder or pacing hint.
pub(crate) async fn finish_waf_detection(
    mut waf_result: crate::waf::WafDetectionResult,
    baseline_status: Option<u16>,
    target: &crate::target_parser::Target,
    client: &reqwest::Client,
    args: &ScanArgs,
) -> crate::waf::WafDetectionResult {
    // Provocation probe for stronger WAF detection (costs one extra request).
    // Not under `--dry-run` (nor the REST / MCP preflight, which runs as a
    // dry run): the probe carries a `<script>` payload, and a dry run promises
    // to report what would be scanned without sending attack payloads.
    if args.waf_bypass != "off" && !args.skip_waf_probe && !args.dry_run {
        let probe_result =
            crate::waf::fingerprint_with_probe(target, client, baseline_status).await;
        // Passive evidence only: the probe got the ordinary landing page back.
        let passive_baseline = probe_result.passive_baseline.filter(|&status| {
            status < 400 && !waf_result.block_page && waf_result.title == probe_result.title
        });
        crate::waf::merge_results(&mut waf_result, probe_result);
        waf_result.passive_baseline = passive_baseline;
    }

    // Handle --force-waf override
    if let Some(ref forced) = args.force_waf {
        waf_result = crate::waf::WafDetectionResult {
            detected: vec![crate::waf::WafFingerprint {
                waf_type: parse_waf_type(forced),
                confidence: 1.0,
                evidence: "forced via --force-waf".to_string(),
            }],
            ..Default::default()
        };
    }

    // Drop fingerprints below the user-configured minimum confidence
    // (default 0.3, so 0.15 "Server: Google Frontend" is dropped while
    // 0.3 "Request blocked" is kept; 0.0 keeps every match).
    if args.waf_min_confidence > 0.0 {
        waf_result
            .detected
            .retain(|fp| fp.confidence >= args.waf_min_confidence);
    }
    waf_result
}

/// Parse a WAF type string (from --force-waf) into a WafType enum.
pub(super) fn parse_waf_type(s: &str) -> crate::waf::WafType {
    match s.to_ascii_lowercase().as_str() {
        "cloudflare" | "cf" => crate::waf::WafType::Cloudflare,
        "aws" | "awswaf" | "aws-waf" => crate::waf::WafType::AwsWaf,
        "akamai" => crate::waf::WafType::Akamai,
        "imperva" | "incapsula" => crate::waf::WafType::Imperva,
        "modsecurity" | "modsec" => crate::waf::WafType::ModSecurity,
        "owasp-crs" | "owaspcrs" | "crs" => crate::waf::WafType::OwaspCrs,
        "sucuri" => crate::waf::WafType::Sucuri,
        "f5" | "bigip" | "f5-bigip" => crate::waf::WafType::F5BigIp,
        "barracuda" => crate::waf::WafType::Barracuda,
        "fortiweb" | "forti" => crate::waf::WafType::FortiWeb,
        "azure" | "azurewaf" | "azure-waf" => crate::waf::WafType::AzureWaf,
        "cloudarmor" | "cloud-armor" | "gcp" => crate::waf::WafType::CloudArmor,
        "fastly" => crate::waf::WafType::Fastly,
        "wordfence" => crate::waf::WafType::Wordfence,
        "citrix" | "netscaler" => crate::waf::WafType::Citrix,
        "wallarm" => crate::waf::WafType::Wallarm,
        "naxsi" => crate::waf::WafType::Naxsi,
        "safeline" | "safe-line" | "chaitin" => crate::waf::WafType::SafeLine,
        "ddos-guard" | "ddosguard" => crate::waf::WafType::DdosGuard,
        "reblaze" => crate::waf::WafType::Reblaze,
        other => crate::waf::WafType::Unknown(other.to_string()),
    }
}

#[cfg(test)]
mod waf_type_tests {
    use super::parse_waf_type;
    use crate::waf::WafType;

    #[test]
    fn parses_known_waf_aliases_case_insensitively() {
        assert_eq!(parse_waf_type("CloudFlare"), WafType::Cloudflare);
        assert_eq!(parse_waf_type("cf"), WafType::Cloudflare);
        assert_eq!(parse_waf_type("aws-waf"), WafType::AwsWaf);
        assert_eq!(parse_waf_type("incapsula"), WafType::Imperva);
        assert_eq!(parse_waf_type("modsec"), WafType::ModSecurity);
        assert_eq!(parse_waf_type("crs"), WafType::OwaspCrs);
        assert_eq!(parse_waf_type("f5-bigip"), WafType::F5BigIp);
        assert_eq!(parse_waf_type("forti"), WafType::FortiWeb);
        assert_eq!(parse_waf_type("cloud-armor"), WafType::CloudArmor);
        assert_eq!(parse_waf_type("wordfence"), WafType::Wordfence);
        assert_eq!(parse_waf_type("netscaler"), WafType::Citrix);
        assert_eq!(parse_waf_type("Citrix"), WafType::Citrix);
        assert_eq!(parse_waf_type("Wallarm"), WafType::Wallarm);
        assert_eq!(parse_waf_type("NAXSI"), WafType::Naxsi);
        assert_eq!(parse_waf_type("SafeLine"), WafType::SafeLine);
        assert_eq!(parse_waf_type("safe-line"), WafType::SafeLine);
        assert_eq!(parse_waf_type("chaitin"), WafType::SafeLine);
        assert_eq!(parse_waf_type("DDoS-Guard"), WafType::DdosGuard);
        assert_eq!(parse_waf_type("ddosguard"), WafType::DdosGuard);
        assert_eq!(parse_waf_type("Reblaze"), WafType::Reblaze);
    }

    #[test]
    fn parses_unknown_waf_as_unknown_variant() {
        assert_eq!(
            parse_waf_type("SomethingElse"),
            WafType::Unknown("somethingelse".to_string())
        );
    }
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn args() -> ScanArgs {
        ScanArgs {
            insecure: Some(true),
            silence: true,
            skip_waf_probe: true,
            ..Default::default()
        }
    }

    /// A port nothing listens on: bind, note the port, drop the listener.
    async fn dead_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    }

    /// The error code must come from the failing layer, not from words that
    /// merely appear in the request URL.
    #[tokio::test]
    async fn refused_connection_is_not_classified_from_url_words() {
        let port = dead_port().await;
        for path in ["x", "dns/x", "ssl/x", "tls/handshake/certificate"] {
            let target =
                crate::target_parser::parse_target(&format!("http://127.0.0.1:{port}/{path}?q=1"))
                    .unwrap();
            match preflight_content_type(&mut target.clone(), &args(), &Default::default()).await {
                PreflightOutcome::Unreachable(code) => assert_eq!(
                    code,
                    crate::cmd::error_codes::CONNECTION_FAILED,
                    "path /{path}"
                ),
                _ => panic!("dead port must be unreachable (path /{path})"),
            }
        }
    }

    /// Serve HEAD by slamming the connection shut and GET with a 200.
    async fn spawn_head_hostile_server() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = l.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    if buf[..n].starts_with(b"HEAD") {
                        return; // drop => connection closed with no response
                    }
                    let body = "<html>ok</html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn a_server_that_drops_head_is_scanned() {
        let port = spawn_head_hostile_server().await;
        let target =
            crate::target_parser::parse_target(&format!("http://127.0.0.1:{port}/?q=1")).unwrap();
        match preflight_content_type(&mut target.clone(), &args(), &Default::default()).await {
            PreflightOutcome::WithContentType(r) => {
                assert!(r.content_type.contains("text/html"));
                assert_eq!(r.response_body.as_deref(), Some("<html>ok</html>"));
            }
            PreflightOutcome::NoContentType { .. } => panic!("GET carried a Content-Type"),
            PreflightOutcome::Unreachable(c) => panic!("the page answers: {c}"),
        }
    }

    /// Serve HEAD, and drop the first `drops` GETs of the page without an answer.
    async fn spawn_get_dropping_server(drops: usize) -> u16 {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let gets = std::sync::Arc::new(AtomicUsize::new(0));
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = l.accept().await {
                let gets = gets.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let head = buf[..n].starts_with(b"HEAD");
                    if !head && gets.fetch_add(1, Ordering::SeqCst) < drops {
                        return;
                    }
                    let body = "<html>ok</html>";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                        body.len(),
                        if head { "" } else { body }
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });
        port
    }

    #[tokio::test]
    async fn a_dropped_page_is_requested_again_and_a_missing_one_is_reported() {
        for (drops, body, cut_short) in [
            (0, Some("<html>ok</html>"), false),
            (1, Some("<html>ok</html>"), false),
            (2, None, true),
        ] {
            let port = spawn_get_dropping_server(drops).await;
            let target =
                crate::target_parser::parse_target(&format!("http://127.0.0.1:{port}/?q=1"))
                    .unwrap();
            let PreflightOutcome::WithContentType(result) =
                preflight_content_type(&mut target.clone(), &args(), &Default::default()).await
            else {
                panic!("the answers carry a Content-Type");
            };
            assert_eq!(result.response_body.as_deref(), body, "{drops} dropped");
            assert_eq!(result.page_cut_short, cut_short, "{drops} dropped");
        }
    }

    /// Accept every request, count it by method, and never answer.
    async fn spawn_tarpit() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = l.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let method = String::from_utf8_lossy(&buf[..n]);
                    let method = method.split(' ').next().unwrap_or_default().to_string();
                    log.lock().unwrap().push(method);
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                });
            }
        });
        (port, seen)
    }

    /// Lists of targets have many of these: each costs two timeouts, not three.
    #[tokio::test]
    async fn a_host_that_never_answers_costs_two_requests() {
        let (port, seen) = spawn_tarpit().await;
        let mut target =
            crate::target_parser::parse_target(&format!("http://127.0.0.1:{port}/?q=1")).unwrap();
        target.timeout = 1;
        assert!(matches!(
            preflight_content_type(&mut target.clone(), &args(), &Default::default()).await,
            PreflightOutcome::Unreachable(crate::cmd::error_codes::REQUEST_TIMEOUT)
        ));
        assert_eq!(*seen.lock().unwrap(), ["GET", "HEAD"]);
    }

    /// The type of a refusal is not the type of the page.
    #[tokio::test]
    async fn an_answer_that_refuses_the_request_has_no_type_to_judge() {
        use axum::http::{StatusCode, header::CONTENT_TYPE};
        for (status, content_type, unknown) in [
            (405, "application/problem+json", true),
            (416, "application/octet-stream", true),
            (501, "application/problem+json", true),
            (206, "multipart/byteranges; boundary=x", true),
            (200, "application/octet-stream", false),
            (404, "application/problem+json", false),
        ] {
            let app = axum::Router::new().fallback(move || async move {
                let status = StatusCode::from_u16(status).unwrap();
                (status, [(CONTENT_TYPE, content_type)], "x")
            });
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
            let target =
                crate::target_parser::parse_target(&format!("http://127.0.0.1:{port}/?q=1"))
                    .unwrap();
            let PreflightOutcome::WithContentType(result) =
                preflight_content_type(&mut target.clone(), &args(), &Default::default()).await
            else {
                panic!("the answer has a Content-Type");
            };
            assert_eq!(
                result.content_type_unknown, unknown,
                "{status} {content_type}"
            );
        }
    }

    #[tokio::test]
    async fn a_page_that_answers_is_requested_once() {
        use std::sync::Arc;
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        let app = axum::Router::new().fallback(move |method: axum::http::Method| {
            log.lock().unwrap().push(method.to_string());
            async { axum::response::Html("<html>ok</html>") }
        });
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        let target =
            crate::target_parser::parse_target(&format!("http://127.0.0.1:{port}/?q=1")).unwrap();
        assert!(matches!(
            preflight_content_type(&mut target.clone(), &args(), &Default::default()).await,
            PreflightOutcome::WithContentType(_)
        ));
        assert_eq!(*seen.lock().unwrap(), ["GET"]);
    }
}
