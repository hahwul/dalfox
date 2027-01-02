//! Shared job-lifecycle domain for the REST server and MCP runtime.
//!
//! Both interfaces track asynchronous scans in an in-memory `HashMap<String, Job>`
//! with identical requirements: status transitions, progress counters, retention
//! TTL, reachability probing that respects the scan's HTTP config, and bounds
//! validation on scan options. This module owns those pieces so the two
//! interfaces stay in lockstep. It lives at the crate root (rather than under
//! `cmd`) because it is a subsystem shared by `server` and `mcp`, not a command.

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::scanning::outcome::ParamOutcome;
use crate::scanning::result::SanitizedResult;
use crate::target_parser::Target;

pub(crate) mod runner;
pub(crate) mod runtime;
pub(crate) mod spec;

/// Status of an asynchronous scan job (used by both REST server and MCP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
pub(crate) enum JobStatus {
    Queued,
    Running,
    Done,
    Error,
    Cancelled,
}

impl fmt::Display for JobStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Queued => write!(f, "queued"),
            Self::Running => write!(f, "running"),
            Self::Done => write!(f, "done"),
            Self::Error => write!(f, "error"),
            Self::Cancelled => write!(f, "cancelled"),
        }
    }
}

/// How long terminal jobs (done/error/cancelled) are retained in memory before
/// being auto-purged. Prevents unbounded growth in long-running processes.
pub(crate) const JOB_RETENTION_SECS: i64 = 3600;

/// Maximum HTTP request timeout accepted via scan options (inclusive).
pub(crate) const MAX_TIMEOUT_SECS: u64 = 299;
/// Maximum delay-between-requests accepted via scan options (inclusive).
pub(crate) const MAX_DELAY_MS: u64 = 9999;
/// Maximum worker count accepted via scan options (inclusive).
pub(crate) const MAX_WORKERS: usize = 500;
/// Maximum whole-scan wall-clock budget accepted via scan options (inclusive,
/// 24h). `0` always means "no budget" (unbounded). The ceiling only exists to
/// reject obvious typos; a real long-running deep scan can still set hours.
pub(crate) const MAX_SCAN_TIMEOUT_SECS: u64 = 86_400;
/// Request-level `retries` cap, far below the CLI's. A retry backoff does not
/// poll the job's cancel flag, so every retry a caller asks for is time a
/// cancelled job keeps sending: at 5 retries of a default-timeout request the
/// worst case stays inside [`WORKER_DRAIN_GRACE_SECS`].
pub(crate) const MAX_RETRIES: u32 = 5;
/// Request-level `retry_delay` cap (ms), for the same reason.
pub(crate) const MAX_RETRY_DELAY_MS: u64 = 10_000;

/// Upper bound for the per-parameter payload cap accepted via scan options.
/// `0` means "no explicit cap" (the built-in payload safety cap still applies).
/// Purely a typo guard — a real scan never needs six figures of payloads per
/// parameter. Shared by the REST server and MCP so the bound is identical.
pub(crate) const MAX_PAYLOADS_PER_PARAM: usize = 100_000;

/// Findings ceiling for one async (server/MCP) `deep_scan`, applied as its
/// `--limit`. `deep_scan` records one finding per reflecting payload, each
/// carrying up to 64 KiB of response evidence, so an echo-everything target
/// turned one submission into gigabytes of resident results. Normal scans
/// dedupe per parameter and are left uncapped: their raw tally (page-level AST
/// sinks re-found under every parameter, R findings collapsed later) could
/// trip a fixed cap on a legitimate wide target.
pub(crate) const MAX_FINDINGS_PER_JOB: usize = 2000;

/// Default ceiling on concurrently active (queued + running) scans for the MCP
/// runtime, which — unlike the REST server's `--max-concurrent-scans` — has no
/// config surface. Submissions past this are rejected so an agent loop can't
/// grow the job map / blocking pool without bound.
pub(crate) const MAX_ACTIVE_SCANS_MCP: usize = 100;

/// Ceiling on retained *finished* scans for the MCP runtime, mirroring the REST
/// server's `--max-retained-scans` (which MCP has no config surface for).
pub(crate) const MAX_RETAINED_SCANS_MCP: usize = 1000;

/// Resolve the effective per-scan request-rate limit (requests/second) from a
/// per-request value and an optional server-side cap.
///
/// - `0` means "no limit" (unlimited), matching the CLI's `--rate-limit 0`.
/// - When the server sets a cap (`Some(c)` with `c > 0`) it is an *upper bound*
///   on outbound RPS: a request may ask for a lower rate but cannot raise it
///   past the cap or disable it (a requested `0` is clamped down to the cap).
///   This lets an operator bound the load every submitted scan can put on a
///   target, regardless of what an (authenticated) client requests.
pub(crate) fn effective_rate_limit(requested: Option<u32>, server_cap: Option<u32>) -> u32 {
    clamp_to_server_cap(requested, server_cap)
}

/// Shared body of [`effective_rate_limit`] / [`effective_scan_timeout`]: `0`
/// means unbounded, and a positive server cap is an upper bound a request can
/// lower but neither raise nor disable.
fn clamp_to_server_cap<T: Copy + Ord + Default>(requested: Option<T>, server_cap: Option<T>) -> T {
    let zero = T::default();
    match (requested, server_cap.filter(|c| *c > zero)) {
        (Some(r), Some(cap)) if r == zero => cap,
        (Some(r), Some(cap)) => r.min(cap),
        (Some(r), None) => r,
        (None, cap) => cap.unwrap_or(zero),
    }
}

/// Validate a caller-supplied payload-encoder list against the canonical set
/// the CLI's `--encoders` accepts.
///
/// The CLI enforces this with clap's `PossibleValuesParser` and the config-file
/// path re-checks it in `ScanConfig::normalize_and_validate` — but the REST and
/// MCP request bodies bypass both, so an unknown name (`"urlencode"`,
/// `"double-url"`, a typo) used to flow straight into `ScanArgs::encoders`,
/// where the payload builder simply matches nothing for it. The scan then ran
/// with silently reduced payload coverage and reported "done, 0 findings",
/// which a caller cannot tell apart from a genuinely clean target.
pub(crate) fn validate_encoders(encoders: &[String]) -> Result<(), String> {
    for e in encoders {
        if !crate::cmd::scan::ENCODER_VALUES.contains(&e.as_str()) {
            return Err(format!(
                "unknown encoder '{}' (expected one of: {})",
                e,
                crate::cmd::scan::ENCODER_VALUES.join(", ")
            ));
        }
    }
    Ok(())
}

/// Validate a list of `Name: value` header strings, rejecting anything reqwest
/// cannot put on the wire.
///
/// Shared by the REST server and MCP so the two front ends agree. Catching this
/// at the boundary matters because reqwest fails on the *builder*, for every
/// request in the job: the reachability probe then fails and the scan settles
/// `unreachable` / `CONNECTION_FAILED`, blaming a perfectly live target for
/// what is really malformed input. Note obs-text is legal in a value, so
/// `X-Note: café` passes.
pub(crate) fn validate_header_list(headers: &[String]) -> Result<(), String> {
    for h in headers {
        let Some((name, value)) = h.split_once(':') else {
            return Err(format!(
                "header must be in 'Name: value' form (got '{}')",
                crate::utils::log::sanitize_log_message(h)
            ));
        };
        if reqwest::header::HeaderName::try_from(name.trim()).is_err() {
            return Err(format!(
                "invalid header name '{}'",
                crate::utils::log::sanitize_log_message(name.trim())
            ));
        }
        if reqwest::header::HeaderValue::try_from(value.trim()).is_err() {
            return Err(format!(
                "invalid header value for '{}'",
                crate::utils::log::sanitize_log_message(name.trim())
            ));
        }
    }
    Ok(())
}

/// Reject a `User-Agent` or cookie value reqwest cannot put on the wire.
///
/// Same rationale as [`validate_header_list`]: both a supplied `user_agent`
/// (pushed on as a `User-Agent` header by `hydrate_target` / the reachability
/// probe) and each cookie value (composed into the `Cookie` header) become
/// header values, and a control byte in one fails reqwest on the *builder* for
/// every request in the job — so the reachability probe fails and the scan
/// settles `unreachable` / `CONNECTION_FAILED`, blaming a live target for what
/// is really malformed input. Validating here turns that into a precise 400 at
/// submission. `HeaderValue::try_from(&str)` is exactly what reqwest's
/// `.header()` applies, so obs-text stays legal (a UTF-8 UA passes).
pub(crate) fn validate_header_value(field: &str, value: &str) -> Result<(), String> {
    if reqwest::header::HeaderValue::try_from(value).is_err() {
        return Err(format!(
            "invalid {} value '{}'",
            field,
            crate::utils::log::sanitize_log_message(value)
        ));
    }
    Ok(())
}

/// Validate and normalize a caller-supplied proxy URL, rejecting anything
/// reqwest cannot actually route through (unparseable, or a scheme like
/// `ftp://` / `socks6://` that `Proxy::all` accepts then silently drops).
/// Returns the value to store: `None` when the field was empty (which already
/// meant "no proxy"), else the trimmed URL.
///
/// This matters more than a normal input check because the failure is silent
/// and inverts the caller's intent: `Target::build_client` resolves the proxy
/// with `reqwest::Proxy::all(..).ok()` and falls back to *no proxy* when that
/// fails. A submitted scan whose `proxy` was a typo therefore connected
/// **directly** to the target — bypassing the intercept proxy / SOCKS tunnel
/// the caller asked for, sending traffic down a path they did not intend — and
/// still settled `done`, reporting a perfectly successful scan.
///
/// Returning the normalized string rather than just `Ok(())` is load-bearing:
/// the caller stores what `build_client` will later resolve, and the two must
/// be the same bytes. `str::trim` strips all Unicode whitespace while
/// `url::Url` strips only ASCII, so validating the trimmed form and storing the
/// raw one would let `"\u{a0}http://127.0.0.1:8080"` — an ordinary
/// copy-paste artifact — pass the check and still resolve away to no proxy,
/// reopening the exact hole this function exists to close.
///
/// An empty value is normalized to `None` rather than refused: it carries no
/// silent-bypass risk (nothing was asked for, nothing is skipped), and query
/// strings are routinely templated with empty optional parameters
/// (`?proxy=&callback_url=`), which used to scan fine.
///
/// Shared by the REST server and MCP so both front ends treat it identically.
pub(crate) fn normalize_proxy(proxy: &str) -> Result<Option<String>, String> {
    let trimmed = proxy.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    // Same scheme + `Proxy::all` gate the CLI uses. `reqwest::Proxy::all`
    // accepts any URL-with-host, including `ftp://` / `socks6://`, which
    // hyper-util then silently drops — the scan would go DIRECT. Empty was
    // already handled above: on REST/MCP it means "no proxy", which is the
    // opposite of the CLI (`--proxy ""` is an operator mistake).
    crate::cmd::scan::check_routable_proxy(trimmed, "proxy")?;
    Ok(Some(trimmed.to_string()))
}

/// Validate and normalize a caller-supplied blind-XSS callback URL, rejecting
/// anything that can never receive a callback. Returns the value to store:
/// `None` when the field was empty, else the trimmed URL.
///
/// This is not cosmetic, because arming the channel is what *sends* the
/// payloads. `job::runner::execute_scan` starts blind injection on
/// `blind_callback_url.is_some()` alone, and blind payloads are **stored**
/// attack payloads: `"'><script src={}></script>` is written into every query,
/// body, header and cookie parameter of the target and persists there. With an
/// empty or scheme-less value the template renders as `<script src=>` — traffic
/// that permanently modifies the target and cannot possibly call back, on a job
/// that still settles `done`. Same silent-uselessness class already closed for
/// [`normalize_proxy`] and the REST `callback_url`.
///
/// Normalizing (trim) rather than only checking is load-bearing for the same
/// reason as `normalize_proxy`: the stored string is what gets interpolated
/// into the payload, so validating a trimmed form and storing the raw one would
/// still emit `<script src= https://cb/ >`.
///
/// An empty value is accepted as `None` rather than refused: it already meant
/// "no blind XSS", and query strings are routinely templated with empty
/// optional parameters (`?proxy=&blind=`).
///
/// Shared by the REST server and MCP so both front ends treat it identically.
/// `field` names the offending field in the message, because the two surfaces
/// spell it differently — REST's query parameter is `blind`, MCP's tool
/// argument is `blind_callback_url` — the same way `check_routable_proxy` and
/// `validate_header_value` take theirs.
pub(crate) fn normalize_blind_callback(value: &str, field: &str) -> Result<Option<String>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    // Parsed, not prefix-tested. `has_http_scheme` only looks at the first
    // seven bytes, so a hostless `http://` (or `https://a b`) would pass and
    // render as `<script src=http://>`: the stored payloads still land in every
    // parameter of the target and the callback still cannot fire, which is
    // precisely what this function exists to refuse. `url::Url` rejects a
    // special scheme with no host (`EmptyHost`) and an invalid host character,
    // the same parse `cmd::scan::validation::validate_http_url` uses for
    // `--sxss-url` / `--session-check-url`.
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        format!(
            "{field} is not a valid absolute http:// or https:// URL (got '{}')",
            crate::utils::log::sanitize_log_message(trimmed)
        )
    })?;
    // Belt-and-suspenders on top of the parse. `Url::parse` already rejects a
    // hostless special scheme (`http://` → `EmptyHost`), so this cannot fire
    // for the schemes accepted below — but `has_host()` alone would not say
    // that, since a special scheme always reports *a* host, and the check costs
    // nothing next to the payloads a false accept would leave in the target.
    let has_real_host = parsed.host_str().is_some_and(|h| !h.is_empty());
    if !matches!(parsed.scheme(), "http" | "https") || !has_real_host {
        return Err(format!(
            "{field} must be an absolute http:// or https:// URL with a host (got '{}')",
            crate::utils::log::sanitize_log_message(trimmed)
        ));
    }
    Ok(Some(trimmed.to_string()))
}

/// Reject a remote payload/wordlist provider name that is not in the registry.
///
/// Same rationale as [`validate_encoders`]: an unrecognized name is a silent
/// no-op inside `init_remote_*`, which caches an empty list for that provider
/// set and returns `Ok`. The scan then runs with the built-in catalog only —
/// missing exactly the payloads or wordlist the caller asked for — and still
/// reports `done` with whatever it found, which a caller cannot tell apart from
/// a genuinely clean target. The CLI already warns about this at startup
/// (`cmd::scan::startup::init_remote_providers`); REST and MCP bypass that path
/// entirely, so they check here instead and fail the submission outright.
///
/// The known set is read from the live registry (not a literal) so a provider
/// added via `register_payload_provider` / `register_wordlist_provider` is
/// accepted, and so the error can list what is actually available.
pub(crate) fn validate_remote_providers(
    payloads: &[String],
    wordlists: &[String],
) -> Result<(), String> {
    // `known` is a closure, not a `Vec`: naming no providers is the common case
    // by far, and each registry lookup seeds the defaults, takes a global lock
    // and clones its key set. Nothing should pay for that on every submission.
    fn check(
        field: &str,
        requested: &[String],
        known: impl FnOnce() -> Vec<String>,
    ) -> Result<(), String> {
        if requested.is_empty() {
            return Ok(());
        }
        let mut known = known();
        // Registry iteration order is a HashMap's; sort before the set is built
        // so the error message lists providers in a stable order.
        known.sort();
        // Registry keys are already lowercased on insert, which is the same
        // normalization `collect_*_provider_urls` applies on lookup.
        let set: std::collections::HashSet<&str> = known.iter().map(String::as_str).collect();
        for p in requested {
            if !set.contains(p.to_ascii_lowercase().as_str()) {
                return Err(format!(
                    "unknown {} provider '{}' (expected one of: {})",
                    field,
                    crate::utils::log::sanitize_log_message(p),
                    known.join(", ")
                ));
            }
        }
        Ok(())
    }

    check(
        "remote_payloads",
        payloads,
        crate::payload::list_payload_providers,
    )?;
    check(
        "remote_wordlists",
        wordlists,
        crate::payload::list_wordlist_providers,
    )
}

/// Upper bound on `blind_oob_wait` (seconds) accepted via scan options. The
/// drain holds the job's worker and capacity slot while it waits for late
/// callbacks, so an unbounded value would pin both; ten minutes is far past
/// any callback a stored payload realistically produces within one job.
pub(crate) const MAX_BLIND_OOB_WAIT_SECS: u64 = 600;

/// Upper bound on the `blind_oob` server list. Registration tries them in
/// order, each bounded by the scan `timeout`, so the list length is what
/// bounds a dead-server registration stall. The public mesh is six.
pub(crate) const MAX_BLIND_OOB_SERVERS: usize = 8;

/// Validate and normalize a `blind_oob` request: each named server is trimmed,
/// blanks are dropped (so `[""]` means the public mesh, like `--blind-oob=`),
/// and every remaining entry must parse as a host the interactsh client can
/// dial. Parsed with `url::Url` rather than pattern-matched — a host allowlist
/// built from spellings was defeated by `oast.pro:0443` once already.
pub(crate) fn normalize_blind_oob(req: &mut Option<spec::BlindOobRequest>) -> Result<(), String> {
    use spec::BlindOobRequest;
    // Canonicalize every spelling (bool, list, CSV string) to its resolved
    // server list first, so the host validation below has one shape to check
    // and the stored value is exactly what the scan will dial.
    match req.as_ref() {
        None | Some(BlindOobRequest::Enabled(_)) => return Ok(()),
        Some(other) => match other.servers() {
            // `false` / blank CSV ⇒ off.
            None => {
                *req = Some(BlindOobRequest::Enabled(false));
                return Ok(());
            }
            Some(list) => *req = Some(BlindOobRequest::Servers(list)),
        },
    }
    let Some(spec::BlindOobRequest::Servers(list)) = req else {
        return Ok(());
    };
    let cleaned: Vec<String> = list
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if cleaned.len() > MAX_BLIND_OOB_SERVERS {
        return Err(format!(
            "blind_oob names {} servers (max {})",
            cleaned.len(),
            MAX_BLIND_OOB_SERVERS
        ));
    }
    for server in &cleaned {
        // Validate through the exact parser the interactsh client dials with,
        // so a server accepted here is one the client can use (one definition).
        let host = match crate::oob::interactsh::parse_server_host(server) {
            Some((_, host)) => host,
            None => {
                return Err(format!(
                    "blind_oob server '{}' is not a valid interactsh host (expected e.g. \"oast.fun\" or \"https://oob.example.com\")",
                    crate::utils::log::sanitize_log_message(server)
                ));
            }
        };
        // Reject a single-label host (`ture`, a `true`/`false` typo, a bare
        // word): interactsh servers are FQDNs or host:port / IP, and a bare
        // label would otherwise register against a doomed host. The host part
        // before any `:port` must carry a dot (FQDN) or be an IP literal —
        // unless a port or scheme was given, which no typo carries
        // (`localhost:8080`, a compose service `http://interactsh`).
        let bare = host.rsplit_once(':').map_or(host.as_str(), |(h, _)| h);
        let looks_like_host = bare.contains('.')
            || bare.starts_with('[')
            || bare.parse::<std::net::IpAddr>().is_ok()
            || bare.len() != host.len()
            || ["http://", "https://"].iter().any(|p| {
                server
                    .trim()
                    .get(..p.len())
                    .is_some_and(|s| s.eq_ignore_ascii_case(p))
            });
        if !looks_like_host {
            return Err(format!(
                "blind_oob server '{}' is a single-label host; name a full interactsh domain (e.g. \"oast.fun\") or host:port",
                crate::utils::log::sanitize_log_message(server)
            ));
        }
    }
    *list = cleaned;
    Ok(())
}

/// Validate and normalize the session-check pair. Blank values mean "unset"
/// (templated query strings send `?session_check=`); a regex that does not
/// compile or a probe URL that is not absolute http(s) is refused up front,
/// because both are only consulted when a probe fires — the CLI validates them
/// at startup for the same reason (`cmd::scan::startup`).
pub(crate) fn normalize_session_check(
    pattern: &mut Option<String>,
    probe_url: &mut Option<String>,
) -> Result<(), String> {
    // Only a truly empty string is "unset" (the templated `?session_check=`
    // convention shared with `proxy` / `blind`). A whitespace-only value is a
    // real pattern, compiled like the CLI compiles it rather than silently
    // dropped — so the two surfaces treat the same input the same way.
    if pattern.as_deref() == Some("") {
        *pattern = None;
    }
    if let Some(p) = pattern.as_deref() {
        regex::Regex::new(p).map_err(|e| {
            // regex errors quote the pattern, which is caller-supplied.
            crate::utils::log::sanitize_log_message(&format!(
                "session_check is not a valid regex: {e}"
            ))
            .into_owned()
        })?;
    }
    *probe_url = probe_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string);
    if let Some(u) = probe_url.as_deref() {
        crate::cmd::scan::validate_http_url(u, "session_check_url")?;
    }
    Ok(())
}

/// Most body fields, cookies or headers one request may carry, each counted on
/// its own. Every one of them becomes a probe that sends the whole request
/// again, and a short field grows on the wire: 200,000 `a=` pairs, a 600 KB
/// body, are 24 MB as multipart, and `workers` of those are alive at once. PHP
/// reads 1,000 fields by default.
pub(crate) const MAX_REQUEST_FIELDS: usize = 10_000;

/// Refuse a request over [`MAX_REQUEST_FIELDS`]. The query needs no count: a
/// URL over 64 KiB cannot be sent at all.
fn validate_request_fields(
    data: Option<&str>,
    headers: &[String],
    cookies: &[String],
    params: &[String],
) -> Result<(), String> {
    let headers: Vec<(String, String)> = headers
        .iter()
        .filter_map(|h| crate::utils::http::parse_header_line(h))
        .collect();
    let cookie_headers = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
        .map(|(_, value)| value);
    let cookies = cookies
        .iter()
        .chain(cookie_headers)
        .map(|c| split_cookie_pairs(c).len())
        .sum();
    let fields = data.map_or(0, |data| count_body_fields(data, &headers, params));
    for (what, count) in [
        ("body fields", fields),
        ("cookies", cookies),
        ("headers", headers.len()),
    ] {
        if count > MAX_REQUEST_FIELDS {
            return Err(format!(
                "too many {what}: {count}; at most {MAX_REQUEST_FIELDS} are accepted"
            ));
        }
    }
    Ok(())
}

/// The fields of `data` the way discovery reads them. JSON and XML are no
/// form, however many `&` their text holds, unless a `name:multipart` spec asks
/// for one. XML and GraphQL leaves have caps of their own.
fn count_body_fields(data: &str, headers: &[(String, String)], params: &[String]) -> usize {
    use serde_json::Value;
    if let Some(parts) = crate::target_parser::raw_multipart_parts(data) {
        return parts.len();
    }
    let form = || url::form_urlencoded::parse(data.as_bytes()).count();
    let structured = match serde_json::from_str::<Value>(data) {
        Ok(Value::Object(keys)) => keys.len(),
        Ok(Value::Array(_)) => 0,
        _ if crate::parameter_analysis::mining::body_is_xml(headers, data) => 0,
        _ => return form(),
    };
    if params
        .iter()
        .any(|p| p.split(':').nth(1) == Some("multipart"))
    {
        structured.max(form())
    } else {
        structured
    }
}

/// Cap on [`Job::warnings`] entries; past it further warnings are dropped (the
/// server/MCP log still records them).
pub(crate) const MAX_JOB_WARNINGS: usize = 32;

/// Append a warning to a job's list: sanitized (messages quote target- and
/// server-derived bytes), deduplicated, and capped at [`MAX_JOB_WARNINGS`].
pub(crate) fn push_job_warning(warnings: &mut Vec<String>, msg: &str) {
    if warnings.len() >= MAX_JOB_WARNINGS {
        return;
    }
    let msg = crate::utils::log::sanitize_log_message(msg).into_owned();
    if !warnings.contains(&msg) {
        warnings.push(msg);
    }
}

/// Scan options borrowed from a REST body or an MCP tool call, for
/// [`ScanOptionChecks::validate`] — the one bounds/normalization pass every
/// agent-facing surface runs before queuing work. `None` / empty means
/// "absent" and is not checked. Request bodies bypass clap's value parsers the
/// same way a config file does, so each unchecked field here used to become a
/// scan that silently did the wrong thing and still settled `done`.
///
/// The `&mut` fields are normalized in place, because the normalized value is
/// what the scan later uses: `method` uppercased (an un-normalized `"post"`
/// went on the wire as a literal extension verb), `force_waf` lowercased,
/// `proxy` / `blind` trimmed or cleared (see [`normalize_proxy`],
/// [`normalize_blind_callback`]). Field names that the surfaces spell
/// differently travel with their value.
#[derive(Default)]
pub(crate) struct ScanOptionChecks<'a, F = f32> {
    pub method: Option<&'a mut String>,
    pub encoders: &'a [String],
    pub remote_payloads: &'a [String],
    pub remote_wordlists: &'a [String],
    pub timeout: Option<u64>,
    pub delay: Option<u64>,
    /// REST spells it `worker`, MCP `workers`.
    pub workers: Option<(usize, &'static str)>,
    pub max_payloads_per_param: Option<usize>,
    pub scan_timeout: Option<u64>,
    pub waf_bypass: Option<&'a str>,
    pub force_waf: Option<&'a mut String>,
    /// Generic so the error echoes the value at the precision the surface
    /// parsed it (REST `f32`, MCP `f64`).
    pub waf_min_confidence: Option<F>,
    pub min_confidence: Option<&'a str>,
    pub tier_model: Option<&'a str>,
    pub headers: &'a [String],
    pub user_agent: Option<&'a str>,
    pub cookies: &'a [String],
    pub data: Option<&'a str>,
    /// `name[:type]` param specs.
    pub params: &'a [String],
    pub proxy: Option<&'a mut Option<String>>,
    /// REST spells it `blind`, MCP `blind_callback_url`.
    pub blind: Option<(&'a mut Option<String>, &'static str)>,
    pub blind_oob: Option<&'a mut Option<spec::BlindOobRequest>>,
    pub blind_oob_wait: Option<u64>,
    pub session_check: Option<&'a mut Option<String>>,
    pub session_check_url: Option<&'a mut Option<String>>,
    pub sxss: bool,
    pub sxss_url: Option<&'a mut Vec<String>>,
    pub sxss_method: Option<&'a mut String>,
    pub sxss_retries: Option<u32>,
    pub ignore_param: Option<&'a mut Vec<String>>,
    pub ignore_return: &'a [u16],
    pub retries: Option<u32>,
    pub retry_delay: Option<u64>,
}

impl<F: Copy + Into<f64> + fmt::Display> ScanOptionChecks<'_, F> {
    pub(crate) fn validate(self) -> Result<(), String> {
        if let Some(m) = self.method {
            *m = crate::cmd::scan::parse_http_method_arg(m)?;
        }
        validate_encoders(self.encoders)?;
        validate_remote_providers(self.remote_payloads, self.remote_wordlists)?;
        if let Some(t) = self.timeout
            && (t == 0 || t > MAX_TIMEOUT_SECS)
        {
            return Err(format!(
                "timeout must be between 1 and {} seconds (got {})",
                MAX_TIMEOUT_SECS, t
            ));
        }
        if let Some(d) = self.delay
            && d > MAX_DELAY_MS
        {
            return Err(format!(
                "delay must be between 0 and {} ms (got {})",
                MAX_DELAY_MS, d
            ));
        }
        if let Some((w, field)) = self.workers
            && (w == 0 || w > MAX_WORKERS)
        {
            return Err(format!(
                "{} must be between 1 and {} (got {})",
                field, MAX_WORKERS, w
            ));
        }
        if let Some(m) = self.max_payloads_per_param
            && m > MAX_PAYLOADS_PER_PARAM
        {
            return Err(format!(
                "max_payloads_per_param must be between 0 and {} (got {})",
                MAX_PAYLOADS_PER_PARAM, m
            ));
        }
        if let Some(st) = self.scan_timeout
            && st > MAX_SCAN_TIMEOUT_SECS
        {
            return Err(format!(
                "scan_timeout must be between 0 and {} seconds (got {})",
                MAX_SCAN_TIMEOUT_SECS, st
            ));
        }
        // Shared value list (also backing clap's parser and the config
        // validator) so the accepted set can't drift between entry points.
        if let Some(mode) = self.waf_bypass
            && !crate::cmd::scan::WAF_BYPASS_VALUES.contains(&mode)
        {
            return Err(format!(
                "waf_bypass must be one of {} (got '{}')",
                crate::cmd::scan::WAF_BYPASS_VALUES.join(", "),
                mode
            ));
        }
        if let Some(name) = self.force_waf {
            *name = crate::cmd::scan::parse_force_waf_arg(name)?;
        }
        if let Some(c) = self.waf_min_confidence
            && !(0.0..=1.0).contains(&c.into())
        {
            return Err(format!(
                "waf_min_confidence must be between 0.0 and 1.0 (got {})",
                c
            ));
        }
        if let Some(level) = self.min_confidence
            && !crate::cmd::scan::MIN_CONFIDENCE_VALUES.contains(&level)
        {
            return Err(format!(
                "min_confidence must be one of {} (got '{}')",
                crate::cmd::scan::MIN_CONFIDENCE_VALUES.join(", "),
                crate::utils::log::sanitize_log_message(level)
            ));
        }
        if let Some(model) = self.tier_model
            && !crate::cmd::scan::TIER_MODEL_VALUES.contains(&model)
        {
            return Err(format!(
                "tier_model must be one of {} (got '{}')",
                crate::cmd::scan::TIER_MODEL_VALUES.join(", "),
                crate::utils::log::sanitize_log_message(model)
            ));
        }
        // A malformed header — or a control byte in a User-Agent / cookie,
        // which become header values too — fails reqwest on the builder for
        // every request, so the target would be reported unreachable.
        validate_header_list(self.headers)?;
        if let Some(ua) = self.user_agent {
            validate_header_value("user_agent", ua)?;
        }
        for cookie in self.cookies {
            validate_header_value("cookie", cookie)?;
            validate_cookie_pairs("cookie", cookie)?;
        }
        validate_param_specs(self.params)?;
        // Every named parameter is synthesized and probed before the scan's
        // parameter cap drops the excess: 20,000 names cost 100,000 requests
        // and most of a gigabyte to end up testing the first 512.
        let max_params = crate::parameter_analysis::MAX_DISCOVERED_PARAMS;
        let named = self
            .params
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len();
        if named > max_params {
            return Err(format!(
                "param names {named} parameters; a scan tests at most {max_params}"
            ));
        }
        validate_request_fields(self.data, self.headers, self.cookies, self.params)?;
        if let Some(p) = self.proxy {
            *p = p.as_deref().map(normalize_proxy).transpose()?.flatten();
        }
        if let Some((b, field)) = self.blind {
            *b = b
                .as_deref()
                .map(|v| normalize_blind_callback(v, field))
                .transpose()?
                .flatten();
        }
        if let Some(b) = self.blind_oob {
            normalize_blind_oob(b)?;
        }
        if let Some(w) = self.blind_oob_wait
            && w > MAX_BLIND_OOB_WAIT_SECS
        {
            return Err(format!(
                "blind_oob_wait must be between 0 and {} seconds (got {})",
                MAX_BLIND_OOB_WAIT_SECS, w
            ));
        }
        normalize_session_check(
            self.session_check.unwrap_or(&mut None),
            self.session_check_url.unwrap_or(&mut None),
        )?;
        // The URL check and `sxss_retries` bound are the CLI's startup ones.
        if let Some(urls) = self.sxss_url {
            // Blank entries are a templated `?sxss_url=`, not a URL.
            urls.retain_mut(|u| {
                *u = u.trim().to_string();
                !u.is_empty()
            });
            for u in urls.iter() {
                crate::cmd::scan::validate_http_url(u, "sxss_url")?;
            }
            // The check URL is only read in stored-XSS mode, so on its own it
            // would be dropped and the scan reported as an ordinary clean one.
            if !urls.is_empty() && !self.sxss {
                return Err("sxss_url has no effect without sxss: true".to_string());
            }
        }
        if let Some(m) = self.sxss_method {
            *m = crate::cmd::scan::parse_http_method_arg(m)?;
        }
        for (field, value, max) in [
            (
                "sxss_retries",
                self.sxss_retries.map(u64::from),
                u64::from(crate::cmd::scan::CLI_MAX_SXSS_RETRIES),
            ),
            (
                "retries",
                self.retries.map(u64::from),
                u64::from(MAX_RETRIES),
            ),
            ("retry_delay", self.retry_delay, MAX_RETRY_DELAY_MS),
        ] {
            if let Some(v) = value
                && v > max
            {
                return Err(format!("{field} must be between 0 and {max} (got {v})"));
            }
        }
        // The filter is an exact name match, so stray whitespace would leave
        // the parameter the caller excluded in the scan.
        if let Some(names) = self.ignore_param {
            names.retain_mut(|n| {
                *n = n.trim().to_string();
                !n.is_empty()
            });
        }
        if let Some(code) = self
            .ignore_return
            .iter()
            .find(|c| !(100..=599).contains(*c))
        {
            return Err(format!(
                "ignore_return {code} is not an HTTP status code (100-599)"
            ));
        }
        Ok(())
    }
}

/// Refuse a cookie value with no `name=value` pair: `split_cookie_pairs` would
/// drop it and the scan would run without the cookie. The value is not echoed.
/// A blank value means "no cookie" on every surface and is allowed.
pub(crate) fn validate_cookie_pairs(field: &str, cookie: &str) -> Result<(), String> {
    if !cookie.trim().is_empty() && split_cookie_pairs(cookie).is_empty() {
        return Err(format!("{field}: expected 'name=value[; name2=value2]'"));
    }
    Ok(())
}

/// Refuse a `name:type` param spec with an empty name or an unknown type:
/// `filter_params` would match nothing and `ensure_explicit_params` synthesize
/// nothing, so the scan would test zero params and settle clean. Shared by
/// CLI, REST and MCP.
pub(crate) fn validate_param_specs(specs: &[String]) -> Result<(), String> {
    use crate::cmd::scan::PARAM_TYPE_VALUES;
    for spec in specs {
        // `-p "$UNSET_VAR"` and `-p ":query"` both land here.
        if spec.split(':').next().unwrap_or("").trim().is_empty() {
            return Err(format!(
                "invalid param spec '{}': empty parameter name",
                crate::utils::log::sanitize_log_message(spec)
            ));
        }
        if let Some(ty) = spec.split(':').nth(1)
            && !ty.is_empty()
            && !PARAM_TYPE_VALUES.contains(&ty)
        {
            return Err(format!(
                "invalid param type in '{}': '{ty}' (valid types: {})",
                crate::utils::log::sanitize_log_message(spec),
                PARAM_TYPE_VALUES.join(", ")
            ));
        }
    }
    Ok(())
}

/// Split an HTTP-style `Cookie` header value (`a=b; c=d`) into `(name, value)`
/// pairs, trimming whitespace around each pair and around the `=`. Shared by the
/// CLI (`--cookies`, `--cookie-from-raw`), the REST server and the MCP
/// scan/preflight paths so a multi-cookie value parses identically everywhere
/// (a single `split_once('=')` would fold `; c=d` into the first value and
/// leave `=`-adjacent whitespace in).
///
/// Nameless segments (`=orphan`, or a stray `;;`) are dropped: they cannot be
/// re-serialized into a valid `Cookie` header, and keeping them burned a probe
/// per scan on a cookie that can never exist. The raw-request and HAR parsers
/// already apply the same rule.
pub(crate) fn split_cookie_pairs(raw: &str) -> Vec<(String, String)> {
    raw.split(';')
        .filter_map(|p| p.trim().split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

/// Move any `Cookie` header out of `headers` and into `cookies`, one entry per
/// pair. A Cookie header *replaces* `cookies` (`--cookies` / imported ones):
/// that is what the wire always did, since `apply_headers_ua_cookies` sends a
/// literal `Cookie` header and skips `cookies` entirely when one is present.
///
/// Cookie discovery iterates `cookies` only. A session passed as
/// `-H 'Cookie: a=1; sid=x'` otherwise stayed a literal header: no per-cookie
/// params were probed, and the header sweep replaced the whole jar with the
/// marker. The request still goes out with the same cookies, because
/// `apply_headers_ua_cookies` rebuilds the one `Cookie` header from `cookies`.
/// A header with no parseable pair is left alone rather than dropped.
pub(crate) fn lift_cookie_headers(
    headers: &mut Vec<(String, String)>,
    cookies: &mut Vec<(String, String)>,
) {
    let mut lifted = Vec::new();
    headers.retain(|(k, v)| {
        if !k.eq_ignore_ascii_case("cookie") {
            return true;
        }
        let pairs = split_cookie_pairs(v);
        let keep = pairs.is_empty();
        lifted.extend(pairs);
        keep
    });
    if lifted.is_empty() {
        return;
    }
    cookies.clear();
    // A set, not a scan of `cookies` per pair: one header can carry 150,000
    // pairs, and this runs before the job reaches its first await, where
    // neither a cancel nor `scan_timeout` can stop it.
    let mut seen = std::collections::HashSet::new();
    for (name, value) in lifted {
        if seen.insert(name.clone()) {
            cookies.push((name, value));
        }
    }
}

/// Current unix time in milliseconds (UTC).
pub(crate) fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

/// Parse a lowercase status string back into `JobStatus`. Returns `None` for
/// unknown values so callers can surface a precise error instead of silently
/// matching nothing.
pub(crate) fn parse_job_status(s: &str) -> Option<JobStatus> {
    match s {
        "queued" => Some(JobStatus::Queued),
        "running" => Some(JobStatus::Running),
        "done" => Some(JobStatus::Done),
        "error" => Some(JobStatus::Error),
        "cancelled" => Some(JobStatus::Cancelled),
        _ => None,
    }
}

/// Parse the optional `status` filter of a scan listing: trimmed and
/// case-insensitive, with an empty value meaning "no filter".
pub(crate) fn parse_status_filter(raw: Option<&str>) -> Result<Option<JobStatus>, String> {
    let Some(status) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    for known in ["queued", "running", "done", "error", "cancelled"] {
        if status.eq_ignore_ascii_case(known) {
            return Ok(parse_job_status(known));
        }
    }
    Err(format!(
        "invalid status filter '{}' — must be one of: queued, running, done, error, cancelled",
        status.to_lowercase()
    ))
}

/// Progress counters shared with a running scan task.
#[derive(Clone, Default)]
pub(crate) struct JobProgress {
    pub requests_sent: Arc<AtomicU64>,
    /// Requests that never reached the target (connect/TLS/timeout/transport),
    /// the sibling of `requests_sent`. Scoped per job by the runner so one
    /// scan's transport failures are not attributed to another's.
    pub requests_failed: Arc<AtomicU64>,
    pub findings_so_far: Arc<AtomicU64>,
    pub params_total: Arc<AtomicU32>,
    pub params_tested: Arc<AtomicU32>,
    /// The accumulator the running scan pushes raw findings into, shared so a
    /// poll can read what has been found so far. The front end empties it once
    /// the job's settled `results` are stored — the raw findings carry full
    /// request/response bodies and would otherwise sit beside the sanitized
    /// copy for the whole retention window.
    pub live_results: Arc<tokio::sync::Mutex<Vec<crate::scanning::result::Result>>>,
}

impl JobProgress {
    /// Release the raw results and their buffer after the job publishes its outcome.
    pub(crate) async fn discard_live_results(&self) {
        let discarded = std::mem::take(&mut *self.live_results.lock().await);
        drop(discarded);
    }
}

/// How a job's raw findings become the results a caller sees: the request's
/// opt-in raw-traffic flags and its confidence floor.
#[derive(Clone, Default)]
pub(crate) struct ResultView {
    pub include_request: bool,
    pub include_response: bool,
    pub min_confidence: Option<String>,
    pub tier_model: Option<String>,
}

impl ResultView {
    /// The view a job's own `ScanArgs` asks for — the one source both the
    /// mid-scan read and the settled results render from.
    pub(crate) fn of(args: &crate::cmd::scan::ScanArgs) -> Self {
        Self {
            include_request: args.include_request,
            include_response: args.include_response,
            min_confidence: args.min_confidence.clone(),
            tier_model: args.tier_model.clone(),
        }
    }
}

/// The `progress` object of a scan status response (REST `/scan/{id}`, MCP
/// `get_results_dalfox`).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ProgressPayload {
    pub(crate) params_total: u32,
    pub(crate) params_tested: u32,
    pub(crate) requests_sent: u64,
    /// Requests that never reached the target (connect/TLS/timeout/transport).
    /// A large share of these means "not scanned", not "nothing found".
    pub(crate) requests_failed: u64,
    pub(crate) findings_so_far: u64,
    pub(crate) estimated_completion_pct: u32,
    /// Recommended delay (ms) before next poll. Zero when the job is settled.
    pub(crate) suggested_poll_interval_ms: u64,
}

/// Single in-memory representation of an asynchronous scan used by both the
/// REST server and the MCP runtime. `callback_url` is only populated by the
/// REST server's webhook feature; MCP leaves it `None`.
#[derive(Clone)]
pub(crate) struct Job {
    pub status: JobStatus,
    /// Sanitized findings, wrapped in `Arc` so cloning a Job for outbound
    /// responses is a pointer bump rather than a deep copy of potentially
    /// large raw request/response bodies.
    pub results: Option<Arc<Vec<SanitizedResult>>>,
    pub progress: JobProgress,
    pub cancelled: Arc<AtomicBool>,
    pub error_message: Option<String>,
    /// Non-fatal conditions the caller must see to read the result honestly
    /// (blind_oob never armed, session monitoring inactive, params capped…).
    /// A `done` scan with zero findings is only "clean" if this is empty.
    /// Bounded and deduplicated by [`push_job_warning`].
    pub warnings: Vec<String>,
    /// How the scan of each parameter ended. `None` if that is not known: the scan is not
    /// over, or it stopped before it got to them.
    pub params: Option<Arc<Vec<ParamOutcome>>>,
    /// The original target URL, fixed at admission with its cached origin.
    pub target_url: String,
    /// Canonical origin for metadata-only descriptors. Computed once so a
    /// listing never needs to copy or parse the full target's path and query.
    target_origin: String,
    /// Optional webhook URL to POST results to. REST-server only.
    pub callback_url: Option<String>,
    /// How to render findings read before the scan settles. REST-server only.
    pub result_view: ResultView,
    /// Unix ms when the scan was enqueued.
    pub queued_at_ms: i64,
    /// Unix ms when the scan transitioned to Running.
    pub started_at_ms: Option<i64>,
    /// Unix ms when the scan reached a terminal state (done/error/cancelled).
    pub finished_at_ms: Option<i64>,
    /// Monotonic time of the same transition, for retention and drain checks.
    finished_at: Option<Instant>,
    /// Liveness handle for the worker that owns this job, if one was spawned.
    ///
    /// Held as a `Weak` so the job record never keeps the worker's side alive
    /// and cloning a `Job` for an outbound response does not look like another
    /// worker. `strong_count() > 0` means the worker task is still running, and
    /// therefore may still write results, a final status, or a webhook into
    /// this entry. See [`Job::is_evictable`].
    pub worker_lease: Option<std::sync::Weak<LeaseGuard>>,
    /// Notified (`notify_waiters`) when the job goes terminal and again when
    /// its worker lets go, on whatever runtime that happens. Shared by clones.
    ///
    /// Create the `notified()` future *before* reading the job: it catches
    /// every notification from its creation on, polled or not, so no change
    /// can fall between the read and the await.
    pub lifecycle: Arc<Notify>,
}

/// The worker's half of a job's liveness handle: an `Arc` moved into the
/// spawned task. Dropping it — on completion, on panic, or because the task was
/// never polled — is what makes [`Job::worker_alive`] go false, so there is no
/// "clear the flag" path to forget on an error branch.
pub(crate) type WorkerLease = Arc<LeaseGuard>;

/// Notifies [`Job::lifecycle`] when the lease drops. As the `Arc`'s contents it
/// runs once the strong count is already zero, so whoever it wakes sees
/// [`Job::worker_alive`] as false.
pub(crate) struct LeaseGuard(Arc<Notify>);

impl Drop for LeaseGuard {
    fn drop(&mut self) {
        self.0.notify_waiters();
    }
}

/// How long a terminal job may keep its concurrency slot and its map entry
/// while its worker is still draining.
///
/// Cancelling stamps a terminal status immediately and the worker winds down at
/// its next cancellation checkpoint — bounded in practice by one in-flight
/// request, i.e. `--timeout` (default 10s). Holding the slot across that window
/// is deliberate: releasing it at cancel time let a client submit-then-cancel in
/// a loop and keep unbounded workers alive against `--max-concurrent-scans`.
///
/// But "until the lease drops" is not a bound. `effective_scan_timeout` returns
/// `0` (unbounded) when neither the request nor `--scan-timeout` sets one, so a
/// worker wedged past its checkpoints would otherwise pin one slot and one map
/// entry *forever*, and repeating that drives `/scan` to a permanent 503. This
/// grace is the outer bound: far longer than any healthy drain, so only a stuck
/// worker is ever force-reclaimed.
pub(crate) const WORKER_DRAIN_GRACE_SECS: i64 = 300;

impl Job {
    /// Those of [`Self::params`] that fit into a response, and how many are left out. The
    /// target chooses how many there are and how long their names.
    pub(crate) fn params_page(&self) -> Option<(Vec<&ParamOutcome>, usize)> {
        const MAX_BYTES: usize = 128 * 1024;
        let params = self.params.as_ref()?.as_slice();
        let mut used = 2usize;
        let page: Vec<&ParamOutcome> = (params.iter())
            .filter(|outcome| {
                let mut counter = JsonByteCount {
                    bytes: 1,
                    limit: MAX_BYTES.saturating_sub(used),
                };
                let fits = serde_json::to_writer(&mut counter, outcome).is_ok()
                    && used + counter.bytes <= MAX_BYTES;
                used += if fits { counter.bytes } else { 0 };
                fits
            })
            .collect();
        let omitted = params.len() - page.len();
        Some((page, omitted))
    }

    /// Construct a freshly-queued Job for `target_url`, with timestamps and
    /// flags set to their initial "just enqueued" state.
    #[cfg(test)]
    pub(crate) fn new_queued(target_url: String) -> Self {
        let origin = url::Url::parse(&target_url)
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_else(|_| "unknown origin".to_string());
        Self::new_queued_with_origin(target_url, origin)
    }

    fn new_queued_with_origin(target_url: String, target_origin: String) -> Self {
        Self {
            status: JobStatus::Queued,
            results: None,
            progress: JobProgress::default(),
            cancelled: Arc::new(AtomicBool::new(false)),
            error_message: None,
            warnings: Vec::new(),
            params: None,
            target_url,
            target_origin,
            callback_url: None,
            result_view: ResultView::default(),
            queued_at_ms: now_ms(),
            started_at_ms: None,
            finished_at_ms: None,
            finished_at: None,
            worker_lease: None,
            lifecycle: Arc::default(),
        }
    }

    pub(crate) fn target_origin(&self) -> &str {
        &self.target_origin
    }

    /// Mint the liveness handle for the worker about to run this job and record
    /// its `Weak` side on the job. The returned [`WorkerLease`] must be moved
    /// into the spawned task; retention will not evict this entry until it
    /// drops.
    pub(crate) fn issue_worker_lease(&mut self) -> WorkerLease {
        let lease: WorkerLease = Arc::new(LeaseGuard(self.lifecycle.clone()));
        self.worker_lease = Some(Arc::downgrade(&lease));
        lease
    }

    /// True while the worker spawned for this job is still running.
    pub(crate) fn worker_alive(&self) -> bool {
        self.worker_lease
            .as_ref()
            .is_some_and(|w| w.strong_count() > 0)
    }

    pub(crate) fn is_terminal(&self) -> bool {
        matches!(
            self.status,
            JobStatus::Done | JobStatus::Error | JobStatus::Cancelled
        )
    }

    /// Whether this terminal job's worker has released the record.
    ///
    /// `is_terminal` alone is not a safe eviction test: cancelling stamps
    /// `status = Cancelled` and `finished_at_ms` the moment the user asks, but
    /// the worker keeps draining — it still has partial results to store, a
    /// final status to reconcile, and (REST) a terminal webhook to fire. Evict
    /// the entry in that window and `jobs.get_mut(&id)` comes back `None`: the
    /// results are dropped on the floor, the webhook never fires, and a `GET`
    /// on the scan_id the client is holding 404s. Explicit MCP deletion uses
    /// this strict predicate; it must not use the broader retention predicate.
    pub(crate) fn is_settled(&self) -> bool {
        self.is_terminal() && !self.worker_alive()
    }

    /// Whether automatic retention may reclaim this terminal job.
    ///
    /// This is deliberately broader than [`Job::is_settled`]: a worker that
    /// has held a terminal job past the drain grace is considered wedged, so
    /// retention may reclaim its map entry and capacity slot. Explicit MCP
    /// deletion must stay strict and use `is_settled`, otherwise a live worker
    /// can lose the record it still needs to write partial results into. REST
    /// `DELETE ?purge=1` uses this same predicate: removing a draining entry
    /// would also drop its `Weak` lease and lift the concurrency cap while the
    /// worker still runs. A wedged worker is purgeable after the drain grace.
    pub(crate) fn is_evictable(&self) -> bool {
        self.is_settled() || (self.is_terminal() && self.drain_window_expired())
    }

    /// True when this job went terminal more than [`WORKER_DRAIN_GRACE_SECS`]
    /// ago and its worker *still* holds the lease — i.e. the worker is wedged,
    /// not draining. Only meaningful for a terminal job; a running one legitimately
    /// holds its slot for as long as it runs.
    ///
    /// `finished_at_ms` is stamped whenever a status goes terminal, but fall
    /// back through the earlier timestamps so a missing one cannot make the
    /// window unbounded again — `queued_at_ms` is always set.
    pub(crate) fn drain_window_expired(&self) -> bool {
        if !self.is_terminal() {
            return false;
        }
        let age = self
            .finished_at
            .map(|finished| finished.elapsed())
            .unwrap_or_else(|| {
                let since = self
                    .finished_at_ms
                    .or(self.started_at_ms)
                    .unwrap_or(self.queued_at_ms);
                wall_clock_age(now_ms(), since)
            });
        age > Duration::from_secs(WORKER_DRAIN_GRACE_SECS as u64)
    }

    fn finished_age_at(&self, now: Instant, wall_now: i64) -> Option<Duration> {
        self.finished_at
            .map(|finished| now.saturating_duration_since(finished))
            .or_else(|| {
                self.finished_at_ms
                    .map(|finished| wall_clock_age(wall_now, finished))
            })
    }

    /// Whether this job still occupies a concurrency slot.
    ///
    /// Not the same question as `!is_terminal()`. `cancel_scan_handler` stamps
    /// a terminal status the moment the user asks, but the worker keeps running
    /// until it notices the flag — still holding a blocking-pool thread and
    /// still sending requests. Counting only non-terminal jobs let a client
    /// submit-then-cancel in a loop and keep an unbounded number of workers
    /// alive against `--max-concurrent-scans` of 1, because every one of them
    /// had already stopped counting.
    ///
    /// The slot is released when the worker's [`WorkerLease`] drops, which is
    /// the same signal [`Job::is_evictable`] uses — so admission and retention
    /// agree on what "still running" means, and after
    /// [`WORKER_DRAIN_GRACE_SECS`] a wedged worker's slot is reclaimed anyway
    /// so the cap cannot be exhausted permanently.
    pub(crate) fn occupies_capacity(&self) -> bool {
        !self.is_terminal() || (self.worker_alive() && !self.drain_window_expired())
    }

    /// Total elapsed ms from `started_at_ms` to `finished_at_ms` (or now, for
    /// still-running jobs). `None` if the scan never started.
    ///
    /// Both endpoints are wall-clock (`now_ms`) samples, so an NTP/VM clock
    /// step-back between them could otherwise yield a negative duration in the
    /// serialized API output; clamp to non-negative. The timestamps themselves
    /// stay wall-clock because they are API-exposed as unix-ms fields.
    pub(crate) fn duration_ms(&self) -> Option<i64> {
        let start = self.started_at_ms?;
        Some((self.finished_at_ms.unwrap_or_else(now_ms) - start).max(0))
    }

    /// Claim the job for its worker: flip it to `Running` and hand back the
    /// shared progress counters and cancel flag. `None` when it was cancelled
    /// before the worker got to it.
    pub(crate) fn start(&mut self) -> Option<(JobProgress, Arc<AtomicBool>)> {
        if self.status == JobStatus::Cancelled || self.cancelled.load(Ordering::Relaxed) {
            return None;
        }
        self.status = JobStatus::Running;
        self.started_at_ms = Some(now_ms());
        Some((self.progress.clone(), self.cancelled.clone()))
    }

    /// Move a still-active job to `Error` with `msg`. Gated on
    /// `!is_terminal()` so a panic / cancel race never clobbers a real
    /// outcome; returns whether the transition happened.
    pub(crate) fn fail(&mut self, msg: String) -> bool {
        if self.is_terminal() {
            return false;
        }
        self.status = JobStatus::Error;
        self.error_message = Some(msg);
        self.mark_finished();
        true
    }

    /// Signal cancellation and, for a queued/running job, stamp `Cancelled`
    /// right away (a running worker stops at its next checkpoint and stores
    /// partial results). Returns whether the job was still active; cancelling
    /// a terminal job is a no-op beyond setting the flag.
    pub(crate) fn cancel(&mut self) -> bool {
        self.cancelled.store(true, Ordering::Relaxed);
        if self.is_terminal() {
            return false;
        }
        self.status = JobStatus::Cancelled;
        self.mark_finished();
        true
    }

    /// The last step of every move to a terminal status, `ScanRun::settle`
    /// included.
    fn mark_finished(&mut self) {
        self.finished_at_ms.get_or_insert_with(now_ms);
        self.finished_at.get_or_insert_with(Instant::now);
        self.lifecycle.notify_waiters();
    }

    /// Live progress plus completion/poll hints; `None` while still queued.
    /// Error is included so an early infrastructure failure still exposes the
    /// counters gathered before it failed. Sample `settled` with the snapshot
    /// so polling continues until a terminal worker has released its lease.
    pub(crate) fn progress_payload(&self, settled: bool) -> Option<ProgressPayload> {
        if self.status == JobStatus::Queued {
            return None;
        }
        let p = &self.progress;
        let params_total = p.params_total.load(Ordering::Relaxed);
        let params_tested = p.params_tested.load(Ordering::Relaxed);
        let pct = (params_tested as f64 / params_total as f64) * 100.0;
        let estimated_completion_pct = if self.status == JobStatus::Done {
            100
        } else if params_total == 0 {
            0
        } else if self.is_terminal() {
            pct as u32
        } else {
            pct.min(99.0) as u32
        };
        // Monotonically decreasing with progress: back off while there is
        // little to see, then poll faster as the scan nears the finish.
        let suggested_poll_interval_ms = if settled {
            0
        } else if self.is_terminal() || estimated_completion_pct > 80 {
            1000
        } else if estimated_completion_pct > 10 {
            2000
        } else {
            3000
        };
        Some(ProgressPayload {
            params_total,
            params_tested,
            requests_sent: p.requests_sent.load(Ordering::Relaxed),
            requests_failed: p.requests_failed.load(Ordering::Relaxed),
            findings_so_far: p.findings_so_far.load(Ordering::Relaxed),
            estimated_completion_pct,
            suggested_poll_interval_ms,
        })
    }
}

fn wall_clock_age(now_ms: i64, recorded_ms: i64) -> Duration {
    Duration::from_millis(now_ms.saturating_sub(recorded_ms).max(0) as u64)
}

/// Remove evictable jobs that went terminal more than `retention_secs` ago.
/// The caller is expected to hold the jobs map's lock.
pub(crate) fn purge_expired_jobs(jobs: &mut HashMap<String, Job>, retention_secs: i64) {
    let retention = Duration::from_secs(retention_secs.max(0) as u64);
    let now = Instant::now();
    let wall_now = now_ms();
    jobs.retain(|_, job| {
        !job.is_evictable()
            || job
                .finished_age_at(now, wall_now)
                .is_none_or(|age| age <= retention)
    });
}

/// Drop the oldest finished jobs until the map holds at most `cap` entries.
/// `cap == 0` disables the cap.
///
/// The admission caps (`--max-concurrent-scans`, [`MAX_ACTIVE_SCANS_MCP`])
/// count only *active* jobs, and [`purge_expired_jobs`] only collects entries
/// past the retention TTL — so a flood of quick scans retains every result
/// (including raw response bodies when `include_response` was set) for an hour
/// with nothing bounding the total. This is the bound. Callers apply it while
/// admitting a new scan, since that is where the jobs lock is already held.
///
/// Settled jobs are preferred: a queued/running job still has a worker writing
/// to it, and dropping its entry would strand that worker and lose the caller's
/// scan_id. Terminal-but-draining jobs (a cancel stamps the terminal state
/// immediately while the worker winds down) are held back until the drain
/// grace expires — see [`Job::is_evictable`]. If every job is active, the map
/// simply stays over the cap until they settle or a wedged worker ages out.
pub(crate) fn enforce_retention_cap(jobs: &mut HashMap<String, Job>, cap: usize) {
    if cap == 0 || jobs.len() <= cap {
        return;
    }
    let now = Instant::now();
    let wall_now = now_ms();
    let mut finished: Vec<_> = jobs
        .iter()
        .filter(|(_, job)| job.is_evictable())
        .map(|(id, job)| {
            let age = job
                .finished_age_at(now, wall_now)
                .unwrap_or_else(|| wall_clock_age(wall_now, job.queued_at_ms));
            (id.clone(), age)
        })
        .collect();
    // Oldest first. Break ties by id for deterministic eviction.
    finished.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut excess = jobs.len() - cap;
    for (id, _) in finished {
        if excess == 0 {
            break;
        }
        jobs.remove(&id);
        excess -= 1;
    }
}

/// Admit a new scan for `url` and insert it queued, or `Err(active)` when
/// `max_active` (0 = unlimited) jobs already hold a concurrency slot. Callers
/// run this under the jobs lock so counting and inserting are race-free.
///
/// The scan_id is regenerated on collision so a same-target resubmission in
/// the same nanosecond cannot clobber an in-flight job. The returned
/// [`WorkerLease`] must be moved into the scan task (see [`Job::is_evictable`]).
/// `origin` is the canonical URL origin, parsed before acquiring the jobs lock.
/// Retained finished scans are then capped at `max_retained`: admission counts
/// only active jobs, so without it every quick scan's results would be held
/// until the retention TTL. The job just added is active, never a candidate.
pub(crate) fn admit_job(
    jobs: &mut HashMap<String, Job>,
    url: &str,
    origin: &str,
    callback_url: Option<String>,
    max_active: usize,
    max_retained: usize,
) -> Result<(String, WorkerLease), usize> {
    if max_active > 0 {
        let active = jobs.values().filter(|j| j.occupies_capacity()).count();
        if active >= max_active {
            return Err(active);
        }
    }
    let id = crate::utils::make_unique_scan_id(url, |id| jobs.contains_key(id));
    let mut job = Job::new_queued_with_origin(url.to_string(), origin.to_string());
    job.callback_url = callback_url;
    let lease = job.issue_worker_lease();
    jobs.insert(id.clone(), job);
    enforce_retention_cap(jobs, max_retained);
    Ok((id, lease))
}

/// Minimum interval between job-retention sweeps. Retention is hours-granular,
/// so deferring a sweep by up to a minute is invisible to clients while keeping
/// the O(n) scan off the hot per-request path.
pub(crate) const PURGE_MIN_INTERVAL_MS: i64 = 60_000;

/// Cap on concurrent preflight operations (REST `/preflight`, MCP
/// `preflight_dalfox`). Each pins a blocking-pool thread for the full probe +
/// analysis against a caller-supplied target, so this is sized well below
/// tokio's default 512-thread blocking pool to keep threads for scan jobs.
pub(crate) const MAX_CONCURRENT_PREFLIGHT: usize = 32;

/// Claim the next retention sweep: true at most once per
/// [`PURGE_MIN_INTERVAL_MS`], and (CAS) for only one of several concurrent
/// callers.
pub(crate) fn purge_due(last_purge_ms: &AtomicI64) -> bool {
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    // Reserve zero for "no sweep yet", so the first request always sweeps.
    let now = i64::try_from(EPOCH.get_or_init(Instant::now).elapsed().as_millis())
        .unwrap_or(i64::MAX)
        .saturating_add(1);
    let last = last_purge_ms.load(Ordering::Relaxed);
    (last == 0 || now.saturating_sub(last) >= PURGE_MIN_INTERVAL_MS)
        && last_purge_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
}

/// Jobs newest first, scan_id ascending as a tiebreak. Without the tiebreak,
/// jobs sharing a `queued_at_ms` millisecond fall back to HashMap order, so a
/// paged listing could show an entry twice or skip it.
pub(crate) fn jobs_newest_first<'a>(
    jobs: impl Iterator<Item = (&'a String, &'a Job)>,
) -> Vec<(&'a String, &'a Job)> {
    let mut rows: Vec<_> = jobs.collect();
    rows.sort_by(|a, b| {
        b.1.queued_at_ms
            .cmp(&a.1.queued_at_ms)
            .then_with(|| a.0.cmp(b.0))
    });
    rows
}

/// The scan-listing body shared by REST `/scans` and MCP `list_scans_dalfox`:
/// `{total, scans, pagination}`, newest first, optionally filtered by status,
/// paged by `offset` / `limit` (0 = all). Each row carries `error_message` on a
/// failed scan and `warnings` when there are any — otherwise `status: "error",
/// result_count: 0`, or a cancelled scan whose session died, reads exactly like
/// a clean scan. `with_settled` adds MCP's per-row worker-drain flag.
/// `max_page_bytes` bounds the serialized `scans` array. Paged callers may
/// allow one oversized first row so `offset + returned` always advances;
/// the unpaged resource index keeps the strict bound.
pub(crate) fn scan_list_json(
    jobs: &HashMap<String, Job>,
    filter: Option<&JobStatus>,
    offset: usize,
    limit: usize,
    with_settled: bool,
    max_page_bytes: Option<usize>,
    allow_oversized_first: bool,
) -> serde_json::Value {
    #[derive(Serialize)]
    struct ScanRow<'a> {
        scan_id: &'a str,
        target: &'a str,
        status: &'a JobStatus,
        result_count: usize,
        queued_at_ms: i64,
        started_at_ms: Option<i64>,
        finished_at_ms: Option<i64>,
        duration_ms: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        settled: Option<bool>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error_message: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        warnings: Option<&'a [String]>,
    }

    let rows = jobs_newest_first(
        jobs.iter()
            .filter(|(_, job)| filter.is_none_or(|f| &job.status == f)),
    );
    let total = rows.len();
    let start = offset.min(total);
    let requested_end = if limit == 0 {
        total
    } else {
        start.saturating_add(limit).min(total)
    };
    let mut scans = Vec::new();
    let mut used = 2usize; // The serialized array's brackets.
    for &(id, job) in &rows[start..requested_end] {
        let row = ScanRow {
            scan_id: id,
            target: &job.target_url,
            status: &job.status,
            result_count: job.results.as_ref().map_or(0, |r| r.len()),
            queued_at_ms: job.queued_at_ms,
            started_at_ms: job.started_at_ms,
            finished_at_ms: job.finished_at_ms,
            duration_ms: job.duration_ms(),
            settled: with_settled.then(|| job.is_settled()),
            error_message: job.error_message.as_deref(),
            warnings: (!job.warnings.is_empty()).then_some(job.warnings.as_slice()),
        };
        if let Some(max_page_bytes) = max_page_bytes {
            // Count the borrowed row before materializing any large strings.
            let allow_oversized = allow_oversized_first && scans.is_empty();
            let mut bytes = JsonByteCount {
                bytes: usize::from(!scans.is_empty()),
                limit: if allow_oversized {
                    usize::MAX
                } else {
                    max_page_bytes.saturating_sub(used)
                },
            };
            let measured = serde_json::to_writer(&mut bytes, &row).is_ok();
            // A tool/API page must make progress even when one row alone is
            // larger than its budget. The index resource has no offset and
            // keeps its strict byte cap, so only its paged counterparts opt in.
            // Serialization failure also stops the page instead of counting
            // an unmeasurable row as free.
            if !measured || (used.saturating_add(bytes.bytes) > max_page_bytes && !allow_oversized)
            {
                break;
            }
            used = used.saturating_add(bytes.bytes);
        }
        scans.push(row);
    }
    let end = start + scans.len();
    let mut pagination = serde_json::json!({
        "offset": offset,
        "limit": limit,
        "returned": scans.len(),
        "has_more": end < total,
    });
    if let Some(max_page_bytes) = max_page_bytes
        && end < requested_end
    {
        pagination["truncated_by_size"] = serde_json::json!(true);
        pagination["max_page_bytes"] = serde_json::json!(max_page_bytes);
    }
    serde_json::json!({
        "total": total,
        "pagination": pagination,
        "scans": scans,
    })
}

/// Count encoded bytes without holding a copy of the JSON. Stop the serializer
/// once a candidate cannot fit, so discarded fields do not keep consuming CPU.
struct JsonByteCount {
    bytes: usize,
    limit: usize,
}

impl std::io::Write for JsonByteCount {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let total = self
            .bytes
            .checked_add(bytes.len())
            .filter(|&total| total <= self.limit);
        self.bytes = total.ok_or_else(|| std::io::Error::other("JSON byte budget exceeded"))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Page a finding list by `(offset, limit)` and a byte budget: the range to
/// serve and the `pagination` descriptor a client continues from. Shared by
/// MCP `get_results_dalfox` and REST `GET /scan/{id}`.
///
/// - `offset` past the end yields an empty page (not an error).
/// - `limit == 0` means "everything from offset onward", bounded by
///   `max_page_bytes`.
///
/// The budget is what bounds a response: how many findings a scan produces,
/// and how large each is, is decided by the target.
pub(crate) fn page_results(
    all: &[SanitizedResult],
    offset: usize,
    limit: usize,
    max_page_bytes: usize,
) -> (std::ops::Range<usize>, serde_json::Value) {
    page_results_from(
        all.len(),
        offset,
        limit,
        max_page_bytes,
        |index| &all[index],
        |_| {},
    )
}

/// Select a page while constructing candidate findings on demand.
fn page_results_from<T: std::borrow::Borrow<SanitizedResult>>(
    total: usize,
    offset: usize,
    limit: usize,
    max_page_bytes: usize,
    mut result_at: impl FnMut(usize) -> T,
    mut keep: impl FnMut(T),
) -> (std::ops::Range<usize>, serde_json::Value) {
    let start = offset.min(total);
    let requested_end = if limit == 0 {
        total
    } else {
        start.saturating_add(limit).min(total)
    };

    // Count the JSON array's brackets and separators as well as each finding.
    let mut used = 2usize;
    let mut end = start;
    for index in start..requested_end {
        if end > start && used >= max_page_bytes {
            break;
        }
        let result = result_at(index);
        let mut bytes = JsonByteCount {
            bytes: usize::from(end > start),
            limit: max_page_bytes.saturating_sub(used),
        };
        let bytes = match serde_json::to_writer(&mut bytes, result.borrow()) {
            Ok(()) => bytes.bytes,
            // `SanitizedResult` has no serialization failure mode today — no
            // non-string map keys, no non-finite floats. Should one ever
            // appear, charge the whole budget rather than counting the finding
            // as free. The counting writer also stops once the budget is spent.
            Err(_) => max_page_bytes,
        };
        // Always emit at least one finding, however oversized. A page that came
        // back empty because its first finding alone busts the budget would
        // leave the client paging forever against the same offset.
        if end > start && used.saturating_add(bytes) > max_page_bytes {
            break;
        }
        used = used.saturating_add(bytes);
        keep(result);
        end += 1;
    }

    let mut pagination = serde_json::json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "returned": end - start,
        "has_more": end < total,
    });
    if end < requested_end {
        // Distinguish "your `limit` was satisfied" from "the page was cut
        // short because the findings are large", so a client that asked for
        // N and got fewer knows the remainder is still there.
        pagination["truncated_by_size"] = serde_json::json!(true);
        pagination["max_page_bytes"] = serde_json::json!(max_page_bytes);
    }
    (start..end, pagination)
}

/// Text of a caught panic payload, for the job's error message.
pub(crate) fn panic_message(panic: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = panic.downcast_ref::<String>() {
        s.clone()
    } else if let Some(s) = panic.downcast_ref::<&str>() {
        (*s).to_string()
    } else {
        "unknown panic payload".to_string()
    }
}

/// RAII guard that aborts a background `JoinHandle` on drop, including the
/// panic path. Both the REST server and MCP spawn a small progress-mirroring
/// task that must not outlive `run_scan_job` — without this guard, a panic
/// between the spawn and the manual `abort()` call would leak the task.
pub(crate) struct AbortOnDrop<T>(pub tokio::task::JoinHandle<T>);

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// True when `url` (after trimming) carries an `http`/`https` scheme. The
/// scheme is matched case-insensitively because URI schemes are
/// case-insensitive (RFC 3986 §3.1) and `parse_target` already lowercases the
/// scheme — so `HTTP://x` is a valid target the scanner would otherwise dial.
/// Shared by the REST server (`/scan`, `/preflight`) and the MCP scan/preflight
/// tools so the accepted-target contract is identical everywhere. Allocation-
/// and panic-free (byte-prefix compare, never slices on a char boundary).
pub(crate) fn has_http_scheme(url: &str) -> bool {
    let b = url.trim().as_bytes();
    let starts_with = |p: &[u8]| b.len() >= p.len() && b[..p.len()].eq_ignore_ascii_case(p);
    starts_with(b"http://") || starts_with(b"https://")
}

/// Reject a scan target `parse_target` would refuse, *before* a job exists.
///
/// `has_http_scheme` is a 7-byte prefix test, so `http://`, `http://exa mple/`
/// or `https://[::1/` pass it; `hydrate_target` then fails inside the worker
/// and the submission has already been admitted, logged as queued and answered
/// `queued`/`200`. Run this right after the scheme check so REST `/scan` and
/// MCP `scan_with_dalfox` refuse what `/preflight` and `preflight_dalfox`
/// already refuse. The message is the one preflight returns.
pub(crate) fn check_target_parses(url: &str) -> Result<(), String> {
    crate::target_parser::parse_target(url.trim())
        .map(|_| ())
        .map_err(|_| {
            "failed to parse target URL — must be a valid URL with scheme and host (example: \"https://example.com/path?q=test\")"
                .to_string()
        })
}

/// The `error_message` recorded when a scan target can't be connected to.
/// Shared by the REST server and MCP so the client-facing string — which
/// callers grep to tell "unreachable" apart from "scanned, no findings" —
/// has a single source of truth. Carries the `CONNECTION_FAILED` code that
/// `/preflight` already returns in its `error_code` field.
pub(crate) fn unreachable_error_message() -> String {
    format!(
        "target unreachable: connection failed ({})",
        crate::cmd::error_codes::CONNECTION_FAILED
    )
}

/// Resolve the effective whole-scan wall-clock budget (seconds) for a job from
/// a per-request value and an optional server-side cap.
///
/// - `0` means "no budget" (unbounded), matching the CLI's `--scan-timeout 0`.
/// - When the server sets a cap (`Some(c)` with `c > 0`) it is an *upper bound*:
///   a request may ask for a shorter budget but cannot raise it past the cap or
///   disable it (a requested `0` is clamped up to the cap). This lets an
///   operator bound every submitted scan regardless of what an (authenticated)
///   client requests, without breaking the unbounded default when no cap is set.
///
/// Shared by the REST server (per-request option + `--scan-timeout` cap) and the
/// MCP scan tool (per-call value, no server cap) so the budget semantics match.
pub(crate) fn effective_scan_timeout(requested: Option<u64>, server_cap: Option<u64>) -> u64 {
    clamp_to_server_cap(requested, server_cap)
}

/// Drive `fut` to completion, but abort it after `budget_secs` of wall-clock
/// time when `budget_secs > 0`. On expiry the shared `cancel` flag is set — so
/// any scan workers still in flight wind down at their next cancellation
/// checkpoint, exactly as a user-initiated cancel would — and `true` is
/// returned, unless the flag was already set (a user cancel still draining). `budget_secs == 0` disables the cap and always returns `false`.
///
/// Used by the REST server and MCP runners to bound a single scan's total
/// runtime; the CLI enforces the same `--scan-timeout` budget in its scan loop.
/// Wrapping (rather than only setting the cancel flag from a watchdog) is what
/// bounds phases that don't poll the flag — discovery, mining, and the initial
/// AST fetch — so a slow target can't keep a scan alive past its budget there.
pub async fn run_within_scan_budget<F>(budget_secs: u64, cancel: &Arc<AtomicBool>, fut: F) -> bool
where
    F: std::future::Future<Output = ()>,
{
    if budget_secs == 0 {
        fut.await;
        return false;
    }
    let budget = std::time::Duration::from_secs(budget_secs);
    match tokio::time::timeout(budget, fut).await {
        Ok(()) => false,
        // A job the user already cancelled is still draining when the budget
        // expires: that is a cancel, not a timeout.
        Err(_elapsed) => !cancel.swap(true, std::sync::atomic::Ordering::Relaxed),
    }
}

/// Send one request through the scan's HTTP configuration (headers, cookies,
/// User-Agent, proxy, timeout, redirects). Returns true iff a response came
/// back — content/status are not inspected.
///
/// Used by preflight reachability probes so the result reflects what a real
/// scan would see, not what a default reqwest client sees.
pub async fn send_reachability_probe(target: &Target) -> bool {
    send_reachability_probe_inner(target, None, None)
        .await
        .unwrap_or(false)
}

/// Reachability probe for a running job. The request is counted only after it
/// gets its rate-limit slot, so live progress represents issued requests
/// rather than work still waiting in the limiter.
pub(crate) async fn send_job_reachability_probe(
    target: &Target,
    progress: &JobProgress,
    cancel_flag: &AtomicBool,
) -> Option<bool> {
    send_reachability_probe_inner(target, Some(progress), Some(cancel_flag)).await
}

async fn send_reachability_probe_inner(
    target: &Target,
    progress: Option<&JobProgress>,
    cancel_flag: Option<&AtomicBool>,
) -> Option<bool> {
    // CLI preflight waits for the configured per-target delay before its first
    // HEAD. Agent-facing scans share that target setting, so the reachability
    // gate has to honor it too.
    if target.delay > 0 {
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_millis(target.delay)) => {},
            _ = wait_for_cancellation(cancel_flag) => return None,
        }
    }

    // Match the CLI's preflight retry for transient connect/timeout errors.
    // Count each actual attempt in job progress, but only report a failed
    // logical probe if its retry budget is exhausted.
    const MAX_ATTEMPTS: u32 = 2;
    const RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(200);
    let cancelled =
        || cancel_flag.is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed));

    for attempt in 1..=MAX_ATTEMPTS {
        if cancelled() {
            return None;
        }
        tokio::select! {
            _ = crate::rate_limit_acquire() => {},
            _ = wait_for_cancellation(cancel_flag) => return None,
        }
        if let Some(progress) = progress {
            progress
                .requests_sent
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }

        // Reachability is a preflight check, so mirror the CLI's bodyless HEAD
        // instead of sending the caller's scan method/body (which can perform a
        // write before scanning starts). Use the shared preflight builder to keep
        // the configured headers, cookies, and User-Agent intact.
        let client = target.build_client_or_default();
        let request = crate::utils::build_preflight_request(&client, target, true, None);
        let send = async {
            let _aside = target.session.stand_aside(target).await;
            request.send().await
        };
        let response = tokio::select! {
            response = send => response,
            _ = wait_for_cancellation(cancel_flag) => return None,
        };
        if cancelled() {
            return None;
        }

        match response {
            Ok(_) => return Some(true),
            Err(error) => {
                let transient = error.is_connect() || error.is_timeout();
                if transient && attempt < MAX_ATTEMPTS {
                    tokio::select! {
                        _ = tokio::time::sleep(RETRY_BACKOFF) => {},
                        _ = wait_for_cancellation(cancel_flag) => return None,
                    }
                    continue;
                }
                if let Some(progress) = progress {
                    progress
                        .requests_failed
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                return Some(false);
            }
        }
    }

    Some(false)
}

/// Resolves once `cancel_flag` is set; never resolves for `None`, so a
/// `select!` against it degrades to a plain `.await` of the other branch.
async fn wait_for_cancellation(cancel_flag: Option<&AtomicBool>) {
    let Some(cancel_flag) = cancel_flag else {
        return std::future::pending().await;
    };
    while !cancel_flag.load(std::sync::atomic::Ordering::Relaxed) {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod reachability_probe_tests {
    use super::*;

    #[tokio::test]
    async fn job_probe_retries_transient_timeout_as_a_paced_bodyless_head() {
        use axum::{Router, extract::State, routing::any};
        use std::sync::Arc;
        use tokio::sync::Mutex;

        type RequestLog = Arc<Mutex<Vec<(String, String, tokio::time::Instant)>>>;

        async fn record(
            State(log): State<RequestLog>,
            request: axum::http::Request<axum::body::Body>,
        ) -> axum::response::Html<&'static str> {
            let (parts, body) = request.into_parts();
            let at = tokio::time::Instant::now();
            let body = axum::body::to_bytes(body, 4096).await.unwrap_or_default();
            let first_request = {
                let mut log = log.lock().await;
                let first_request = log.is_empty();
                log.push((
                    parts.method.to_string(),
                    String::from_utf8_lossy(&body).into_owned(),
                    at,
                ));
                first_request
            };
            if first_request {
                tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
            }
            axum::response::Html("<html><body>ok</body></html>")
        }

        let log: RequestLog = Arc::new(Mutex::new(Vec::new()));
        let app = Router::new()
            .route("/", any(record))
            .with_state(log.clone());
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind target listener");
        let addr = listener.local_addr().expect("target address");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut target =
            crate::target_parser::parse_target(&format!("http://{addr}/")).expect("valid target");
        target.method = "POST".to_string();
        target.data = Some("side-effect=1".to_string());
        target.timeout = 1;
        target.delay = 300;
        let progress = JobProgress::default();
        let cancel_flag = AtomicBool::new(false);

        let started = tokio::time::Instant::now();
        let reachable = crate::with_job_rate_limiter(1, async {
            send_job_reachability_probe(&target, &progress, &cancel_flag).await
        })
        .await;
        server.abort();

        assert_eq!(
            reachable,
            Some(true),
            "one transient timeout should be retried"
        );
        let log = log.lock().await;
        assert_eq!(log.len(), 2, "both actual attempts should be recorded");
        assert!(
            log.iter()
                .all(|(method, body, _)| method == "HEAD" && body.is_empty())
        );
        assert!(
            log[0].2.duration_since(started) >= std::time::Duration::from_millis(250),
            "the initial reachability probe must honor the configured delay"
        );
        assert!(
            log[1].2.duration_since(log[0].2) >= std::time::Duration::from_millis(900),
            "the retry must pass through the per-job rate limiter"
        );
        assert_eq!(
            progress
                .requests_sent
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(
            progress
                .requests_failed
                .load(std::sync::atomic::Ordering::Relaxed),
            0,
            "a retried probe that succeeds is not a failed logical request"
        );
    }

    #[tokio::test]
    async fn cancelling_during_reachability_delay_sends_no_request() {
        let mut target =
            crate::target_parser::parse_target("http://127.0.0.1:9/").expect("valid target");
        target.delay = 5000;
        let progress = JobProgress::default();
        let requests_sent = progress.requests_sent.clone();
        let requests_failed = progress.requests_failed.clone();
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_for_task = cancel_flag.clone();
        let probe = tokio::spawn(async move {
            send_job_reachability_probe(&target, &progress, &cancel_for_task).await
        });

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        cancel_flag.store(true, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_millis(300), probe)
                .await
                .expect("cancellation must not wait for the full target delay")
                .expect("probe task should finish"),
            None
        );
        assert_eq!(requests_sent.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(
            requests_failed.load(std::sync::atomic::Ordering::Relaxed),
            0
        );
    }
}
