//! MCP tool parameter definitions (`*Params` structs + serde defaults).
//!
//! Two serde policies here are load-bearing, and they only work as a pair.
//!
//! **`deny_unknown_fields` on every `*Params` struct.** rmcp deserializes a
//! tool call's `arguments` object straight into these structs, so without it
//! serde silently drops any key it does not recognise and the tool runs with
//! that option missing. For a scanner that is the worst failure mode there is:
//! a misspelled `cookies` means the scan runs *unauthenticated*, finds nothing,
//! and reports `status: "done"` with zero findings — a false clean that looks
//! exactly like a real one. A rejected call is recoverable; a silently
//! downgraded scan is not.
//!
//! The rejection reaches the caller as a JSON-RPC `invalid_params` error whose
//! text is serde's own "unknown field `x`, expected one of ..." — it names the
//! offending key and lists every accepted spelling, including the aliases
//! below. rmcp's own extractor would have delivered that as a *successful*
//! result carrying `isError: true`, on a different channel from the tool's own
//! validation (`workers` out of range, unknown encoder), so a client watching
//! only `error` would have read a refused scan as a started one. `DalfoxMcp`'s
//! `call_tool` therefore parses the arguments against these structs before
//! dispatching and raises `invalid_params` itself — see
//! `super::check_arguments_for`. Either way no `scan_id` comes back, so a
//! rejected call cannot be mistaken for a scan that ran.
//!
//! `schemars` renders the same policy into the generated tool schema as
//! `"additionalProperties": false`, so a schema-validating client can catch the
//! mistake before it ever calls.
//!
//! **REST spellings accepted as `#[serde(alias)]`.** The REST server
//! ([`crate::server::types::ScanOptions`]) names four of these options
//! differently — `cookie`, `header`, `worker`, `blind`, plus `url` for the
//! target — and accepts the MCP spellings as aliases so a caller can move
//! either way. Without the mirror image here, `deny_unknown_fields` would turn
//! an agent that read the REST docs from "silently scanned without cookies"
//! into "cannot call the tool at all". The aliases are the same options under
//! another name, so mapping them beats refusing them.
//!
//! They are a compatibility path, not a second API, and they cover less than
//! the name suggests: an alias maps a *spelling*, so the wrong value type is
//! still refused (`cookie` is the one that also takes REST's `Cookie:`-header
//! string and `null`), REST's nested `{"options": {...}}` envelope is not
//! accepted, and the generated schema advertises the canonical MCP spelling
//! alone — so a client that validates arguments against `inputSchema` before
//! dispatching rejects a REST-spelled call before it ever reaches us. What the
//! aliases buy is the pass-through client and the model writing JSON from the
//! REST docs, which is where the silent-drop bug actually came from. The
//! schema stays single-spelling deliberately: advertising both invites a model
//! to send both, and that is a `duplicate field` error.
//!
//! Deliberate asymmetries that are *not* aliased: REST's `callback_url`
//! (a result-exfiltration channel that stays off the agent-facing surface, like
//! `cookie_from_raw`), and MCP's `wait` / `wait_timeout_sec` (call-transport
//! knobs with no REST equivalent — REST clients poll `GET /scan/{id}`).
//!
//! [`PreflightDalfoxParams`] takes a smaller set than the scan tool on purpose:
//! it sends no payloads, so pacing, workers, WAF handling, blind XSS and
//! waiting describe nothing it does. REST has no separate preflight body —
//! `POST /preflight` reuses the scan request and ignores what it cannot use —
//! so this is the one place the two surfaces really differ. The trade is
//! deliberate: a refused option here costs one retry against an error that
//! names it, and preflight returns an estimate, which is visibly wrong when it
//! is wrong. `job::tests::preflight_accepts_a_documented_subset_of_the_scan_options`
//! holds the exact list so it cannot drift into an accident.

use super::*;

/// Accept either the MCP spelling (a list of `name=value` cookies) or the REST
/// spelling (a single `Cookie:`-header string), mirroring
/// `server::types::string_or_seq_cookie` in the other direction.
///
/// A single string becomes a one-element list, which is exactly what the REST
/// path produces (`from_rest_options` wraps its joined header value in a
/// `vec![..]`), so both surfaces hand the scanner an identical `cookies`. A
/// blank string yields no cookies rather than one empty cookie. A list is
/// passed through untouched — this must not change what today's MCP callers
/// already get.
///
/// A hand-written visitor rather than an `#[serde(untagged)]` enum: serde's
/// untagged error is "data did not match any variant of untagged enum
/// StringOrSeq", which names an internal type and never says what shape was
/// wanted. This surface's caller is a language model reading the error to
/// decide what to send next, so the message has to describe the two shapes.
fn cookies_string_or_seq<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct CookiesVisitor;

    impl<'de> serde::de::Visitor<'de> for CookiesVisitor {
        type Value = Vec<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str(
                "a list of \"name=value\" cookies, or a single `Cookie:` header string \
                 such as \"sid=abc; lang=en\"",
            )
        }

        /// REST's `cookie` is `Option<String>`, so `"cookie": null` there means
        /// "no cookies" and returns `200`. An argument dict with `null` for
        /// every unset option is what an SDK serializing a dataclass emits, so
        /// the alias would otherwise accept the name and reject the value.
        //
        // Only `visit_unit` is needed: `deserialize_any` over JSON delivers
        // `null` there, and `visit_none` is reachable only through an `Option`
        // deserializer, which this field is not.
        fn visit_unit<E: serde::de::Error>(self) -> Result<Self::Value, E> {
            Ok(Vec::new())
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
            Ok(if v.trim().is_empty() {
                Vec::new()
            } else {
                vec![v.to_string()]
            })
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(64));
            while let Some(v) = seq.next_element::<String>()? {
                out.push(v);
            }
            Ok(out)
        }
    }

    deserializer.deserialize_any(CookiesVisitor)
}

/* ---------------------------
 * Tool Parameter Definitions
 * ---------------------------
 */

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScanWithDalfoxParams {
    /// Target URL to scan for XSS vulnerabilities. Must start with http:// or https://.
    /// Example: "https://example.com/search?q=test"
    // `url` is the REST envelope's spelling (`ScanRequest` accepts both).
    #[serde(alias = "url")]
    pub target: String,

    /// Specific parameters to test. Supports location hints via "name:location" syntax.
    /// Locations: query, body, json, multipart, graphql, xml, path, fragment, header, cookie.
    /// Examples: ["q", "id:query", "user:body", "auth:header"]
    #[serde(default)]
    pub param: Vec<String>,

    /// HTTP method to use for requests (GET, POST, PUT, etc.).
    #[serde(default = "default_method")]
    pub method: String,

    /// Request body data for POST/PUT. Supports form-urlencoded and JSON.
    /// Example: "user=admin&pass=test" or "{\"user\":\"admin\"}"
    #[serde(default)]
    pub data: Option<String>,

    /// Custom HTTP headers. Each entry as "Name: Value".
    /// Example: ["Authorization: Bearer token", "X-Custom: value"]
    #[serde(alias = "header", default)]
    pub headers: Vec<String>,

    /// Cookies to include. Each entry as "name=value".
    /// Example: ["session=abc123", "lang=en"]
    /// A single `Cookie:`-header string (the REST spelling) is also accepted.
    #[serde(alias = "cookie", default, deserialize_with = "cookies_string_or_seq")]
    pub cookies: Vec<String>,

    /// Custom User-Agent header string.
    #[serde(default)]
    pub user_agent: Option<String>,

    // NOTE: `cookie_from_raw` (CLI flag --cookie-from-raw) is intentionally
    // not exposed on the MCP API. It would let any caller drive a host-side
    // file open via std::fs::read_to_string, with the matching `Cookie:`
    // header lines forwarded to the attacker-supplied target URL — the same
    // class of arbitrary file read addressed in v2 by GHSA-35wr-x7v6-9fv2.
    // MCP callers can supply cookies directly via the `cookies` field.
    /// Encoding strategies to apply to payloads. Available: url, html, htmlpad, base64, 2url, 3url, 4url, unicode, zwsp, none.
    /// Default: ["url", "html"]
    #[serde(default = "default_encoders")]
    pub encoders: Vec<String>,

    /// HTTP request timeout in seconds (1-299). Default: 10
    #[serde(default = "default_timeout")]
    #[schemars(range(min = 1, max = 299))]
    pub timeout: u64,

    /// Whole-scan wall-clock budget in seconds (0-86400). When the budget is
    /// reached the scan stops, returns whatever partial results it gathered, and
    /// settles as `cancelled` with an error_message containing `SCAN_TIMEOUT:`. 0 = no
    /// budget (unbounded). Use this to bound long/deep scans. Default: 0
    #[serde(default)]
    #[schemars(range(max = 86400))]
    pub scan_timeout: u64,

    /// Delay between requests in milliseconds (0-9999). Default: 0
    #[serde(default)]
    #[schemars(range(max = 9999))]
    pub delay: u64,

    /// Follow HTTP redirects (3xx). Default: false
    #[serde(default)]
    pub follow_redirects: bool,

    /// Skip TLS/SSL certificate verification (accept self-signed, expired, or
    /// hostname-mismatched certs). Default: true. Set false to enforce
    /// certificate validation.
    #[serde(default = "default_true")]
    pub insecure: bool,

    /// HTTP/SOCKS proxy URL. Example: "http://127.0.0.1:8080"
    #[serde(default)]
    pub proxy: Option<String>,

    /// Include the raw HTTP request text in each finding for forensic analysis.
    #[serde(default)]
    pub include_request: bool,

    /// Include the raw HTTP response body in each finding for forensic analysis.
    #[serde(default)]
    pub include_response: bool,

    /// Skip parameter mining (DOM and dictionary-based discovery). Default: false
    #[serde(default)]
    pub skip_mining: bool,

    /// Skip initial parameter discovery from HTML. Default: false
    #[serde(default)]
    pub skip_discovery: bool,

    /// Enable deep scan mode for more thorough testing. Default: false
    #[serde(default)]
    pub deep_scan: bool,

    /// Skip AST-based JavaScript analysis. Default: false
    #[serde(default)]
    pub skip_ast_analysis: bool,

    /// Fetch and AST-analyze same-origin external <script src> bundles and
    /// <link rel="modulepreload"> chunks for DOM-XSS.
    /// Off by default to preserve request budget. Default: false
    #[serde(default)]
    pub analyze_external_js: bool,

    /// Also report outdated / known-vulnerable JS libraries (informational,
    /// CWE-1104, 0 extra requests). Default: false
    #[serde(default)]
    pub detect_outdated_libs: bool,

    /// Blind XSS callback URL (e.g., your Burp Collaborator or interact.sh URL).
    /// Must be an absolute http:// or https:// URL with a host, or omitted /
    /// empty for no blind XSS — setting it writes stored `<script src=...>`
    /// payloads into every parameter of the target, so a value that could never
    /// receive a callback is rejected rather than left behind. Default: none.
    #[serde(alias = "blind", default)]
    pub blind_callback_url: Option<String>,

    /// Number of concurrent workers (1-500). Default: 50
    #[serde(alias = "worker", default = "default_workers")]
    #[schemars(range(min = 1, max = 500))]
    pub workers: usize,

    /// Cap the scan's outbound request rate (requests/second). 0 = unlimited
    /// (the default). Use this to be gentle on a fragile target or to stay
    /// under a WAF's threshold. Enforced across all worker tasks.
    #[serde(default)]
    pub rate_limit: u32,

    /// WAF handling mode: "auto" (detect then bypass), "force" (same as "auto";
    /// use force_waf to pin a WAF), or "off" (detect only). Default: "auto"
    #[serde(default = "default_waf_bypass")]
    pub waf_bypass: String,

    /// Skip the WAF provocation probe; detection still reads the normal
    /// preflight response. Default: false
    #[serde(default)]
    pub skip_waf_probe: bool,

    /// Force a specific WAF profile (e.g. "cloudflare", "akamai", "modsec")
    /// instead of detecting one. Default: none.
    #[serde(default)]
    pub force_waf: Option<String>,

    /// Enable adaptive WAF evasion. Default: false
    #[serde(default)]
    pub waf_evasion: bool,

    /// WAF detection confidence floor in [0.0, 1.0]; fingerprints below this are
    /// dropped. Default: 0.3
    //
    // f64 (not the `f32` `ScanArgs` uses internally) so the generated tool
    // schema's `default` renders as a clean `0.3` instead of the f32→f64
    // widening artifact `0.30000001192092896` (schemars/serde_json build the
    // schema's default via `serde_json::Value`, which only has an f64 number
    // variant). Narrowed back to f32 with `as f32` where this flows into
    // `ScanArgs` below.
    #[serde(default = "default_waf_min_confidence")]
    pub waf_min_confidence: f64,

    /// Finding confidence floor: "low" keeps every finding; "high" drops
    /// findings graded low (every R, plus AST flows dalfox cannot stand
    /// behind, and low-graded V findings such as direct header/cookie reflections
    /// or CSP-blocked inline payloads) from the results. Informational (I) findings
    /// carry no grade and are always kept. Default: none (same as "low").
    #[serde(default)]
    pub min_confidence: Option<String>,
    /// Finding tiers: legacy (default) preserves V/A/R; confidence maps high to V,
    /// low to R and re-derives severity. Detection method stays unchanged.
    #[serde(default)]
    pub tier_model: Option<String>,

    /// Fetch remote XSS payloads from providers. Available: "portswigger",
    /// "payloadbox". An unregistered name is rejected, because it would fetch
    /// nothing and silently shrink the scan's payload coverage. Default: none.
    #[serde(default)]
    pub remote_payloads: Vec<String>,

    /// Fetch remote parameter wordlists from providers. Available: "burp",
    /// "assetnote". An unregistered name is rejected, because it would fetch
    /// nothing and silently shrink parameter mining. Default: none.
    #[serde(default)]
    pub remote_wordlists: Vec<String>,

    /// Hard cap on payloads tested per parameter (0 = unlimited aside from the
    /// built-in safety cap). Use a small value (e.g. 10–50) for agent smoke
    /// scans. Default: 0
    #[serde(default)]
    pub max_payloads_per_param: usize,

    /// Out-of-band blind XSS via interactsh: `true` registers with the public
    /// oast.* mesh, a list names the servers to try (e.g. ["oast.fun"]),
    /// `false`/omitted leaves it off. Injects stored `<script src=...>`
    /// payloads whose callbacks become V findings with detection_method=oob.
    /// The callback poller runs only for this scan and stops when it finishes
    /// or is cancelled. Default: off
    #[serde(default)]
    pub blind_oob: Option<crate::job::spec::BlindOobRequest>,

    /// Seconds to keep polling for OOB callbacks after the scan's last
    /// request (0-600; counts against scan_timeout). Default: 30
    #[serde(default)]
    #[schemars(range(max = 600))]
    pub blind_oob_wait: Option<u64>,

    /// Regex that must keep matching an authenticated response (e.g.
    /// "Sign out"). Turns session-loss detection on even without cookies or an
    /// Authorization header; a lost session ends the scan as error with an
    /// error_message starting "SESSION_LOST:". Default: none
    #[serde(default)]
    pub session_check: Option<String>,

    /// Probe this absolute http(s) URL instead of the target when checking the
    /// session (e.g. an authenticated /api/me). Default: none
    #[serde(default)]
    pub session_check_url: Option<String>,

    /// Stored-XSS mode: inject at the target, then look for the payload on
    /// sxss_url and on the pages discovery ties to the injected form.
    /// Default: false
    #[serde(default)]
    pub sxss: bool,

    /// Absolute http(s) URLs where the stored value is displayed (e.g. the
    /// list or detail page). Requires sxss=true. Default: none
    #[serde(default)]
    pub sxss_url: Vec<String>,

    /// HTTP method for the stored-XSS check request. Default: "GET"
    #[serde(default = "default_sxss_method")]
    pub sxss_method: String,

    /// Re-checks of the stored-XSS URL for slow propagation (0-20). Default: 3
    #[serde(default = "default_sxss_retries")]
    #[schemars(range(max = 20))]
    pub sxss_retries: u32,

    /// Parameter names to leave untested (e.g. a CSRF token). Default: none
    #[serde(default)]
    pub ignore_param: Vec<String>,

    /// HTTP status codes whose responses are skipped, e.g. [302, 404].
    /// Default: none
    #[serde(default)]
    pub ignore_return: Vec<u16>,

    /// Retries on HTTP 5xx and transient transport errors (0-5; 429 is
    /// always retried). Default: 0
    #[serde(default)]
    #[schemars(range(max = 5))]
    pub retries: u32,

    /// Base backoff between retries in ms (0-10000). Default: 1000
    #[serde(default = "default_retry_delay")]
    #[schemars(range(max = 10000))]
    pub retry_delay: u64,

    /// When true, block until the scan reaches a terminal status (done / error
    /// / cancelled) or `wait_timeout_sec` elapses, then return the same shape
    /// as `get_results_dalfox` (includes results when available). When false
    /// (default), return immediately with `{scan_id, status: "queued"}` and
    /// poll via `get_results_dalfox`. Default: false
    #[serde(default)]
    pub wait: bool,

    /// Wall-clock seconds to wait when `wait` is true (1–86400). Default: 300.
    /// Ignored when `wait` is false. On timeout the job is left running and the
    /// response includes `wait_timed_out: true` plus current progress — cancel
    /// with `cancel_scan_dalfox` if you no longer need it.
    #[serde(default = "default_wait_timeout_sec")]
    #[schemars(range(min = 1, max = 86400))]
    pub wait_timeout_sec: u64,
}

/// Default wait budget for `scan_with_dalfox` when `wait=true`.
pub(super) fn default_wait_timeout_sec() -> u64 {
    300
}

/// Hard upper bound for MCP wait wall-clock (matches scan_timeout ceiling).
pub(super) const MAX_WAIT_TIMEOUT_SECS: u64 = 86_400;

pub(super) fn default_method() -> String {
    crate::cmd::scan::DEFAULT_METHOD.to_string()
}
pub(super) fn default_sxss_method() -> String {
    crate::cmd::scan::DEFAULT_SXSS_METHOD.to_string()
}
pub(super) fn default_sxss_retries() -> u32 {
    crate::cmd::scan::DEFAULT_SXSS_RETRIES
}
pub(super) fn default_retry_delay() -> u64 {
    crate::cmd::scan::DEFAULT_RETRY_DELAY_MS
}
pub(super) fn default_waf_bypass() -> String {
    crate::cmd::scan::DEFAULT_WAF_BYPASS.to_string()
}
// Deliberately a literal, not `DEFAULT_WAF_MIN_CONFIDENCE as f64`: widening an
// f32 value preserves *its* rounding error at f64 precision, so the cast
// renders in the generated tool schema as `0.30000001192092896` instead of
// `0.3`. A test below pins this literal to the canonical f32 constant so the
// two can't silently drift if the default ever changes.
pub(super) fn default_waf_min_confidence() -> f64 {
    0.3
}
pub(super) fn default_encoders() -> Vec<String> {
    crate::cmd::scan::DEFAULT_ENCODERS
        .iter()
        .map(ToString::to_string)
        .collect()
}
pub(super) fn default_timeout() -> u64 {
    crate::cmd::scan::DEFAULT_TIMEOUT_SECS
}
pub(super) fn default_workers() -> usize {
    crate::cmd::scan::DEFAULT_WORKERS
}
/// Default for the `insecure` param: TLS verification is skipped by default
/// (scanner posture), matching the CLI `--insecure` default and the REST
/// server. Clients pass `"insecure": false` to enforce certificate validation.
pub(super) fn default_true() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct GetResultsDalfoxParams {
    /// The scan_id returned by scan_with_dalfox when the scan was started.
    pub scan_id: String,

    /// Zero-based index of the first finding to return. Default: 0.
    /// Use with `limit` to page through large result sets.
    #[serde(default)]
    pub offset: usize,

    /// Maximum number of findings to return in this response. Omit or set
    /// to 0 to return all findings from `offset` onward.
    #[serde(default)]
    pub limit: usize,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct ListScansDalfoxParams {
    /// Optional status filter: "queued", "running", "done", "error", or "cancelled". Omit to list all.
    #[serde(default)]
    pub status: Option<String>,

    /// Zero-based index of the first scan to return (scans are ordered
    /// newest-first by queue time). Default: 0.
    #[serde(default)]
    pub offset: usize,

    /// Maximum number of scans to return. Omit or set to 0 to return all from
    /// `offset` onward.
    #[serde(default)]
    pub limit: usize,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct CancelScanDalfoxParams {
    /// The scan_id of the scan to cancel.
    pub scan_id: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeleteScanDalfoxParams {
    /// The scan_id of the scan to delete from memory.
    /// The scan must be in a terminal state (done, error, cancelled).
    pub scan_id: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PreflightDalfoxParams {
    /// Target URL to analyze. Must start with http:// or https://.
    #[serde(alias = "url")]
    pub target: String,

    /// Accepted for symmetry with scan_with_dalfox but NOT used by preflight:
    /// preflight always reports the full auto-discovered parameter set (the
    /// impact estimate), matching the REST `/preflight` endpoint. Pass the
    /// filter to scan_with_dalfox when you actually run the scan.
    #[serde(default)]
    pub param: Vec<String>,

    /// HTTP method to use. Default: GET
    #[serde(default = "default_method")]
    pub method: String,

    /// Request body data for POST/PUT.
    #[serde(default)]
    pub data: Option<String>,

    /// Custom HTTP headers. Each entry as "Name: Value".
    #[serde(alias = "header", default)]
    pub headers: Vec<String>,

    /// Cookies to include. Each entry as "name=value".
    /// A single `Cookie:`-header string (the REST spelling) is also accepted.
    #[serde(alias = "cookie", default, deserialize_with = "cookies_string_or_seq")]
    pub cookies: Vec<String>,

    /// Custom User-Agent header string.
    #[serde(default)]
    pub user_agent: Option<String>,

    /// HTTP request timeout in seconds (1-299). Default: 10
    #[serde(default = "default_timeout")]
    #[schemars(range(min = 1, max = 299))]
    pub timeout: u64,

    /// HTTP/SOCKS proxy URL.
    #[serde(default)]
    pub proxy: Option<String>,

    /// Follow HTTP redirects. Default: false
    #[serde(default)]
    pub follow_redirects: bool,

    /// Skip TLS/SSL certificate verification. Default: true. Set false to
    /// enforce certificate validation.
    #[serde(default = "default_true")]
    pub insecure: bool,

    /// Skip parameter mining. Default: false
    #[serde(default)]
    pub skip_mining: bool,

    /// Skip parameter discovery. Default: false
    #[serde(default)]
    pub skip_discovery: bool,

    /// Encoding strategies the subsequent scan will apply to payloads
    /// (url, html, htmlpad, base64, 2url, 3url, 4url, unicode, zwsp, none).
    /// Used only to make the estimated_total_requests reflect that scan's
    /// fan-out; the default matches scan_with_dalfox. Default: ["url", "html"]
    #[serde(default = "default_encoders")]
    pub encoders: Vec<String>,

    /// The `max_payloads_per_param` the subsequent scan will use. Like
    /// `encoders`, this only shapes estimated_total_requests — preflight sends
    /// no payloads. 0 (the default) means the built-in per-parameter safety
    /// cap applies, which is what the estimate then reflects.
    #[serde(default)]
    pub max_payloads_per_param: usize,

    /// Whether the subsequent scan will run with deep_scan. Only shapes
    /// estimated_total_requests: deep_scan lifts the built-in per-parameter
    /// payload safety cap, so the estimate is correspondingly larger.
    /// Default: false
    #[serde(default)]
    pub deep_scan: bool,
}
