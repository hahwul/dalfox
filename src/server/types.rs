//! Request/response data types and server configuration for the HTTP API.

use super::*;

#[derive(Args)]
pub struct ServerArgs {
    /// Port to listen on
    #[clap(help_heading = "SERVER")]
    #[arg(short, long, default_value = "6664")]
    pub port: u16,

    /// Address to bind
    #[clap(help_heading = "SERVER")]
    #[arg(short = 'H', long, default_value = "127.0.0.1")]
    pub host: String,

    /// Key that clients must send (or DALFOX_API_KEY); empty = no auth
    #[clap(help_heading = "SERVER")]
    #[arg(long = "api-key", value_name = "KEY")]
    pub api_key: Option<String>,

    /// Also write logs to this file
    #[clap(help_heading = "SERVER")]
    #[arg(long = "log-file", value_name = "FILE")]
    pub log_file: Option<String>,

    /// Max requests per second of a scan, 0 = unlimited
    #[clap(help_heading = "SERVER")]
    #[arg(long = "rate-limit", value_name = "N")]
    pub rate_limit: Option<u32>,

    /// Time limit of a scan, 0 = unlimited
    #[clap(help_heading = "SERVER")]
    #[arg(long = "scan-timeout", value_name = "SECS")]
    pub scan_timeout: Option<u64>,

    /// Max active scans, 0 = unlimited
    #[clap(help_heading = "SERVER")]
    #[arg(long = "max-concurrent-scans", default_value_t = 100, value_name = "N")]
    pub max_concurrent_scans: usize,

    /// Extra Host header names (comma-separated), e.g. behind a proxy
    #[clap(help_heading = "SERVER")]
    #[arg(long = "allowed-hosts", value_name = "HOSTS")]
    pub allowed_hosts: Option<String>,

    /// Max finished scans in memory, 0 = unlimited
    #[clap(help_heading = "SERVER")]
    #[arg(long = "max-retained-scans", default_value_t = 1000, value_name = "N")]
    pub max_retained_scans: usize,

    /// Keep finished scans this long, 0 = no expiry
    #[clap(help_heading = "SERVER")]
    #[arg(long = "retention-secs", default_value_t = crate::job::JOB_RETENTION_SECS as u32, value_name = "SECS")]
    pub retention_secs: u32,

    /// Max size of a request body
    #[clap(help_heading = "SERVER")]
    #[arg(
        long = "max-body-bytes",
        default_value_t = 1_048_576,
        value_name = "BYTES"
    )]
    pub max_body_bytes: usize,

    #[clap(help_heading = "CORS")]
    #[arg(
        long = "allowed-origins",
        value_name = "LIST",
        help = "Comma-separated origins, regex:<pattern>, or *\n(* also turns the cross-site request check off)"
    )]
    pub allowed_origins: Option<String>,

    /// JSONP responses (turns the cross-site request check off)
    #[clap(help_heading = "JSONP")]
    #[arg(long = "jsonp")]
    pub jsonp: bool,

    /// Callback parameter name
    #[clap(help_heading = "JSONP")]
    #[arg(
        long = "callback-param-name",
        default_value = "callback",
        value_name = "NAME"
    )]
    pub callback_param_name: String,

    /// Allowed methods [default: GET,POST,OPTIONS,PUT,PATCH,DELETE]
    #[clap(help_heading = "CORS")]
    #[arg(long = "cors-allow-methods", value_name = "LIST")]
    pub cors_allow_methods: Option<String>,

    /// Allowed headers [default: Content-Type,X-API-KEY,Authorization]
    #[clap(help_heading = "CORS")]
    #[arg(long = "cors-allow-headers", value_name = "LIST")]
    pub cors_allow_headers: Option<String>,
}

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) api_key: Option<String>,
    pub(crate) jobs: Arc<Mutex<HashMap<String, Job>>>,
    // optional log file path (plain logs only; no ANSI color codes)
    pub(crate) log_file: Option<String>,
    /// Keeps `log_file` open between lines.
    pub(crate) log_handle: LogHandle,
    // raw allowed origins as provided (after split)
    pub(crate) allowed_origins: Option<Vec<String>>,
    // compiled regex patterns derived from allowed_origins entries starting with "regex:" or with wildcard '*'
    pub(crate) allowed_origin_regexes: Vec<regex::Regex>,
    // whether '*' was included explicitly
    pub(crate) allow_all_origins: bool,
    // CORS response headers config
    pub(crate) allow_methods: String,
    pub(crate) allow_headers: String,
    // JSONP
    pub(crate) jsonp_enabled: bool,
    pub(crate) callback_param_name: String,
    // Server-wide per-scan request-rate cap (RPS). None/Some(0) leaves scans
    // unbounded unless a request supplies its own rate_limit.
    pub(crate) rate_limit: Option<u32>,
    // Server-wide cap on per-scan wall-clock runtime (seconds). `None`/`Some(0)`
    // leaves scans unbounded unless a request supplies its own scan_timeout.
    pub(crate) scan_timeout: Option<u64>,
    // Max concurrent (queued + running) scans; 0 = unlimited.
    pub(crate) max_concurrent_scans: usize,
    /// Hostnames accepted in the request `Host` header, lowercased, including
    /// the bind host. IP literals and `localhost` are always accepted without
    /// being listed here. See `auth::check_host` for why this exists.
    pub(crate) allowed_hosts: Vec<String>,
    /// Max finished scans retained in the jobs map; 0 = unlimited.
    pub(crate) max_retained_scans: usize,
    /// Seconds a finished scan is kept before the purge drops it; 0 = no TTL.
    pub(crate) retention_secs: u32,
    /// Throttle state for the best-effort job-retention purge: the last time
    /// (ms since epoch) a sweep ran. The purge is O(n) over the whole job map
    /// and used to run on every request (including the high-frequency poll
    /// path), serializing handlers on the jobs lock; gating it keeps the sweep
    /// to at most once per minute. Mirrors the MCP server's throttle.
    pub(crate) last_purge_ms: Arc<std::sync::atomic::AtomicI64>,
    /// Stops job admission and wakes in-flight preflights on shutdown.
    pub(crate) shutting_down: tokio::sync::watch::Sender<bool>,
    /// Bounds concurrent `/preflight` work. Each preflight pins a blocking-pool
    /// thread for the full request timeout against an attacker-controlled
    /// target, so without a cap a burst can exhaust the blocking pool and stall
    /// every scan server-wide. Permits are held until the blocking thread frees.
    pub(crate) preflight_sem: Arc<tokio::sync::Semaphore>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct ApiResponse<T> {
    pub(crate) code: i32,
    pub(crate) msg: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) data: Option<T>,
}

/// `deny_unknown_fields` for the same reason [`ScanOptions`] carries it, one
/// level up. Without it the *envelope* silently swallowed anything it did not
/// recognise — and the shape callers get wrong is precisely a flat option dict
/// (`{"target": ..., "worker": 5, "header": [...]}`, the MCP spelling) instead
/// of the nested `{"target": ..., "options": {...}}`. That returned `200 OK`
/// with **every option discarded**: default workers, no headers, no cookies, no
/// blind callback — and the resulting "clean" scan looked like a successful one.
/// The inner struct's validation never ran because nothing ever reached it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScanRequest {
    /// Scan target. Named `target` to match the MCP `scan_with_dalfox` tool and
    /// the response payload's `target` field; `url` is accepted as a backwards-
    /// compatible alias so existing REST clients keep working.
    #[serde(alias = "url")]
    pub(crate) target: String,
    #[serde(default)]
    pub(crate) options: Option<ScanOptions>,
}

/// Per-scan options accepted by `POST /scan`.
///
/// `deny_unknown_fields` is load-bearing, not tidiness. Without it serde
/// silently dropped anything it did not recognise, so a misspelled option was
/// accepted with `200 OK` and discarded — and because four options are spelled
/// differently on the MCP surface, an agent that reused its MCP argument dict
/// on REST got a scan with **no cookies, no headers and no blind callback**,
/// reported as a clean result. Silently ignoring an option a caller asked for
/// is worse than refusing the request, so unknown keys now `400`.
///
/// The four MCP spellings are accepted as aliases rather than rejected: they
/// are the same options under a different name, and mapping them is strictly
/// better than 400-ing a caller who is asking for something real. The `#[serde(alias)]`
/// approach mirrors `ScanRequest`'s `url` → `target` compat alias.
/// Accept either a `Cookie` header string (the REST spelling) or a list of
/// cookies (the MCP spelling), normalising the list to the single header value
/// the scanner takes. Only reachable through `ScanOptions::cookie`.
fn string_or_seq_cookie<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrSeq {
        String(String),
        Seq(Vec<String>),
    }

    Ok(match Option::<StringOrSeq>::deserialize(deserializer)? {
        None => None,
        Some(StringOrSeq::String(s)) => Some(s),
        // Drop empties so `["a=b", ""]` cannot produce a trailing `; `.
        Some(StringOrSeq::Seq(v)) => {
            let joined = v
                .iter()
                .map(|c| c.trim())
                .filter(|c| !c.is_empty())
                .collect::<Vec<_>>()
                .join("; ");
            (!joined.is_empty()).then_some(joined)
        }
    })
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScanOptions {
    /// MCP spells this `cookies` and takes a list, while REST has always taken
    /// one `Cookie` header string; both shapes are accepted and a list is
    /// joined with `; ` into the single header value this field expects.
    #[serde(alias = "cookies", default, deserialize_with = "string_or_seq_cookie")]
    pub(crate) cookie: Option<String>,
    #[serde(alias = "workers")]
    pub(crate) worker: Option<usize>,
    pub(crate) delay: Option<u64>,
    pub(crate) timeout: Option<u64>,
    #[serde(alias = "blind_callback_url")]
    pub(crate) blind: Option<String>,
    #[serde(alias = "headers")]
    pub(crate) header: Option<Vec<String>>,
    pub(crate) method: Option<String>,
    pub(crate) data: Option<String>,
    pub(crate) user_agent: Option<String>,
    pub(crate) encoders: Option<Vec<String>>,
    pub(crate) remote_payloads: Option<Vec<String>>,
    pub(crate) remote_wordlists: Option<Vec<String>>,
    pub(crate) include_request: Option<bool>,
    pub(crate) include_response: Option<bool>,
    /// Webhook URL to POST scan results to upon completion.
    pub(crate) callback_url: Option<String>,
    /// Specific parameters to test. Supports location hints via "name:location" syntax.
    pub(crate) param: Option<Vec<String>>,
    /// HTTP/SOCKS proxy URL.
    pub(crate) proxy: Option<String>,
    /// Skip TLS/SSL certificate verification. Absent (None) keeps the scanner
    /// default of `true` (accept self-signed / staging certs); set `false` to
    /// enforce certificate validation.
    pub(crate) insecure: Option<bool>,
    /// Follow HTTP redirects (3xx).
    pub(crate) follow_redirects: Option<bool>,
    /// Skip parameter mining (DOM and dictionary-based discovery).
    pub(crate) skip_mining: Option<bool>,
    /// Skip initial parameter discovery from HTML.
    pub(crate) skip_discovery: Option<bool>,
    /// Enable deep scan mode (test all payloads even after finding XSS).
    pub(crate) deep_scan: Option<bool>,
    /// Skip AST-based JavaScript analysis.
    pub(crate) skip_ast_analysis: Option<bool>,
    /// Fetch and AST-analyze same-origin external <script src> bundles and
    /// <link rel="modulepreload"> chunks for DOM-XSS.
    pub(crate) analyze_external_js: Option<bool>,
    /// Also report outdated / known-vulnerable JS libraries (informational, CWE-1104).
    pub(crate) detect_outdated_libs: Option<bool>,
    /// WAF handling mode: "auto" (detect then bypass), "force" (same as "auto";
    /// use force_waf to pin a WAF), or "off" (detect only). Absent keeps the
    /// scanner default ("auto").
    pub(crate) waf_bypass: Option<String>,
    /// Skip the WAF provocation probe; detection still reads the normal
    /// preflight response. Absent keeps the default (false).
    pub(crate) skip_waf_probe: Option<bool>,
    /// Force a specific WAF profile (e.g. "cloudflare") instead of detecting one.
    pub(crate) force_waf: Option<String>,
    /// Enable adaptive WAF evasion. Absent keeps the default (false).
    pub(crate) waf_evasion: Option<bool>,
    /// WAF detection confidence floor in [0.0, 1.0]. Absent keeps the default (0.3).
    pub(crate) waf_min_confidence: Option<f32>,
    /// Finding confidence floor: "low" (default, keep everything) or "high"
    /// (drop low-confidence findings from the job's results). Informational
    /// findings carry no grade and are always kept.
    pub(crate) min_confidence: Option<String>,
    /// Finding tiers: legacy (default) preserves V/A/R; confidence maps high to V,
    /// low to R and re-derives severity. Detection method stays unchanged.
    pub(crate) tier_model: Option<String>,
    /// Per-scan outbound request rate (requests/second; 0 = unlimited). Capped
    /// by the server's `--rate-limit` when set.
    pub(crate) rate_limit: Option<u32>,
    /// Hard cap on payloads tested per parameter (0 = no explicit cap, aside
    /// from the built-in payload safety cap). Use a small value (e.g. 10–50)
    /// for smoke scans. Mirrors the MCP scan tool's field of the same name,
    /// which the REST API previously had no equivalent for — the option was
    /// pinned to 0 regardless of what a client asked for.
    pub(crate) max_payloads_per_param: Option<usize>,
    /// Whole-scan wall-clock budget in seconds (0 = unbounded). When the server
    /// was started with `--scan-timeout`, that value caps this one — a request
    /// may ask for a shorter budget but cannot exceed or disable the cap.
    pub(crate) scan_timeout: Option<u64>,
    /// OOB/OAST blind XSS via interactsh: `true` (public mesh), `false`, or a
    /// list of server domains. The poller lives and dies with the job.
    pub(crate) blind_oob: Option<crate::job::spec::BlindOobRequest>,
    /// Seconds to keep polling for OOB callbacks after the scan (default 30,
    /// max 600). Counts against `scan_timeout`.
    pub(crate) blind_oob_wait: Option<u64>,
    /// Regex that must keep matching an authenticated response; turns session
    /// monitoring on even without cookies/Authorization.
    pub(crate) session_check: Option<String>,
    /// Probe this URL instead of the target when checking the session.
    pub(crate) session_check_url: Option<String>,
    /// Stored-XSS mode: inject at the target, then look for the payload on
    /// `sxss_url`, or without it on the pages found to show the stored value.
    pub(crate) sxss: Option<bool>,
    /// Absolute http(s) URLs to check for the stored payload. Needs `sxss`.
    pub(crate) sxss_url: Option<Vec<String>>,
    /// HTTP method for the stored-XSS check request (default GET).
    pub(crate) sxss_method: Option<String>,
    /// Re-checks of the stored-XSS URL for slow propagation (default 3, max 20).
    pub(crate) sxss_retries: Option<u32>,
    /// Parameter names to leave untested.
    pub(crate) ignore_param: Option<Vec<String>>,
    /// HTTP status codes whose responses are skipped (e.g. [302, 404]).
    pub(crate) ignore_return: Option<Vec<u16>>,
    /// Retries on 5xx and transient transport errors (default 0, max 5).
    pub(crate) retries: Option<u32>,
    /// Base backoff between retries, in ms (default 1000, max 10000).
    pub(crate) retry_delay: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ResultPayload<'a> {
    /// The original target URL submitted for scanning.
    pub(crate) target: String,
    pub(crate) status: JobStatus,
    /// The job is terminal and its worker has released the lease.
    pub(crate) settled: bool,
    /// Borrowed from the job snapshot: polls used to deep-clone the whole
    /// finding list just to serialize it once.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) results: Option<&'a [SanitizedResult]>,
    /// `results` is a mid-scan read (`?partial=1`), not the settled list.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub(crate) partial: bool,
    /// Which part of the finding list `results` is; present whenever
    /// `results` is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) pagination: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) error_message: Option<String>,
    /// Non-fatal conditions the caller must weigh before calling the scan
    /// clean (blind_oob never armed, session monitoring inactive, …).
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    pub(crate) warnings: &'a [String],
    /// How the scan of each parameter ended, once it is over: why there is no finding for it.
    /// `[]` if no response showed a value that was sent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) params: Option<Vec<&'a crate::scanning::outcome::ParamOutcome>>,
    /// How many of `params` were left out to bound the response.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) params_omitted: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) progress: Option<ProgressPayload>,
    pub(crate) queued_at_ms: i64,
    pub(crate) started_at_ms: Option<i64>,
    pub(crate) finished_at_ms: Option<i64>,
    pub(crate) duration_ms: Option<i64>,
}
