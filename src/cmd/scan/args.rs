//! Scan CLI argument surface: the `ScanArgs` clap struct, its centralized
//! default/cap constants, the `--method` / `--limit` / `--force-waf` value
//! parsers, and the `PreflightOptions` builder used by the server + MCP
//! preflight paths. Kept together so the CLI contract lives in one place.

use clap::Args;

/// The set of `ScanArgs` fields the operator actually supplied on the command
/// line, as clap's argument ids (the snake_case field names).
///
/// Config precedence needs to answer one question — "did the user ask for
/// this?" — and for most of `ScanArgs` the field itself cannot answer it. A
/// flag like `--workers` always holds *some* value, so the only way to tell an
/// untouched default from a deliberately re-asserted one used to be comparing
/// against the default, which reads a re-assertion as silence: `--workers 50`
/// against a config-file `workers = 200` silently ran 200 workers, and the
/// operator had no way to dial concurrency back down for one fragile target.
/// Two flags (`--baseline-mode`, `--on-session-loss`) were rescued
/// individually by re-typing them as `Option<String>`; this records the answer
/// once, for every flag, from the only place that genuinely knows it —
/// clap's [`clap::parser::ValueSource`].
///
/// Empty for every non-CLI construction (`Default::default()`, the REST and
/// MCP runners, tests). Those paths never consult a config file, so "nothing
/// was explicit" is both true and inert.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExplicitArgs(std::collections::BTreeSet<String>);

impl ExplicitArgs {
    /// Collect every argument id that came from the command line or an
    /// environment variable, i.e. everything except clap's own defaults.
    ///
    /// An env var counts as explicit on purpose: the precedence contract is
    /// CLI > env > config file > built-in default, so `DALFOX_X=…` has to beat
    /// a config value the same way typing the flag does.
    pub fn from_matches(matches: &clap::ArgMatches) -> Self {
        use clap::parser::ValueSource;
        Self(
            matches
                .ids()
                .filter(|id| {
                    matches!(
                        matches.value_source(id.as_str()),
                        Some(ValueSource::CommandLine) | Some(ValueSource::EnvVariable)
                    )
                })
                .map(|id| id.as_str().to_string())
                .collect(),
        )
    }

    /// Whether `id` (a `ScanArgs` field name) was supplied by the operator.
    pub(crate) fn contains(&self, id: &str) -> bool {
        self.0.contains(id)
    }

    /// Record `id` as operator-chosen. Used by the `url` / `file` / `pipe`
    /// subcommands, which *derive* `input_type` from which subcommand was
    /// invoked: choosing `dalfox file list.txt` is as deliberate as typing
    /// `-i file`, so a config-file `input_type` must not overwrite it.
    pub(crate) fn insert(&mut self, id: &str) {
        self.0.insert(id.to_string());
    }

    /// True when nothing was recorded — every non-CLI construction path.
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Default encoders used when the user does not specify any via CLI or config.
/// Centralizing this allows config.rs to reference the same canonical defaults.
pub const DEFAULT_ENCODERS: &[&str] = &["url", "html"];

/// Every accepted `--input-type`. `input.rs` keeps its runtime branch on
/// purpose: a `ScanArgs` built in code skips clap (REST and MCP pin `"url"`
/// in `job::spec`), so that rejection message is built from this const
/// instead of a second hand-written copy.
pub const INPUT_TYPE_VALUES: &[&str] = &[
    "auto", "url", "file", "pipe", "raw-http", "har", "openapi", "postman",
];

// Allowed value sets for the enum-like string flags. Kept as the single source
// of truth so both the clap `PossibleValuesParser` below and the config-file
// validator (`config::ScanConfig::normalize_and_validate`) agree — a config
// file bypasses clap entirely, so without a shared list an invalid config value
// would be copied straight into `ScanArgs` and silently misbehave.
pub const FORMAT_VALUES: &[&str] = &["plain", "json", "jsonl", "markdown", "sarif", "toml"];
pub const POC_TYPE_VALUES: &[&str] = &["plain", "curl", "httpie", "html", "http-request"];
// `i` (informational) is selectable as well as excludable: the letter is a real
// finding type, so omitting it meant `--only-poc v,a,r` could filter it out but
// nothing could ask for it on its own.
pub const LIMIT_RESULT_TYPE_VALUES: &[&str] = &["all", "v", "r", "a", "i", "V", "R", "A", "I"];
pub const ONLY_POC_VALUES: &[&str] = &["v", "r", "a", "i", "V", "R", "A", "I"];
pub const PARAM_TYPE_VALUES: &[&str] = &[
    "query",
    "body",
    "json",
    "multipart",
    "graphql",
    "xml",
    "path",
    "fragment",
    "header",
    "cookie",
];
/// `--baseline-mode filter`: drop findings already in the baseline, so the
/// counts, the exit code, and `--limit` all describe only what is new. The
/// CI-gate default.
pub(crate) const BASELINE_MODE_FILTER: &str = "filter";
/// `--baseline-mode annotate`: keep every finding and tag each with
/// `new: true|false`, for dashboards that want the whole set.
pub(crate) const BASELINE_MODE_ANNOTATE: &str = "annotate";
pub const BASELINE_MODE_VALUES: &[&str] = &[BASELINE_MODE_FILTER, BASELINE_MODE_ANNOTATE];
/// `--min-confidence high`: drop every finding graded `low` (every `R`, plus
/// AST flows dalfox cannot stand behind, and low-graded `V` findings such as
/// direct header/cookie reflections or CSP-blocked inline payloads). `low`
/// is the floor every graded finding already meets, so it filters nothing.
pub(crate) const MIN_CONFIDENCE_HIGH: &str = "high";
pub const MIN_CONFIDENCE_VALUES: &[&str] = &["low", MIN_CONFIDENCE_HIGH];
/// `--fail-on high`: exit 1 only when a reported finding is graded `high`.
/// `any` (the default) fails on every reported finding.
pub(crate) const FAIL_ON_HIGH: &str = "high";
pub const TIER_MODEL_VALUES: &[&str] = &["legacy", "confidence"];

pub const FAIL_ON_VALUES: &[&str] = &["any", FAIL_ON_HIGH];
pub const ENCODER_VALUES: &[&str] = &[
    "none", "url", "2url", "3url", "4url", "html", "htmlpad", "base64", "unicode", "zwsp",
];
pub const CUSTOM_ALERT_TYPE_VALUES: &[&str] = &["none", "str"];
pub const WAF_BYPASS_VALUES: &[&str] = &["auto", "force", "off"];
/// Default `--waf-bypass` mode. Named so the CLI, the REST server, and the
/// MCP tool schema cannot drift onto different defaults.
pub const DEFAULT_WAF_BYPASS: &str = "auto";
pub const DEDUP_URLS_VALUES: &[&str] = &["exact", "signature", "off"];
/// Default for `--dedup-urls`: collapse only byte-identical `url|method|request content`
/// pairs, i.e. the historical behavior. `signature` additionally collapses
/// URLs that differ solely in parameter *values*, which is not value-safe for
/// every endpoint, so it stays opt-in.
pub const DEFAULT_DEDUP_URLS: &str = "exact";
// Defined in `session`, re-exported through the same door as every other
// enum-like value set so `config.rs` has one place to look.
pub use super::session::{DEFAULT_ON_SESSION_LOSS, ON_SESSION_LOSS_VALUES};
// Centralized numeric defaults (used by CLI default_value_t and config precedence logic)
pub const DEFAULT_TIMEOUT_SECS: u64 = 10;
pub const DEFAULT_DELAY_MS: u64 = 0;
pub const DEFAULT_WORKERS: usize = 50;
/// Number of query-parameter names carried by one dictionary/DOM mining
/// request before the positive bucket is split. Bucketing is the main request
/// reduction lever for large wordlists; with 96 ordinary names a request line
/// stays below 4 KiB.
pub const DEFAULT_MINING_BUCKET_SIZE: usize = 96;
/// Hard ceiling for adaptive query-mining buckets. The current engine starts
/// at [`DEFAULT_MINING_BUCKET_SIZE`] and never exceeds this value when a
/// future request-budget heuristic widens the bucket.
pub const MAX_MINING_BUCKET_SIZE: usize = 128;
/// Branch factor for positive mining buckets. Four-way splitting reduces the
/// bisection depth without increasing the request count for a sparse hit.
pub const MINING_BISECT_WAYS: usize = 4;

/// Worker count preflight analysis runs at when the caller does not ask for one.
///
/// Deliberately *not* [`DEFAULT_WORKERS`]: preflight has always fanned out at
/// ten, and honoring an explicit `worker` must not also quintuple the load every
/// existing caller puts on a target. Lives next to [`ScanArgs::for_preflight`]
/// and is re-used by the server's preflight target hydration, so the two cannot
/// drift — they were two independent literals before.
pub const PREFLIGHT_DEFAULT_WORKERS: usize = 10;
pub const DEFAULT_MAX_CONCURRENT_TARGETS: usize = 50;
pub const DEFAULT_MAX_TARGETS_PER_HOST: usize = 100;
/// Built-in per-parameter payload safety cap, applied when the operator did
/// not pass `--max-payloads-per-param` (its `0`) and is not running
/// `--deep-scan`. A parameter that reflects every payload without ever
/// DOM-verifying — the classic self-/canonical-link echo — would otherwise
/// drive the DOM-verification phase through the full dynamic-payload set
/// (10k+ requests per parameter, the request-amplification behind the
/// "scan hangs for many minutes" reports). Capping the long encoder/mutation
/// tail keeps the high-signal head (structural + common-context payloads run
/// first) while bounding the fan-out. `--deep-scan` or an explicit
/// `--max-payloads-per-param` opts out.
pub const DEFAULT_PAYLOAD_SAFETY_CAP: usize = 3000;
/// Upper bound on how many payload requests a *single* parameter may keep in
/// flight at once (within-parameter concurrency).
///
/// `--workers N` bounds the total number of concurrent HTTP requests across the
/// whole scan; this constant additionally caps how much of that budget one
/// parameter is allowed to claim. Without a per-parameter ceiling a single hard
/// filter / sanitizing parameter — whose reflection or DOM phase legitimately
/// sends thousands of sequential payloads — would monopolise every worker and
/// hammer that one endpoint. Capping at 64 keeps a single-parameter scan fast
/// (a serial ~6000-request chain that used to take minutes at real-network
/// latency now fans out 64-wide) while leaving headroom for other parameters
/// and bounding the number of parked request futures (`workers × cap`).
pub const MAX_PER_PARAM_CONCURRENCY: usize = 64;
/// Default for `--rate-limit`: 0 = unlimited (no token bucket installed),
/// preserving the historical "only `--delay` paces requests" behavior.
pub const DEFAULT_RATE_LIMIT: u32 = 0;
/// Default for `--retries`: 0 = do not retry 5xx / transient transport
/// errors (HTTP 429 is always retried regardless; see `send_with_retry`).
pub const DEFAULT_RETRIES: u32 = 0;
/// Default for `--retry-delay`: base for the exponential retry backoff (ms).
pub const DEFAULT_RETRY_DELAY_MS: u64 = 1000;
/// Floor for WAF fingerprint confidence. Weak signals like
/// `Server: Google Frontend` (0.15 — every Google-hosted property has it) or
/// generic "Request blocked" body markers (0.3) are filtered out by default.
/// Real WAF signatures (Cloudflare's `cf-ray` at 0.9, AWS WAF
/// `x-amzn-waf-action` at 0.95, etc.) sail through. Set
/// `--waf-min-confidence 0.0` to keep every match.
pub const DEFAULT_WAF_MIN_CONFIDENCE: f32 = 0.3;
// Sanity caps for CLI scan args. The server uses tighter caps in
// crate::job; CLI users may legitimately want longer timeouts for
// slow targets but values past these almost always indicate a typo or a
// stale config file with stray zeros.
pub const CLI_MAX_TIMEOUT_SECS: u64 = 3600;
pub const CLI_MAX_DELAY_MS: u64 = 60_000;
pub const CLI_MAX_WORKERS: usize = 500;
/// Sanity cap for `--rate-limit` (req/sec). A value past this almost always
/// means a typo (e.g. a delay in ms typed into the rate field); the limiter
/// is for throttling, not for unbounded fan-out.
pub const CLI_MAX_RATE_LIMIT: u32 = 100_000;
/// Sanity cap for `--retries`. Retrying more than this turns a transient
/// blip into a multi-minute hang per request.
pub const CLI_MAX_RETRIES: u32 = 100;
/// Default for `--sxss-retries` (and the REST / MCP `sxss_retries` option).
pub const DEFAULT_SXSS_RETRIES: u32 = 3;
/// Default for `--sxss-method` (and the REST / MCP `sxss_method` option).
pub const DEFAULT_SXSS_METHOD: &str = "GET";
/// Sanity cap for `--sxss-retries`. Much tighter than [`CLI_MAX_RETRIES`]
/// because the stored-XSS re-check backoff is `500ms * attempt`, i.e. the total
/// wait grows *quadratically*: 20 retries is ~1.6 minutes per check URL, while
/// the un-capped 3000 someone could type is ~26 days. Applied per check URL and
/// per verified payload, so it multiplies.
pub const CLI_MAX_SXSS_RETRIES: u32 = 20;
/// Ceiling on a single stored-XSS re-check backoff sleep. Bounds the tail of
/// the `500ms * attempt` ramp so the last attempts stay responsive.
pub const MAX_SXSS_BACKOFF_MS: u64 = 5_000;
/// Sanity cap for `--retry-delay` (ms), matching `--delay`'s ceiling.
pub const CLI_MAX_RETRY_DELAY_MS: u64 = 60_000;
/// Sanity cap for `--blind-oob-wait` (seconds). Looser than the server / MCP
/// cap (`crate::job::MAX_BLIND_OOB_WAIT_SECS`, 10 minutes), like the other CLI
/// caps, but a value past an hour almost always means a typo: the scan would
/// finish and then sit polling for OOB callbacks until Ctrl-C.
pub const CLI_MAX_BLIND_OOB_WAIT_SECS: u64 = 3600;
/// Sanity cap for `--scan-timeout` (seconds). Kept in lockstep with the async
/// front-ends' `crate::job::MAX_SCAN_TIMEOUT_SECS` (24h) so the whole-scan
/// budget bound is identical across CLI / server / MCP. Beyond a ceiling, the
/// per-target `Instant::now() + Duration::from_secs(scan_timeout)` in
/// `scan_loop::run_target_capped` can overflow and panic, so — like every other
/// duration arg — this must be range-checked before it reaches the scan loop.
pub(crate) const CLI_MAX_SCAN_TIMEOUT_SECS: u64 = 86_400;
// Enforce the "identical bound across CLI / server / MCP" claim at compile time
// so a future edit to one constant can't silently diverge from the other.
const _: () = assert!(CLI_MAX_SCAN_TIMEOUT_SECS == crate::job::MAX_SCAN_TIMEOUT_SECS);
// Default HTTP method (used by CLI and target parsing)
pub const DEFAULT_METHOD: &str = "GET";

/// True when `format` makes stdout a *document* rather than human-facing
/// output, so the banner — and anything else decorative — must be suppressed
/// or it corrupts the document.
///
/// Deliberately derived from `plain` being the only human renderer instead of
/// listing the machine ones. The machine list was spelled out literally in two
/// places in `main.rs` and drifted: `markdown` was missing from both, so
/// `dalfox scan URL -f markdown > report.md` produced a file whose first
/// seventeen lines were the ASCII banner, while the same run written with `-o`
/// was clean. Phrasing it as "not plain" makes a newly added format
/// document-safe by default, which is the safe direction to fail in.
pub fn format_is_machine(format: &str) -> bool {
    format != "plain"
}

/// clap value-parser for `--force-waf`. Accepts the same alias set that
/// `parse_waf_type` recognises (case-insensitive) and rejects anything
/// else at parse time so a typo like `--force-waf cloudflair` doesn't
/// silently fall into the `WafType::Unknown(other)` bucket and skip
/// the targeted bypass mutations.
pub(crate) fn parse_force_waf_arg(s: &str) -> std::result::Result<String, String> {
    let lower = s.trim().to_ascii_lowercase();
    if matches!(
        super::preflight::parse_waf_type(&lower),
        crate::waf::WafType::Unknown(_)
    ) {
        Err(format!(
            "unknown WAF '{}' (use one of: cloudflare, aws, akamai, imperva, modsecurity, owasp-crs, sucuri, f5, barracuda, fortiweb, azure, cloudarmor, fastly, wordfence, citrix, wallarm, naxsi, safeline, ddos-guard, reblaze)",
            s
        ))
    } else {
        Ok(lower)
    }
}

/// One item of a comma-separated list flag, with the space people type after
/// a comma removed: `--remote-payloads "portswigger, payloadbox"`. Untrimmed,
/// ` payloadbox` misses the provider registry and that list is skipped with
/// only a warning.
fn parse_list_item_arg(s: &str) -> std::result::Result<String, String> {
    Ok(s.trim().to_string())
}

/// One status code of `--ignore-return`, trimmed like [`parse_list_item_arg`]
/// so `--ignore-return "302, 404"` parses.
fn parse_status_code_arg(s: &str) -> std::result::Result<u16, String> {
    s.trim().parse::<u16>().map_err(|e| e.to_string())
}

/// `--limit 0` used to mean "no findings" — counter-intuitive and
/// inconsistent with `--max-payloads-per-param 0` (which means "no
/// cap"). Reject 0 outright so the meaning is unambiguous: either
/// omit `--limit` for unlimited, or supply a positive cap.
fn parse_limit_arg(s: &str) -> std::result::Result<usize, String> {
    let n: usize = s
        .parse()
        .map_err(|_| format!("invalid --limit '{}': must be a positive integer", s))?;
    if n == 0 {
        return Err("--limit must be at least 1 (omit the flag entirely for no cap)".to_string());
    }
    Ok(n)
}

/// clap value-parser for `--base-url`: an absolute http(s) URL with a host.
/// Shared with the config-file validator, which bypasses clap.
pub(crate) fn parse_base_url_arg(s: &str) -> std::result::Result<String, String> {
    match url::Url::parse(s.trim()) {
        Ok(u) if matches!(u.scheme(), "http" | "https") && u.host_str().is_some() => {
            Ok(s.trim().to_string())
        }
        _ => Err(format!(
            "invalid --base-url '{s}': must be an absolute http(s) URL (e.g. https://api.example.com)"
        )),
    }
}

/// clap value-parser for `--method` / `-X`. Normalises the input to
/// uppercase so `--method get` and `--method GET` behave identically
/// (case-sensitive comparisons downstream — e.g. `args.method !=
/// "GET"` — used to silently break discovery), and rejects unknown
/// or empty methods at parse time instead of letting them surface as
/// `[POC][V][][body]` / `[POC][V][WAT][body]` garbage later.
pub(crate) fn parse_http_method_arg(s: &str) -> std::result::Result<String, String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return Err("HTTP method must not be empty".to_string());
    }
    let upper = trimmed.to_ascii_uppercase();
    let known = crate::target_parser::KNOWN_HTTP_METHODS;
    if known.contains(&upper.as_str()) {
        Ok(upper)
    } else {
        Err(format!(
            "unsupported HTTP method '{upper}' (expected one of: {})",
            known.join(", ")
        ))
    }
}

#[derive(Clone, Debug, PartialEq, Args)]
pub struct ScanArgs {
    #[clap(help_heading = "INPUT")]
    /// auto, url, file, pipe, raw-http, har, openapi, postman
    #[arg(short = 'i', long, default_value = "auto", value_parser = clap::builder::PossibleValuesParser::new(INPUT_TYPE_VALUES.iter().copied()), value_name = "TYPE")]
    pub input_type: String,

    #[clap(help_heading = "INPUT")]
    /// Base URL for openapi and postman requests
    #[arg(long, value_name = "URL", value_parser = parse_base_url_arg)]
    pub base_url: Option<String>,

    #[clap(help_heading = "INPUT")]
    /// exact, signature (ignores parameter values), off [default: exact]
    //
    // Non-doc on purpose: clap renders `///` into `--help`, and the rest of
    // this is implementation rationale, not operator guidance.
    //
    // `None` (not `Some("exact")`) — absence is meaningful: it lets a config
    // file supply the mode, while `Some(_)` is an explicit CLI choice that
    // always wins. Without that distinction `--dedup-urls exact` could not
    // override a config-file `signature`, i.e. the operator could not turn
    // off a mode that discards targets. Read it through
    // `ScanArgs::dedup_urls_mode`.
    #[arg(long, value_name = "MODE", value_parser = clap::builder::PossibleValuesParser::new(DEDUP_URLS_VALUES.iter().copied()))]
    pub dedup_urls: Option<String>,

    #[clap(help_heading = "OUTPUT")]
    /// plain, json, jsonl, markdown, sarif, toml
    #[arg(short, long, default_value = "plain", value_parser = clap::builder::PossibleValuesParser::new(FORMAT_VALUES.iter().copied()), value_name = "FORMAT")]
    pub format: String,

    #[clap(help_heading = "OUTPUT")]
    /// Write the report to a file
    #[arg(short = 'o', long, value_name = "FILE")]
    pub output: Option<String>,

    #[clap(help_heading = "OUTPUT")]
    /// Include HTTP requests
    #[arg(long)]
    pub include_request: bool,

    #[clap(help_heading = "OUTPUT")]
    /// Include HTTP responses
    #[arg(long)]
    pub include_response: bool,

    #[clap(help_heading = "OUTPUT")]
    /// Include HTTP requests and responses
    #[arg(long)]
    pub include_all: bool,

    // `--no-color` and `--silence` (`-S`) are *also* declared on the
    // top-level `Cli` so `dalfox <TARGET> --no-color` (no subcommand)
    // works. clap accepts the same long name at root and subcommand
    // levels without conflict — whichever level the user typed the
    // flag on receives it, and `main.rs` OR-merges `cli.{no_color,
    // silence}` into these fields before invoking `run_scan`.
    #[clap(help_heading = "OUTPUT")]
    /// Disable colors (or set NO_COLOR)
    #[arg(long)]
    pub no_color: bool,

    #[clap(help_heading = "OUTPUT")]
    /// Print only PoC lines, no logs
    #[arg(short = 'S', long)]
    pub silence: bool,

    #[clap(help_heading = "OUTPUT")]
    /// Find parameters and estimate requests, send no payloads
    #[arg(long)]
    pub dry_run: bool,

    #[clap(help_heading = "OUTPUT")]
    /// Print each finding as soon as it is verified
    #[arg(long = "stream-findings")]
    pub stream_findings: bool,

    #[clap(help_heading = "OUTPUT")]
    /// plain, curl, httpie, html, http-request
    #[arg(long, default_value = "plain", value_parser = clap::builder::PossibleValuesParser::new(POC_TYPE_VALUES.iter().copied()), value_name = "TYPE")]
    pub poc_type: String,

    #[clap(help_heading = "OUTPUT")]
    /// Max findings to report
    #[arg(long, value_parser = parse_limit_arg, value_name = "N")]
    pub limit: Option<usize>,

    #[clap(help_heading = "OUTPUT")]
    /// Finding types that --limit counts: all, v, r, a, i
    #[arg(long, default_value = "all", value_parser = clap::builder::PossibleValuesParser::new(LIMIT_RESULT_TYPE_VALUES.iter().copied()), value_name = "TYPE")]
    pub limit_result_type: String,

    #[clap(help_heading = "OUTPUT")]
    /// Show only v (vulnerable), r (reflected), a (AST), i (info)
    #[arg(long, value_delimiter = ',', value_parser = clap::builder::PossibleValuesParser::new(ONLY_POC_VALUES.iter().copied()), value_name = "TYPES")]
    pub only_poc: Vec<String>,

    #[clap(help_heading = "INPUT")]
    /// Record finished targets here and skip them on re-run
    #[arg(long, value_name = "FILE")]
    pub state_file: Option<String>,

    #[clap(help_heading = "INPUT")]
    /// Recheck only the findings of a JSON/JSONL report
    #[arg(long, value_name = "REPORT", conflicts_with_all = ["targets", "input_type", "param", "method", "baseline", "inject_marker"])]
    pub retest: Option<String>,

    #[clap(help_heading = "OUTPUT")]
    /// Report only findings that are not in this JSON/JSONL report
    #[arg(long, value_name = "REPORT")]
    pub baseline: Option<String>,

    #[clap(help_heading = "OUTPUT")]
    /// filter (hide known), annotate (mark new) [default: filter]
    //
    // `None` (not `Some("filter")`) — absence is meaningful: it lets a config
    // file supply the mode, while `Some(_)` is an explicit CLI choice that
    // always wins. Read it through `ScanArgs::baseline_mode`.
    #[arg(long = "baseline-mode", value_name = "MODE", value_parser = clap::builder::PossibleValuesParser::new(BASELINE_MODE_VALUES.iter().copied()))]
    pub baseline_mode_arg: Option<String>,

    #[clap(help_heading = "OUTPUT")]
    /// Lowest confidence to report: low, high [default: low]
    //
    // `None` so an explicit `--min-confidence low` beats a config-file `high`.
    #[arg(long, value_name = "LEVEL", value_parser = clap::builder::PossibleValuesParser::new(MIN_CONFIDENCE_VALUES.iter().copied()))]
    pub min_confidence: Option<String>,

    #[clap(help_heading = "OUTPUT")]
    /// legacy, confidence (high to V, low to R) [default: legacy]
    #[arg(long, value_name = "MODEL", value_parser = clap::builder::PossibleValuesParser::new(TIER_MODEL_VALUES.iter().copied()))]
    pub tier_model: Option<String>,

    #[clap(help_heading = "OUTPUT")]
    /// Findings that make the exit code 1: any, high [default: any]
    //
    // `None` so an explicit `--fail-on any` beats a config-file `high`.
    #[arg(long, value_name = "LEVEL", value_parser = clap::builder::PossibleValuesParser::new(FAIL_ON_VALUES.iter().copied()))]
    pub fail_on: Option<String>,

    #[clap(help_heading = "TARGETS")]
    #[arg(
        short = 'p',
        long,
        value_name = "PARAM",
        help = "Parameter to test, as name or name:type (repeatable)\nTypes: query, body, json, multipart, cookie, header,\ngraphql, xml, path, fragment"
    )]
    pub param: Vec<String>,

    #[clap(help_heading = "TARGETS")]
    /// HTTP request body
    #[arg(short = 'd', long, value_name = "BODY")]
    pub data: Option<String>,

    #[clap(help_heading = "TARGETS")]
    /// HTTP header (repeatable)
    #[arg(short = 'H', long, value_name = "HEADER")]
    pub headers: Vec<String>,

    #[clap(help_heading = "TARGETS")]
    /// Cookie (repeatable)
    #[arg(long, value_name = "COOKIE")]
    pub cookies: Vec<String>,

    #[clap(help_heading = "TARGETS")]
    /// HTTP method
    #[arg(short = 'X', long, default_value = DEFAULT_METHOD, value_parser = parse_http_method_arg, value_name = "METHOD")]
    pub method: String,

    #[clap(help_heading = "TARGETS")]
    /// User-Agent header
    #[arg(long, value_name = "UA")]
    pub user_agent: Option<String>,

    #[clap(help_heading = "TARGETS")]
    /// Load cookies from a raw HTTP request file
    #[arg(long, value_name = "FILE")]
    pub cookie_from_raw: Option<String>,

    #[clap(help_heading = "SESSION")]
    /// Session is alive while responses match this, e.g. 'Sign out'
    #[arg(long, value_name = "REGEX")]
    pub session_check: Option<String>,

    #[clap(help_heading = "SESSION")]
    /// Check the session at this URL instead of the target
    #[arg(long, value_name = "URL")]
    pub session_check_url: Option<String>,

    #[clap(help_heading = "SESSION")]
    /// abort (skip the rest of the host), continue [default: abort]
    //
    // `None` (not `Some("abort")`) — absence is meaningful: it lets a config
    // file supply the policy, while `Some(_)` is an explicit CLI choice that
    // always wins. Without that distinction `--on-session-loss abort` could not
    // override a config-file `continue`, i.e. the operator could not turn the
    // safe default back on. Read it through `ScanArgs::on_session_loss_mode`.
    #[arg(long = "on-session-loss", value_name = "POLICY", value_parser = clap::builder::PossibleValuesParser::new(ON_SESSION_LOSS_VALUES.iter().copied()))]
    pub on_session_loss_arg: Option<String>,

    #[clap(help_heading = "SCOPE")]
    /// Scan only matching URLs (repeatable)
    #[arg(long, value_name = "REGEX")]
    pub include_url: Vec<String>,

    #[clap(help_heading = "SCOPE")]
    /// Skip matching URLs (repeatable)
    #[arg(long, value_name = "REGEX")]
    pub exclude_url: Vec<String>,

    #[clap(help_heading = "SCOPE")]
    /// Do not test this parameter (repeatable)
    #[arg(long, value_name = "NAME")]
    pub ignore_param: Vec<String>,

    #[clap(help_heading = "SCOPE")]
    /// Skip matching hosts, e.g. *.dev.example.com (repeatable)
    #[arg(long, value_name = "PATTERN")]
    pub out_of_scope: Vec<String>,

    #[clap(help_heading = "SCOPE")]
    /// Skip hosts matching the patterns in this file, one per line
    #[arg(long, value_name = "FILE")]
    pub out_of_scope_file: Option<String>,

    #[clap(help_heading = "PARAMETER DISCOVERY")]
    /// Find parameters only, no XSS scan
    #[arg(long)]
    pub only_discovery: bool,

    #[clap(help_heading = "PARAMETER DISCOVERY")]
    /// Skip parameter discovery
    #[arg(long)]
    pub skip_discovery: bool,

    #[clap(help_heading = "PARAMETER DISCOVERY")]
    /// Skip header reflection checks
    #[arg(long)]
    pub skip_reflection_header: bool,

    #[clap(help_heading = "PARAMETER DISCOVERY")]
    /// Skip cookie reflection checks
    #[arg(long)]
    pub skip_reflection_cookie: bool,

    #[clap(help_heading = "PARAMETER DISCOVERY")]
    /// Skip path reflection checks
    #[arg(long)]
    pub skip_reflection_path: bool,

    #[clap(help_heading = "PARAMETER MINING")]
    /// Wordlist for parameter mining
    #[arg(short = 'W', long, value_name = "FILE")]
    pub mining_dict_word: Option<String>,

    #[clap(help_heading = "PARAMETER MINING")]
    /// Fetch wordlists: burp, assetnote
    #[arg(long = "remote-wordlists", value_delimiter = ',', value_parser = parse_list_item_arg, value_name = "NAMES")]
    pub remote_wordlists: Vec<String>,

    #[clap(help_heading = "PARAMETER MINING")]
    /// Skip all parameter mining
    #[arg(long)]
    pub skip_mining: bool,

    #[clap(help_heading = "PARAMETER MINING")]
    /// Skip dictionary mining
    #[arg(long)]
    pub skip_mining_dict: bool,

    #[clap(help_heading = "PARAMETER MINING")]
    /// Skip mining from page HTML and scripts (keeps [A] findings)
    #[arg(long)]
    pub skip_mining_dom: bool,

    #[clap(help_heading = "NETWORK")]
    /// Timeout per request
    #[arg(long, default_value_t = crate::cmd::scan::DEFAULT_TIMEOUT_SECS, value_name = "SECS")]
    pub timeout: u64,

    #[clap(help_heading = "NETWORK")]
    /// Time limit for the payload stage of a target, 0 = off
    #[arg(long, default_value_t = 0, value_name = "SECS")]
    pub scan_timeout: u64,

    #[clap(help_heading = "NETWORK")]
    /// Delay between the requests of a worker
    #[arg(long, default_value_t = crate::cmd::scan::DEFAULT_DELAY_MS, value_name = "MS")]
    pub delay: u64,

    #[clap(help_heading = "NETWORK")]
    /// Max requests per second, 0 = unlimited
    #[arg(long = "rate-limit", short = 'r', visible_alias = "rl", default_value_t = crate::cmd::scan::DEFAULT_RATE_LIMIT, value_name = "N")]
    pub rate_limit: u32,

    #[clap(help_heading = "NETWORK")]
    /// Retries on 5xx and transport errors
    #[arg(long, default_value_t = crate::cmd::scan::DEFAULT_RETRIES, value_name = "N")]
    pub retries: u32,

    #[clap(help_heading = "NETWORK")]
    /// Wait before the first retry, doubled each time
    #[arg(long = "retry-delay", default_value_t = crate::cmd::scan::DEFAULT_RETRY_DELAY_MS, value_name = "MS")]
    pub retry_delay: u64,

    #[clap(help_heading = "NETWORK")]
    /// Proxy, e.g. http://localhost:8080 or socks5h://localhost:9050
    #[arg(long, value_name = "URL")]
    pub proxy: Option<String>,

    #[clap(help_heading = "NETWORK")]
    /// Skip TLS verification (--insecure=false to verify) [default: true]
    //
    // Stored as Option so presence is distinguishable from the default:
    // `None` means the user didn't pass the flag (config may set it; the
    // effective value is `unwrap_or(true)`), while `Some(_)` is an explicit
    // CLI choice that always wins over config — in either direction.
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        action = clap::ArgAction::Set,
        value_parser = clap::builder::BoolishValueParser::new(),
        value_name = "BOOL",
    )]
    pub insecure: Option<bool>,

    #[clap(help_heading = "NETWORK")]
    /// Follow HTTP redirects
    #[arg(short = 'F', long)]
    pub follow_redirects: bool,

    #[clap(help_heading = "NETWORK")]
    /// Ignore responses with these status codes, e.g. 302,403
    #[arg(long, value_delimiter = ',', value_parser = parse_status_code_arg, value_name = "CODES")]
    pub ignore_return: Vec<u16>,

    #[clap(help_heading = "ENGINE")]
    /// Concurrent workers
    #[arg(long, default_value_t = crate::cmd::scan::DEFAULT_WORKERS, value_name = "N")]
    pub workers: usize,

    #[clap(help_heading = "ENGINE")]
    /// Targets scanned at the same time
    #[arg(long, default_value_t = crate::cmd::scan::DEFAULT_MAX_CONCURRENT_TARGETS, value_name = "N")]
    pub max_concurrent_targets: usize,

    #[clap(help_heading = "ENGINE")]
    /// Max targets per host
    #[arg(long, default_value_t = crate::cmd::scan::DEFAULT_MAX_TARGETS_PER_HOST, value_name = "N")]
    pub max_targets_per_host: usize,

    #[clap(help_heading = "XSS SCANNING")]
    #[arg(short = 'e', long, value_delimiter = ',', default_values = DEFAULT_ENCODERS, value_parser = clap::builder::PossibleValuesParser::new(ENCODER_VALUES.iter().copied()), value_name = "NAMES", help = "none, url, 2url, 3url, 4url, html, htmlpad, base64,\nunicode, zwsp (comma-separated)")]
    pub encoders: Vec<String>,

    #[clap(help_heading = "XSS SCANNING")]
    /// Fetch payload lists: portswigger, payloadbox
    #[arg(long = "remote-payloads", value_delimiter = ',', value_parser = parse_list_item_arg, value_name = "NAMES")]
    pub remote_payloads: Vec<String>,

    #[clap(help_heading = "BLIND XSS")]
    /// Custom payloads with {callback}, one per line
    //
    // Listed last by `display_order`: moving the field instead would change the
    // `Debug` repr that `state_file::config_hash` reads.
    #[arg(long, value_name = "FILE", display_order = 1000)]
    pub custom_blind_xss_payload: Option<String>,

    #[clap(help_heading = "BLIND XSS")]
    /// Blind XSS callback URL
    #[arg(short = 'b', long = "blind", value_name = "URL")]
    pub blind_callback_url: Option<String>,

    /// OOB/OAST (interactsh) blind-XSS options: --blind-oob[=servers],
    /// --blind-oob-secret, --blind-oob-wait. Flattened so they appear as
    /// top-level flags while staying a single field on `ScanArgs`.
    #[command(flatten)]
    pub oob: BlindOobArgs,

    #[clap(help_heading = "XSS SCANNING")]
    /// Custom payloads, one per line
    #[arg(long, value_name = "FILE")]
    pub custom_payload: Option<String>,

    #[clap(help_heading = "XSS SCANNING")]
    /// Send only the payloads of --custom-payload
    //
    // Deliberately NOT `requires = "custom_payload"`. The pairing is real — on
    // its own this flag yields an empty payload set and a scan that reports
    // clean without sending anything — but clap validates argument
    // relationships *before* the config file is overlaid, so `requires` would
    // reject the legitimate `--only-custom-payload` + `custom_payload = "…"`
    // in a config file. The check therefore lives in `run_scan`, which runs
    // after `finalize_scan_args` has merged the config, plus in
    // `Config::normalize_and_validate` for the all-config form.
    #[arg(long)]
    pub only_custom_payload: bool,

    #[clap(help_heading = "XSS SCANNING")]
    /// Value that alert() shows, e.g. document.domain
    #[arg(long, default_value = "1", value_name = "VALUE")]
    pub custom_alert_value: String,

    #[clap(help_heading = "XSS SCANNING")]
    /// none (value as is), str (value in quotes)
    #[arg(long, default_value = "none", value_parser = clap::builder::PossibleValuesParser::new(CUSTOM_ALERT_TYPE_VALUES.iter().copied()), value_name = "TYPE")]
    pub custom_alert_type: String,

    #[clap(help_heading = "XSS SCANNING")]
    /// Put payloads where this text is, e.g. FUZZ in ?q=FUZZ
    #[arg(long, value_name = "TEXT")]
    pub inject_marker: Option<String>,

    #[clap(help_heading = "XSS SCANNING")]
    /// Skip XSS scanning
    #[arg(long)]
    pub skip_xss_scanning: bool,

    #[clap(help_heading = "XSS SCANNING")]
    /// Base payloads, 0 = 3000 (no cap with --deep-scan)
    #[arg(long, default_value_t = 0, value_name = "N")]
    pub max_payloads_per_param: usize,

    #[clap(help_heading = "XSS SCANNING")]
    /// Test every payload, even after a finding
    #[arg(long)]
    pub deep_scan: bool,

    #[clap(help_heading = "XSS SCANNING")]
    /// Stored XSS: look for the payload on the page that shows it
    #[arg(long)]
    pub sxss: bool,

    #[clap(help_heading = "XSS SCANNING")]
    /// Page that shows the stored payload (repeatable)
    #[arg(long, value_name = "URL")]
    pub sxss_url: Vec<String>,

    #[clap(help_heading = "XSS SCANNING")]
    /// HTTP method for --sxss-url
    // Same parser as `--method`. Without it `--sxss-method post` went on the
    // wire as the literal extension verb `post` (`reqwest::Method` is
    // case-sensitive) and `--sxss-method "GET junk"` failed to parse and
    // silently degraded to GET.
    #[arg(long, default_value = DEFAULT_SXSS_METHOD, value_parser = parse_http_method_arg, value_name = "METHOD")]
    pub sxss_method: String,

    #[clap(help_heading = "XSS SCANNING")]
    /// Rechecks of --sxss-url
    #[arg(long, default_value_t = DEFAULT_SXSS_RETRIES, value_name = "N")]
    pub sxss_retries: u32,

    #[clap(help_heading = "XSS SCANNING")]
    /// Skip AST-based DOM XSS analysis ([A] findings)
    #[arg(long)]
    pub skip_ast_analysis: bool,

    #[clap(help_heading = "XSS SCANNING")]
    /// Analyze same-origin script files too (extra requests)
    #[arg(long)]
    pub analyze_external_js: bool,

    #[clap(help_heading = "XSS SCANNING")]
    /// Duplicate query parameters to bypass WAFs
    #[arg(long)]
    pub hpp: bool,

    #[clap(help_heading = "XSS SCANNING")]
    /// Report outdated or vulnerable JS libraries
    #[arg(long)]
    pub detect_outdated_libs: bool,

    #[clap(help_heading = "WAF")]
    /// auto, force (same as auto), off (detect only)
    #[arg(long, default_value = DEFAULT_WAF_BYPASS, value_parser = clap::builder::PossibleValuesParser::new(WAF_BYPASS_VALUES.iter().copied()), value_name = "MODE")]
    pub waf_bypass: String,

    #[clap(help_heading = "WAF")]
    /// Detect WAFs from normal responses only
    #[arg(long)]
    pub skip_waf_probe: bool,

    #[clap(help_heading = "WAF")]
    /// Assume this WAF, e.g. cloudflare, akamai, modsecurity
    #[arg(long, value_parser = parse_force_waf_arg, value_name = "WAF")]
    pub force_waf: Option<String>,

    #[clap(help_heading = "WAF")]
    /// Send slowly at random intervals, pause when blocked
    #[arg(long)]
    pub waf_evasion: bool,

    #[clap(help_heading = "WAF")]
    /// Ignore WAF matches below this (0.0-1.0)
    #[arg(long, default_value_t = crate::cmd::scan::DEFAULT_WAF_MIN_CONFIDENCE, value_name = "SCORE")]
    pub waf_min_confidence: f32,

    #[clap(help_heading = "TARGETS")]
    /// Targets (URLs or file paths)
    #[arg(value_name = "TARGET")]
    pub targets: Vec<String>,

    /// Which of the fields above the operator actually typed. Not a flag —
    /// `#[arg(skip)]` keeps it out of the CLI surface entirely; it is filled in
    /// from clap's `ArgMatches` in `main.rs` and read only by
    /// [`crate::config::Config::apply_to_scan_args_if_default`]. See
    /// [`ExplicitArgs`].
    #[arg(skip)]
    pub explicit: ExplicitArgs,

    /// Drop `--min-confidence` rejects when they are collected instead of
    /// only when the report is rendered. Not a flag: REST/MCP jobs set it,
    /// since they never read the dropped findings and the job findings cap
    /// must bound what is stored. The CLI keeps them for
    /// `meta.min_confidence.dropped`.
    #[arg(skip)]
    pub discard_below_min_confidence: bool,
}

impl ScanArgs {
    /// Whether the operator supplied `id` (a field name) on the command line,
    /// as opposed to it holding a built-in default. Config precedence hangs off
    /// this: a config value may fill a field the operator left alone, never one
    /// they chose — including when their choice equals the default.
    pub(crate) fn was_explicit(&self, id: &str) -> bool {
        self.explicit.contains(id)
    }
}

/// Every field carries exactly the value clap's `default_value` /
/// `default_value_t` would produce for a bare `dalfox scan <TARGET>` run, so
/// `ScanArgs { .. , ..Default::default() }` is behaviourally identical to
/// spelling out the full struct.
///
/// This exists so that adding a field to `ScanArgs` touches *this* impl and
/// nothing else. Before it, every construction site listed all ~60 fields
/// exhaustively, which meant a one-line flag addition rippled through 30+
/// call sites across `src/` — pure merge-conflict surface for anything
/// developed in parallel.
///
/// `scanargs_default_matches_clap_defaults` in `arg_parser_tests` pins the two
/// together: if a new field's `default_value` and its entry here disagree, that
/// test fails rather than the divergence reaching a release.
impl Default for ScanArgs {
    fn default() -> Self {
        Self {
            input_type: "auto".to_string(),
            base_url: None,
            dedup_urls: None,
            format: "plain".to_string(),
            output: None,
            include_request: false,
            include_response: false,
            include_all: false,
            no_color: false,
            silence: false,
            dry_run: false,
            stream_findings: false,
            poc_type: "plain".to_string(),
            limit: None,
            limit_result_type: "all".to_string(),
            only_poc: vec![],
            state_file: None,
            retest: None,
            baseline: None,
            baseline_mode_arg: None,
            min_confidence: None,
            tier_model: None,
            fail_on: None,
            param: vec![],
            data: None,
            headers: vec![],
            cookies: vec![],
            method: DEFAULT_METHOD.to_string(),
            user_agent: None,
            cookie_from_raw: None,
            session_check: None,
            session_check_url: None,
            on_session_loss_arg: None,
            include_url: vec![],
            exclude_url: vec![],
            ignore_param: vec![],
            out_of_scope: vec![],
            out_of_scope_file: None,
            only_discovery: false,
            skip_discovery: false,
            skip_reflection_header: false,
            skip_reflection_cookie: false,
            skip_reflection_path: false,
            mining_dict_word: None,
            remote_wordlists: vec![],
            skip_mining: false,
            skip_mining_dict: false,
            skip_mining_dom: false,
            timeout: crate::cmd::scan::DEFAULT_TIMEOUT_SECS,
            scan_timeout: 0,
            delay: crate::cmd::scan::DEFAULT_DELAY_MS,
            rate_limit: crate::cmd::scan::DEFAULT_RATE_LIMIT,
            retries: crate::cmd::scan::DEFAULT_RETRIES,
            retry_delay: crate::cmd::scan::DEFAULT_RETRY_DELAY_MS,
            proxy: None,
            // `None` (not `Some(false)`) — absence is meaningful here: it lets
            // config supply the value, while `Some(_)` is an explicit CLI
            // choice that always wins. See the field's doc comment.
            insecure: None,
            follow_redirects: false,
            ignore_return: vec![],
            workers: crate::cmd::scan::DEFAULT_WORKERS,
            max_concurrent_targets: crate::cmd::scan::DEFAULT_MAX_CONCURRENT_TARGETS,
            max_targets_per_host: crate::cmd::scan::DEFAULT_MAX_TARGETS_PER_HOST,
            encoders: DEFAULT_ENCODERS.iter().map(|s| s.to_string()).collect(),
            remote_payloads: vec![],
            custom_blind_xss_payload: None,
            blind_callback_url: None,
            oob: BlindOobArgs::default(),
            custom_payload: None,
            only_custom_payload: false,
            custom_alert_value: "1".to_string(),
            custom_alert_type: "none".to_string(),
            inject_marker: None,
            skip_xss_scanning: false,
            max_payloads_per_param: 0,
            deep_scan: false,
            sxss: false,
            sxss_url: Vec::new(),
            sxss_method: DEFAULT_SXSS_METHOD.to_string(),
            sxss_retries: DEFAULT_SXSS_RETRIES,
            skip_ast_analysis: false,
            analyze_external_js: false,
            hpp: false,
            detect_outdated_libs: false,
            waf_bypass: DEFAULT_WAF_BYPASS.to_string(),
            skip_waf_probe: false,
            force_waf: None,
            waf_evasion: false,
            waf_min_confidence: crate::cmd::scan::DEFAULT_WAF_MIN_CONFIDENCE,
            targets: vec![],
            explicit: ExplicitArgs::default(),
            discard_below_min_confidence: false,
        }
    }
}

/// Options for constructing a preflight ScanArgs.
pub struct PreflightOptions {
    pub target: String,
    pub param: Vec<String>,
    pub method: String,
    pub data: Option<String>,
    pub headers: Vec<String>,
    pub cookies: Vec<String>,
    pub user_agent: Option<String>,
    pub timeout: u64,
    pub proxy: Option<String>,
    /// Skip TLS certificate verification for the preflight reachability probe
    /// and discovery requests. Defaults to the scanner posture (`true`) at the
    /// call sites; threaded through so server/MCP preflight honor the caller's
    /// `--insecure` choice instead of silently forcing it on.
    pub insecure: bool,
    pub follow_redirects: bool,
    pub skip_mining: bool,
    pub skip_discovery: bool,
    pub encoders: Vec<String>,
}

// OOB/OAST (interactsh) blind-XSS flags, flattened into `ScanArgs`. Grouped
// into one sub-struct so adding OOB support touches a single `ScanArgs` field
// instead of three. `Default` (all-unset) means OOB is disabled.
//
// Plain `//`, not `///`: clap turns a flattened `Args` struct's doc comment
// into the `about` of every command that flattens it, which printed this
// note as the description of the hidden `url` / `file` / `pipe` commands.
#[derive(Args, Clone, Debug, Default, PartialEq)]
pub struct BlindOobArgs {
    #[clap(help_heading = "BLIND XSS")]
    /// Use interactsh, e.g. --blind-oob=oast.fun,oast.me
    //
    // `require_equals` is deliberate (kept out of `--help`): with a bare
    // `num_args = 0..` this option would greedily swallow the following
    // positional target (`dalfox --blind-oob https://t` would treat `https://t`
    // as a server name and leave no scan target). Forcing the `=` form keeps
    // bare `--blind-oob` (default mesh) working while never consuming the URL.
    #[arg(long = "blind-oob", value_delimiter = ',', num_args = 0.., require_equals = true, value_name = "SERVERS")]
    pub blind_oob: Option<Vec<String>>,

    #[clap(help_heading = "BLIND XSS")]
    /// Token of a self-hosted interactsh server
    #[arg(long = "blind-oob-secret", value_name = "TOKEN")]
    pub blind_oob_secret: Option<String>,

    #[clap(help_heading = "BLIND XSS")]
    /// Wait for callbacks after the scan [default: 30]
    #[arg(long = "blind-oob-wait", value_name = "SECS")]
    pub blind_oob_wait: Option<u64>,
}

/// Default end-of-scan OOB drain window when `--blind-oob-wait` is unset.
pub(crate) const DEFAULT_BLIND_OOB_WAIT_SECS: u64 = 30;

/// Whether `url` passes `--include-url` / `--exclude-url`, for URLs the scan
/// finds on its own (form actions, external scripts) rather than the target
/// list. Invalid patterns are skipped; startup already rejects them.
pub(crate) fn url_in_scope(include_url: &[String], exclude_url: &[String], url: &str) -> bool {
    if include_url.is_empty() && exclude_url.is_empty() {
        return true;
    }
    let scope = compiled_url_scope(include_url, exclude_url);
    let (include, exclude) = &scope.2;
    (include.is_empty() || include.iter().any(|r| r.is_match(url)))
        && !exclude.iter().any(|r| r.is_match(url))
}

impl ScanArgs {
    /// `--remote-wordlists` worth fetching up front: dictionary mining is their
    /// only reader, so with it skipped they would be a wasted request each.
    pub(crate) fn remote_wordlists_in_use(&self) -> &[String] {
        if self.skip_mining || self.skip_mining_dict {
            &[]
        } else {
            &self.remote_wordlists
        }
    }

    /// Effective `--dedup-urls` mode: the operator's choice, else the built-in
    /// [`DEFAULT_DEDUP_URLS`]. The field is an `Option` so config precedence can
    /// tell "unset" from an explicit `exact`; every reader should go through
    /// this instead of unwrapping the field.
    pub(crate) fn dedup_urls_mode(&self) -> &str {
        self.dedup_urls.as_deref().unwrap_or(DEFAULT_DEDUP_URLS)
    }

    /// Effective `--baseline-mode`: the operator's choice, else
    /// [`BASELINE_MODE_FILTER`]. `Option` for the same reason as
    /// [`ScanArgs::dedup_urls_mode`] — an explicit `--baseline-mode filter` has
    /// to beat a config-file `annotate`, which a "field equals the default"
    /// test cannot express.
    pub(crate) fn baseline_mode(&self) -> &str {
        self.baseline_mode_arg
            .as_deref()
            .unwrap_or(BASELINE_MODE_FILTER)
    }

    pub(crate) fn matches_only_poc(&self, r: &crate::scanning::result::Result) -> bool {
        crate::engine_options::matches_only_poc(&self.only_poc, self.tier_model.as_deref(), r)
    }

    /// Whether `--min-confidence` drops `r`; see
    /// [`crate::scanning::result::Result::below_min_confidence`].
    pub(crate) fn below_min_confidence(&self, r: &crate::scanning::result::Result) -> bool {
        r.below_min_confidence(self.min_confidence.as_deref())
    }

    /// Whether `r` makes the run exit 1 under `--fail-on`. `any` (or unset):
    /// every reported finding. `high`: only one graded `high`, so an `I`, an
    /// `R` or a `low` AST flow is reported without failing the run.
    pub(crate) fn fails_run(&self, r: &crate::scanning::result::Result) -> bool {
        self.fail_on.as_deref() != Some(FAIL_ON_HIGH)
            || r.confidence == Some(crate::scanning::result::Confidence::High)
    }

    /// Effective `--on-session-loss` policy: the operator's choice, else
    /// `abort`. `Option` so an explicit `--on-session-loss abort` beats a
    /// config-file `continue`; see [`ScanArgs::dedup_urls_mode`].
    pub(crate) fn on_session_loss_mode(&self) -> &str {
        self.on_session_loss_arg
            .as_deref()
            .unwrap_or(DEFAULT_ON_SESSION_LOSS)
    }

    /// True when `--blind-oob` was supplied (with or without a server list).
    pub(crate) fn blind_oob_enabled(&self) -> bool {
        self.oob.blind_oob.is_some()
    }

    /// Candidate OOB server domains: the user's list, or the public mesh.
    ///
    /// Entries are trimmed and blanks dropped, so `--blind-oob=`,
    /// `--blind-oob=,,`, or stray whitespace (`--blind-oob=" oast.fun , "`)
    /// degrade to a clean list (or the public mesh) instead of attempting a
    /// doomed registration against an empty host.
    pub(crate) fn blind_oob_servers(&self) -> Vec<String> {
        let cleaned: Vec<String> = self
            .oob
            .blind_oob
            .iter()
            .flatten()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        if cleaned.is_empty() {
            crate::oob::DEFAULT_SERVERS
                .iter()
                .map(|s| s.to_string())
                .collect()
        } else {
            cleaned
        }
    }

    /// Self-hosted interactsh auth token, if any.
    pub(crate) fn blind_oob_secret(&self) -> Option<&str> {
        self.oob.blind_oob_secret.as_deref()
    }

    /// End-of-scan OOB drain window in seconds.
    pub(crate) fn blind_oob_wait(&self) -> u64 {
        self.oob
            .blind_oob_wait
            .unwrap_or(DEFAULT_BLIND_OOB_WAIT_SECS)
    }

    /// Build [`crate::oob::OobConfig`] from the parsed args + scan HTTP knobs.
    pub(crate) fn oob_config(&self) -> crate::oob::OobConfig {
        crate::oob::OobConfig {
            servers: self.blind_oob_servers(),
            secret: self.blind_oob_secret().map(str::to_string),
            wait_secs: self.blind_oob_wait(),
            timeout: self.timeout,
            proxy: self.proxy.clone(),
            // The scanner-wide insecure-by-default posture, resolved the same
            // way every other consumer of `insecure` resolves it (`None` ->
            // true; see input.rs / mod.rs). It is *not* applied wholesale to
            // the OAST channel: `interactsh::accept_invalid_certs` honours it
            // only for a server the operator named with `--blind-oob` (the
            // self-hosted, self-signed-certificate case this default exists
            // for) and always verifies the public mesh, which carries our
            // `--blind-oob-secret` and session secret_key.
            insecure: self.insecure.unwrap_or(true),
        }
    }

    /// Build a ScanArgs configured for preflight analysis only (no attack payloads).
    /// Used by both MCP preflight_dalfox and REST API /preflight endpoint.
    pub(crate) fn for_preflight(opts: PreflightOptions) -> Self {
        let timeout = if opts.timeout > 0 && opts.timeout < 300 {
            opts.timeout
        } else {
            DEFAULT_TIMEOUT_SECS
        };
        ScanArgs {
            input_type: "url".to_string(),
            format: "json".to_string(),
            targets: vec![opts.target],
            param: opts.param,
            data: opts.data,
            headers: opts.headers,
            cookies: opts.cookies,
            method: opts.method,
            user_agent: opts.user_agent,
            skip_mining: opts.skip_mining,
            skip_mining_dict: opts.skip_mining,
            skip_mining_dom: opts.skip_mining,
            skip_discovery: opts.skip_discovery,
            timeout,
            proxy: opts.proxy,
            // Preflight only inspects content-type/parameters; it defaults to
            // trusting self-signed / staging certs (callers pass `true`) so
            // discovery isn't blocked by an internal TLS posture, but the value
            // is now caller-controlled rather than hardcoded. The caller always
            // has a concrete bool here, so record it as an explicit choice.
            insecure: Some(opts.insecure),
            follow_redirects: opts.follow_redirects,
            silence: true,
            dry_run: true,
            no_color: true,
            workers: PREFLIGHT_DEFAULT_WORKERS,
            max_concurrent_targets: 1,
            max_targets_per_host: 1,
            encoders: opts.encoders,
            skip_xss_scanning: true,
            skip_ast_analysis: true,
            ..Default::default()
        }
    }
}

/// `--include-url` / `--exclude-url` compiled once and reused by
/// [`url_in_scope`], which runs per form action and external script.
type UrlScope = (
    Vec<String>,
    Vec<String>,
    (Vec<regex::Regex>, Vec<regex::Regex>),
);

// The cache holds one scope. Jobs with different scopes evict each other's entry.
fn compiled_url_scope(include: &[String], exclude: &[String]) -> std::sync::Arc<UrlScope> {
    use std::sync::{Arc, Mutex};
    static CACHE: Mutex<Option<Arc<UrlScope>>> = Mutex::new(None);
    let mut slot = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(hit) = slot.as_ref().filter(|c| c.0 == include && c.1 == exclude) {
        return Arc::clone(hit);
    }
    // Invalid patterns are skipped; startup already rejects them.
    let compile = |patterns: &[String]| -> Vec<regex::Regex> {
        patterns
            .iter()
            .filter_map(|p| regex::Regex::new(p).ok())
            .collect()
    };
    let scope = Arc::new((
        include.to_vec(),
        exclude.to_vec(),
        (compile(include), compile(exclude)),
    ));
    *slot = Some(Arc::clone(&scope));
    scope
}

#[cfg(test)]
mod arg_parser_tests;

#[cfg(test)]
mod format_tests;
