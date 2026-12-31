//! WAF (Web Application Firewall) fingerprinting and bypass module.
//!
//! Detects WAF presence from HTTP response headers, status codes, and body patterns.
//! Provides per-WAF bypass strategies for payload mutation and encoding selection.

pub mod bypass;
pub(crate) mod report;

use reqwest::header::HeaderMap;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

// WAF block tracking uses global atomics in lib.rs (WAF_BLOCK_COUNT,
// WAF_CONSECUTIVE_BLOCKS) rather than a per-instance tracker, because
// WAF rate-limiting is IP-level and applies across all concurrent scan
// tasks for the same target.

/// Known WAF types that can be fingerprinted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WafType {
    Cloudflare,
    AwsWaf,
    Akamai,
    Imperva,
    ModSecurity,
    /// OWASP Core Rule Set — detected when ModSecurity + CRS body patterns are present.
    /// Gets a dedicated bypass strategy tuned to CRS rule IDs 941xxx.
    OwaspCrs,
    Sucuri,
    F5BigIp,
    Barracuda,
    FortiWeb,
    AzureWaf,
    CloudArmor,
    Fastly,
    Wordfence,
    /// Citrix NetScaler (AppFirewall). Fingerprinted by its scrambled
    /// `Connection` header (`nnCoection` / `Cneonction`) and `citrix_ns_id`
    /// / `ns_af` persistence cookies.
    Citrix,
    /// Wallarm. Fingerprinted by its `Server: nginx-wallarm` header.
    Wallarm,
    /// NAXSI (Nginx Anti XSS & SQL Injection). Fingerprinted by the
    /// `X-Data-Origin: naxsi` header or "blocked by naxsi" body text.
    Naxsi,
    /// SafeLine. Fingerprinted by its `sl-session` cookie.
    SafeLine,
    /// DDoS-Guard. Fingerprinted by `Server: ddos-guard` or its `__ddg*` cookies.
    DdosGuard,
    /// Reblaze. Fingerprinted by its `Server: Reblaze Secure Web Gateway`
    /// header or `rbzid` cookie.
    Reblaze,
    Unknown(String),
}

impl std::fmt::Display for WafType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WafType::Cloudflare => write!(f, "Cloudflare"),
            WafType::AwsWaf => write!(f, "AWS WAF"),
            WafType::Akamai => write!(f, "Akamai"),
            WafType::Imperva => write!(f, "Imperva/Incapsula"),
            WafType::ModSecurity => write!(f, "ModSecurity"),
            WafType::OwaspCrs => write!(f, "OWASP CRS"),
            WafType::Sucuri => write!(f, "Sucuri"),
            WafType::F5BigIp => write!(f, "F5 BIG-IP"),
            WafType::Barracuda => write!(f, "Barracuda"),
            WafType::FortiWeb => write!(f, "FortiWeb"),
            WafType::AzureWaf => write!(f, "Azure WAF"),
            WafType::CloudArmor => write!(f, "Google Cloud Armor"),
            WafType::Fastly => write!(f, "Fastly"),
            WafType::Wordfence => write!(f, "Wordfence"),
            WafType::Citrix => write!(f, "Citrix NetScaler"),
            WafType::Wallarm => write!(f, "Wallarm"),
            WafType::Naxsi => write!(f, "NAXSI"),
            WafType::SafeLine => write!(f, "SafeLine"),
            WafType::DdosGuard => write!(f, "DDoS-Guard"),
            WafType::Reblaze => write!(f, "Reblaze"),
            WafType::Unknown(hint) => write!(f, "Unknown ({})", hint),
        }
    }
}

/// A single WAF detection result with confidence and evidence.
#[derive(Debug, Clone)]
pub struct WafFingerprint {
    pub waf_type: WafType,
    pub confidence: f32,
    pub evidence: String,
}

/// Aggregated WAF detection result for a target.
#[derive(Debug, Clone, Default)]
pub struct WafDetectionResult {
    pub detected: Vec<WafFingerprint>,
    /// The landing page's status when the WAF is known from passive evidence
    /// only: the provocation probe got the ordinary page back. The scan then
    /// holds bypass (mutations, extra encoders, pacing) until a response looks
    /// blocked. `None` means blocked or not known, and bypass is on from the
    /// first request.
    pub passive_baseline: Option<u16>,
    /// A body rule matched. Those rules are block- and challenge-page texts.
    pub(crate) block_page: bool,
    /// The page's `<title>`, to tell a 200 interstitial from the landing page.
    pub(crate) title: Option<String>,
}

impl WafDetectionResult {
    pub(crate) fn is_empty(&self) -> bool {
        self.detected.is_empty()
    }

    /// Return all detected WAF types.
    pub(crate) fn waf_types(&self) -> Vec<&WafType> {
        self.detected.iter().map(|f| &f.waf_type).collect()
    }
}

/// Header-based fingerprint rule. Loaded from `rules.toml` at first use.
#[derive(Debug, Deserialize)]
struct HeaderRule {
    /// Header name to check (case-insensitive).
    header: String,
    /// Optional case-insensitive substring on the header value;
    /// omit to match on header presence alone.
    #[serde(default)]
    value_contains: Option<String>,
    /// WafType variant name (parsed via `parse_waf_type`).
    waf_type: String,
    confidence: f32,
    evidence_label: String,
}

/// Body-based fingerprint rule. Loaded from `rules.toml` at first use.
#[derive(Debug, Deserialize)]
struct BodyRule {
    /// Case-insensitive substring on the lowercased response body.
    pattern: String,
    /// WafType variant name (parsed via `parse_waf_type`).
    waf_type: String,
    confidence: f32,
    evidence_label: String,
}

/// Top-level shape of the embedded `rules.toml` file.
#[derive(Debug, Deserialize, Default)]
struct RulesData {
    #[serde(default, rename = "header")]
    headers: Vec<HeaderRule>,
    #[serde(default, rename = "body")]
    bodies: Vec<BodyRule>,
}

/// Parse a WafType variant name into the enum. Unknown names fall
/// through to `WafType::Unknown(name)` with the original string
/// preserved as the hint, so adding a new rule with an unrecognized
/// `waf_type` doesn't crash — it lands as Unknown and the bypass
/// strategy still picks a sensible default.
fn parse_waf_type_from_rule(name: &str) -> WafType {
    match name {
        "Cloudflare" => WafType::Cloudflare,
        "AwsWaf" => WafType::AwsWaf,
        "Akamai" => WafType::Akamai,
        "Imperva" => WafType::Imperva,
        "ModSecurity" => WafType::ModSecurity,
        "OwaspCrs" => WafType::OwaspCrs,
        "Sucuri" => WafType::Sucuri,
        "F5BigIp" => WafType::F5BigIp,
        "Barracuda" => WafType::Barracuda,
        "FortiWeb" => WafType::FortiWeb,
        "AzureWaf" => WafType::AzureWaf,
        "CloudArmor" => WafType::CloudArmor,
        "Fastly" => WafType::Fastly,
        "Wordfence" => WafType::Wordfence,
        "Citrix" => WafType::Citrix,
        "Wallarm" => WafType::Wallarm,
        "Naxsi" => WafType::Naxsi,
        "SafeLine" => WafType::SafeLine,
        "DdosGuard" => WafType::DdosGuard,
        "Reblaze" => WafType::Reblaze,
        other => WafType::Unknown(other.to_string()),
    }
}

/// Embedded rule set. Parsed once on first access.
fn rules() -> &'static RulesData {
    static CACHE: OnceLock<RulesData> = OnceLock::new();
    CACHE.get_or_init(|| {
        const SRC: &str = include_str!("rules.toml");
        toml::from_str(SRC).unwrap_or_else(|e| {
            // The rules file is checked in alongside the source; a parse
            // failure means a malformed edit slipped past CI. Surface
            // the error rather than silently scanning with zero rules.
            panic!("failed to parse waf/rules.toml: {}", e);
        })
    })
}

/// Largest body [`is_block_page`] looks at; interstitials are small, and this
/// runs on every response of a scan.
const MAX_BLOCK_PAGE_BYTES: usize = 256 * 1024;

/// Whether `body` carries the text of a known block or challenge page. Catches
/// the WAFs that answer a blocked request with 200.
pub(crate) fn is_block_page(body: &str) -> bool {
    if body.len() > MAX_BLOCK_PAGE_BYTES {
        return false;
    }
    let lower = body.to_ascii_lowercase();
    rules()
        .bodies
        .iter()
        .any(|rule| lower.contains(rule.pattern.as_str()))
}

fn page_title(body: &str) -> Option<String> {
    static TITLE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?is)<title[^>]*>(.*?)</title").expect("static regex")
    });
    TITLE.captures(body).map(|c| c[1].trim().to_string())
}

/// Fingerprint WAFs from response headers and body content.
///
/// This runs during preflight with zero extra requests — it only analyzes the
/// headers and body already fetched for content-type / CSP checks.
pub(crate) fn fingerprint_from_response(
    headers: &HeaderMap,
    body: Option<&str>,
    status_code: u16,
) -> WafDetectionResult {
    let mut result = WafDetectionResult::default();

    // ── Header-based detection ──────────────────────────────────────
    // Iterate `get_all` rather than `get` so repeated headers are each
    // checked: `set-cookie` is emitted once per cookie, and `get` would
    // only see the first — masking the WAF persistence/bot cookies
    // (`__cf_bm`, `incap_ses`, `_abck`, `citrix_ns_id`, …) that many
    // vendors are most reliably fingerprinted by. `via` can likewise
    // carry multiple proxy hops. For the common single-value header the
    // iterator yields exactly one item, so there's no extra cost.
    for rule in &rules().headers {
        let matched = headers.get_all(rule.header.as_str()).iter().any(|val| {
            match rule.value_contains.as_deref() {
                None => true,
                Some(substr) => val.to_str().ok().is_some_and(|v| {
                    crate::utils::search::contains_ascii_case_insensitive(v, substr)
                }),
            }
        });
        if matched {
            merge_fingerprint(
                &mut result,
                WafFingerprint {
                    waf_type: parse_waf_type_from_rule(&rule.waf_type),
                    confidence: rule.confidence,
                    evidence: rule.evidence_label.clone(),
                },
            );
        }
    }

    // ── Body-based detection ────────────────────────────────────────
    if let Some(body_text) = body {
        result.title = page_title(body_text);
        let body_lower = body_text.to_ascii_lowercase();
        for rule in &rules().bodies {
            if body_lower.contains(rule.pattern.as_str()) {
                result.block_page = true;
                merge_fingerprint(
                    &mut result,
                    WafFingerprint {
                        waf_type: parse_waf_type_from_rule(&rule.waf_type),
                        confidence: rule.confidence,
                        evidence: rule.evidence_label.clone(),
                    },
                );
            }
        }
    }

    // Status code hints (boost confidence for known WAF block codes). This is
    // independent of the body: a HEAD preflight or a failed body read passes
    // `body: None`, but the blocking status is still a signal, and header-based
    // detections must still get the boost. Previously this lived inside the
    // `if let Some(body)` block, so a `None` body silently dropped the boost.
    if status_code == 403 || status_code == 406 || status_code == 429 || status_code == 503 {
        for fp in &mut result.detected {
            fp.confidence = (fp.confidence + 0.05).min(1.0);
        }
    }

    // Sort by confidence descending
    result
        .detected
        .sort_by(|a, b| b.confidence.total_cmp(&a.confidence));
    result
}

/// Fingerprint WAFs using a provocation probe: send a blatantly malicious
/// payload and analyze the blocking response. This costs one extra request.
///
/// The probe **mirrors the target's request shape** — same method, same
/// body, same auth context — so it triggers the same WAF rules that
/// actual scan requests would. Sending a GET probe to a POST-only
/// endpoint historically caused two failure modes: (1) a 405 from the
/// origin getting misread as `WafType::Unknown(HTTP 405)`, and (2)
/// missing WAFs that only inspect POST bodies. Auth (headers, UA,
/// cookies) is preserved via `apply_headers_ua_cookies`.
///
/// `baseline_status` is the status the same target returned to an
/// *unprovoked* request (the preflight landing fetch), when known. A probe
/// that gets that same blocking status tells us nothing about the payload —
/// an auth wall answers 403 and a maintenance page 503 to everything — so the
/// status-only `Unknown(HTTP …)` inference is skipped for it.
///
/// A probe answered like the landing page sets
/// [`WafDetectionResult::passive_baseline`]. A probe that failed leaves it unset.
pub async fn fingerprint_with_probe(
    target: &crate::target_parser::Target,
    client: &reqwest::Client,
    baseline_status: Option<u16>,
) -> WafDetectionResult {
    // Append the provocation marker to the URL query. Keeping the
    // existing query intact means routing/host-header checks behave
    // the same as a normal request to this target.
    let mut probe_url = target.url.clone();
    probe_url
        .query_pairs_mut()
        .append_pair("dalfox_waf_probe", "<script>alert(1)</script>");

    // Use the target's method and (for body-bearing methods) original
    // body so the probe shape matches the actual scan traffic. The
    // payload sits in the query for both shapes — WAFs typically
    // inspect the URL regardless of method, and putting the probe in
    // the body would risk corrupting structured payloads (JSON, XML).
    let method = target.parse_method();
    let body = target.data.clone();
    let rb = crate::utils::build_request(client, target, method, probe_url, body);

    crate::record_outbound_request().await;

    let _aside = target.session.stand_aside(target).await;
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => {
            crate::dbg_log!(
                "waf probe network error for {}: {}",
                target.url.origin().ascii_serialization(),
                e.without_url()
            );
            return WafDetectionResult::default();
        }
    };

    let status = resp.status().as_u16();
    let headers = resp.headers().clone();
    let body_text = crate::utils::http::read_body(resp).await.ok();

    let mut result = fingerprint_from_response(&headers, body_text.as_deref(), status);

    // If we got a blocking status code but no WAF was identified, mark
    // as Unknown — *except* when the response is a plain rate-limit
    // (429 + `Retry-After`), which is application-level throttling, not
    // a WAF. Auto-classifying that as `WafType::Unknown` engaged bypass
    // mutations against benign rate-limited backends and produced
    // garbage results.
    let is_plain_rate_limit = status == 429 && headers.get("retry-after").is_some();
    let page_always_returns_it = baseline_status == Some(status);
    if result.is_empty()
        && (status == 403 || status == 406 || status == 429 || status == 503)
        && !is_plain_rate_limit
        && !page_always_returns_it
    {
        result.detected.push(WafFingerprint {
            waf_type: WafType::Unknown(format!("HTTP {}", status)),
            confidence: 0.4,
            evidence: format!("Provocation probe returned HTTP {}", status),
        });
    }

    // The preflight asks for a byte range, so its 206 is the probe's 200.
    let full = |status: u16| if status == 206 { 200 } else { status };
    result.passive_baseline = baseline_status
        .map(full)
        .filter(|&base| base == full(status) && body_text.is_some() && !result.block_page);

    result
}

/// Merge a new fingerprint into the result, taking the max confidence per WAF type.
fn merge_fingerprint(result: &mut WafDetectionResult, fp: WafFingerprint) {
    if let Some(existing) = result
        .detected
        .iter_mut()
        .find(|e| e.waf_type == fp.waf_type)
    {
        if fp.confidence > existing.confidence {
            existing.confidence = fp.confidence;
            existing.evidence = fp.evidence;
        }
    } else {
        result.detected.push(fp);
    }
}

/// Merge two detection results together, keeping highest confidence per WAF.
/// `passive_baseline` is left to `finish_waf_detection`, which has all the evidence.
pub(crate) fn merge_results(a: &mut WafDetectionResult, b: WafDetectionResult) {
    a.block_page |= b.block_page;
    a.title = a.title.take().or(b.title);
    for fp in b.detected {
        merge_fingerprint(a, fp);
    }
    a.detected
        .sort_by(|x, y| y.confidence.total_cmp(&x.confidence));
}

#[cfg(test)]
mod tests;
