//! # Stage 5: Reflection Check
//!
//! Determines whether a specific payload string appears in the HTTP response,
//! accounting for server-side transformations (HTML-entity encoding, URL
//! encoding, etc.).
//!
//! **Input:** `(Param, payload: &str)` — a single parameter + candidate payload.
//!
//! **Output:** `(Option<ReflectionKind>, Option<String>)` — the kind of
//! reflection detected (Raw, HtmlEntityDecoded, UrlDecoded, HtmlThenUrlDecoded)
//! and the response body text. `None` kind means no reflection found.
//!
//! **Side effects:** One HTTP request per call (with rate-limit retry).
//! Applies `pre_encoding` from the `Param` before sending. Checks response
//! against the *raw* (unencoded) payload. Suppresses reflection inside safe
//! tags (textarea, noscript, style, xmp, plaintext, title).

use crate::parameter_analysis::{Location, Param};
use crate::scanning::markers::{is_marker, probe_reflected};
use crate::scanning::stored_pages;
use crate::scanning::url_inject::cookie_jar;
use crate::target_parser::{Target, session};
use crate::utils::search::{find_ascii_case_insensitive, find_byte, find_str};
use reqwest::Client;
use tokio::time::{Duration, sleep};

mod attribute_data;
mod echo;
mod sent_case;
use attribute_data::{is_data_in_handlers, is_data_of_attribute, is_string_in_handler};
pub(crate) use echo::Echo;
pub(crate) use sent_case::in_sent_case;

/// Maximum number of iterative URL-decode passes when building payload variants.
const MAX_URL_DECODE_ITERATIONS: usize = 4;

/// Upper bounds for the reflection heuristics' scans over a single response.
/// Body analysis runs *after* the response is read, so it is not covered by the
/// request timeout; a hostile page packed with safe tags, `<script>` blocks, or
/// payload echoes could otherwise drive these O(n)/O(n·m) scans into a
/// multi-second CPU hang (the loops vet every occurrence against every range).
/// When a cap is hit we stop early and return the answer that does NOT suppress
/// a finding (fail toward reporting), so the cap can only ever cost extra [R]
/// noise on a pathological page — never a missed vulnerability.
const MAX_SAFE_RANGES: usize = 4096;
const MAX_SCRIPT_RANGES: usize = 4096;
const MAX_PAYLOAD_OCCURRENCES: usize = 4096;

/// Purely numeric reflection probe. Sent for parameters that showed no
/// reflection with the normal alphanumeric markers, to catch injection
/// points behind letter-stripping filters (e.g. `gsub(/[a-zA-Z]/, "")`),
/// which would erase a normal marker but leave digits intact. Shared with
/// `parameter_analysis::discovery` so both probe paths stay in sync.
pub(crate) const NUMERIC_PROBE_MARKER: &str = "90197752";

/// Consecutive WAF block responses (HTTP 403/406/429/503) tolerated before
/// adaptive backoff engages. Below this, blocks are assumed transient.
const WAF_BACKOFF_THRESHOLD: u32 = 3;
/// Maximum exponential-backoff escalation step. Caps the doubling so the
/// raw delay plateaus at `WAF_BACKOFF_BASE_MS << WAF_BACKOFF_MAX_ESCALATION`
/// before the absolute `WAF_BACKOFF_CAP_MS` ceiling is applied.
const WAF_BACKOFF_MAX_ESCALATION: u32 = 4;
/// Base backoff delay (milliseconds), doubled once per escalation step.
const WAF_BACKOFF_BASE_MS: u64 = 2000;
/// Absolute ceiling (milliseconds) on a single adaptive-backoff sleep.
const WAF_BACKOFF_CAP_MS: u64 = 30_000;

/// Base adaptive cooldown (milliseconds, before any jitter) for a WAF block
/// response, or `0` for "don't pause". The block *class* decides whether the
/// cooldown applies at all, because the correct reaction differs:
///
/// * **429 / 503** are genuine rate-limit / overload signals — the origin is
///   telling us to slow down, so the escalating cooldown is always honored.
/// * **403 / 406** are per-request *content* blocks: *this payload* was
///   rejected. The right move is to try the next payload immediately, so the
///   cooldown is only paid under explicit `--waf-evasion` (the user opting
///   into cautious, stealthy pacing). Otherwise a facade that 403s most
///   payloads (signature / anomaly-scoring WAFs) would burn the entire
///   `--scan-timeout` in backoff and never reach a bypass that does slip
///   through — the failure mode behind xssmaze `waf-facade` L3/L5.
///
/// Returns `0` below `WAF_BACKOFF_THRESHOLD` consecutive blocks (transient).
fn waf_block_cooldown_ms(status_code: u16, consecutive: u32, waf_evasion: bool) -> u64 {
    let is_rate_limit = matches!(status_code, 429 | 503);
    let is_content_block = matches!(status_code, 403 | 406);
    let apply_cooldown = is_rate_limit || (is_content_block && waf_evasion);
    if !apply_cooldown || consecutive < WAF_BACKOFF_THRESHOLD {
        return 0;
    }
    let escalation = (consecutive - WAF_BACKOFF_THRESHOLD).min(WAF_BACKOFF_MAX_ESCALATION);
    let backoff_ms = WAF_BACKOFF_BASE_MS * (1u64 << escalation);
    backoff_ms.min(WAF_BACKOFF_CAP_MS)
}

/// Adaptive WAF accounting for one injection-response status code, shared by the
/// normal and stored-XSS (`--sxss`) injection paths.
///
/// `streak` is the **per-worker** consecutive-block counter. A single scan fans
/// out to up to ~50 param workers; they previously shared one (per-scan / global)
/// counter, so any worker's 2xx reset another worker's accumulating streak and
/// the `--waf-evasion` escalation almost never fired (and 429/503 storms paced
/// erratically). The escalation now reads this local counter, while the
/// process-wide total ([`crate::tick_waf_block`]) and the per-job task-local
/// stay updated for reporting and cross-scan isolation.
async fn apply_injection_waf_accounting(
    status_code: u16,
    target: &Target,
    args: &crate::engine_options::EngineOptions,
    streak: &std::sync::atomic::AtomicU32,
) {
    use std::sync::atomic::Ordering;
    let is_waf_block = matches!(status_code, 403 | 406 | 429 | 503);
    let consecutive = if is_waf_block {
        // Keep the process-wide total + per-job task-local in sync for reporting
        // and cross-scan isolation; the value we act on is the per-worker streak.
        crate::tick_waf_block();
        streak.fetch_add(1, Ordering::Relaxed) + 1
    } else {
        crate::reset_waf_consecutive();
        streak.store(0, Ordering::Relaxed);
        0
    };
    if is_waf_block {
        // `waf_block_cooldown_ms` decides whether (and how long) to pause based
        // on the block class — see its doc comment.
        let mut backoff_ms = waf_block_cooldown_ms(status_code, consecutive, args.waf_evasion);
        if backoff_ms > 0 {
            // Under --waf-evasion, scatter the cooldown by up to +50% so the
            // backoff itself isn't a fixed, fingerprintable interval.
            if args.waf_evasion {
                backoff_ms = backoff_ms
                    .saturating_add(crate::utils::rate_limit::fast_jitter(backoff_ms / 2 + 1));
            }
            sleep(Duration::from_millis(backoff_ms)).await;
        }
    }
    // Per-target bypass effectiveness telemetry. Only counts when bypass is
    // active for the target (target.mutation_stats is populated during preflight
    // when a WAF is detected and bypass is on).
    if let Some(ref stats) = target.mutation_stats {
        stats.record_request(is_waf_block);
    }
}

/// Pre-computed safe tag patterns: (open_tag_prefix, close_tag)
/// e.g. ("textarea" → (b"<textarea", b"</textarea>"))
const SAFE_TAG_PATTERNS: &[(&[u8], &[u8])] = &[
    (b"<textarea", b"</textarea>"),
    (b"<noscript", b"</noscript>"),
    (b"<xmp", b"</xmp>"),
    (b"<plaintext", b"</plaintext>"),
    (b"<title", b"</title>"),
];

/// Check whether *all* occurrences of `payload` in `html` fall inside safe tags
/// (textarea, noscript, style, xmp, plaintext, title).  If the payload appears
/// at least once outside a safe tag, returns `false`.
///
/// Uses a simple tag-stack approach on the raw HTML for reliability, because DOM
/// parsers like `scraper` may normalize text content inside raw-text elements.
fn is_in_safe_context(html: &str, payload: &str) -> bool {
    // Quick check: payload must be present
    let Some(first_at) = find_str(html, payload, 0) else {
        return true; // nothing reflected, vacuously safe
    };

    let html_bytes = html.as_bytes();

    // Build safe-context ranges by scanning for opening/closing safe tags
    let mut safe_ranges: Vec<(usize, usize)> = Vec::new();
    'patterns: for &(open_pattern, close_pattern) in SAFE_TAG_PATTERNS {
        let mut search_pos = 0;
        while let Some(open_start) =
            find_ascii_case_insensitive(html_bytes, search_pos, open_pattern)
        {
            // Cap the range set: a page with this many safe tags is hostile,
            // and more ranges only grow memory and the per-occurrence scan
            // below. Stopping here leaves later occurrences classified as
            // unsafe, which keeps (does not suppress) the finding.
            if safe_ranges.len() >= MAX_SAFE_RANGES {
                break 'patterns;
            }
            // Find the end of the opening tag '>'
            if let Some(tag_end_offset) = html[open_start..].find('>') {
                let content_start = open_start + tag_end_offset + 1;
                // Find closing tag (case-insensitive)
                if let Some(close_start) =
                    find_ascii_case_insensitive(html_bytes, content_start, close_pattern)
                {
                    safe_ranges.push((content_start, close_start));
                    search_pos = close_start + close_pattern.len();
                } else {
                    // No closing tag found, rest of document is in safe context
                    safe_ranges.push((content_start, html.len()));
                    break;
                }
            } else {
                break;
            }
        }
    }

    // Check every occurrence of the payload
    let payload_len = payload.len();
    let mut search_start = first_at;
    let mut scanned = 0usize;
    while let Some(abs_pos) = find_str(html, payload, search_start) {
        scanned += 1;
        if scanned > MAX_PAYLOAD_OCCURRENCES {
            // Too many echoes to vet individually; treat as not-fully-safe so
            // the reflection is reported rather than silently suppressed.
            return false;
        }
        let in_safe = safe_ranges
            .iter()
            .any(|&(start, end)| abs_pos >= start && abs_pos + payload_len <= end);
        if !in_safe {
            return false; // at least one occurrence is outside safe context
        }
        search_start = next_char_boundary(html, abs_pos + 1);
    }

    true
}

/// Round `idx` up to the next UTF-8 char boundary in `s` (or to `s.len()`).
/// Prevents `&s[idx..]` from panicking when `idx` lands inside a multi-byte
/// codepoint — e.g. when a payload contains a full-width character such as
/// `＜` (3 bytes) and we advance by a single byte to find overlapping matches.
#[inline]
fn next_char_boundary(s: &str, mut idx: usize) -> usize {
    let len = s.len();
    if idx >= len {
        return len;
    }
    while idx < len && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Like `is_in_safe_context` but also checks decoded forms of the payload.
/// This catches cases where an encoded payload (URL/HTML-entity) is sent,
/// the server decodes it, and reflects the decoded form inside a safe tag.
fn is_in_safe_context_decoded(echo: &Echo) -> bool {
    let (html, payload) = (echo.body, echo.payload);
    // Check the raw payload form (only if it's actually present in the HTML)
    if echo.payload_at().is_some() && is_in_safe_context(html, payload) {
        return true;
    }
    // Check URL-decoded form
    if let Ok(url_decoded) = urlencoding::decode(payload)
        && url_decoded != payload
        && find_str(html, &url_decoded, 0).is_some()
        && is_in_safe_context(html, &url_decoded)
    {
        return true;
    }
    // Check HTML-entity-decoded form
    let html_decoded = decode_html_entities(payload);
    if html_decoded != payload
        && find_str(html, &html_decoded, 0).is_some()
        && is_in_safe_context(html, &html_decoded)
    {
        return true;
    }
    // Inert reflection inside <script> blocks: the payload is reflected only
    // inside script source where HTML entities don't decode and the AST shows
    // the reflection produces no sink call — therefore not exploitable.
    if is_payload_inert_in_scripts(html, payload) {
        return true;
    }
    // Inert encoded echo: the server escaped its output (percent- or
    // entity-encoded the reflection) and the encoded bytes are not inside a
    // URL-valued attribute. The browser renders such text literally, so the
    // reflection cannot break out. Covers `encoded_url`-style reflections and
    // double-encoded structural/quote break-out payloads.
    if is_inert_encoded_reflection(echo) {
        return true;
    }
    // Same proof, widened to tag-bearing payloads and with a payload-length
    // floor: the server handed our *whole* payload back escaped and every
    // occurrence landed somewhere a browser can do nothing with it (see
    // `escaped_occurrence_is_inert`). This is the `[R] reflected after
    // URL/form decoding` false positive on pages that percent-encode the query
    // into their own self-/canonical link, meta-refresh target, `data-*`
    // attribute or 302 `Location:` — the payload is text inside a relative
    // URL's query string, not markup. A payload the server reflects *live*
    // (even with edits) fails the whole-payload decoded match, and the DOM/AST
    // phase — which can prove a live element — is unaffected by this gate.
    if is_escaped_echo(echo) {
        return true;
    }
    // Inert dangerous-scheme echo: a `javascript:`/`vbscript:`/`data:…` payload
    // that never reflects at the scheme-start of a URL-valued attribute (only in
    // body text, a non-URL attribute, or the query/fragment of a self-/canonical
    // link) cannot navigate to the scheme. Cuts the [R] "reflected after
    // URL/form decoding" false positive in issue #1153.
    if dangerous_scheme_reflection_is_inert(echo) {
        return true;
    }
    // Inert self-link echo: a break-out-free payload trapped inside the
    // query/path of a quoted URL-valued attribute (a self-/canonical link that
    // reflects the param verbatim) can't break out. Covers `javascript:` scheme
    // WAF-evasion mutations the server echoes without transforming (issue #1153).
    if reflection_trapped_in_url_value(echo) {
        return true;
    }
    // Inert text-node echo: a payload with no structural character of its own
    // (an attribute-level shape like `x onmouseover=alert(1) class=dlx…`)
    // reflected verbatim, and only, into HTML text content. Last in the chain
    // so every executable-context carve-out above — script blocks, URL
    // positions, entity/percent echoes — is consulted first.
    if raw_reflection_inert_in_text(html, payload) {
        return true;
    }
    false
}

/// [`is_in_safe_context_decoded`], plus the per-occurrence gate for a body a
/// browser parses as an HTML document.
///
/// [`reflection_inert_at_every_occurrence`] segments the body as HTML, so it
/// is kept away from everything that is not: a JavaScript or JSONP body (a
/// payload that is the callback name is code there, and the whole body would
/// read as one text node), an XML document (no raw-text elements), and the
/// `Location:` stand-in of a redirect.
fn reflection_is_inert(echo: &Echo, html_document: bool) -> bool {
    is_in_safe_context_decoded(echo)
        || (html_document && (echo.is_inert_everywhere() || is_inert_in_another_case(echo)))
}

/// Whether the payload came back in another case, whole and inert wherever it
/// landed.
fn is_inert_in_another_case(echo: &Echo) -> bool {
    if !marker_case_fold_reflected(echo.body, echo.payload) {
        return false;
    }
    let body = echo.body.to_ascii_lowercase();
    let payload = echo.payload.to_ascii_lowercase();
    let mut lower = Echo::new(&body, &payload);
    lower.read_back_is_live = echo.read_back_is_live;
    // Markup in there needs no change of case to run, but the DOM checks compare it
    // with the payload as it was sent.
    if is_in_srcdoc(&lower) {
        return false;
    }
    // A copy that lost its `<` may be in a tag.
    let all_whole = || {
        use crate::scanning::markers::{class_marker, id_marker};
        let markers =
            |text: &str| text.matches(class_marker()).count() + text.matches(id_marker()).count();
        lower.html().is_some_and(|view| {
            let copies = |v: &String| view.text.matches(v.as_str()).count();
            let whole: usize = lower.variants().iter().map(copies).sum();
            markers(&view.text) == whole * markers(&payload)
        })
    };
    lower.is_inert_everywhere() || (is_escaped_echo(&lower) && all_whole())
}

/// Whether a reflection that is reported is live only because the payload is in
/// an address that the document loaded from it can read
/// ([`URL_READBACK_ELEMENTS`]). It is whole there and got nowhere else, so another
/// payload tells no more about the parameter.
pub(crate) fn is_only_read_back(payload: &str, body: &ReflectionBody) -> bool {
    let shown = in_sent_case(&body.text, payload);
    let mut echo = Echo::new(&shown, payload);
    echo.read_back_is_live = false;
    body.renderable && !body.js_content_type && reflection_is_inert(&echo, true)
}

/// The reflection a body is reported with: its kind, unless it is inert.
fn reportable_kind(echo: &Echo, html_document: bool) -> Option<ReflectionKind> {
    echo.kind()
        .filter(|_| !reflection_is_inert(echo, html_document))
}

/// [`reportable_kind`] for a response that is XML if `xml`. `<title>` or
/// `<style>` is an element like any other there, so what an XML parser finds
/// alive is not inert.
fn reportable_kind_as(echo: &Echo, html_document: bool, xml: bool) -> Option<ReflectionKind> {
    reportable_kind(echo, html_document).or_else(|| {
        let runs = || {
            crate::scanning::check_dom_verification::classify_dom_evidence_for_reflection_body(
                echo.payload,
                echo.body,
                false,
                true,
            )
            .is_some()
        };
        echo.kind().filter(|_| xml && runs())
    })
}

/// HTML attributes that carry URL values. Reflections that land *only*
/// inside one of these are noise: browsers parse them as URLs, so an
/// injected `<` doesn't open a tag and the payload can't escape into a
/// script-execution sink. Used by the URL-echo classifier below to keep
/// firing-range-style canonical-link / `<a href>` reflections suppressed
/// while letting `<td>URI</td>` style error-page reflections survive.
const URL_VALUED_ATTRS: &[&[u8]] = &[
    b"href",
    b"src",
    b"action",
    b"formaction",
    b"cite",
    b"data",
    b"manifest",
    b"poster",
    b"srcset",
    b"longdesc",
    b"background",
    b"usemap",
    b"codebase",
    b"profile",
    b"ping",
    b"archive",
    // Namespaced SVG URL sink: `<a xlink:href>` / `<use xlink:href>` navigate,
    // so a `javascript:` scheme there executes. Kept consistent with the AST /
    // DOM-verification sink lists (mining.rs, ast_dom_analysis, check_dom_verification).
    b"xlink:href",
];

/// True when every occurrence of `marker` in `html` sits inside an HTML
/// attribute value whose attribute name is URL-valued (see
/// [`URL_VALUED_ATTRS`]). Used to keep generic error-page URL echo
/// suppressed (canonical link, `<a href>`, breadcrumb anchors) while
/// allowing genuine path-XSS sinks — text content, non-URL attribute
/// values, script blocks — to surface.
///
/// Conservative: a single non-URL-attr occurrence flips the result to
/// `false`, since one exploitable sink is enough to keep the finding.
pub(crate) fn marker_reflects_in_url_attr_only(html: &str, marker: &str) -> bool {
    if marker.is_empty() || !html.contains(marker) {
        return false;
    }
    let bytes = html.as_bytes();
    let mut search_start = 0;
    let mut any = false;
    let mut scanned = 0usize;
    while let Some(pos) = html[search_start..].find(marker) {
        scanned += 1;
        if scanned > MAX_PAYLOAD_OCCURRENCES {
            // Bail toward reporting: `false` means "not exclusively URL-attr",
            // so the URL-echo suppression does not apply and the finding stays.
            return false;
        }
        any = true;
        let abs = search_start + pos;
        // `None` (walk budget exhausted) takes the same branch as
        // "not in a URL attribute": both mean we cannot claim URL-attr-only,
        // so the URL-echo suppression does not apply and the finding stays.
        if occurrence_is_in_url_attr(bytes, abs) != Some(true) {
            return false;
        }
        search_start = next_char_boundary(html, abs + 1);
    }
    any
}

/// Given `eq` = the byte index of an attribute's `=`, read the attribute name
/// immediately to its left (skipping intervening whitespace) and return whether
/// that name is in [`URL_VALUED_ATTRS`]. The single home for the
/// name-matching rule shared by every URL-attribute occurrence check.
fn url_valued_attr_name_before_eq(bytes: &[u8], eq: usize) -> bool {
    attr_name_before_eq(bytes, eq).is_some_and(|name| {
        URL_VALUED_ATTRS
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
    })
}

/// Longest attribute name [`attr_name_before_eq`] reads; every name any rule
/// here matches against is far shorter.
const MAX_ATTR_NAME_LEN: usize = 64;

/// The attribute name immediately left of the `=` at `eq` (whitespace skipped),
/// or `None` when there is no name there (or it is over-long). The single
/// backwalk every attribute-name rule in this module reads through.
fn attr_name_before_eq(bytes: &[u8], eq: usize) -> Option<&[u8]> {
    // Skip whitespace between `=` and the attribute name.
    let mut name_end = eq;
    while name_end > 0 && bytes[name_end - 1].is_ascii_whitespace() {
        name_end -= 1;
    }
    // Read the attribute name backwards. Bounded: no real attribute name is
    // this long, and a long non-space run before an `=` that many occurrences
    // share would otherwise be re-walked once per occurrence.
    let mut name_start = name_end;
    while name_start > 0 {
        let b = bytes[name_start - 1];
        if b.is_ascii_whitespace() || b == b'<' || b == b'/' || b == b'"' || b == b'\'' {
            break;
        }
        if name_end - name_start >= MAX_ATTR_NAME_LEN {
            return None;
        }
        name_start -= 1;
    }
    (name_start != name_end).then(|| &bytes[name_start..name_end])
}

/// Walk backwards from byte offset `at` looking for the surrounding HTML
/// attribute context. Returns `true` when the byte sits inside a quoted
/// or unquoted attribute value whose attribute name is in
/// [`URL_VALUED_ATTRS`]. Returns `false` for text content (we hit `>`
/// before finding `=`) and for non-URL attributes.
///
/// This is the LOOSER of the URL-attribute position checks: it matches an
/// occurrence *anywhere* in the value (scheme, path, query, or fragment).
/// [`scheme_at_url_attr_value_start`] / [`occurrence_inside_url_attr_value`]
/// (the #1153 gates in [`is_in_safe_context_decoded`]) deliberately apply the
/// stricter scheme-position rule downstream, re-suppressing a mid-query
/// `javascript:` echo that this check keeps. Keep the rules separate — do not
/// "reconcile" them by tightening this one, or the legitimate
/// `href="javascript:…"` `[R]` is lost; nor loosen the gates, or the #1153
/// self-/canonical-link false positive returns.
/// How far back [`occurrence_is_in_url_attr`] will walk looking for the `=`
/// that opens the attribute value it might be inside.
///
/// `MAX_PAYLOAD_OCCURRENCES` caps how many times that walk is *started* per
/// body, not how far each one runs. A 16 MiB body containing no `=`, `<` or `>`
/// makes every one of those walks scan all the way to offset 0, and the
/// decoded-form × variant fan-out multiplies it — tens of seconds of pure byte
/// comparison per parameter, on a body a hostile target serves for free. No
/// real attribute value comes close to 8 KiB.
const MAX_ATTR_BACKWALK: usize = 8 * 1024;

/// `Some(true)` / `Some(false)` when the walk reached a verdict; `None` when it
/// hit [`MAX_ATTR_BACKWALK`] first and the answer is genuinely unknown.
///
/// The tri-state is deliberate. Each caller below suppresses a finding on a
/// *different* polarity of this answer, so there is no single boolean that is
/// "the safe default" for all of them — collapsing `None` into `false` would
/// silently suppress findings at two of the three sites. Every caller instead
/// maps `None` onto whichever branch **keeps** the finding.
fn occurrence_is_in_url_attr(bytes: &[u8], at: usize) -> Option<bool> {
    if at == 0 || at > bytes.len() {
        return Some(false);
    }
    // Walk back to the attribute's `=` without crossing a tag boundary.
    let mut i = at;
    let floor = at.saturating_sub(MAX_ATTR_BACKWALK);
    loop {
        if i == 0 {
            return Some(false);
        }
        if i <= floor {
            return None;
        }
        i -= 1;
        match bytes[i] {
            b'=' => break,
            // Crossing a tag boundary means we're outside any attribute.
            b'<' | b'>' => return Some(false),
            _ => {}
        }
    }
    Some(url_valued_attr_name_before_eq(bytes, i))
}

/// True when a decoded payload form is a JS-executable URL scheme — the schemes
/// a browser runs when one is the scheme of a *navigated* URL. Mirrors the set
/// in [`url_encoded_payload_reflects_in_unsafe_url_context`].
///
/// Normalizes the way a browser does before reading a URL scheme: TAB/LF/CR are
/// removed from anywhere in the URL and leading C0 control bytes / spaces are
/// skipped — so a WAF-evasion variant like `java&#9;script:` / `java\tscript:`
/// still resolves to `javascript:` and is recognized.
fn decoded_is_dangerous_scheme(s: &str) -> bool {
    let normalized: String = s
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let trimmed = normalized.trim_start_matches(|c: char| (c as u32) < 0x20 || c == ' ');
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("javascript:")
        || lower.starts_with("data:text/html")
        || lower.starts_with("data:image/svg")
        || lower.starts_with("vbscript:")
        // dalfox's own protocol generator emits single-pass strip-bypass
        // mutations (`javasscriptcript:`, `javascriptjavascript:`). Reflected
        // verbatim (no server strip), the mutation is not a real scheme and is
        // inert — but it must still be RECOGNIZED here so the inert-position
        // gates (`dangerous_scheme_reflection_is_inert`) demote a `value="…"`
        // echo to None, while its scheme-start scan keeps it when
        // it lands at a URL-attr scheme-start (a live WAF-bypass finding).
        || crate::payload::xss_html::JS_SCHEME_STRIP_MUTATION_PREFIXES
            .iter()
            .any(|p| lower.starts_with(p))
}

/// True when byte offset `at` is the first *effective* character of a
/// URL-valued attribute's value — so a dangerous scheme starting there is the
/// URL's scheme and navigates/executes. Browsers strip leading ASCII whitespace
/// and C0 control bytes (incl. TAB/LF/CR) before parsing the scheme, so those
/// are skipped. Unlike [`occurrence_is_in_url_attr`] this distinguishes the
/// scheme position (`href="javascript:…"`, executable) from a mid-value query
/// position (`href="/p?x=javascript:…"`, an inert self-/canonical-link echo).
fn scheme_at_url_attr_value_start(bytes: &[u8], at: usize) -> bool {
    if at > bytes.len() {
        return false;
    }
    // Skip back over characters a browser removes before the scheme.
    let mut i = at;
    while i > 0 {
        let b = bytes[i - 1];
        if b.is_ascii_whitespace() || b < 0x20 {
            i -= 1;
        } else {
            break;
        }
    }
    if i == 0 {
        return false;
    }
    // The value must open immediately to the left: an unquoted `name=` value, or
    // a quoted value whose opening quote is itself preceded by `=`.
    let eq_at = match bytes[i - 1] {
        b'"' | b'\'' => {
            let mut k = i - 1;
            while k > 0 && bytes[k - 1].is_ascii_whitespace() {
                k -= 1;
            }
            if k == 0 || bytes[k - 1] != b'=' {
                return false;
            }
            k - 1
        }
        b'=' => i - 1,
        _ => return false,
    };
    // The token immediately left of `=` must be a URL-valued attribute name.
    url_valued_attr_name_before_eq(bytes, eq_at)
}

/// Scan `hay` for every occurrence of each of `variants`. Returns
/// `(found, hit)`: `found` is set once any variant appears; `hit` is set (and
/// the scan stops) as soon as `is_hit(bytes, offset)` holds for an occurrence.
/// Bails toward `hit=true` past the occurrence budget so the cap can only cost
/// extra [R] noise, never a missed bug.
fn scan_variant_occurrences(
    hay: &str,
    variants: &[String],
    is_hit: impl Fn(&[u8], usize) -> bool,
) -> (bool, bool) {
    let bytes = hay.as_bytes();
    let mut found = false;
    for v in variants {
        if v.is_empty() {
            continue;
        }
        let mut start = 0;
        let mut scanned = 0usize;
        while let Some(abs) = find_str(hay, v, start) {
            found = true;
            scanned += 1;
            if scanned > MAX_PAYLOAD_OCCURRENCES {
                return (true, true);
            }
            if is_hit(bytes, abs) {
                return (true, true);
            }
            start = next_char_boundary(hay, abs + 1);
        }
    }
    (found, false)
}

/// Suppression gate for issue #1153: a payload that decodes to a JS-executable
/// URL scheme (`javascript:` / `vbscript:` / `data:…`) is only exploitable when
/// it reflects at the *scheme position* of a URL-valued attribute. Reflected in
/// body text, a non-URL attribute, or merely the query/fragment of another URL
/// (a self-referencing or canonical link — the common ASP.NET shape that echoes
/// the raw, percent-encoded query string), it cannot navigate to the scheme and
/// is inert. Returns true (=> suppress) when the scheme reflects but never at a
/// scheme-start.
///
/// Scope-limited to NON-TAG payloads (no raw `<`/`>` in any variant), matching
/// [`is_inert_encoded_reflection`]: a tag-bearing `data:text/html,<script>` echo
/// is left to the DOM/AST verification path, which can prove a live element.
fn dangerous_scheme_reflection_is_inert(echo: &Echo) -> bool {
    let (html, variants) = (echo.body, echo.variants());
    // Only applies when a decoded form is a dangerous URL scheme...
    if !variants.iter().any(|v| decoded_is_dangerous_scheme(v)) {
        return false;
    }
    // ...and the payload cannot inject a tag (those are the DOM path's job).
    if variants.iter().any(|v| v.contains(['<', '>'])) {
        return false;
    }
    // ...and the scheme is not echoed inside a <script> block, where a JS
    // navigation sink (`location.href = "javascript:..."`) makes it executable
    // even though it never sits at a URL-attr scheme-start. Leave those to the
    // JS-context / AST path rather than hiding a real finding.
    if variant_occurs_in_script_block(html, variants) {
        return false;
    }
    // Scan the raw response and its URL-decoded view (the self-link echo carries
    // the scheme percent-encoded). Any executable occurrence keeps the finding.
    let (mut found, executable) =
        scan_variant_occurrences(html, variants, scheme_at_url_attr_value_start);
    if executable {
        return false;
    }
    if let Some(decoded) = echo.url() {
        let (f2, x2) =
            scan_variant_occurrences(&decoded.text, variants, scheme_at_url_attr_value_start);
        if x2 {
            return false;
        }
        found = found || f2;
    }
    found
}

/// Whether what follows `lead` in a URL starts a line of script: a
/// `javascript:` URL whose first line is a comment (see `kept_value`).
fn starts_script_line(lead: &[u8]) -> bool {
    const SCRIPT: &[u8] = b"javascript://";
    lead.len() >= SCRIPT.len()
        && lead[..SCRIPT.len()].eq_ignore_ascii_case(SCRIPT)
        && lead[lead.len() - 3..].eq_ignore_ascii_case(b"%0a")
}

/// What is before byte offset `at` in the value of a *quoted* URL-valued
/// attribute, if that is where it sits (anywhere in the value — scheme, path,
/// query, or fragment).
/// Walks back to the value's opening quote without crossing a tag boundary,
/// then checks the quote opens a URL-valued attribute. Unlike
/// [`scheme_at_url_attr_value_start`] this does not require the scheme position;
/// unlike [`occurrence_is_in_url_attr`] it correctly handles values that contain
/// `=` / `?` / `&` (a self-link's query string).
fn url_attr_value_before(bytes: &[u8], at: usize) -> Option<&[u8]> {
    if at > bytes.len() {
        return None;
    }
    let mut i = at;
    // Same floor as the sibling backwalks: without it every occurrence inside
    // one long quoted value walks back to the opening quote (occurrences x
    // value length). Past the floor the answer is unknown, and `None` is the
    // keep-the-finding polarity for the only caller.
    let floor = at.saturating_sub(MAX_ATTR_BACKWALK);
    while i > floor {
        i -= 1;
        match bytes[i] {
            b'"' | b'\'' => {
                // Candidate value-opening quote: require `= name` before it.
                let mut k = i;
                while k > 0 && bytes[k - 1].is_ascii_whitespace() {
                    k -= 1;
                }
                if k == 0 || bytes[k - 1] != b'=' {
                    return None;
                }
                return url_valued_attr_name_before_eq(bytes, k - 1).then(|| &bytes[i + 1..at]);
            }
            // Crossing a tag boundary means we're not inside an attribute value.
            b'<' | b'>' => return None,
            _ => {}
        }
    }
    None
}

/// Whether byte offset `at` sits inside such a value.
fn occurrence_inside_url_attr_value(bytes: &[u8], at: usize) -> bool {
    url_attr_value_before(bytes, at).is_some()
}

/// True when a break-out-bearing payload variant (one carrying a raw
/// `<`/`>`/`"`/`'`) appears *literally* in the body or its URL-decoded view.
/// A literal reflection of such a form could close the attribute quote or open a
/// tag, so the URL-value trapping gate must not suppress it. When only the
/// encoded form of the same payload is reflected (e.g. `%22`/`&quot;` instead of
/// a raw `"`), no literal break-out byte is present and this returns false.
fn breakout_variant_reflected_literally(echo: &Echo) -> bool {
    let variants = echo.variants();
    let breaks_out = |hits: &[Option<usize>]| {
        variants
            .iter()
            .zip(hits)
            .any(|(v, hit)| hit.is_some() && v.contains(['<', '>', '"', '\'']))
    };
    breaks_out(echo.raw_hits()) || echo.url().is_some_and(|view| breaks_out(&view.hits))
}

/// Suppression gate for issue #1153 (self-/canonical-link echo of arbitrary
/// params): a payload whose every reflected occurrence sits inside a *quoted*
/// URL-valued attribute value at a non-scheme-start position cannot execute. It
/// can't close the quote, open a tag, or change the URL's scheme — it is just
/// inert text in the path/query/fragment of a link. Covers a bare `javascript:`
/// scheme AND its WAF-evasion mutations (`java\tscript:`, `javasscriptcript:`,
/// `javasscriptcript:top["al"+"\ert"](1)`, …) that a server reflects into a
/// self-link, whether verbatim or percent-/entity-encoded.
///
/// Break-out characters (`<`/`>`/`"`/`'`) are only disqualifying when a variant
/// carrying them is reflected *literally* (raw or after URL-decoding the body) —
/// then it could break the attribute and is left to the tag/quote-aware gates /
/// the reporter. When such a variant exists only because a *decoded* form of the
/// payload contains a quote (e.g. the entity-encoded `&#x...;` scheme mutation
/// whose `"` only ever appears as `%22` in the link's query), it is inert and
/// still suppressed. This closes the residual #1153 FP the original fix missed.
fn reflection_trapped_in_url_value(echo: &Echo) -> bool {
    // A break-out variant reflected literally could escape the attribute — keep.
    if breakout_variant_reflected_literally(echo) {
        return false;
    }
    // The break-out-free variants are evaluated for trapping.
    let safe: Vec<String> = echo
        .variants()
        .iter()
        .filter(|v| !v.contains(['<', '>', '"', '\'']))
        .cloned()
        .collect();
    // An occurrence escapes the trap at a URL-attr scheme-start (potentially
    // executable) or outside a quoted URL-attr value (body text, non-URL
    // attribute, …) — either means the payload is NOT safely trapped.
    let escapes = |bytes: &[u8], at: usize| {
        scheme_at_url_attr_value_start(bytes, at) || !occurrence_inside_url_attr_value(bytes, at)
    };
    // The browser decodes the `%0a` of the page once, so not in the decoded view.
    let (mut found, escaped) = scan_variant_occurrences(echo.body, &safe, |bytes, at| {
        escapes(bytes, at) || url_attr_value_before(bytes, at).is_some_and(starts_script_line)
    });
    if escaped {
        return false;
    }
    if let Some(decoded) = echo.url() {
        let (f2, e2) = scan_variant_occurrences(&decoded.text, &safe, escapes);
        if e2 {
            return false;
        }
        found = found || f2;
    }
    found
}

/// True when a path-segment parameter's "reflection" should be ignored
/// because it came from a non-2xx response that only echoes the URL. Lets
/// exploitable error-page reflections (404 templates that render the URI
/// in `<td>`, 500 fallbacks that emit `<h1>You searched for X</h1>`,
/// etc.) reach the V/R reporter so users don't lose those true positives.
///
/// Suppresses when, on a non-2xx response:
///   * the body is empty (nothing to classify — preserve legacy conservatism), OR
///   * the raw payload bytes don't appear in the body (only the
///     percent-encoded form is present — browsers render `%3Csvg…%3E`
///     as literal text, no tag is parsed), OR
///   * every raw occurrence sits inside a URL-valued attribute
///     ([`URL_VALUED_ATTRS`]) — canonical link / `<a href>` URL echo.
pub(crate) fn should_suppress_path_reflection_with_body(
    location: &Location,
    status_code: u16,
    body: &str,
    payload: &str,
) -> bool {
    if !matches!(location, Location::Path) {
        return false;
    }
    if (200..300).contains(&status_code) {
        return false;
    }
    if body.is_empty() {
        return true;
    }
    // Without a raw payload byte sequence in the response body, the
    // upstream reflection detector found us via a URL-decoded match.
    // That's noise for path injection: the browser never decodes the
    // percent-escapes back into `<` / `>` when rendering response text,
    // so there is no tag-parser sink to exploit.
    if !body.contains(payload) {
        return true;
    }
    marker_reflects_in_url_attr_only(body, payload)
}

/// Find every `<script>...</script>` byte range in `html`. Used by the
/// safe-context heuristic for entity-encoded reflections.
fn script_block_ranges(html: &str) -> Vec<(usize, usize)> {
    script_blocks(html)
        .into_iter()
        .map(|(_, content)| content)
        .collect()
}

/// [`script_block_ranges`] with the open tag of each.
fn script_blocks(html: &str) -> Vec<(&str, (usize, usize))> {
    let bytes = html.as_bytes();
    let open = b"<script";
    let close = b"</script>";
    let mut ranges = Vec::new();
    let mut search = 0;
    while let Some(start) = find_ascii_case_insensitive(bytes, search, open) {
        // Cap the range set. Unlike the unclosed-tag branch below we do NOT
        // extend to end-of-document here: leaving later regions classified as
        // non-script keeps payload occurrences there reportable (fail toward
        // reporting) instead of marking them inert.
        if ranges.len() >= MAX_SCRIPT_RANGES {
            break;
        }
        // Find the end of the opening tag (quote-aware: a `>` inside a
        // quoted attribute value does not end it).
        let Some(content_start) = crate::utils::html::open_tag_end(html, start) else {
            break;
        };
        match find_ascii_case_insensitive(bytes, content_start, close) {
            Some(end) => {
                ranges.push((&html[start..content_start], (content_start, end)));
                search = end + close.len();
            }
            None => {
                ranges.push((&html[start..content_start], (content_start, html.len())));
                break;
            }
        }
    }
    ranges
}

/// The inline scripts of `html` that run.
fn page_scripts(html: &str) -> impl Iterator<Item = &str> {
    script_blocks(html)
        .into_iter()
        .filter(|(open_tag, _)| {
            crate::scanning::js_context_verify::open_tag_is_javascript(open_tag)
        })
        .map(|(_, (start, end))| &html[start..end])
}

/// True when any reflected variant of the payload appears inside a
/// `<script>...</script>` block that runs. A dangerous URL scheme echoed there can
/// feed a JS navigation sink (`location.href = "javascript:..."`) where it executes
/// despite never sitting at a URL-attribute scheme-start, so the inert-scheme
/// gate must not suppress it (let the JS-context / AST path judge executability).
///
/// A data block (`<script type="application/json">`) navigates nowhere. Pages of
/// some frameworks keep the whole query in one (`__NEXT_DATA__`).
fn variant_occurs_in_script_block(html: &str, variants: &[String]) -> bool {
    script_blocks(html).iter().any(|&(open_tag, (s, e))| {
        let block = &html[s..e];
        variants
            .iter()
            .any(|v| !v.is_empty() && block.contains(v.as_str()))
            && crate::scanning::js_context_verify::open_tag_is_javascript(open_tag)
    })
}

/// Helper: every occurrence of `needle` in `haystack` falls inside one of the
/// supplied byte ranges.
fn all_occurrences_in_ranges(haystack: &str, needle: &str, ranges: &[(usize, usize)]) -> bool {
    if needle.is_empty() {
        return false;
    }
    let needle_len = needle.len();
    let mut search = 0;
    let mut found_any = false;
    let mut scanned = 0usize;
    while let Some(abs) = find_str(haystack, needle, search) {
        scanned += 1;
        if scanned > MAX_PAYLOAD_OCCURRENCES {
            // Give up vetting; `false` means "not all occurrences are inside the
            // ranges", which keeps the finding rather than treating it as inert.
            return false;
        }
        let in_range = ranges
            .iter()
            .any(|&(s, e)| abs >= s && abs + needle_len <= e);
        if !in_range {
            return false;
        }
        found_any = true;
        search = next_char_boundary(haystack, abs + 1);
    }
    found_any
}

/// True when the payload is reflected only inside `<script>...</script>` blocks
/// (either as raw bytes or via HTML-entity encoding such as `&lt;` for `<`)
/// AND the parsed JS introduces no sink call within the payload's byte range.
/// Such reflections render as inert JavaScript text (e.g. `var x = '&#x27;…'`
/// or `var x = "&lt;img onerror=alert(1)>"`) and are not exploitable, so they
/// should not be reported as Reflected.
fn is_payload_inert_in_scripts(html: &str, payload: &str) -> bool {
    if payload.is_empty() {
        return false;
    }
    let ranges = script_block_ranges(html);
    if ranges.is_empty() {
        return false;
    }

    // Pre-compute decoded views of script-block content vs everything else.
    let mut script_decoded = String::new();
    for &(s, e) in &ranges {
        script_decoded.push_str(&decode_html_entities(&html[s..e]));
        script_decoded.push('\n');
    }
    let mut non_script = String::new();
    let mut prev = 0;
    for &(s, e) in &ranges {
        non_script.push_str(&html[prev..s]);
        prev = e;
    }
    non_script.push_str(&html[prev..]);
    let non_script_decoded = decode_html_entities(&non_script);

    // Build the candidate "what to look for" set: the raw payload and its
    // URL-decoded form. Encoder policy frequently produces URL-encoded
    // payloads (`%27-alert%281%29-%27`) which the server decodes once before
    // reflecting — the literal needle in the response is the decoded form.
    let mut candidates: Vec<String> = vec![payload.to_string()];
    if let Ok(url_dec) = urlencoding::decode(payload) {
        let url_dec_owned: String = url_dec.into_owned();
        if url_dec_owned != payload {
            candidates.push(url_dec_owned);
        }
    }

    let mut matched = false;
    for cand in &candidates {
        // Path A: candidate appears verbatim — all raw occurrences inside scripts.
        let raw_only_in_scripts =
            html.contains(cand.as_str()) && all_occurrences_in_ranges(html, cand, &ranges);
        // Path B: candidate appears only after HTML-entity decoding.
        let decoded_only_in_scripts =
            script_decoded.contains(cand.as_str()) && !non_script_decoded.contains(cand.as_str());
        if raw_only_in_scripts || decoded_only_in_scripts {
            matched = true;
            break;
        }
    }
    if !matched {
        return false;
    }

    // A dangerous URL scheme (`javascript:`/`vbscript:`/`data:…`) echoed RAW in
    // a <script> block can flow into a JS navigation sink — e.g.
    // `location.href = "javascript:alert(1)"` — and execute. The AST check below
    // only flags a sink *call* the payload itself introduces, not a payload that
    // is a passive string value assigned to a pre-existing sink, so it marks this
    // inert. Keep the reflection reported instead. This is the authoritative half
    // of the carve-out mirrored in `dangerous_scheme_reflection_is_inert`: that
    // gate runs *after* this one in `is_in_safe_context_decoded`, so without this
    // guard its `<script>` carve-out is unreachable and the finding is suppressed.
    if candidates.iter().any(|c| decoded_is_dangerous_scheme(c))
        && variant_occurs_in_script_block(html, &candidates)
    {
        return false;
    }

    // Confirm the AST sees no sink call introduced by any candidate form of
    // the payload — otherwise the reflection IS exploitable and must keep R/V.
    !candidates
        .iter()
        .any(|cand| crate::scanning::js_context_verify::has_js_context_evidence(cand, html))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReflectionKind {
    Raw,
    HtmlEntityDecoded,
    UrlDecoded,
    HtmlThenUrlDecoded,
    /// See [`is_in_written_string`].
    ScriptString,
}

/// Decode a subset of HTML entities (numeric dec & hex) for reflection normalization.
/// Examples:
///   "&#x3c;script&#x3e;" -> "<script>"
///   "&#60;alert(1)&#62;"  -> "<alert(1)>"
///
/// Shared with DOM verification paths (marker sink survival, structural evidence,
/// inline handler breakout). Unknown entities are passed through unchanged
/// ("never lose bytes").
pub(crate) fn decode_html_entities(input: &str) -> String {
    html_entities_decoded(input).map_or_else(|| input.to_string(), |(text, _)| text)
}

fn is_structural(c: char) -> bool {
    matches!(c, '<' | '>' | '"' | '\'')
}

/// [`decode_html_entities`], or `None` when it would change nothing. The flag
/// says whether a reference stood for a structural character.
fn html_entities_decoded(input: &str) -> Option<(String, bool)> {
    let numeric = replace_references(input, numeric_reference);
    // On the result, so a reference spelled with a numeric `&` still decodes.
    let named = replace_references(
        numeric.as_ref().map_or(input, |(text, _)| text),
        named_reference,
    );
    match (numeric, named) {
        (Some((_, a)), Some((text, b))) => Some((text, a || b)),
        (numeric, named) => named.or(numeric),
    }
}

/// Replace every character reference `parse` knows. It is given the bytes after
/// an `&` and answers with the replacement and how many of them it stands for.
fn replace_references(
    input: &str,
    parse: impl Fn(&[u8]) -> Option<(Option<char>, usize)>,
) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let mut out = String::new();
    let (mut copied, mut at, mut unescaped) = (0, 0, false);
    while let Some(amp) = find_byte(bytes, at, |b| b == b'&') {
        at = amp + 1;
        let Some((replacement, len)) = parse(&bytes[at..]) else {
            continue;
        };
        if copied == 0 {
            out.reserve_exact(input.len());
        }
        out.push_str(&input[copied..amp]);
        out.extend(replacement);
        unescaped |= replacement.is_some_and(is_structural);
        at += len;
        copied = at;
    }
    if copied == 0 {
        return None;
    }
    out.push_str(&input[copied..]);
    Some((out, unescaped))
}

/// `#DD;` or `#xHH;`, up to 8 digits: enough for the zero-padded WAF-bypass
/// payloads of `html_entity_zero_padded_encode` (`&#x0000003c;`). One that is
/// no character is left as it is, so no byte is lost.
fn numeric_reference(rest: &[u8]) -> Option<(Option<char>, usize)> {
    let digits = rest.strip_prefix(b"#")?;
    let (digits, radix) = match digits {
        [b'x' | b'X', hex @ ..] => (hex, 16),
        _ => (digits, 10),
    };
    let mut code = 0;
    let mut len = 0;
    while let Some(digit) = digits.get(len).and_then(|&b| char::from(b).to_digit(radix)) {
        if len == 8 {
            return None;
        }
        code = code * radix + digit;
        len += 1;
    }
    if len == 0 || digits.get(len) != Some(&b';') {
        return None;
    }
    let consumed = rest.len() - digits.len() + len + 1;
    Some((Some(char::from_u32(code)?), consumed))
}

/// The few named references common in XSS contexts, in any ASCII case.
fn named_reference(rest: &[u8]) -> Option<(Option<char>, usize)> {
    const NAMED: [(&str, Option<char>); 6] = [
        ("lt;", Some('<')),
        ("gt;", Some('>')),
        ("amp;", Some('&')),
        ("quot;", Some('"')),
        ("apos;", Some('\'')),
        // U+017F case-folds to `s`; always dropped here.
        ("apo\u{17f};", None),
    ];
    // Their case counts. A payload has them where a filter knows numeric ones only.
    const EXACT: [(&str, char); 6] = [
        ("lpar;", '('),
        ("rpar;", ')'),
        ("grave;", '`'),
        ("colon;", ':'),
        ("Tab;", '\t'),
        ("NewLine;", '\n'),
    ];
    let exact = EXACT
        .iter()
        .filter(|(name, _)| rest.starts_with(name.as_bytes()));
    let mut exact = exact.map(|&(name, sign)| (Some(sign), name.len()));
    let known = NAMED.iter().find_map(|&(name, replacement)| {
        rest.get(..name.len())?
            .eq_ignore_ascii_case(name.as_bytes())
            .then_some((replacement, name.len()))
    });
    known.or_else(|| exact.next())
}

/// `input` percent-decoded and, with `plus_is_space`, form-decoded. `None` when
/// nothing changed or the result is not UTF-8. The flag says whether an escape
/// stood for a structural character.
///
/// The text is what `urlencoding::decode` returns; that one walks the input
/// byte by byte, which shows on a whole response body.
pub(crate) fn percent_decoded(input: &str, plus_is_space: bool) -> Option<(String, bool)> {
    let bytes = input.as_bytes();
    let hex = |i: usize| char::from(*bytes.get(i)?).to_digit(16);
    let mut out = Vec::new();
    let (mut copied, mut at, mut unescaped) = (0, 0, false);
    let space = if plus_is_space { b'+' } else { b'%' };
    while let Some(i) = find_byte(bytes, at, |b| (b == b'%') | (b == space)) {
        at = i + 1;
        let decoded = if bytes[i] == b'+' {
            b' '
        } else if let (Some(high), Some(low)) = (hex(i + 1), hex(i + 2)) {
            at = i + 3;
            (high << 4 | low) as u8
        } else {
            continue;
        };
        if copied == 0 {
            out.reserve_exact(input.len());
        }
        out.extend_from_slice(&bytes[copied..i]);
        out.push(decoded);
        unescaped |= is_structural(char::from(decoded));
        copied = at;
    }
    if copied == 0 {
        return None;
    }
    out.extend_from_slice(&bytes[copied..]);
    Some((String::from_utf8(out).ok()?, unescaped))
}

/// Finds a piece of a percent-decoded text in the text that was decoded.
struct PercentSource<'a> {
    text: &'a str,
    /// The same place in `text` and in the decoded one.
    at: (usize, usize),
}

impl<'a> PercentSource<'a> {
    fn new(text: &'a str) -> Self {
        Self { text, at: (0, 0) }
    }

    /// What was decoded to `from..to`, which must not be before the last one.
    fn range(&mut self, from: usize, to: usize) -> &'a [u8] {
        let start = self.go_to(from);
        let before = self.at;
        let end = self.go_to(to);
        self.at = before;
        &self.text.as_bytes()[start..end]
    }

    fn go_to(&mut self, decoded: usize) -> usize {
        let bytes = self.text.as_bytes();
        while self.at.1 < decoded && self.at.0 < bytes.len() {
            let is_escape = matches!(bytes[self.at.0..], [b'%', a, b, ..]
                if a.is_ascii_hexdigit() && b.is_ascii_hexdigit());
            self.at.0 += if is_escape { 3 } else { 1 };
            self.at.1 += 1;
        }
        self.at.0
    }
}

/// Whether a payload is percent-encoded such that it stays one word wherever it is:
/// no space or quote to end a value with, no `=` for an attribute of its own, and no
/// `:` for a scheme. A browser undoes this in none of them.
fn is_one_word(echo: &[u8]) -> bool {
    let ends_word = |b: &u8| b.is_ascii_whitespace() || br#""'`<>=:"#.contains(b);
    echo.contains(&b'%') && !echo.iter().any(ends_word)
}

/// Decode form-style URL-encoded text where spaces may be preserved as '+'.
/// This is intentionally narrow and only used for reflection normalization.
fn decode_form_urlencoded_like(input: &str) -> Option<String> {
    percent_decoded(input, true).map(|(text, _)| text)
}

fn payload_variants(payload: &str) -> Vec<String> {
    // The variant set is tiny (original + entity-decoded + a short URL-decode
    // chain capped at MAX_URL_DECODE_ITERATIONS), so a linear membership scan
    // over the Vec is cheaper than a HashSet — it avoids the per-element hash,
    // the contains()+insert() double lookup, and the extra String clone the set
    // required. Order and membership are identical to the old HashSet-guarded
    // build.
    let mut variants: Vec<String> = Vec::with_capacity(10);
    variants.push(payload.to_string());

    let html_dec = decode_html_entities(payload);
    if !variants.iter().any(|v| v == &html_dec) {
        variants.push(html_dec);
    }

    let seeds_count = variants.len();
    for i in 0..seeds_count {
        let mut current = variants[i].clone();
        for _ in 0..MAX_URL_DECODE_ITERATIONS {
            let Ok(url_dec) = urlencoding::decode(&current) else {
                break;
            };
            let url_dec = url_dec.into_owned();
            if url_dec == current {
                break;
            }
            if !variants.iter().any(|v| v == &url_dec) {
                variants.push(url_dec.clone());
            }
            current = url_dec;
        }
    }

    variants
}

/// Returns true when at least one occurrence of a payload variant (raw or
/// HTML-entity-decoded form) sits inside a context where HTML entity
/// escaping is *not* sufficient to neutralize the injection.
///
/// The only such context for an entity-encoded reflection is an HTML
/// event-handler attribute value (`on*=…`): the HTML parser decodes the
/// attribute's character references while building the value, *then* hands
/// the decoded string to the JS engine, so `onclick="&quot;;alert(1)//"`
/// executes. Everywhere else the entities stay literal:
///   * HTML body / non-event attribute text — rendered as characters, never
///     re-parsed as markup.
///   * `<script>` / `<style>` raw-text content — the JS and CSS tokenizers
///     do **not** perform HTML character-reference decoding (HTML5 §13.2.5
///     "script data"/"raw text" states), so `&quot;` inside a `<script>` is
///     the literal six bytes `&quot;`, which cannot terminate a JS string or
///     introduce a statement. A genuine raw-character break-out into a script
///     is caught earlier by the byte-exact fast path in `classify_reflection`
///     (it never reaches this entity-decoded gate).
///
/// When this returns `false`, the entity-escaped reflection is safe by
/// construction and can be suppressed.
fn html_entity_reflection_in_unsafe_context(html: &str, variants: &[String]) -> bool {
    handlers_with(html, variants).next().is_some()
}

/// The inline event handlers of `html` with one of `variants` in them, as a browser reads
/// them, and whether each has quotes.
fn handlers_with<'a>(
    html: &'a str,
    variants: &'a [String],
) -> impl Iterator<Item = (String, bool)> + 'a {
    let holds_variant = |text: &str| variants.iter().any(|v| text.contains(v.as_str()));
    event_handlers(html).filter_map(move |(value, is_quoted)| {
        let decoded = decode_html_entities(value);
        (holds_variant(value) || holds_variant(&decoded)).then_some((decoded, is_quoted))
    })
}

#[cfg(test)]
fn event_handler_values(html: &str) -> impl Iterator<Item = &str> {
    event_handlers(html).map(|(value, _)| value)
}

/// The value, without its quotes, of everything in `html` that reads as an
/// event-handler attribute, and whether it has quotes. Finds what this regex captures, by
/// looking back from each `=` instead of matching at every byte:
/// `(?is)\son[a-z]+\s*=\s*("[^"]*"|'[^']*'|[^\s>]+)`.
fn event_handlers(html: &str) -> impl Iterator<Item = (&str, bool)> {
    // The non-ASCII letters are the ones `[a-z]` matches ignoring case.
    let is_letter = |c: char| c.is_ascii_alphabetic() || matches!(c, '\u{17f}' | '\u{212a}');
    let mut from = 0;
    let mut matched_to = 0;
    std::iter::from_fn(move || {
        loop {
            let eq = find_byte(html.as_bytes(), from, |b| b == b'=')?;
            from = eq + 1;
            let before = html[matched_to..eq].trim_end();
            let lead = before.trim_end_matches(is_letter);
            let name = &before.as_bytes()[lead.len()..];
            if name.len() < 3
                || !name[..2].eq_ignore_ascii_case(b"on")
                || !lead.ends_with(char::is_whitespace)
            {
                continue;
            }
            let rest = html[from..].trim_start();
            let quoted = rest
                .chars()
                .next()
                .filter(|c| matches!(c, '"' | '\''))
                .and_then(|quote| rest[1..].find(quote).map(|len| &rest[1..1 + len]));
            let (value, len) = match quoted {
                Some(value) => (value, value.len() + 2),
                None => {
                    let len = rest
                        .find(|c: char| c.is_whitespace() || c == '>')
                        .unwrap_or(rest.len());
                    (&rest[..len], len)
                }
            };
            if len == 0 {
                continue;
            }
            from = html.len() - rest.len() + len;
            matched_to = from;
            return Some((value, quoted.is_some()));
        }
    })
}

/// True when every HTML-significant character (`<`, `>`, `"`, `'`) in the
/// payload is already represented as an HTML entity reference. Such payloads
/// reflected verbatim are inert in HTML body / regular-attribute contexts —
/// the browser decodes the entities into text characters rather than
/// re-parsing them as markup, so no element or attribute boundary is
/// crossed. Returns `false` when the payload carries any raw structural
/// character (which would be exploitable on reflection).
fn payload_is_fully_entity_encoded(payload: &str) -> bool {
    if payload.contains(['<', '>', '"', '\'']) {
        return false;
    }
    let decoded = decode_html_entities(payload);
    decoded != payload && decoded.contains(['<', '>', '"', '\''])
}

/// True when the payload carries no raw structural HTML characters
/// (`<`, `>`, `"`, `'`) but does contain at least one ASCII-fullwidth
/// codepoint (U+FF01-U+FF5E). Output of the `unicode` adaptive encoder.
/// Reflected verbatim such payloads are inert in every browser context:
/// fullwidth codepoints are distinct Unicode characters, never normalized
/// to ASCII by the HTML, JS, CSS, or URL parsers, so they cannot start a
/// tag, break an attribute, or form an executable URL scheme.
fn payload_is_fully_fullwidth_encoded(payload: &str) -> bool {
    if payload.contains(['<', '>', '"', '\'']) {
        return false;
    }
    payload
        .chars()
        .any(|c| (0xFF01..=0xFF5E).contains(&(c as u32)))
}

/// True for a payload that is the output of the opt-in `base64` / `zwsp`
/// encoders and carries no raw structural HTML character: a bare base64 token
/// (one that decodes to printable text with markup/call syntax in it), or text
/// holding a U+200B. Echoed verbatim these are inert in every context — no
/// parser base64-decodes a token or ignores a ZWSP inside a scheme — so, like
/// the fullwidth case above, a verbatim echo must not surface as [R]. The
/// shape check is deliberately narrow (the decode must look like an attack
/// string) so ordinary alphanumeric probe markers are never caught.
fn payload_is_inert_encoder_output(payload: &str) -> bool {
    if payload.contains(['<', '>', '"', '\'']) {
        return false;
    }
    if payload.contains('\u{200B}') {
        return true;
    }
    use base64::Engine;
    if payload.len() < 8
        || !payload
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
    {
        return false;
    }
    base64::engine::general_purpose::STANDARD
        .decode(payload)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .is_some_and(|text| {
            text.chars().all(|c| !c.is_control()) && text.contains(['<', '>', '"', '\'', '(', ':'])
        })
}

/// True when the payload carries no raw structural HTML characters
/// (`<`, `>`, `"`, `'`) and URL-decoding actually transforms it. Such
/// payloads reflected verbatim are inert in HTML body, non-URL attribute,
/// `<script>`, `<style>`, and event-handler contexts — none of those
/// parsers percent-decode their content. The one remaining execution path
/// (URL-valued attributes navigating to an executable scheme) is handled
/// separately by [`url_encoded_payload_reflects_in_unsafe_url_context`].
fn payload_is_fully_url_encoded(payload: &str) -> bool {
    if payload.contains(['<', '>', '"', '\'']) {
        return false;
    }
    let Ok(decoded) = urlencoding::decode(payload) else {
        return false;
    };
    decoded.as_ref() != payload
}

/// True when a payload with a JS-executable URL scheme (`javascript:`,
/// `data:text/html`, `data:image/svg`, `vbscript:`) and percent escapes
/// behind it is reflected inside at least one URL-valued attribute. URL
/// attributes are the one context where browsers percent-decode the value,
/// and only behind the scheme: `javascript:%61lert(1)` runs, and
/// `javascript%3Aalert(1)` is a relative address (checked in Chrome). Other
/// contexts (body, non-URL attr, script, style, event-handler) never decode
/// percent encoding, so they remain safe.
fn url_encoded_payload_reflects_in_unsafe_url_context(html: &str, payload: &str) -> bool {
    let lower = payload.trim_start().to_ascii_lowercase();
    let dangerous_scheme = lower.starts_with("javascript:")
        || lower.starts_with("data:text/html")
        || lower.starts_with("data:image/svg")
        || lower.starts_with("vbscript:");
    if !dangerous_scheme {
        return false;
    }
    let bytes = html.as_bytes();
    let mut search_start = 0;
    let mut scanned = 0usize;
    while let Some(abs) = find_str(html, payload, search_start) {
        scanned += 1;
        if scanned > MAX_PAYLOAD_OCCURRENCES {
            // Couldn't rule out an unsafe-URL-context occurrence within the
            // scan budget; the caller suppresses only when this is `false`, so
            // returning `true` keeps the finding (fail toward reporting).
            return true;
        }
        // `None` keeps the finding here, and so does `Some(true)`: the caller
        // suppresses only on `false`.
        if occurrence_is_in_url_attr(bytes, abs) != Some(false) {
            return true;
        }
        search_start = next_char_boundary(html, abs + 1);
    }
    false
}

/// How far forward a URL-valued attribute's value is inspected when deciding
/// whether it already opens an executable scheme. Long enough for every scheme
/// [`decoded_is_dangerous_scheme`] recognises (the longest, the single-pass
/// strip-bypass `javascriptjavascript:`, is 21 bytes) plus the `data:` media
/// type, and short enough that the check stays O(1) per occurrence.
const MAX_SCHEME_WINDOW: usize = 64;

/// Elements whose URL-valued attribute the page can read back as a DOM source:
/// a `<script src>` is handed to its own code as `document.currentScript.src`,
/// and a framed/embedded document can read the URL it was loaded with. An
/// escaped payload in the QUERY of one of those URLs is therefore not inert —
/// it is a taint source a sink on the other side may write to the DOM
/// (XSSMaze `domsource-level4`: `<script src="…?msg=PAYLOAD">` read back through
/// `currentScript.src` into `document.write`).
const URL_READBACK_ELEMENTS: &[&[u8]] = &[b"script", b"iframe", b"object", b"embed"];

/// Attributes whose value the browser HTML-parses *after* entity-decoding it,
/// so an entity-escaped tag payload landing inside one is live markup, not
/// inert text. `srcdoc` is the whole set: `<iframe srcdoc="&lt;svg onload=…&gt;">`
/// builds a real document out of the decoded value.
const HTML_PARSED_ATTRS: &[&[u8]] = &[b"srcdoc"];

/// Byte offset where the attribute value containing `at` starts, or `None` when
/// the backwalk crossed a tag boundary or ran past [`MAX_ATTR_BACKWALK`].
/// Mirrors [`occurrence_is_in_url_attr`]'s walk, then steps over the `=`,
/// intervening whitespace, and the opening quote.
fn attr_value_start(bytes: &[u8], at: usize) -> Option<usize> {
    let mut i = at;
    let floor = at.saturating_sub(MAX_ATTR_BACKWALK);
    loop {
        if i == 0 || i <= floor {
            return None;
        }
        i -= 1;
        match bytes[i] {
            b'=' => break,
            b'<' | b'>' => return None,
            _ => {}
        }
    }
    let mut v = i + 1;
    while v < bytes.len() && bytes[v].is_ascii_whitespace() {
        v += 1;
    }
    if v < bytes.len() && (bytes[v] == b'"' || bytes[v] == b'\'') {
        v += 1;
    }
    Some(v)
}

/// The name of the element whose opening tag contains `at`, or `None` when the
/// position is not inside a tag (a `>` comes first) or the walk ran past
/// [`MAX_ATTR_BACKWALK`].
fn enclosing_tag_name(bytes: &[u8], at: usize) -> Option<&[u8]> {
    let floor = at.saturating_sub(MAX_ATTR_BACKWALK);
    let mut i = at;
    let open = loop {
        if i == 0 || i <= floor {
            return None;
        }
        i -= 1;
        match bytes[i] {
            b'<' => break i,
            b'>' => return None,
            _ => {}
        }
    };
    let start = open + 1;
    let mut end = start;
    while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-') {
        end += 1;
    }
    (end > start).then(|| &bytes[start..end])
}

/// True when the attribute value containing `at` *already* starts with a
/// JS-executable scheme — `href="data:text/html,…"`, `src="javascript:…"`.
/// An escaped payload appended to such a URL is still live: the browser
/// entity-decodes the attribute value, so the payload becomes part of the
/// executed document / script. Answers `true` whenever the value start cannot
/// be established, so an unresolvable walk keeps the finding.
fn url_attr_value_opens_executable(bytes: &[u8], at: usize) -> bool {
    let Some(start) = attr_value_start(bytes, at) else {
        return true;
    };
    if start > at {
        return true;
    }
    let end = at.min(start + MAX_SCHEME_WINDOW).min(bytes.len());
    decoded_is_dangerous_scheme(&String::from_utf8_lossy(&bytes[start..end]))
}

/// True when `at` sits inside an [`HTML_PARSED_ATTRS`] attribute value. `false`
/// when the walk cannot reach a verdict: the caller's other gates
/// (`occurrence_is_in_url_attr` returning `None`) already keep the finding in
/// that case, so this one does not need to double-count it.
fn occurrence_is_in_html_parsed_attr(bytes: &[u8], at: usize) -> bool {
    if at == 0 || at > bytes.len() {
        return false;
    }
    let mut i = at;
    let floor = at.saturating_sub(MAX_ATTR_BACKWALK);
    loop {
        if i == 0 || i <= floor {
            return false;
        }
        i -= 1;
        match bytes[i] {
            b'=' => break,
            b'<' | b'>' => return false,
            _ => {}
        }
    }
    attr_name_before_eq(bytes, i).is_some_and(|name| {
        HTML_PARSED_ATTRS
            .iter()
            .any(|n| name.eq_ignore_ascii_case(n))
    })
}

/// Template-interpolation delimiters. A payload carrying one is a client-side
/// template injection probe (`{{7*7}}`, `${7*7}`): plain *text content* is
/// exactly where a framework evaluates it, so the text-position argument in
/// [`raw_reflection_inert_in_text`] does not hold for these.
const TEMPLATE_DELIMITERS: &[&str] = &["{{", "${", "<%", "#{"];

/// `Some(true)` when `at` sits in HTML **text content** (the walk back reaches
/// a `>`, or the start of the document, before any `<`), `Some(false)` when it
/// sits inside a tag — an attribute value or an attribute name position — and
/// `None` when the walk ran past [`MAX_ATTR_BACKWALK`] without a verdict.
///
/// The byte walk agrees with a real parser exactly where it matters here. A `>`
/// inside a *quoted* attribute value does not end the tag for a parser, so this
/// can answer "text" for a position that is really inside `title="a > b …"` —
/// but the only caller restricts itself to payloads that carry no quote and no
/// angle bracket, which cannot break out of a quoted value either way. In an
/// *unquoted* value, where such a payload WOULD become a new attribute, a `>`
/// genuinely ends the tag, so the walk hits the opening `<` first and answers
/// "inside a tag", keeping the finding.
fn occurrence_is_in_text_content(bytes: &[u8], at: usize) -> Option<bool> {
    if at > bytes.len() {
        return Some(false);
    }
    let floor = at.saturating_sub(MAX_ATTR_BACKWALK);
    let mut i = at;
    loop {
        if i == 0 {
            return Some(true);
        }
        if i <= floor {
            return None;
        }
        i -= 1;
        match bytes[i] {
            b'>' => return Some(true),
            b'<' => return Some(false),
            _ => {}
        }
    }
}

/// Suppression gate for the `[R] reflected` false positive every page that
/// echoes a search term produces: a payload that carries **no structural
/// character of its own** (`<`, `>`, `"`, `'`) reflected verbatim into HTML
/// text content.
///
/// Such a payload is an *attribute-level* shape — `x onmouseover=alert(1)
/// class=dlx…`, a bare handler or value break-out. It only becomes code inside
/// a tag, where an unquoted value lets it start a new attribute. As a text node
/// the browser renders it as the literal characters; it cannot open a tag, and
/// with no quote of its own it cannot leave a quoted attribute either. If the
/// endpoint were injectable the scanner's tag-bearing payloads reflect there
/// too and are reported on their own evidence, so this costs no real finding.
///
/// Everything that could still execute keeps the finding:
///
/// * any occurrence **inside a tag** (`Some(false)`) or unresolvable (`None`),
/// * any occurrence inside a `<script>` block, where a quote-free payload
///   (`-alert(1)-`, `;alert(1)//`) is live JavaScript — [`is_payload_inert_in_scripts`]
///   is the gate that judges those, with the AST,
/// * a payload that decodes to an executable URL scheme, judged by
///   [`dangerous_scheme_reflection_is_inert`] at the URL-position level,
/// * a client-side template probe ([`TEMPLATE_DELIMITERS`]), which a framework
///   evaluates *in* text content,
/// * a payload shorter than [`MIN_ESCAPED_ECHO_PAYLOAD_LEN`], which can match
///   incidental page text.
pub(crate) fn raw_reflection_inert_in_text(html: &str, payload: &str) -> bool {
    if payload.len() < MIN_ESCAPED_ECHO_PAYLOAD_LEN
        || payload.contains(['<', '>', '"', '\''])
        || decoded_is_dangerous_scheme(payload)
        || TEMPLATE_DELIMITERS.iter().any(|d| payload.contains(d))
    {
        return false;
    }
    // Scope: attribute-shaped ATTACK payloads only — the ones carrying the
    // scan's `class=`/`id=` marker, which exists to be matched as an attribute
    // of an injected element and is meaningless in a text node. Reflection
    // PROBES (the sandwich marker, an HPP or stored-XSS marker) are quote-free
    // and land in text too, but there a text echo is precisely the signal the
    // pipeline needs — "this parameter reaches the page" — so they are never
    // suppressed here.
    let class_marker = crate::scanning::markers::class_marker();
    let id_marker = crate::scanning::markers::id_marker();
    if !payload.contains(class_marker) && !payload.contains(id_marker) {
        return false;
    }
    let variants = payload_variants(payload);
    // A decoded variant CAN carry structural characters even when the payload
    // does not (a percent-encoded payload whose url-decoded form is a tag). If
    // one of those is in the body the reflection is markup, not text — keep it.
    if variants
        .iter()
        .any(|v| v.contains(['<', '>', '"', '\'']) && find_str(html, v, 0).is_some())
    {
        return false;
    }
    let script_ranges = script_block_ranges(html);
    let bytes = html.as_bytes();
    let mut surfaced = false;
    for v in &variants {
        if v.is_empty() || v.contains(['<', '>', '"', '\'']) {
            continue;
        }
        let mut start = 0;
        let mut scanned = 0usize;
        while let Some(abs) = find_str(html, v, start) {
            scanned += 1;
            if scanned > MAX_PAYLOAD_OCCURRENCES {
                // Couldn't vet them all — keep the finding.
                return false;
            }
            if script_ranges.iter().any(|&(s, e)| abs >= s && abs < e) {
                return false;
            }
            if occurrence_is_in_text_content(bytes, abs) != Some(true) {
                return false;
            }
            surfaced = true;
            start = next_char_boundary(html, abs + 1);
        }
    }
    surfaced
}

/// Attributes whose value a browser only stores or displays, whatever the
/// element: an echo that stays inside one is data.
///
/// An allow-list on purpose. The attributes something *acts* on are an open
/// set — every framework adds its own (`ng-click`, `v-html`, `x-data`,
/// `hx-on`, `up-on-loaded`, `data-dojo-props`, hyperscript's `_` and `script`,
/// …) — so a name that is not known to be inert keeps the finding.
const DISPLAY_ONLY_ATTRS: &[&str] = &[
    "abbr",
    "accept",
    "accept-charset",
    "accesskey",
    "align",
    "alt",
    "autocomplete",
    "axis",
    "border",
    "charset",
    "class",
    "cols",
    "colspan",
    "datetime",
    "dir",
    "enctype",
    "for",
    "headers",
    "height",
    "hreflang",
    "id",
    "label",
    "lang",
    "list",
    "max",
    "maxlength",
    "media",
    "method",
    "min",
    "minlength",
    "name",
    "pattern",
    "placeholder",
    "rel",
    "role",
    "rows",
    "rowspan",
    "scope",
    "size",
    "span",
    "step",
    "summary",
    "tabindex",
    "target",
    "title",
    "type",
    "value",
    "width",
    "wrap",
];

/// `data-*` names a library evaluates, navigates to, or loads, so that the
/// `data-` prefix does not make them display-only.
const ACTIVE_DATA_ATTR_PREFIXES: &[&str] = &[
    "data-ng",
    "data-bind",
    "data-hx-",
    "data-x-",
    "data-on",
    "data-ajax",
    "data-dojo",
    "data-script",
    "data-main",
    "data-action",
    "data-url",
    "data-href",
    "data-src",
    "data-remote",
    "data-toggle",
    "data-target",
    "data-turbo",
    "data-up-",
];

/// SVG animation attributes that can carry the URL an `href` is animated to.
const ANIMATED_URL_ATTRS: &[&str] = &["values", "to", "from", "by"];

/// Raw-text elements whose content a browser shows as text and never runs.
/// The same set [`SAFE_TAG_PATTERNS`] trusts.
const INERT_RAW_TEXT_ELEMENTS: &[&str] = &["textarea", "title", "xmp", "noscript", "plaintext"];

/// Shortest run of ASCII letters and digits that [`payload_anchor`] returns.
const MIN_PAYLOAD_ANCHOR_LEN: usize = 3;

/// The JavaScript that the scan's payloads run.
fn js_calls() -> impl Iterator<Item = &'static str> {
    use crate::payload::{XSS_JAVASCRIPT_PAYLOADS, XSS_JAVASCRIPT_PAYLOADS_SMALL};
    let lists = XSS_JAVASCRIPT_PAYLOADS_SMALL.iter();
    let lists = lists.chain(XSS_JAVASCRIPT_PAYLOADS);
    lists.chain(crate::payload::synthesis::JS_FUNCS).copied()
}

/// The part of a payload an output encoder leaves alone: the scan's own
/// class/id marker when one of the payload's forms carries it, otherwise the
/// longest run of ASCII letters and digits in any of them. Entity-, percent-
/// and JS-escaping all rewrite punctuation and keep these bytes, so finding
/// the anchor in an attribute value means the payload came back there in
/// *some* encoding.
///
/// `variants` are the payload and its decoded forms ([`payload_variants`]): an
/// encoder variant spells the marker only once decoded.
///
/// A payload written without ASCII letters is known by its longest other word.
/// Empty when there is none.
fn payload_anchor(variants: &[String]) -> &str {
    for marker in [
        crate::scanning::markers::class_marker(),
        crate::scanning::markers::id_marker(),
    ] {
        if let Some((v, at)) = variants
            .iter()
            .find_map(|v| v.find(marker).map(|at| (v, at)))
        {
            return &v[at..at + marker.len()];
        }
    }
    let longest = |in_word: fn(char) -> bool| {
        variants
            .iter()
            .flat_map(move |v| v.split(move |c: char| !in_word(c)))
            .max_by_key(|run| run.len())
            .unwrap_or("")
    };
    let ascii = longest(|c| c.is_ascii_alphanumeric());
    if ascii.len() >= MIN_PAYLOAD_ANCHOR_LEN {
        return ascii;
    }
    longest(|c| !c.is_ascii() && c.is_alphanumeric())
}

#[derive(Debug, PartialEq, Eq)]
enum AttrEcho {
    /// The payload did not come back in this attribute value.
    Absent,
    /// It did, and the value is one a browser only stores or displays.
    Inert,
    /// It did, somewhere a browser (or a framework) acts on the value, or in
    /// an attribute this gate does not know.
    Live,
}

/// A payload as [`attr_echo`] looks for it.
struct Sent<'a> {
    echo: &'a Echo<'a>,
    /// Whether the attribute has quotes.
    is_quoted: bool,
    /// See [`payload_variants`].
    variants: &'a [String],
    /// See [`payload_anchor`].
    anchor: &'a str,
    read_back_is_live: bool,
}

/// Verdict for one attribute value, given as the raw bytes between its quotes.
///
/// `raw_hit` says a payload variant occurs byte-exact inside the value. An
/// echo the server encoded is looked for as well, because the positions that
/// stay live are exactly the ones where the browser undoes the encoding before
/// using the value: an event handler, `srcdoc`, a URL.
fn attr_echo(element: &str, name: &str, raw_value: &str, sent: &Sent, raw_hit: bool) -> AttrEcho {
    let &Sent {
        echo,
        is_quoted,
        variants,
        anchor,
        read_back_is_live,
    } = sent;
    let name = name.to_ascii_lowercase();
    let url_valued = URL_VALUED_ATTRS
        .iter()
        .any(|n| name.as_bytes().eq_ignore_ascii_case(n))
        || ANIMATED_URL_ATTRS.contains(&name.as_str());
    let meta_content = name == "content" && element.eq_ignore_ascii_case("meta");
    let display_only = !url_valued
        && !meta_content
        && (DISPLAY_ONLY_ATTRS.contains(&name.as_str())
            || name.starts_with("aria-")
            || (name.starts_with("data-")
                && !ACTIVE_DATA_ATTR_PREFIXES
                    .iter()
                    .any(|p| name.starts_with(p))));

    if display_only {
        // The segmenter already proved the echo did not leave the value, and
        // an encoded copy in here is as inert as a verbatim one.
        return if raw_hit {
            AttrEcho::Inert
        } else {
            AttrEcho::Absent
        };
    }

    // The value as the browser holds it, then as a URL parser would read it:
    // percent-decoded, and form-decoded (`+` for a space, as a self-link built
    // from a submitted form carries it).
    let decoded = decode_html_entities(raw_value);
    let mut views: Vec<String> = Vec::with_capacity(3);
    if let Ok(url_decoded) = urlencoding::decode(&decoded)
        && url_decoded.as_ref() != decoded.as_str()
    {
        views.push(url_decoded.into_owned());
    }
    if let Some(form_decoded) = decode_form_urlencoded_like(&decoded) {
        views.push(form_decoded);
    }
    views.push(decoded);
    let decoded = &views[views.len() - 1];
    let exact = raw_hit
        || views
            .iter()
            .any(|view| variants.iter().any(|v| view.contains(v.as_str())));
    if !exact && !raw_value.contains(anchor) && !decoded.contains(anchor) {
        return AttrEcho::Absent;
    }
    if meta_content {
        // `<meta http-equiv=refresh content="0;url=…">` navigates, but no browser
        // takes it to a `javascript:` or `data:` URL.
        return AttrEcho::Inert;
    }
    if !url_valued {
        // An event handler, `srcdoc`, `style`, a framework directive, or a
        // name this gate has never heard of.
        let is_document = HTML_PARSED_ATTRS.contains(&name.as_bytes());
        let is_inert = match variants.first().filter(|_| is_document) {
            Some(payload) => is_inert_in_document(raw_value, payload),
            None if crate::parameter_analysis::mining::is_event_handler_attribute(&name) => {
                is_string_in_handler(decoded, variants) && is_data_in_handlers(echo)
            }
            None => is_quoted && is_data_of_attribute(echo, element, &name, decoded),
        };
        return match is_inert {
            true => AttrEcho::Inert,
            false => AttrEcho::Live,
        };
    }
    // URL-valued. An echo in an encoding this gate cannot undo has an unknown
    // position; a URL the page can read back is a DOM source; a value that
    // already opens an executable scheme runs whatever is appended to it.
    if !exact
        || (read_back_is_live
            && URL_READBACK_ELEMENTS
                .iter()
                .any(|e| element.as_bytes().eq_ignore_ascii_case(e)))
    {
        return AttrEcho::Live;
    }
    // The scheme is read after the browser drops leading spaces and control
    // characters. A character reference still standing where a scheme would
    // be (before any `/`, `?` or `#`) is one the decoder here does not know
    // (`&colon;`, `&Tab;`, `&#9;`, a reference with no `;`) and the browser
    // does, so the scheme cannot be ruled out.
    let head = decoded.trim_start_matches(|c: char| (c as u32) <= 0x20);
    let mut window = head.len().min(MAX_SCHEME_WINDOW);
    while !head.is_char_boundary(window) {
        window -= 1;
    }
    let head = &head[..window];
    let scheme_part = head.split(['/', '?', '#']).next().unwrap_or(head);
    // After a character that no scheme has, a reference makes none either.
    let may_be_scheme = |lead: &str| {
        lead.chars()
            .all(|c| c.is_ascii_alphanumeric() || c.is_ascii_control() || "+-.".contains(c))
    };
    let has_reference = scheme_part
        .split_once('&')
        .is_some_and(|(lead, _)| may_be_scheme(lead));
    if has_reference || decoded_is_dangerous_scheme(head) {
        return AttrEcho::Live;
    }
    // At the start of the value the echo *is* the URL, scheme included.
    let leads = views.iter().any(|view| {
        let view = view.trim_start_matches(|c: char| (c as u32) <= 0x20);
        variants.iter().any(|v| view.starts_with(v.as_str()))
    });
    if leads {
        return AttrEcho::Live;
    }
    AttrEcho::Inert
}

/// Whether `payload` does nothing in the document that a `srcdoc` with `value` holds.
fn is_inert_in_document(value: &str, payload: &str) -> bool {
    let document = decode_html_entities(value);
    let echo = Echo::new(&document, payload);
    let is_there = echo.raw_hits().iter().any(Option::is_some);
    is_there && echo.is_inert_everywhere()
}

/// Suppression gate that judges an echo **one occurrence at a time**, with a
/// forward HTML segmenter ([`crate::utils::html::segments`]) deciding where
/// each occurrence sits.
///
/// Every gate above asks whether *all* echoes share one context — all in
/// `<textarea>`, all in scripts, all in text. A page template that prints the
/// same value into a heading, an `<input value="…">` and a JavaScript string
/// is none of those, so `alert(1)` echoed there was reported even though each
/// of the three is inert. And [`raw_reflection_inert_in_text`] has to refuse
/// any payload carrying a quote, because its backward walk cannot tell text
/// from a quoted attribute value that contains a `>`.
///
/// An occurrence is inert when the segmenter places it wholly inside
///
/// * **text** — the tokenizer saw no tag in it, so nothing in it is markup;
/// * a **comment** that is not a conditional comment;
/// * a **raw-text element** a browser only displays
///   ([`INERT_RAW_TEXT_ELEMENTS`]);
/// * an **attribute value** a browser only stores (see [`attr_echo`]);
/// * a **string literal** of an executable inline script that parses, with no
///   backslash in the payload for the string to decode
///   ([`crate::scanning::js_context_verify::echo_is_string_data`]).
///
/// Anything else keeps the finding: an occurrence that crosses a segment
/// boundary (it opened a tag, closed a quote, ended an element or a comment),
/// one in a tag outside any value, in `<style>`, in a data block or an unclosed
/// script, and any trace of the payload after the point where the segmenter
/// stops.
///
/// Encoded echoes are checked where they matter: in attribute values a browser
/// acts on, [`attr_echo`] also looks for the payload entity- or
/// percent-encoded, and for its [`payload_anchor`] alone.
///
/// Scope, as for [`raw_reflection_inert_in_text`]:
///
/// * attack payloads only — the scan's class/id marker or a JavaScript sink
///   name. A reflection *probe* echoed as text is the signal the pipeline
///   needs and is never suppressed here;
/// * no template delimiter in any variant: those are live exactly in text;
/// * at least [`MIN_ESCAPED_ECHO_PAYLOAD_LEN`] bytes.
///
/// Asked through [`Echo::is_inert_everywhere`], which keeps the answer.
fn reflection_inert_at_every_occurrence(echo: &Echo) -> bool {
    use crate::scanning::js_context_verify as js;
    use crate::utils::html::segments::{SegmentKind, segments};

    let html = echo.body;
    if echo.payload.len() < MIN_ESCAPED_ECHO_PAYLOAD_LEN {
        return false;
    }
    let variants: Vec<String> = echo
        .variants()
        .iter()
        .filter(|v| !v.is_empty())
        .cloned()
        .collect();
    // Judged on the decoded forms too: the encoder variants of an attack
    // payload (`&#x0027;&#x0020;onerror…`, `%27%20onerror…`) spell neither the
    // marker nor a sink name literally.
    let attack_shaped = variants.iter().any(|v| {
        v.contains(crate::scanning::markers::class_marker())
            || v.contains(crate::scanning::markers::id_marker())
            || js::payload_carries_js_sink(v)
            // Without the name of a function: `window[atob('YWxlcnQ=')](1)`.
            || js_calls().any(|call| v.contains(call))
    });
    if !attack_shaped {
        return false;
    }
    let anchor = payload_anchor(&variants);
    if anchor.is_empty() {
        return false;
    }
    if variants
        .iter()
        .any(|v| TEMPLATE_DELIMITERS.iter().any(|d| v.contains(d)))
    {
        return false;
    }
    let url_payload = variants.iter().any(|v| decoded_is_dangerous_scheme(v));
    // An XML document is not tokenized this way (no raw-text elements).
    // Callers keep XML content types away; this catches one served as HTML.
    if html
        .trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
        .starts_with("<?xml")
    {
        return false;
    }
    // Every byte-exact occurrence of every variant, in document order.
    let mut occurrences: Vec<(usize, usize, usize)> = Vec::new();
    for (index, v) in variants.iter().enumerate() {
        let mut from = 0;
        while let Some(at) = find_str(html, v, from) {
            if occurrences.len() >= MAX_PAYLOAD_OCCURRENCES {
                // Couldn't vet them all — keep the finding.
                return false;
            }
            occurrences.push((at, at + v.len(), index));
            from = next_char_boundary(html, at + 1);
        }
    }
    if occurrences.is_empty() {
        return false;
    }
    occurrences.sort_unstable();
    // The payload produced a sink call in a script: that is evidence, not an
    // inert echo.
    if variants
        .iter()
        .any(|v| js::has_js_context_evidence(v, html))
    {
        return false;
    }
    // When the anchor is the scan's own marker, every copy of it has to be
    // accounted for: one that is not part of a vetted occurrence is the
    // payload come back in another form (quotes stripped, say), and that copy
    // may sit in a tag.
    let marker_anchor = crate::scanning::markers::carries_scan_marker(anchor);
    let mut anchors_placed = 0usize;
    let sinks = std::cell::OnceCell::new();
    let harm = js::Harm::of(&variants);
    let reaches_sink = |variable: &str| {
        sinks
            .get_or_init(|| js::PageSinks::of(page_scripts(html)))
            .have(variable, harm)
    };

    let mut next = 0;
    for segment in segments(html) {
        // A server that removes quotes writes the rest between two of its own, and
        // the payload seems to be there whole.
        if matches!(segment.kind, SegmentKind::AttrValue { .. })
            && let Some(quote) = segment.start.checked_sub(1).map(|at| html.as_bytes()[at])
            && matches!(quote, b'"' | b'\'')
        {
            let end = segment.end + usize::from(html.as_bytes().get(segment.end) == Some(&quote));
            for hit in occurrences[next..].iter_mut() {
                if hit.0 >= segment.end.max(segment.start) {
                    break;
                }
                if hit.0 + 1 == segment.start && hit.1 <= end {
                    *hit = (segment.start, hit.1.min(segment.end), hit.2);
                }
            }
        }
        // An occurrence that starts before this segment sits in markup
        // structure: a tag name, an attribute name, the space between
        // attributes, a bogus comment.
        if occurrences.get(next).is_some_and(|o| o.0 < segment.start) {
            return false;
        }
        let first = next;
        let mut ended = 0;
        while let Some(hit) = occurrences.get(next).filter(|o| o.0 < segment.end) {
            if hit.1 > segment.end {
                // It runs past the end of the segment, so it closed it.
                if !is_end_of_inert_text(&segment.kind, &html[segment.end..hit.1]) {
                    return false;
                }
                ended = 1;
            }
            next += 1;
        }
        // Nothing in front of the end tag has run, and nothing is behind it.
        let hits = &occurrences[first..next - ended];
        let body = &html[segment.start..segment.end];
        match segment.kind {
            SegmentKind::Text => {}
            // The segmenter gave up from here on. That only matters if the
            // payload came back in this part, in any encoding.
            SegmentKind::Unparsed => {
                if !hits.is_empty() || body.contains(anchor) {
                    return false;
                }
            }
            // The segmenter ends a comment where the tokenizer does, so an
            // occurrence wholly inside one did not close it. Two kinds of
            // comment are read by something: a conditional comment (old
            // Internet Explorer parsed its body) and a Knockout virtual
            // element (`<!-- ko text: expr -->`, evaluated as a binding).
            SegmentKind::Comment => {
                let lead = body.trim_start();
                let read_by_something = ["[if", "ko ", "/ko"].iter().any(|open| {
                    lead.get(..open.len())
                        .is_some_and(|l| l.eq_ignore_ascii_case(open))
                });
                if read_by_something && (!hits.is_empty() || body.contains(anchor)) {
                    return false;
                }
            }
            SegmentKind::AttrValue { element, name } => {
                let raw_hit = !hits.is_empty();
                let sent = Sent {
                    echo,
                    is_quoted: html[..segment.start].ends_with(['"', '\'']),
                    variants: &variants,
                    anchor,
                    read_back_is_live: echo.read_back_is_live,
                };
                let verdict = attr_echo(element, name, body, &sent, raw_hit);
                if verdict == AttrEcho::Live {
                    return false;
                }
                // The marker as a `class` / `id` value of its own, outside any
                // verbatim copy: the payload's `class=…` became an attribute,
                // so the handler next to it did too.
                if marker_anchor
                    && (name.eq_ignore_ascii_case("class") || name.eq_ignore_ascii_case("id"))
                    && body.matches(anchor).count()
                        != hits
                            .iter()
                            .map(|h| html[h.0..h.1].matches(anchor).count())
                            .sum::<usize>()
                {
                    return false;
                }
            }
            SegmentKind::RawText {
                element,
                open_tag,
                closed,
            } => {
                let is_script = element.eq_ignore_ascii_case("script");
                if !hits.is_empty() {
                    let inert = if is_script {
                        // The script may go to the URL it keeps.
                        !url_payload
                            && closed
                            && js::open_tag_is_javascript(open_tag)
                            && variants.iter().enumerate().all(|(index, v)| {
                                !hits.iter().any(|h| h.2 == index)
                                    || (!v.contains('\\')
                                        && js::echo_is_string_data(
                                            body,
                                            without_removed_quotes(html, v),
                                            reaches_sink,
                                        ))
                            })
                    } else {
                        INERT_RAW_TEXT_ELEMENTS
                            .iter()
                            .any(|e| element.eq_ignore_ascii_case(e))
                    };
                    if !inert {
                        return false;
                    }
                }
                // In a script, a marker outside every vetted occurrence is a
                // transformed copy. The page's own copy for its code is one, with
                // the characters escaped that would end the string.
                if marker_anchor && is_script {
                    let vetted: usize = occurrences[first..next]
                        .iter()
                        .map(|h| html[h.0..h.1.min(segment.end)].matches(anchor).count())
                        .sum();
                    if body.matches(anchor).count() != vetted
                        && !(closed
                            && hits.is_empty()
                            && !url_payload
                            && js::open_tag_is_javascript(open_tag)
                            && js::echo_is_escaped_string_data(
                                body,
                                anchor,
                                &variants,
                                reaches_sink,
                            ))
                    {
                        return false;
                    }
                }
            }
        }
        if marker_anchor {
            anchors_placed += body.matches(anchor).count();
        }
    }
    // Occurrences left over lie in markup the segmenter consumed last (a
    // trailing tag). So does a marker no segment held: it is in a tag name, an
    // attribute name or between attributes.
    if marker_anchor && html.matches(anchor).count() != anchors_placed {
        return false;
    }
    next == occurrences.len()
}

/// Whether `rest`, the part of a payload behind a segment that it is in, is no more than
/// the end tag of an element whose content does not run.
fn is_end_of_inert_text(kind: &crate::utils::html::segments::SegmentKind, rest: &str) -> bool {
    use crate::scanning::js_context_verify as js;
    use crate::utils::html::segments::SegmentKind;
    let SegmentKind::RawText {
        element, open_tag, ..
    } = kind
    else {
        return false;
    };
    let runs = element.eq_ignore_ascii_case("script") && js::open_tag_is_javascript(open_tag);
    let name = rest.strip_prefix("</").and_then(|r| r.strip_suffix('>'));
    !runs && name.is_some_and(|name| name.trim_end().eq_ignore_ascii_case(element))
}

/// `payload` without the quotes at both its ends, if the server removes them: `html` has
/// it without them too. The ones around the other copies are the page's own then.
fn without_removed_quotes<'a>(html: &str, payload: &'a str) -> &'a str {
    let inner = ['"', '\'']
        .iter()
        .find_map(|&quote| payload.strip_prefix(quote)?.strip_suffix(quote))
        .filter(|inner| !inner.is_empty());
    match inner {
        Some(inner) if html.matches(inner).count() > html.matches(payload).count() => inner,
        _ => payload,
    }
}

/// Verdict for ONE occurrence of an escaped payload: can a browser still make
/// it do something?
///
/// The payload's own bytes are already neutralised at this point — it surfaced
/// only after undoing the server's escaping, so it cannot close a quote, open a
/// tag, or add an attribute where it landed. Three positions survive that:
///
/// * the **scheme position** of a URL-valued attribute, where the value the
///   payload starts *is* the URL (`href="javascript:…"`),
/// * anywhere inside a URL-valued attribute whose value already opens an
///   executable scheme (`href="data:text/html,…"` — the browser decodes the
///   entities into the executed document),
/// * an [`HTML_PARSED_ATTRS`] value (`<iframe srcdoc="&lt;svg onload=…&gt;">`),
///   which is parsed as markup after decoding,
/// * any position in a [`URL_READBACK_ELEMENTS`] URL (`<script src="…?q=…">`),
///   whose own code can read the URL back as a DOM source.
///
/// Mid-URL positions — the query/path of a self-link, canonical link or meta
/// refresh target — are inert: the escaped bytes stay inside the query string
/// of a relative URL. That is the shape behind the `[R] reflected after
/// URL/form decoding` false positives on `self_link`, `search_shell`,
/// `meta_refresh`, `redirect_relative`, `data_attribute` and `url_encoded_echo`.
///
/// An unresolvable backwalk (`None`) keeps the finding. `one_word` is for an echo that
/// [`is_one_word`].
fn escaped_occurrence_is_inert(
    bytes: &[u8],
    at: usize,
    read_back_is_live: bool,
    one_word: bool,
) -> bool {
    if occurrence_is_in_html_parsed_attr(bytes, at) {
        return false;
    }
    // The name of an element, which no attribute follows.
    if one_word && at > 0 && bytes[at - 1] == b'<' {
        return true;
    }
    // Checked before the URL-attribute rules, and independently of them:
    // `occurrence_is_in_url_attr` answers on the NEAREST `=`, which for a
    // position inside a URL's query string is that query parameter's own `=`
    // (`src="/boot.js?msg=HERE"` reads the name `boot.js?msg`), so a mid-URL
    // occurrence never reaches the `Some(true)` arm below.
    if read_back_is_live
        && enclosing_tag_name(bytes, at).is_some_and(|tag| {
            URL_READBACK_ELEMENTS
                .iter()
                .any(|e| tag.eq_ignore_ascii_case(e))
        })
    {
        return false;
    }
    match occurrence_is_in_url_attr(bytes, at) {
        Some(false) => true,
        None => false,
        Some(true) => {
            (one_word || !scheme_at_url_attr_value_start(bytes, at))
                && !url_attr_value_opens_executable(bytes, at)
        }
    }
}

/// Whether an [`HTML_PARSED_ATTRS`] value has the payload once it is decoded.
pub(super) fn is_in_srcdoc(echo: &Echo) -> bool {
    use crate::utils::html::segments::{SegmentKind, segments};
    let parsed = |name: &str| {
        HTML_PARSED_ATTRS
            .iter()
            .any(|n| name.as_bytes().eq_ignore_ascii_case(n))
    };
    HTML_PARSED_ATTRS
        .iter()
        .any(|name| find_ascii_case_insensitive(echo.body.as_bytes(), 0, name).is_some())
        && segments(echo.body).any(|segment| {
            matches!(segment.kind, SegmentKind::AttrValue { name, .. } if parsed(name)) && {
                let document = decode_html_entities(&echo.body[segment.start..segment.end]);
                echo.variants()
                    .iter()
                    .any(|v| document.contains(v.as_str()))
            }
        })
}

/// Whether the payload is a tag that came back, escaped for the string only
/// (`\u003csvg`, `<\/script>`), in the value of a variable that a script of the page
/// writes as HTML: `var term = "…"; el.innerHTML = "Results for " + term;`.
fn is_in_written_string(echo: &Echo) -> bool {
    use crate::scanning::{js_context_verify as js, markers, written_string};

    let mut own = [markers::class_marker(), markers::id_marker()].into_iter();
    let Some(marker) = own.find(|marker| echo.payload.contains(marker)) else {
        return false;
    };
    let scripts: Vec<_> = page_scripts(echo.body).collect();
    if !scripts.iter().any(|script| script.contains(marker)) {
        return false;
    }
    let variants = echo.variants().iter().map(String::as_str);
    let tags: Vec<_> = variants.filter(|v| v.contains('<')).collect();
    let sinks = std::cell::OnceCell::new();
    !tags.is_empty()
        && scripts.iter().any(|script| {
            js::variables_with(script, marker, &tags).any(|variable| {
                sinks
                    .get_or_init(|| js::PageSinks::of(scripts.iter().copied()))
                    .write_as_markup(variable)
            })
        })
        // The names alone do not say what comes between the string and the sink.
        && written_string::follow(echo.body, &scripts, echo.payload) != written_string::Outcome::Harmless
}

/// Shortest payload [`is_escaped_echo`] trusts [`escaped_echo_is_inert`] on. A
/// handful of bytes (`"`, `'>`, `-->`) occurs incidentally in any decoded view
/// of a real page, so a whole-payload match on one proves nothing about the
/// server. Every payload the DOM and reflection catalogs generate is
/// comfortably longer than this.
const MIN_ESCAPED_ECHO_PAYLOAD_LEN: usize = 8;

/// True when `payload` came back in `html` only after a **pure escaping**
/// transform: the server echoed our exact bytes modulo output escaping (HTML
/// character references or percent-escapes), so a browser renders them as
/// literal text and the payload cannot form markup, cross an attribute
/// boundary, or navigate a scheme.
///
/// Every way the echo could still be live, or could fail to be *our* echo,
/// returns `false`:
///
/// * **Raw presence** — a variant present byte-exact anywhere is a raw echo,
///   which `classify_reflection` already owns.
/// * **Sanitizer-stripped output** — a whitelisting sanitizer *removes* markup
///   instead of escaping it, so the payload never surfaces whole in any decoded
///   view. This is what keeps a late whitelisted verifier (the
///   `<a href=javascript:>` class) from being budgeted away.
/// * **Truncated / partial echo** — same reason: the match must cover the whole
///   payload, never a prefix.
/// * **`+`-to-space form decoding only** — a decoded view is considered only
///   when it genuinely un-escaped a structural character (`<`, `>`, `"`, `'`);
///   a whitespace substitution neutralises nothing.
/// * **Event-handler (`on*=`) context** — the HTML parser decodes character
///   references while building the attribute value and *then* hands it to the
///   JS engine, so an escaped echo there executes.
/// * **Framework innerHTML sink** — a `v-html` / `ng-bind-html` /
///   `[innerHTML]` / Knockout `data-bind="html: …"` binding decodes the
///   entities and assigns the result to `innerHTML` at runtime. Detected by
///   reusing [`crate::parameter_analysis::mining::detect_framework_html_sink`]
///   on the decoded views, keeping the recognised-sink set in one place.
/// * **A live landing site** — see [`escaped_occurrence_is_inert`]: URL scheme
///   position, an already-executable URL, or an HTML-parsed `srcdoc` value.
/// * **Unrelated output** — the payload has to be there.
///
/// Its two callers, [`is_inert_encoded_reflection`] and [`is_escaped_echo`],
/// trust it on different payloads. Asked through
/// [`Echo::is_inert_when_escaped`], which keeps the answer for both.
fn escaped_echo_is_inert(echo: &Echo) -> bool {
    let (payload, variants) = (echo.payload, echo.variants());

    // (a) A byte-exact variant anywhere is a raw echo, not an escaped one.
    if variants
        .iter()
        .zip(echo.raw_hits())
        .any(|(v, hit)| !v.is_empty() && hit.is_some())
    {
        return false;
    }

    // (b) Event-handler context: entities decode before the JS engine runs. So do
    //     the escapes of a string that a script writes.
    let runs = echo.in_event_handler() && !is_data_in_handlers(echo);
    if runs || echo.in_written_string() {
        return false;
    }

    // (c) Decoded views. The set has to cover at least the lattice
    //     `classify_reflection` matched on, or the gate cannot vet the very
    //     reflection that produced the finding.
    //
    //     A view is only evidence of *server escaping* when undoing it actually
    //     neutralised something. Two rules, because the danger differs:
    //
    //     * A payload that carries its own structural characters (`<`, `>`,
    //       quotes) can be reflected LIVE with only its harmless bytes encoded
    //       (`"><svg%20onload=alert(1)>`): the tag is already in the markup and
    //       percent-decoding merely restores a space. Requiring the decode to
    //       un-escape a structural character somewhere in the body is what
    //       tells that apart from a genuinely escaped echo — and it is what
    //       keeps a `+`→space form decode, which neutralises nothing at all,
    //       from ever counting.
    //     * A payload with NO structural characters of its own (a fully
    //       entity- or percent-encoded payload, `javascript:…`, a bare
    //       attribute-injection shape) cannot form markup wherever it lands, so
    //       that comparison has nothing to measure and would reject every view.
    //       Its live positions — raw presence in an attribute, an event
    //       handler, a URL scheme position — are checked separately in (a),
    //       (b) and (e). The `+`→space form decode stays gated for it too: a
    //       whitespace substitution is never evidence of escaping.
    let payload_is_structural = payload.contains(['<', '>', '"', '\'']);
    // Each with the text that was percent-decoded, if it was.
    let html_text = echo.html().map(|view| view.text.as_str());
    let mut views: Vec<_> = [
        (echo.url(), Some(echo.body)),
        (echo.html_url(), html_text),
        (echo.html(), None),
    ]
    .into_iter()
    .filter_map(|(view, source)| Some((view?, source)))
    .filter(|(view, _)| !payload_is_structural || view.unescaped_structure)
    .collect();
    // `+` for a space is no escaping, unless the rest is escaped as well.
    let mut form = echo.form();
    let mut only_words = false;
    if let Some(view) = form.filter(|view| !view.unescaped_structure) {
        let hits = variants.iter().zip(&view.hits);
        only_words = !payload_is_structural
            && hits
                .filter_map(|(v, hit)| Some((v, (*hit)?)))
                .any(|(v, at)| {
                    !v.is_empty()
                        && is_one_word(PercentSource::new(echo.body).range(at, at + v.len()))
                });
        form = form.filter(|_| only_words);
    }
    views.extend(form.map(|view| (view, Some(echo.body))));
    let form = form.filter(|_| only_words);

    // (d) Framework innerHTML sink: the binding decodes the entities and
    //     assigns the result to `innerHTML`, so an escaped tag payload landing
    //     inside one is live. In a decoded view it surfaces as real bytes
    //     inside the sink attribute value, where the mining parser helper
    //     (single source of truth for the sink set) finds it.
    for (view, _) in &views {
        for (v, hit) in variants.iter().zip(&view.hits) {
            if v.is_empty() || hit.is_none() {
                continue;
            }
            if crate::parameter_analysis::mining::detect_framework_html_sink(&view.text, v)
                .is_some()
            {
                return false;
            }
        }
    }

    // (e) The whole payload must surface in such a view, and every occurrence
    //     must sit somewhere a browser can do nothing with it.
    let mut surfaced = false;
    for (view, source) in &views {
        let decoded = view.text.as_str();
        for (v, &hit) in variants.iter().zip(&view.hits) {
            if v.is_empty() {
                continue;
            }
            let mut sent = source.map(PercentSource::new);
            let mut next = hit;
            let mut scanned = 0usize;
            while let Some(abs) = next {
                scanned += 1;
                if scanned > MAX_PAYLOAD_OCCURRENCES {
                    // Couldn't fully vet the occurrences — fail toward "not a
                    // provably inert echo".
                    return false;
                }
                let one_word =
                    (sent.as_mut()).is_some_and(|sent| is_one_word(sent.range(abs, abs + v.len())));
                if !one_word && form.is_some_and(|form| std::ptr::eq(form, *view)) {
                    return false;
                }
                let live = echo.read_back_is_live;
                if !escaped_occurrence_is_inert(decoded.as_bytes(), abs, live, one_word) {
                    return false;
                }
                surfaced = true;
                next = find_str(decoded, v, next_char_boundary(decoded, abs + 1));
            }
        }
    }
    surfaced
}

/// True when a reflection that `classify_reflection` matched only after
/// decoding the whole response body is an inert *encoded echo* — the server
/// escaped its own output and a browser renders the bytes literally, so the
/// reflection cannot form markup, an attribute break-out, or an executable
/// scheme.
///
/// The narrow, non-tag scope of [`escaped_echo_is_inert`]: quote /
/// attribute-value / scheme break-outs, with no length floor (these payloads
/// are the short ones). Tag payloads go through [`is_escaped_echo`] instead,
/// which applies the length floor.
fn is_inert_encoded_reflection(echo: &Echo) -> bool {
    !echo.variants().iter().any(|v| v.contains(['<', '>'])) && echo.is_inert_when_escaped()
}

/// The wide scope of [`escaped_echo_is_inert`]: tag payloads included, with the
/// [`MIN_ESCAPED_ECHO_PAYLOAD_LEN`] floor.
///
/// Two callers, both of which want exactly "did the server hand our exact
/// payload back, escaped?":
///
/// * the report gate ([`is_in_safe_context_decoded`]), where a provably inert
///   echo is not a finding;
/// * the scan phases' recall-preserving early exits (the DOM phase's
///   [`crate::scanning::INERT_ECHO_BUDGET`] and the reflection phase's
///   [`crate::scanning::REFLECTION_INERT_ECHO_BUDGET`]), which need to see the
///   transformed-but-inert echoes `classify_reflection` deliberately reports as
///   "no reflection" — without them a uniformly escaping endpoint, the single
///   most common shape on the web, advances no budget at all and the phase runs
///   its entire catalog against a body that can never verify.
///
/// Budget callers must additionally exclude 4xx responses: a WAF block page
/// that echoes the payload is a *block*, and a later payload variant may still
/// get through (the same reasoning that scopes
/// [`crate::scanning::BLOCKED_STREAK_LIMIT`] to 5xx).
pub(crate) fn is_escaped_echo(echo: &Echo) -> bool {
    echo.payload.len() >= MIN_ESCAPED_ECHO_PAYLOAD_LEN && echo.is_inert_when_escaped()
}

/// Whether `text`, which `page` shows as it is, has all that matters in it encoded, and
/// stands nowhere that the browser decodes it to some use.
fn is_shown_encoded(page: &str, text: &str) -> bool {
    payload_is_fully_entity_encoded(text)
        && !html_entity_reflection_in_unsafe_context(page, &[text.to_string()])
        || payload_is_fully_url_encoded(text)
            && !url_encoded_payload_reflects_in_unsafe_url_context(page, text)
}

/// Determine if payload is reflected in any normalization variant.
pub(crate) fn classify_reflection(resp_text: &str, payload: &str) -> Option<ReflectionKind> {
    Echo::new(resp_text, payload).kind()
}

fn classify_echo(echo: &Echo) -> Option<ReflectionKind> {
    let (resp_text, payload) = (echo.body, echo.payload);
    // Direct match first (fast path — avoids payload_variants allocation)
    if echo.payload_at().is_some() {
        // False-positive guard: when the payload is itself HTML-entity
        // encoded (e.g. `&#x003c;br&#x003e;`, `&lt;script&gt;alert(1)&lt;/script&gt;`)
        // and the response reflects that exact encoded form, the reflection
        // is functionally equivalent to the server having entity-escaped its
        // output — both render as literal text in HTML body / non-event
        // attribute context rather than as executable markup. Reuse the same
        // safe-context heuristic the entity-decoded path below applies so
        // these reflections do not surface as [R] noise. Keep the finding
        // when the reflection lands in a context where entity escaping is
        // not sufficient (event-handler attributes, `<script>` / `<style>`
        // raw-text bodies).
        //
        // Same FP guard for percent-encoded payloads: `%3C` etc. survive
        // HTML/JS/CSS parsing as literal text — no parser decodes percent
        // encoding inside its tokens. The only execution path is when the
        // payload lands inside a URL-valued attribute and decodes to an
        // executable URL scheme (`javascript:`, `data:text/html`, etc.).
        if is_shown_encoded(resp_text, payload) {
            return None;
        }
        // Fullwidth-unicode payloads (`unicode` adaptive encoder, e.g.
        // `＜br＞` made of U+FF1C/U+FF1E) reflected verbatim are inert in
        // every browser context: those codepoints are never normalized to
        // ASCII `<>` by any parser, so they can't start a tag or escape
        // an attribute. Demote unconditionally — there is no analogue to
        // the URL-scheme exception here.
        if payload_is_fully_fullwidth_encoded(payload) {
            return None;
        }
        // `base64` / `zwsp` encoder output echoed verbatim: inert too, and the
        // scheme-aware gates key on the plain payload, so they never fire.
        if payload_is_inert_encoder_output(payload) {
            return None;
        }
        return Some(ReflectionKind::Raw);
    }

    // Non-raw payload variant present directly in the raw response — the
    // server applied URL or HTML-entity decoding before reflecting. Without
    // this fast path the entity-decoded check below would wrongly classify
    // a server-side URL-decoded reflection (response holds the raw form)
    // as `HtmlEntityDecoded` and then suppress it as safe escape, hiding a
    // genuine reflection. `skip(1)` skips the original payload (already
    // handled by the raw-match fast path above).
    // One that was encoded more often than the server decodes is still encoded.
    let hits = echo.variants().iter().zip(echo.raw_hits()).skip(1);
    let mut decoded = hits.filter_map(|(variant, hit)| hit.map(|_| variant));
    if let Some(first) = decoded.next() {
        let is_live = |variant: &String| !is_shown_encoded(resp_text, variant);
        let any_live = is_live(first) || decoded.any(is_live);
        return any_live.then_some(ReflectionKind::UrlDecoded);
    }

    // `html()` is `None` when entity decoding changes nothing: a match there
    // would really be a raw match.
    if echo.html().is_some_and(|view| view.holds_variant()) {
        // The payload only appears after HTML-entity decoding — the server
        // applied entity escaping to the reflection. In ordinary HTML body
        // / attribute-value context, the browser will keep the entities as
        // literal characters and the payload cannot escape into executable
        // code. We demote (return `None`) for those reflections so they no
        // longer surface as R Info findings, mirroring the established rule
        // that a properly escaped reflection is not a vulnerability.
        //
        // We keep the finding only when the entity-encoded reflection lands
        // in an HTML event-handler attribute value (`on*=…`), the one context
        // where the browser decodes the entities while building the value
        // *before* handing it to the JS parser. `<script>` / `<style>`
        // raw-text content does NOT decode HTML entities (the JS/CSS
        // tokenizers leave `&quot;` as literal bytes), so an entity-escaped
        // reflection there is inert — see
        // `html_entity_reflection_in_unsafe_context`. A framework that writes the
        // attribute to `innerHTML` runs a tag the same way.
        if echo.in_event_handler() || echo.in_framework_sink() {
            return Some(ReflectionKind::HtmlEntityDecoded);
        }
        // Fall through: check URL-decoded variants — an entity-escape on
        // one occurrence does not rule out a different reflection point
        // reached via URL decoding alone.
    }

    if echo.in_written_string() {
        return Some(ReflectionKind::ScriptString);
    }

    // Each of these views exists only when it holds a variant.
    // Check URL decoded version of raw
    if echo.url().is_some() {
        return Some(ReflectionKind::UrlDecoded);
    }

    // Check URL decoded version of HTML decoded
    if echo.html_url().is_some() {
        return Some(ReflectionKind::HtmlThenUrlDecoded);
    }

    if echo.form().is_some() {
        return Some(ReflectionKind::UrlDecoded);
    }

    if echo.html_form().is_some() {
        return Some(ReflectionKind::HtmlThenUrlDecoded);
    }

    // Case-folded marker fallback: when none of the byte-exact variants
    // match, but the payload carries a Dalfox marker that survived the
    // round-trip under ASCII case-folding (e.g. a server that uppercases
    // everything before reflecting), treat the response as a reflection.
    //
    // The dynamic markers are `dlx` + 8 random hex digits — case-folded
    // they remain unique to this scan, so finding the marker in the
    // lowercased response is a strong "this came from our payload" signal.
    // Without this fallback, endpoints like xssmaze `obfuscation/level2`
    // (`query.upcase`) and `casemanip/level3` (alpha case swap) escape
    // every reflection check above and produce zero findings.
    if marker_case_fold_reflected(resp_text, payload) {
        return Some(ReflectionKind::Raw);
    }

    None
}

/// True when the payload embeds a Dalfox marker (class/id, dynamic or legacy)
/// and that marker appears in `resp_text`, in exact case or under ASCII
/// case-folding.
///
/// The markers are `dlx` + 8 random hex digits (plus the legacy `dalfox`),
/// unique to this scan, so their presence is a strong "this reflection came
/// from our payload" signal even when the server *transformed* the payload so
/// that no byte-exact variant of the whole string survives — a one-shot angle
/// filter turning `<<svg class=dlx… onload=…>>` into `<svg class=dlx… onload=…>`
/// being the motivating case. Unlike [`marker_case_fold_reflected`], this does
/// not bail when the marker is already present in exact case: it is the reflection
/// pre-gate for the DOM-verification path, whose evidence check
/// ([`check_dom_verification::classify_dom_evidence`]) independently proves the
/// marker landed on a real, sink-carrying element (issue #1118), so an inert
/// echo of the marker as plain text still yields no finding.
pub(crate) fn payload_marker_present(resp_text: &str, payload: &str) -> bool {
    let candidates: [&str; 3] = [
        crate::scanning::markers::class_marker(),
        crate::scanning::markers::id_marker(),
        "dalfox",
    ];
    candidates
        .iter()
        .filter(|m| payload.contains(**m))
        .any(|m| ascii_ci_contains(resp_text, m))
}

/// True when the payload embeds a Dalfox marker (class/id, dynamic or
/// legacy) and that marker appears in `resp_text` only after ASCII
/// case-folding. Used as a last-chance reflection signal for servers
/// that uppercase / lowercase every reflected byte (xssmaze
/// `obfuscation/level2`, `casemanip/level3`) where every other variant
/// check still produces a byte-exact mismatch.
///
/// The fallback intentionally returns `false` whenever any carried
/// marker is already present in `resp_text` under exact case: the
/// standard reflection-variant paths above will have already fired (or
/// can be reached by callers via `has_marker_evidence`) and we should
/// not double-classify the same response as a case-folded reflection.
fn marker_case_fold_reflected(resp_text: &str, payload: &str) -> bool {
    let class_marker = crate::scanning::markers::class_marker();
    let id_marker = crate::scanning::markers::id_marker();
    let candidates: [&str; 3] = [class_marker, id_marker, "dalfox"];

    // Cheap reject — fast-fail before touching response bytes when the
    // payload carries no marker at all. classify_reflection runs once
    // per payload variant per response, so the hot-path cost of this
    // fallback must stay near a few substring scans on payload itself.
    let mut carried: [&str; 3] = [""; 3];
    let mut carried_len = 0usize;
    for marker in &candidates {
        if payload.contains(*marker) {
            carried[carried_len] = *marker;
            carried_len += 1;
        }
    }
    if carried_len == 0 {
        return false;
    }

    // Same-case marker already in response — let the standard
    // reflection / marker-evidence paths handle it and avoid
    // re-classifying as case-folded.
    for marker in carried[..carried_len].iter() {
        if find_str(resp_text, marker, 0).is_some() {
            return false;
        }
    }

    carried[..carried_len]
        .iter()
        .any(|m| ascii_ci_contains(resp_text, m))
}

/// True iff `needle` appears in `haystack` under ASCII case-fold.
fn ascii_ci_contains(haystack: &str, needle: &str) -> bool {
    find_ascii_case_insensitive(haystack.as_bytes(), 0, needle.as_bytes()).is_some()
}

/// The pages found to show what is stored through `param` (see
/// [`stored_pages`]). Without any, SXSS check URLs with priority:
/// 1. --sxss-url (explicit, repeatable) -> each URL in order
/// 2. param.form_origin_url -> page where form was discovered
/// 3. param.form_action_url -> form action (GET to check stored output)
/// 4. target.url -> fallback
///
/// Deduplicates URLs to avoid redundant checks. The last three are guesses, and
/// left out after a while without a sign of the value ([`stored_pages::is_silent`]).
pub(crate) fn resolve_sxss_check_urls(
    target: &Target,
    param: &Param,
    args: &crate::engine_options::EngineOptions,
) -> Vec<url::Url> {
    if let Some(found) = param.stored.as_ref().and_then(|stored| stored.found()) {
        return found;
    }
    let mut seen = std::collections::HashSet::new();
    let mut urls = Vec::new();

    // 1. Explicit --sxss-url takes highest priority
    for u in args.sxss_url.iter().filter_map(|s| url::Url::parse(s).ok()) {
        if seen.insert(u.to_string()) {
            urls.push(u);
        }
    }

    // 2. form_origin_url - page where form was discovered
    if let Some(ref origin) = param.form_origin_url
        && let Ok(u) = url::Url::parse(origin)
    {
        let s = u.to_string();
        if seen.insert(s) {
            urls.push(u);
        }
    }

    // 3. form_action_url - form action endpoint (GET to check stored output)
    //
    // Destination-gated, unlike `--sxss-url` above: that one is the operator's
    // own choice and may point anywhere, while this is derived from the scanned
    // page's HTML. Fetching it carries the operator's headers and cookies, so it
    // has to clear the same bar as any other credentialed request -- the
    // target's own origin, or a same-host TLS upgrade of it.
    // `check_form_discovery_with` already refuses to record anything else; this keeps
    // the request-issuing side honest if that ever changes.
    if let Some(ref action) = param.form_action_url
        && let Ok(u) = url::Url::parse(action)
        && crate::utils::http::same_origin_or_tls_upgrade(&target.url, &u)
    {
        let s = u.to_string();
        if seen.insert(s) {
            urls.push(u);
        }
    }

    // 4. target.url as fallback
    {
        let s = target.url.to_string();
        if seen.insert(s) {
            urls.push(target.url.clone());
        }
    }
    let is_guess = |url: &url::Url| {
        let mut named = args.sxss_url.iter();
        !named.any(|given| url::Url::parse(given).is_ok_and(|given| given == *url))
    };
    urls.retain(|url| !(is_guess(url) && stored_pages::is_silent(param, url)));

    urls
}

/// Most uploaded-file URLs taken from one injection response.
const MAX_UPLOADED_FILE_URLS: usize = 4;

/// Under `--sxss`, where an upload's injection response says the stored file
/// now lives: its `Location` header, or a same-origin URL in the body that
/// ends in the uploaded filename (an HTML link, a JSON `"url"`). Empty unless
/// `param` targets a file part (see [`url_inject::multipart_file_target`]).
/// Same destination gate as `form_action_url`: these come from the target's
/// response and are fetched with the operator's credentials. `--include-url` /
/// `--exclude-url` apply too, so a response cannot name `/logout` as the file.
pub(crate) fn uploaded_file_urls(
    target: &Target,
    param: &Param,
    args: &crate::engine_options::EngineOptions,
    response_url: &url::Url,
    headers: &reqwest::header::HeaderMap,
    body: &str,
) -> Vec<url::Url> {
    if param.location != crate::parameter_analysis::Location::MultipartBody {
        return Vec::new();
    }
    let Some((part, is_filename_slot)) =
        crate::scanning::url_inject::multipart_file_target(target.data.as_deref(), &param.name)
    else {
        return Vec::new();
    };
    let mut refs: Vec<String> = headers
        .get(reqwest::header::LOCATION)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .into_iter()
        .collect();
    // A filename-slot injection uploads under the payload's name, so the body
    // holds no stable name to look for.
    if let Some(filename) = part.filename.filter(|f| !is_filename_slot && !f.is_empty()) {
        // A URL reference is at most this long; the backward scan for a token's
        // start is bounded by it, so a hostile body of run-together matches
        // can't make this O(n²).
        const MAX_REF_LEN: usize = 2048;
        let body = body.replace("\\/", "/"); // JSON-escaped slashes
        for (idx, _) in body.match_indices(filename.as_str()).take(4096) {
            let end = idx + filename.len();
            if body[end..]
                .chars()
                .next()
                .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
            {
                continue; // `a.png` inside `a.png.bak`
            }
            let mut window = idx.saturating_sub(MAX_REF_LEN);
            while window < idx && !body.is_char_boundary(window) {
                window += 1;
            }
            let start = body[window..idx]
                .char_indices()
                .rev()
                .find(|(_, c)| c.is_whitespace() || "\"'`<>()=,".contains(*c))
                .map_or(window, |(i, c)| window + i + c.len_utf8());
            let token = &body[start..end];
            // The filename must be a whole last segment: `/u/a.png`, not `/u/xa.png`.
            if token.len() == filename.len() || token[..token.len() - filename.len()].ends_with('/')
            {
                refs.push(token.to_string());
            }
            if refs.len() > MAX_UPLOADED_FILE_URLS {
                break;
            }
        }
    }
    let mut urls: Vec<url::Url> = Vec::new();
    for r in refs {
        let Ok(u) = response_url.join(&r) else {
            continue;
        };
        if u != *response_url
            && u != target.url
            && crate::utils::http::same_origin_or_tls_upgrade(&target.url, &u)
            && args.url_in_scope(u.as_str())
            && !urls.contains(&u)
        {
            urls.push(u);
        }
        if urls.len() >= MAX_UPLOADED_FILE_URLS {
            break;
        }
    }
    urls
}

/// `check_urls` plus `extra`, without duplicates.
pub(crate) fn with_extra_urls(
    mut check_urls: Vec<url::Url>,
    extra: Vec<url::Url>,
) -> Vec<url::Url> {
    for u in extra {
        if !check_urls.contains(&u) {
            check_urls.push(u);
        }
    }
    check_urls
}

/// Text handed back by the reflection check, tagged with whether a browser
/// would ever have rendered it as a document.
///
/// Nearly every reflection body is the server's real response, and consumers
/// may freely infer execution from it. The 3xx `Location:` vector is the
/// exception: browsers never render a redirect's body — only the `Location:`
/// header drives navigation — so that path returns a *stand-in* string that
/// merely contains the payload, purely so `classify_reflection` can still
/// record the R finding.
///
/// The distinction is a type-level invariant rather than a convention because
/// getting it wrong is silent and severe: a stand-in that happens to parse as
/// HTML will match the DOM-marker selector and mint a "Verified / High"
/// finding whose evidence no browser ever executed. Any consumer that infers
/// execution — DOM-marker evidence, AST sink analysis, user-facing PoC
/// evidence — must gate on [`ReflectionBody::renderable`].
#[derive(Debug, Clone)]
pub struct ReflectionBody {
    /// The text to match the payload against when classifying reflection.
    pub text: String,
    /// Whether `text` is the response body a browser would actually parse and
    /// render as a document. `false` for the 3xx `Location:` stand-in.
    pub renderable: bool,
    /// Whether the response was served as executable JavaScript
    /// (`application/javascript`, JSONP). Such a body runs as script and is
    /// never HTML-parsed, so HTML-parse-derived DOM evidence (markers,
    /// `javascript:` attributes, injected elements) found inside it is inert —
    /// only JS-context evidence confirms XSS. R→V upgraders that reuse this body
    /// must consult it (see the static V-upgrade in `scanning::mod`).
    pub js_content_type: bool,
}

impl ReflectionBody {
    /// A real response body: safe for execution-inferring consumers.
    fn rendered(text: String) -> Self {
        Self {
            text,
            renderable: true,
            js_content_type: false,
        }
    }

    /// Mark the body as served with an executable-JavaScript content-type.
    fn with_js_content_type(mut self, is_js: bool) -> Self {
        self.js_content_type = is_js;
        self
    }

    /// A stand-in for a 3xx `Location:` header value.
    ///
    /// Rendered as a plain status/header line rather than synthetic markup:
    /// the payload still appears verbatim (so `classify_reflection` records
    /// R), but the text is an honest description of what was observed instead
    /// of a fabricated document that never existed on the wire.
    fn redirect_location(status_code: u16, location: &str) -> Self {
        Self {
            text: format!("HTTP {} Location: {}", status_code, location),
            renderable: false,
            js_content_type: false,
        }
    }

    /// Borrow the text only when a browser would have rendered it.
    pub fn renderable_text(&self) -> Option<&str> {
        self.renderable.then_some(self.text.as_str())
    }
}

/// A 3xx with a `Location` is followed, not rendered, so a body echo there is
/// a reflection but never executes.
fn is_followed_redirect(resp: &reqwest::Response) -> bool {
    resp.status().is_redirection() && resp.headers().contains_key("location")
}

/// Status/header-level suppression gates every injection response must pass
/// before a reflection may be recorded from it.
///
/// Shared by the normal reflection branch and the `--sxss` branch of
/// [`fetch_injection_response`]. The `--sxss` branch used to apply
/// none of them, so a stored-XSS run reported reflections the plain run drops:
/// echoes into `application/json` / `text/csv` / nosniff `text/plain` bodies,
/// responses whose status the operator excluded with `--ignore-return`, and
/// path-injection echoes on redirects or non-markup content-types.
///
/// Returns `true` when the response must not produce a finding. Body-level
/// suppression (`should_suppress_path_reflection_with_body`) is applied
/// separately by the callers, once the body has been read.
fn injection_response_suppressed(
    status_code: u16,
    headers: &reqwest::header::HeaderMap,
    param: &Param,
    args: &crate::engine_options::EngineOptions,
) -> bool {
    // Skip processing if the status code is in the ignore_return list
    if !args.ignore_return.is_empty() && args.ignore_return.contains(&status_code) {
        return true;
    }
    // The browser saves the body instead of rendering it (an export endpoint, an
    // uploaded file served as a download), or runs no script in it.
    if crate::utils::http::runs_no_script(headers) {
        return true;
    }
    let content_type = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // Inert-data content-type suppression for ALL non-Path locations.
    // When the response declares a structured-data / binary type
    // (`application/json`, `text/csv`, raster image, …), a browser
    // navigating to it renders the body as data — never as markup —
    // so a payload reflected into it is not exploitable as reflected
    // XSS even when the body happens to contain HTML-looking text.
    // This removes the false positives where a query/body param is
    // echoed into a JSON API response (e.g. `{"q":"<svg onload=…>"}`).
    // Path has its own stricter markup-only gate just below; JSONP
    // (`application/javascript`) is intentionally NOT treated as inert
    // here (see `content_type_is_inert_data`), preserving those
    // detections. A *supplied* `text/plain` is inert regardless of
    // `X-Content-Type-Options` — MIME sniffing has no path from it to an
    // HTML parse, so the header is not part of this decision (see
    // `content_type_is_never_markup`).
    //
    // Skip redirects: a 3xx carries the reflection in its `Location`
    // header, and the body content-type describes the (usually empty)
    // redirect body, not the redirect target — so it says nothing about
    // whether the Location reflection is exploitable. Let those fall
    // through to the Location-header check in the caller.
    if !matches!(param.location, Location::Path)
        && !(300..400).contains(&status_code)
        && crate::utils::content_type_is_never_markup(content_type)
    {
        crate::dbg_log!(
            "suppressing reflection on inert-data content-type (param={}, content-type={})",
            param.name,
            content_type
        );
        return true;
    }

    // Hard suppressions for Path that don't need to read the body:
    //   * 3xx redirects: any reflection lives in the Location header,
    //     not a rendered HTML sink. Browsers don't execute Location
    //     bodies, so there's nothing exploitable here regardless of
    //     marker context — keep the old blanket drop.
    //   * non-HTML content-types: response is JSON / JS / image and
    //     browsers render it as data, not markup.
    if matches!(param.location, Location::Path) {
        if (300..400).contains(&status_code) {
            crate::dbg_log!(
                "suppressing path reflection on 3xx redirect (param={}, status={})",
                param.name,
                status_code
            );
            return true;
        }
        // `image/svg+xml` executes inline <script>/event handlers on
        // top-level navigation, so a dynamically-generated SVG that
        // reflects a path segment is a real sink — allow it alongside
        // the HTML-ish types (don't open up JSON/JS/raster, which render
        // as data).
        let executes_as_markup = crate::utils::is_htmlish_content_type(content_type)
            || crate::utils::is_xml_content_type(content_type)
            || crate::utils::content_type_primary(content_type).as_deref() == Some("image/svg+xml");
        if !content_type.is_empty() && !executes_as_markup {
            crate::dbg_log!(
                "suppressing path-injection reflection on non-HTML content-type (param={}, content-type={})",
                param.name,
                content_type
            );
            return true;
        }
    }

    false
}

/// Whether a non-redirect response body can execute markup or JavaScript in a
/// browser. JavaScript is kept for the separate JS-AST/JSONP verifier; other
/// types must resolve to an active markup document (including valid XHTML/SVG
/// and HTML-sniffable responses with no usable Content-Type).
pub(crate) fn response_body_supports_xss(content_type: &str, body: &str) -> bool {
    crate::utils::is_javascript_content_type(content_type)
        || crate::utils::response_has_markup_document(content_type, body)
}

/// HPP produces an R finding directly, so require evidence in a parser that
/// can execute the reflected payload before classifying it as an XSS echo.
fn hpp_response_has_executable_reflection(payload: &str, content_type: &str, body: &str) -> bool {
    if crate::utils::is_javascript_content_type(content_type) {
        crate::scanning::js_context_verify::has_javascript_body_evidence(payload, body)
    } else if crate::utils::is_xml_content_type(content_type) {
        crate::scanning::check_dom_verification::classify_dom_evidence_for_response(
            payload,
            body,
            content_type,
        )
        .is_some()
    } else {
        crate::utils::response_has_markup_document(content_type, body)
    }
}

/// Why a payload the response hands back cannot run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InertEcho {
    /// Whole and escaped wherever it landed ([`is_escaped_echo`]).
    Escaped,
    /// Verbatim, but harmless wherever it landed
    /// ([`reflection_inert_at_every_occurrence`]).
    Verbatim,
}

/// A fetched injection response body paired with the HTTP status it came from.
///
/// Crate-private: the status is threaded out only for the reflection phase's
/// transformed-inert-echo budget (see [`crate::scanning`]). It is deliberately
/// **not** a field on the public [`ReflectionBody`] — adding a required field
/// there would be a source-compatibility break for external consumers that
/// exhaustively match it. `status` is `0` for a request error, a
/// `--skip-xss-scanning` no-op, and the `--sxss` path (whose retrieval fan-out
/// makes a single injection status meaningless — mirroring how the DOM phase's
/// [`check_dom_verification::DomVerifyOutcome`] never drives its early exit
/// under `--sxss`).
struct FetchedInjection {
    body: Option<ReflectionBody>,
    /// [`reportable_kind`] of `body`, when it was worked out together with the
    /// other verdicts of this struct (they share the decoded views).
    kind: Option<Option<ReflectionKind>>,
    /// See [`check_reflection_with_dom_outcome`].
    inert_echo: Option<InertEcho>,
    status: u16,
    xml_content_type: bool,
    inline_blocked: bool,
    /// The DOM-verification verdict for this same response, when the caller
    /// asked for it and the response is one the DOM phase may reuse instead of
    /// sending the identical request again (issue #1661). `None` whenever the
    /// body was not read (inert-data/attachment gates, transport errors).
    dom: Option<crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome>,
    /// Whether a body that is left out had all of the payload. `None` if it was not read, as
    /// nothing in it can run. Only the report looks at it.
    all_there: Option<bool>,
}

tokio::task_local! {
    /// Snapshot of a stored-XSS parameter's retrieval bodies, captured once at
    /// the start of that parameter's scan — before it has injected anything.
    ///
    /// Under `--sxss` every parameter is sent the same payload catalog, and a
    /// stored sink keeps what it was given, so once one parameter has stored a
    /// payload the retrieval page shows it for the rest of the scan. Without a
    /// baseline, that leftover element is credited to every later parameter — a
    /// Verified finding on a parameter the application never stores. A payload
    /// is credited here only when it appears *more* times in a post-injection
    /// body than in this baseline, so a copy some other parameter stored earlier
    /// (already in the baseline) is never mis-attributed. Set only around the
    /// reflection/DOM phases; unset for the Stage-0 probe and every non-`--sxss`
    /// path, where a reflection is credited on its own (fail-open).
    pub(crate) static SXSS_BASELINE: std::sync::Arc<Vec<String>>;
}

tokio::task_local! {
    /// Set true around the stored-XSS reflection/DOM *payload* phases (never
    /// around the per-parameter store-probe). When set, a payload's retrieval
    /// stops after the first pass over the check URLs once no URL shows its
    /// count above the baseline — the backoff retries only paid off for
    /// propagation delay, which the store-probe already absorbed once at
    /// parameter entry with its own retries. Without it, a parameter that
    /// stores some payloads but not others pays the full retry/backoff loop on
    /// every non-stored payload. Unset by default, so a direct
    /// `check_reflection` call (tests, non-scan callers) keeps the retries.
    pub(crate) static SXSS_SKIP_PAYLOAD_RETRIES: bool;
}

/// Whether the per-payload retrieval retries are disabled in the current scope.
pub(crate) fn sxss_payload_retries_skipped() -> bool {
    SXSS_SKIP_PAYLOAD_RETRIES
        .try_with(|skip| *skip)
        .unwrap_or(false)
}

/// Occurrences of `payload` — or one of its decode variants — in `body`. Mirrors
/// the variant set [`classify_reflection`] matches on, so a server that URL- or
/// entity-decodes stored input before rendering is counted the same way it is
/// classified.
fn reflection_occurrences(body: &str, payload: &str) -> usize {
    payload_variants(payload)
        .iter()
        .filter(|v| !v.is_empty())
        .map(|v| body.matches(v.as_str()).count())
        .max()
        .unwrap_or(0)
}

/// Under `--sxss`, whether `body` shows `payload` more than the parameter's
/// pre-injection baseline did — i.e. *this* parameter's injection is what put it
/// there. Outside a baseline scope (the Stage-0 probe, and every non-`--sxss`
/// path) it is always true, preserving the prior credit-on-reflection behaviour.
pub(crate) fn sxss_injection_credited(body: &str, payload: &str) -> bool {
    match SXSS_BASELINE.try_with(|snapshot| {
        snapshot
            .iter()
            .map(|b| reflection_occurrences(b, payload))
            .max()
            .unwrap_or(0)
    }) {
        Ok(baseline) => reflection_occurrences(body, payload) > baseline,
        Err(_) => {
            #[cfg(test)]
            record_sxss_gate_fail_open(body, payload);
            true
        }
    }
}

/// Under `--sxss`, whether `body` shows `payload` whole but escaped, and more often
/// than before this parameter injected anything: the same payload sent through
/// another one may be there too.
pub(crate) fn sxss_shows_escaped(body: &str, payload: &str) -> bool {
    let shown = |body: &str| decode_html_entities(body).matches(payload).count();
    is_escaped_echo(&Echo::new(body, payload))
        && SXSS_BASELINE
            .try_with(|snapshot| {
                let before = snapshot.iter().map(|body| shown(body)).max();
                shown(body) > before.unwrap_or(0)
            })
            .unwrap_or(false)
}

/// Under `--sxss`, tells whether a page showed a payload before this parameter
/// injected anything.
pub(crate) fn sxss_shown_before() -> impl Fn(&str) -> bool {
    let pages = SXSS_BASELINE.try_with(|snapshot| {
        let pages = snapshot.iter().map(|body| decode_html_entities(body));
        pages.collect::<Vec<_>>()
    });
    let pages = pages.unwrap_or_default();
    move |payload| pages.iter().any(|page| page.contains(payload))
}

/// Test-only record of credit-gate calls that ran *without* a baseline in
/// scope, for attack payloads (the Stage-0 probe markers are expected to be
/// un-gated and are skipped). Only bodies carrying the guard test's sentinel
/// are kept, so concurrent tests that call the gate directly cannot pollute it.
#[cfg(test)]
pub(crate) static SXSS_GATE_FAIL_OPEN: std::sync::Mutex<Vec<String>> =
    std::sync::Mutex::new(Vec::new());

#[cfg(test)]
pub(crate) const SXSS_GATE_GUARD_SENTINEL: &str = "sxss-gate-guard-sentinel";

#[cfg(test)]
fn record_sxss_gate_fail_open(body: &str, payload: &str) {
    if payload == crate::scanning::markers::bracketed_marker()
        || payload == NUMERIC_PROBE_MARKER
        || !body.contains(SXSS_GATE_GUARD_SENTINEL)
    {
        return;
    }
    if let Ok(mut hits) = SXSS_GATE_FAIL_OPEN.lock() {
        hits.push(payload.to_string());
    }
}

/// Whether a payload in this answer to an injection could run, going by all but the
/// payload.
pub(crate) fn answer_renders(
    status: u16,
    headers: &reqwest::header::HeaderMap,
    body: &str,
    param: &Param,
    args: &crate::engine_options::EngineOptions,
) -> bool {
    let content_type = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    !injection_response_suppressed(status, headers, param, args)
        && response_body_supports_xss(content_type, body)
}

/// Capture the pre-injection baseline for `param`'s stored-XSS retrieval URLs:
/// one GET of each candidate the reflection/DOM phases will later read, so a
/// payload already present before this parameter injects is not credited to it.
/// One request per candidate URL, once per parameter.
pub(crate) async fn capture_sxss_baseline(
    client: &Client,
    target: &Target,
    param: &Param,
    args: &crate::engine_options::EngineOptions,
) -> Vec<String> {
    let mut bodies = Vec::new();
    for url in resolve_sxss_check_urls(target, param, args) {
        let method = args.sxss_method.parse().unwrap_or(reqwest::Method::GET);
        let request = crate::utils::build_request(client, target, method, url, None);
        crate::record_outbound_request().await;
        if let Ok(resp) = session::send_aside(target, cookie_jar(param), request, None).await
            && let Ok(text) = crate::utils::http::read_body_counted(resp).await
        {
            bodies.push(text);
        }
    }
    bodies.extend(stored_pages::before_first_submission(client, target, param, args).await);
    bodies
}

/// Outcome of the per-parameter stored-XSS store-probe.
#[derive(Debug, Clone, Copy)]
pub(crate) struct StoreProbeOutcome {
    /// The field stored the marker (its injection raised the marker count above
    /// the pre-injection baseline). When false, the caller skips the catalog.
    pub stored: bool,
    /// The store was visible on the *first* retrieval pass — a synchronous
    /// sink. When it only became visible after a backoff wait (a write-behind
    /// store), this is false, and the caller keeps the full per-payload
    /// retrieval retries so a delayed payload is not missed.
    pub synchronous: bool,
}

/// Total retrieval attempts the store-probe makes per marker. The per-payload
/// retrieval that used to gate each finding was URL-major — every check URL got
/// the full `--sxss-retries` backoff ramp — so its effective propagation window
/// was roughly `URLs × ramp`. The store-probe is attempt-major (one ramp shared
/// across URLs), so it needs proportionally more attempts to wait as long. Match
/// the old window by scaling attempts with the URL count; a store visible within
/// the window the plain path used to tolerate is still caught now that the probe
/// gates the whole catalog.
///
/// The extra attempts stop at 3, the most the old path could have (one
/// `--sxss-url`, form origin, form action, target): each attempt fetches every
/// URL, so with a repeatable `--sxss-url` an uncapped count grows with the
/// square of the URL count on every non-storing parameter.
fn store_probe_attempts(args: &crate::engine_options::EngineOptions, url_count: usize) -> u64 {
    let base = args.sxss_retries.max(1) as u64;
    base + url_count.saturating_sub(1).min(3) as u64
}

/// Per-parameter store-probe (baseline-gated). Injects the reflection markers
/// and checks whether *this* field's injection raises a marker's occurrence
/// above the pre-injection baseline on any retrieval URL — i.e. the field
/// stores here. Both the long bracketed marker and the short numeric fallback
/// are tried, so a length-capped or long-token-filtering sink (which passes
/// Stage 0 only on the numeric marker) is not wrongly judged non-storing.
///
/// Every page is read, also after one showed the marker, so that the payload phases
/// know which ones matter ([`stored_pages::Probed`]). A page that shows the last
/// value alone has the first marker from Stage 0 already, and the second one tells
/// whether it is this field's. An answer to the submission that shows it settles the
/// matter only if there is no page to wait for: a form that says "thanks for …" is no
/// reason to miss the list that has it raw a second later.
///
/// Must be called inside the `SXSS_BASELINE` scope (it consults the credit
/// gate) and *outside* the `SXSS_SKIP_PAYLOAD_RETRIES` scope (it needs the full
/// backoff window to detect a write-behind store).
pub(crate) async fn sxss_store_probe(
    client: &Client,
    target: &Target,
    param: &Param,
    args: &crate::engine_options::EngineOptions,
) -> StoreProbeOutcome {
    let check_urls = resolve_sxss_check_urls(target, param, args);
    let attempts = store_probe_attempts(args, check_urls.len());
    let markers = [
        crate::scanning::markers::bracketed_marker(),
        NUMERIC_PROBE_MARKER,
    ];
    let expects_page = stored_pages::expects_page(param, args);
    let mut probed = stored_pages::Probed::new();
    // The attempts it took until a page had it, and those made for the last marker.
    let mut seen_after = None;
    let mut waited = 0;
    for marker in markers {
        // Write the marker through the same per-location injection builder the
        // payload phases use (so a body / header / cookie field is written the
        // way it will be written later).
        let encoded = crate::encoding::pre_encoding::apply_param_encoding(marker, param);
        let retry = Some((args.retries, args.retry_delay));
        let inject_resp =
            crate::scanning::url_inject::send_injection(client, target, param, &encoded, retry)
                .await;
        crate::tick_request_count();

        // Inline-rendered sinks (an immediate reflection, or a write endpoint
        // that returns the rendered list) show the value in the injection
        // response itself. Check it before the retrieval fan-out, mirroring the
        // inline fallback in the reflection path — otherwise a reflecting-but-
        // not-separately-stored sink would be judged non-storing and skipped.
        let mut new_pages = Vec::new();
        if let Ok(resp) = inject_resp {
            let headers = resp.headers().clone();
            let response_url = resp.url().clone();
            let status = resp.status().as_u16();
            if let Ok(text) = crate::utils::http::read_body_counted(resp).await {
                // A JSON ack shows it to no one. Without a type it depends on the
                // payload.
                let renders = answer_renders(status, &headers, &text, param, args)
                    || !headers.contains_key(reqwest::header::CONTENT_TYPE);
                if renders
                    && classify_reflection(&text, marker).is_some()
                    && sxss_injection_credited(&text, marker)
                {
                    probed.in_answer = true;
                    probed.saw(&text, marker);
                }
                let answer = (&response_url, &headers, &*text);
                new_pages =
                    stored_pages::pages_of_submission(client, target, param, args, answer).await;
            }
        }
        let check_urls = with_extra_urls(check_urls.clone(), new_pages.clone());
        let attempts = match seen_after {
            Some(attempt) => attempt + 1,
            None if probed.in_answer && !expects_page => 1,
            // No need to sit it out twice for a page that may show nothing.
            None if probed.in_answer && waited > 1 => 2,
            None => attempts,
        };
        waited = attempts;

        for attempt in 0u64..attempts {
            if check_urls.is_empty() {
                break;
            }
            if attempt > 0 {
                sleep(Duration::from_millis(
                    (500 * attempt).min(crate::cmd::scan::MAX_SXSS_BACKOFF_MS),
                ))
                .await;
            }
            probed.silent.clear();
            probed.unsure.clear();
            let mut is_shown = false;
            for url in &check_urls {
                let method = args.sxss_method.parse().unwrap_or(reqwest::Method::GET);
                let request =
                    crate::utils::build_request(client, target, method, url.clone(), None);
                crate::record_outbound_request().await;
                if let Ok(resp) = session::send_aside(target, cookie_jar(param), request, None).await
                    // Nothing runs there: not a stored sink.
                    && !crate::utils::http::runs_no_script(resp.headers())
                    && let Ok(text) = crate::utils::http::read_body_counted(resp).await
                {
                    if classify_reflection(&text, marker).is_none() {
                        probed.silent.push(url.clone());
                        continue;
                    }
                    probed.saw(&text, marker);
                    if !sxss_injection_credited(&text, marker) {
                        probed.unsure.push(url.clone());
                        continue;
                    }
                    is_shown = true;
                    if new_pages.contains(url) {
                        probed.on_new_page = true;
                    } else if !probed.pages.contains(url) {
                        probed.pages.push(url.clone());
                    }
                }
            }
            if is_shown {
                seen_after.get_or_insert(attempt);
                break;
            }
        }
        let is_settled = probed.on_a_page() || (probed.in_answer && !expects_page);
        if is_settled && probed.unsure.is_empty() {
            break;
        }
    }
    probed.unsure.retain(|url| !probed.pages.contains(url));
    probed.silent.retain(|url| !probed.pages.contains(url));
    let stored = probed.in_answer || probed.on_a_page();
    if stored {
        stored_pages::note_probed(param, probed);
    }
    StoreProbeOutcome {
        stored,
        synchronous: stored && seen_after.is_none_or(|attempt| attempt == 0),
    }
}

async fn fetch_injection_response(
    client: &Client,
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::engine_options::EngineOptions,
    streak: &std::sync::atomic::AtomicU32,
    want_dom: bool,
) -> FetchedInjection {
    if args.skip_xss_scanning {
        return FetchedInjection {
            body: None,
            kind: None,
            inert_echo: None,
            status: 0,
            xml_content_type: false,
            inline_blocked: false,
            dom: None,
            all_there: Some(false),
        };
    }

    // Apply pre-encoding if the parameter requires it (e.g. base64, 2base64)
    // Use encoded_payload for building the HTTP request, but keep `payload`
    // (the raw/original payload) for response body analysis — the server
    // decodes the encoding and reflects the raw content.
    let encoded_payload = crate::encoding::pre_encoding::apply_param_encoding(payload, param);

    // Build injection request based on parameter location. Shared with the
    // light-verify and DOM-verify paths so the per-location URL, method, and
    // Content-Type rules cannot drift apart again.
    //
    // The send acquires a --rate-limit permit and applies the --retries /
    // --retry-delay policy internally.
    let retry = Some((args.retries, args.retry_delay));
    let inject_resp =
        crate::scanning::url_inject::send_injection(client, target, param, &encoded_payload, retry)
            .await;
    crate::tick_request_count();

    // Adaptive inter-request pause: user --delay plus the detected WAF's
    // pacing hint, randomized with jitter under --waf-evasion so the cadence
    // isn't a fixed interval a WAF can lock onto.
    let pause = crate::utils::rate_limit::inter_request_pause(
        target.delay,
        target.waf_extra_delay_ms,
        args.waf_evasion,
    );
    if !pause.is_zero() {
        sleep(pause).await;
    }

    // For Stored XSS, check reflection on auto-resolved URLs with retry logic.
    //
    // We MUST verify the payload actually reflects in each candidate body
    // before returning it — otherwise the first non-empty page (a login
    // form, an empty list, a session-expired page) short-circuits the loop
    // and the real retrieval URL is never tried, producing a false negative.
    //
    // Fallback: if no candidate URL contains the payload but at least one
    // returned a non-empty body, return that body. Callers downstream will
    // run classify_reflection again and conclude "no reflection" — same
    // outcome as before, but only after every URL had a fair chance.
    //
    // Inline-stored sinks: many stored sinks (comment boxes, profile
    // updaters, message composers) render the payload directly into the
    // write-response body — i.e. the same response we already have in hand
    // from the injection request. If retrieval URLs don't surface the
    // payload, classify the inject body before giving up.
    if args.sxss {
        // Read a candidate body — the injection response (usable as an
        // inline-rendered fallback) or a retrieval-URL response — applying the
        // same status/header gates and the same body-level Path gate the normal
        // branch applies, then tag it with whether it was served as executable
        // JavaScript. Both SXSS paths previously skipped all of that, so a
        // stored run reported reflections into JSON APIs, into statuses the
        // operator excluded with `--ignore-return`, and path echoes on
        // non-markup responses — every false positive the plain path removes.
        async fn gated_body(
            resp: reqwest::Response,
            param: &Param,
            payload: &str,
            args: &crate::engine_options::EngineOptions,
        ) -> Option<(ReflectionBody, bool, bool)> {
            let status_code = resp.status().as_u16();
            if injection_response_suppressed(status_code, resp.headers(), param, args) {
                return None;
            }
            let headers = resp.headers().clone();
            let followed_redirect = is_followed_redirect(&resp);
            let text = crate::utils::http::read_body_counted(resp).await.ok()?;
            gate_text(
                &headers,
                followed_redirect,
                text,
                param,
                payload,
                status_code,
            )
        }

        // The body-level half of `gated_body`, for a response already read.
        fn gate_text(
            headers: &reqwest::header::HeaderMap,
            followed_redirect: bool,
            text: String,
            param: &Param,
            payload: &str,
            status_code: u16,
        ) -> Option<(ReflectionBody, bool, bool)> {
            let content_type = headers
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let is_js_content_type = crate::utils::is_javascript_content_type(&content_type);
            if text.is_empty() || !response_body_supports_xss(&content_type, &text) {
                return None;
            }
            if should_suppress_path_reflection_with_body(
                &param.location,
                status_code,
                &text,
                payload,
            ) {
                crate::dbg_log!(
                    "suppressing url-echo-only path reflection (param={}, status={})",
                    param.name,
                    status_code
                );
                return None;
            }
            let mut body = ReflectionBody::rendered(text).with_js_content_type(is_js_content_type);
            body.renderable = !followed_redirect;
            let blocked = super::confidence::inline_blocked(headers, payload);
            Some((
                body,
                crate::utils::is_xml_content_type(&content_type),
                blocked,
            ))
        }

        stored_pages::note_shown(param, None);
        let mut new_pages = Vec::new();
        let inject_body: Option<(ReflectionBody, bool, bool)> = match inject_resp {
            Ok(resp) => {
                // Mirror the normal path's WAF accounting on the stored-write
                // response before consuming the body: a 403/406/503 stored-write
                // block must drive the same --waf-evasion cooldown + consecutive
                // streak and record bypass telemetry. Without this, SXSS scans
                // hammer a blocking write endpoint (IP-ban risk) and
                // target_summary.waf.bypass is always empty.
                let status_code = resp.status().as_u16();
                apply_injection_waf_accounting(status_code, target, args, streak).await;
                // Read once: the raw text names an uploaded file's URL even
                // when the gate drops it as a JSON ack.
                let headers = resp.headers().clone();
                let response_url = resp.url().clone();
                let followed_redirect = is_followed_redirect(&resp);
                match crate::utils::http::read_body_counted(resp).await {
                    Ok(text) => {
                        let answer = (&response_url, &headers, &*text);
                        new_pages =
                            stored_pages::pages_of_submission(client, target, param, args, answer)
                                .await;
                        if injection_response_suppressed(status_code, &headers, param, args) {
                            None
                        } else {
                            gate_text(
                                &headers,
                                followed_redirect,
                                text,
                                param,
                                payload,
                                status_code,
                            )
                        }
                    }
                    Err(_) => None,
                }
            }
            Err(_) => None,
        };

        let check_urls = with_extra_urls(
            resolve_sxss_check_urls(target, param, args),
            new_pages.clone(),
        );
        let mut escaped_on = Vec::new();
        let retries = args.sxss_retries.max(1) as u64;
        let skip_payload_retries = sxss_payload_retries_skipped();
        let mut fallback_body: Option<(ReflectionBody, bool, bool)> = None;
        // Attempt-major so an early exit can consider the *whole* first pass
        // over the check URLs, not just one URL: retries exist for
        // propagation delay, and delay affects every retrieval URL alike.
        'retry: for attempt in 0u64..retries {
            // The payload may have kept its page from being made.
            if check_urls.is_empty() {
                break;
            }
            if attempt > 0 {
                // Clamped: the ramp is quadratic in total, so the tail of a
                // long retry run would otherwise sleep for minutes at a time.
                sleep(Duration::from_millis(
                    (500 * attempt).min(crate::cmd::scan::MAX_SXSS_BACKOFF_MS),
                ))
                .await;
            }
            // Whether any URL on this pass answered at all. A pass where every
            // URL errored is not evidence the payload was not stored, so it must
            // not trigger the no-increase early exit below.
            let mut saw_any_body = false;
            for sxss_url in &check_urls {
                let method = args.sxss_method.parse().unwrap_or(reqwest::Method::GET);
                let check_request =
                    crate::utils::build_request(client, target, method, sxss_url.clone(), None);

                crate::record_outbound_request().await;
                // Counts a transport failure itself: a retrieval URL that never
                // answers means the stored payload was never actually checked.
                let sent =
                    session::send_aside(target, cookie_jar(param), check_request, None).await;
                let Ok(resp) = sent else {
                    continue;
                };
                // A header-gated answer (`--ignore-return`, attachment, inert
                // type) is final, like a body without the payload: retrying
                // cannot change it, so it counts for the early exit below.
                if injection_response_suppressed(
                    resp.status().as_u16(),
                    resp.headers(),
                    param,
                    args,
                ) {
                    saw_any_body = true;
                    continue;
                }
                if let Some(body) = gated_body(resp, param, payload, args).await {
                    saw_any_body = true;
                    if classify_reflection(&body.0.text, payload).is_some()
                        && sxss_injection_credited(&body.0.text, payload)
                    {
                        // `--sxss` fans retrieval across secondary URLs, so a
                        // single injection status is meaningless here; report `0`
                        // (mirroring `DomVerifyOutcome`'s sxss handling).
                        stored_pages::note_shown(param, Some(sxss_url));
                        return FetchedInjection {
                            body: Some(body.0),
                            kind: None,
                            inert_echo: None,
                            status: 0,
                            xml_content_type: body.1,
                            inline_blocked: body.2,
                            dom: None,
                            all_there: Some(false),
                        };
                    }
                    if sxss_shows_escaped(&body.0.text, payload) {
                        escaped_on.push(sxss_url.clone());
                    }
                    if fallback_body.is_none() {
                        fallback_body = Some(body);
                    }
                }
            }
            // Second line of defence against the non-storing-field request
            // blow-up: once a pass has read the retrieval pages and none shows
            // this payload above the baseline, retrying with backoff cannot
            // change that — a credit needs an occurrence increase, which would
            // have returned above. The propagation-delay case the retries exist
            // for is already handled once, at parameter entry, by the
            // store-probe's own retries; a parameter only reaches the payload
            // phases after that probe confirmed it stores. So stop here instead
            // of sleeping through the remaining attempts.
            if skip_payload_retries && saw_any_body {
                break 'retry;
            }
        }
        // Inline-stored sink fallback: the inject response body itself often
        // renders the stored value (e.g. POST /comments returns the rendered
        // /comments page). Without this check we'd miss the entire class
        // of sinks where the write-response is the rendered view.
        let inline_xml_content_type = inject_body.as_ref().and_then(|(body, is_xml, blocked)| {
            (classify_reflection(&body.text, payload).is_some()
                && sxss_injection_credited(&body.text, payload))
            .then_some((*is_xml, *blocked))
        });
        if let Some((xml_content_type, inline_blocked)) = inline_xml_content_type {
            return FetchedInjection {
                body: inject_body.map(|(body, _, _)| body),
                kind: None,
                inert_echo: None,
                status: 0,
                xml_content_type,
                inline_blocked,
                dom: None,
                all_there: Some(false),
            };
        }
        let in_answer = || {
            inject_body
                .as_ref()
                .is_some_and(|(body, ..)| sxss_shows_escaped(&body.text, payload))
        };
        let inert_echo =
            stored_pages::is_escaped_everywhere(param, &escaped_on, &new_pages, in_answer)
                .then_some(InertEcho::Escaped);
        let (body, xml_content_type, inline_blocked) = fallback_body
            .or(inject_body)
            .map_or((None, false, false), |(body, is_xml, blocked)| {
                (Some(body), is_xml, blocked)
            });
        FetchedInjection {
            body,
            kind: None,
            inert_echo,
            status: 0,
            xml_content_type,
            inline_blocked,
            dom: None,
            all_there: Some(false),
        }
    } else {
        // Normal reflection check
        if let Ok(resp) = inject_resp {
            let status_code = resp.status().as_u16();

            // Capture the response parser type before `read_body` consumes the
            // response. The returned body is retained only for browser-active
            // markup documents or executable-JavaScript/JSONP responses.
            let content_type = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let is_js_content_type = crate::utils::is_javascript_content_type(&content_type);
            let xml_content_type = crate::utils::is_xml_content_type(&content_type);

            // Adaptive WAF accounting (per-worker streak + cooldown + telemetry).
            apply_injection_waf_accounting(status_code, target, args, streak).await;

            // DOM-phase reuse (#1661): when the caller will DOM-verify this same
            // payload later, compute that verdict from this response instead of
            // having the DOM phase send the identical request again. It mirrors
            // `check_dom_verification::verify_normal_dom` exactly: a redirect,
            // an `--ignore-return` status or an attachment is status-only, anything else is
            // judged on the body — read here *before* the reflection gates drop
            // it, because the DOM verdict does not apply them.
            let dom_status_only = want_dom
                && crate::scanning::check_dom_verification::dom_outcome_is_status_only(
                    status_code,
                    &args.ignore_return,
                    resp.headers(),
                );
            let status_only_dom = || {
                dom_status_only.then(|| {
                    crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome::status_only(
                        status_code,
                    )
                })
            };

            // `--ignore-return`, inert-data content-types, and the Path-only
            // redirect / non-markup drops. Shared with the `--sxss` branch above.
            if injection_response_suppressed(status_code, resp.headers(), param, args) {
                let all_there = if resp.status().is_redirection() {
                    Some(false)
                } else if is_marker(payload) {
                    let body = crate::utils::http::read_body(resp).await;
                    Some(body.is_ok_and(|body| probe_reflected(&body)))
                } else {
                    None
                };
                return FetchedInjection {
                    body: None,
                    kind: None,
                    inert_echo: None,
                    status: status_code,
                    xml_content_type: false,
                    inline_blocked: false,
                    dom: status_only_dom(),
                    all_there,
                };
            }
            // Check for redirect context: if the response is a 3xx redirect,
            // the Location header may contain the reflected payload in either
            // its encoded or decoded form (some servers parse the query and
            // rebuild the redirect URL, which decodes the payload on the way).
            // (Path was already returned above; this only fires for
            // Query/Header/Cookie/Body/etc.)
            if resp.status().is_redirection()
                && let Some(location) = resp.headers().get("location").and_then(|v| v.to_str().ok())
                && (location.contains(&*encoded_payload) || location.contains(payload))
            {
                // Report the Location value as a non-renderable stand-in.
                // Browsers never render a redirect's body — only `Location:`
                // drives navigation — so nothing here is executable, and no
                // consumer may infer execution from it. `renderable: false`
                // enforces that at the type level, keeping both the JS-context
                // AST verifier and the DOM-marker classifier off this text
                // while the substring match below still records R.
                //
                // Prior revisions instead returned a synthetic
                // `<html><body>{location}</body></html>` wrapper to defeat the
                // AST verifier. That merely swapped one false-V source for
                // another: the wrapper parses as valid HTML, so a payload
                // carrying a `dlx` marker matched the DOM-marker selector and
                // minted a Verified/High finding whose "response" evidence the
                // server never sent.
                return FetchedInjection {
                    body: Some(ReflectionBody::redirect_location(status_code, location)),
                    kind: None,
                    inert_echo: None,
                    status: status_code,
                    xml_content_type: false,
                    inline_blocked: false,
                    dom: status_only_dom(),
                    all_there: Some(false),
                };
            }
            let followed_redirect = is_followed_redirect(&resp);
            let headers = resp.headers().clone();
            match crate::utils::http::read_body_counted(resp).await {
                Ok(body) => {
                    let inline_blocked = super::confidence::inline_blocked(&headers, payload);
                    let html_document =
                        !followed_redirect && !is_js_content_type && !xml_content_type;
                    let shown = in_sent_case(&body, payload);
                    let mut echo = Echo::new(&shown, payload).with_files(target, param);
                    // Body-aware Path suppression for 4xx/5xx: keep the
                    // finding when the marker reflects somewhere other than
                    // URL-valued attributes (genuine error-page XSS, e.g. a
                    // 404 template that renders the URI inside
                    // `<td>...</td>`). Pure URL echo (canonical link,
                    // `<a href>` breadcrumbs) is still dropped as noise.
                    let suppressed = !response_body_supports_xss(&content_type, &body) || {
                        let url_echo_only = should_suppress_path_reflection_with_body(
                            &param.location,
                            status_code,
                            &body,
                            payload,
                        );
                        if url_echo_only {
                            crate::dbg_log!(
                                "suppressing url-echo-only path reflection (param={}, status={})",
                                param.name,
                                status_code
                            );
                        }
                        url_echo_only
                    };
                    // Before the DOM verdict, which frees the decoded views
                    // once it has what it needs from them.
                    let kind = if suppressed {
                        None
                    } else {
                        reportable_kind_as(&echo, html_document, xml_content_type)
                    };
                    let inert_echo = if suppressed
                        || kind.is_some()
                        || followed_redirect
                        || args.deep_scan
                        || (400..500).contains(&status_code)
                    {
                        None
                    } else if is_escaped_echo(&echo) {
                        Some(InertEcho::Escaped)
                    } else if html_document && echo.is_inert_everywhere() {
                        Some(InertEcho::Verbatim)
                    } else {
                        None
                    };
                    let dom = if dom_status_only {
                        status_only_dom()
                    } else {
                        want_dom.then(|| {
                            crate::scanning::check_dom_verification::verify_dom_response(
                                status_code,
                                &content_type,
                                &mut echo,
                            )
                            .with_inline_blocked(inline_blocked)
                            .with_evidence_from(&body)
                        })
                    };
                    if suppressed {
                        return FetchedInjection {
                            body: None,
                            kind: None,
                            inert_echo: None,
                            status: status_code,
                            xml_content_type: false,
                            inline_blocked: false,
                            dom,
                            all_there: Some(super::shape_proof::is_all_there(&body, payload)),
                        };
                    }
                    let mut body =
                        ReflectionBody::rendered(body).with_js_content_type(is_js_content_type);
                    body.renderable = !followed_redirect;
                    FetchedInjection {
                        body: Some(body),
                        kind: Some(kind),
                        inert_echo,
                        status: status_code,
                        xml_content_type,
                        inline_blocked,
                        dom,
                        all_there: Some(false),
                    }
                }
                Err(e) => {
                    crate::dbg_log!(
                        "reflection response body read failed (param={}): {}",
                        param.name,
                        e
                    );
                    FetchedInjection {
                        body: None,
                        kind: None,
                        inert_echo: None,
                        status: status_code,
                        xml_content_type: false,
                        inline_blocked: false,
                        dom: None,
                        all_there: Some(false),
                    }
                }
            }
        } else {
            // Request transport error — no response, so no status.
            FetchedInjection {
                body: None,
                kind: None,
                inert_echo: None,
                status: 0,
                xml_content_type: false,
                inline_blocked: false,
                dom: None,
                all_there: Some(false),
            }
        }
    }
}

/// Inject `payload`, then classify reflection in the response.
///
/// Returns the reflection kind (suppressed to `None` when the match lands only
/// in a known-safe context), the response body, the HTTP status of the
/// injection response (`0` for a request error, a `--skip-xss-scanning` no-op,
/// or the `--sxss` path) and whether the response was XML. The status lets the
/// reflection phase's transformed-inert-echo budget skip a 4xx block page that
/// echoes the payload.
///
/// `streak` is the caller's per-worker consecutive-WAF-block counter (see
/// [`apply_injection_waf_accounting`]); one per param worker keeps the
/// `--waf-evasion` backoff escalation from being reset by sibling workers.
pub async fn check_reflection_with_response(
    client: &Client,
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::engine_options::EngineOptions,
    streak: &std::sync::atomic::AtomicU32,
) -> (Option<ReflectionKind>, Option<ReflectionBody>, u16, bool) {
    let (kind, body, status, xml_content_type, ..) =
        check_reflection_with_dom_outcome(client, target, param, payload, args, streak, false)
            .await;
    (kind, body, status, xml_content_type)
}

/// [`check_reflection_with_response`] that, when `want_dom`, also returns the
/// DOM-verification verdict for the same response (see
/// `FetchedInjection::dom`), so the scan worker's DOM phase can skip a request
/// it would otherwise send byte-for-byte again (issue #1661).
///
/// The last value is `FetchedInjection::all_there`.
///
/// The one before says whether the response hands the payload back inert. It is
/// what the reflection phase counts toward its early-exit budgets, so it is
/// decided, and can be `Some`, only for a rendered non-4xx body without a
/// reported reflection, outside `--deep-scan`. Under `--sxss` it speaks for every
/// page that shows the value.
pub(crate) async fn check_reflection_with_dom_outcome(
    client: &Client,
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::engine_options::EngineOptions,
    streak: &std::sync::atomic::AtomicU32,
    want_dom: bool,
) -> (
    Option<ReflectionKind>,
    Option<ReflectionBody>,
    u16,
    bool,
    Option<crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome>,
    bool,
    Option<InertEcho>,
    Option<bool>,
) {
    let FetchedInjection {
        body,
        kind,
        inert_echo,
        status,
        xml_content_type,
        inline_blocked,
        dom,
        all_there,
    } = fetch_injection_response(client, target, param, payload, args, streak, want_dom).await;
    if let Some(body) = body {
        let kind = kind.unwrap_or_else(|| {
            let html_document = body.renderable && !body.js_content_type && !xml_content_type;
            let shown = in_sent_case(&body.text, payload);
            let echo = Echo::new(&shown, payload);
            // A page that shows a stored value has another address.
            let echo = match args.sxss {
                true => echo,
                false => echo.with_files(target, param),
            };
            reportable_kind_as(&echo, html_document, xml_content_type)
        });
        let kind = match kind {
            // Under `--sxss` a body only counts when this parameter's injection
            // increased the payload's occurrence over the pre-injection baseline
            // (see `SXSS_BASELINE`). The per-URL loop above already prefers a
            // credited body, so this catches the case where only the uncredited
            // fallback body survived — a payload another parameter stored.
            Some(_) if args.sxss && !sxss_injection_credited(&body.text, payload) => None,
            other => other,
        };
        (
            kind,
            Some(body),
            status,
            xml_content_type,
            dom,
            inline_blocked,
            inert_echo,
            all_there,
        )
    } else {
        (
            None,
            None,
            status,
            xml_content_type,
            dom,
            inline_blocked,
            inert_echo,
            all_there,
        )
    }
}

/// HPP reflection check: send a request using a pre-built HPP URL (with duplicate params)
/// and check if the payload is reflected in the response.
pub async fn check_reflection_with_hpp_url(
    client: &Client,
    target: &Target,
    param: &Param,
    payload: &str,
    hpp_url: &str,
    args: &crate::engine_options::EngineOptions,
) -> (Option<ReflectionKind>, Option<String>) {
    if args.skip_xss_scanning {
        return (None, None);
    }

    // HPP URL already has the encoded payload injected; we only need to
    // check if the server reflects the raw payload in the response.
    let parsed_url = url::Url::parse(hpp_url).unwrap_or_else(|_| target.url.clone());
    let retry = Some((args.retries, args.retry_delay));
    let inject_resp =
        crate::scanning::url_inject::send_injected_url(client, target, param, parsed_url, retry)
            .await;
    crate::tick_request_count();

    let pause = crate::utils::rate_limit::inter_request_pause(
        target.delay,
        target.waf_extra_delay_ms,
        args.waf_evasion,
    );
    if !pause.is_zero() {
        tokio::time::sleep(pause).await;
    }

    if let Ok(resp) = inject_resp {
        let status_code = resp.status().as_u16();
        if injection_response_suppressed(status_code, resp.headers(), param, args) {
            return (None, None);
        }
        if resp.status().is_redirection()
            && let Some(location) = resp.headers().get("location").and_then(|v| v.to_str().ok())
            && location.contains(payload)
        {
            let kind = classify_reflection(location, payload);
            return (kind, Some(location.to_string()));
        }
        // Cap the body read like every other scan-path read: a target serving a
        // huge body must not balloon the scanner's memory. `resp.text()` here was
        // the one site that bypassed `read_body`'s 16 MiB cap, so an attacker-
        // controlled target could drive RSS far past the intended workers × cap
        // bound (verified: a 200 MB body pushed peak RSS to ~1.2 GiB).
        let content_type = resp
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        if let Ok(text) = crate::utils::http::read_body_counted(resp).await {
            if !hpp_response_has_executable_reflection(payload, &content_type, &text) {
                return (None, None);
            }
            let html_document = !crate::utils::is_javascript_content_type(&content_type)
                && !crate::utils::is_xml_content_type(&content_type);
            let kind = reportable_kind(&Echo::new(&text, payload), html_document);
            (kind, Some(text))
        } else {
            (None, None)
        }
    } else {
        (None, None)
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod occurrence_gate_tests;
