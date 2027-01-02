//! # Parameter Analysis (Stages 1–3)
//!
//! Orchestrates Discovery → Mining → Active Probing to produce a finalized
//! list of reflected parameters with confirmed injection characteristics.
//!
//! ## Stage 3: Active Probing (`active_probe_param`)
//!
//! **Input:** `DiscoveredParams` — parameters from Stages 1-2 with naive
//! special character classification and injection context.
//!
//! **Output:** `ProbedParams` — parameters with:
//! - `valid_specials` / `invalid_specials` actively confirmed via per-char probes
//! - `injection_context` refined from actual response analysis
//! - `pre_encoding` / `pre_encoding_pipeline` auto-detected when a raw `<` does
//!   not come back but another spelling of it does (`spelling_probe`)
//!
//! **Side effects:** One batched probe request per parameter that carries
//! every `SPECIAL_PROBE_CHARS` entry between the open/close markers; the
//! reflected segment is scanned to classify each char. Falls back to a
//! per-char fan-out (one request per char) when the batched probe reflects
//! the markers but strips every special char, when it misses on a Path param,
//! or when it hits a block page while a bare-marker probe still echoes — a
//! likely WAF tripwire on the dense payload that per-char probes can sidestep.
//! All work runs under `target.workers` semaphore gating.

pub(crate) mod copies;
pub mod discovery;
pub(crate) mod form_context;
mod kept_value;
mod length_limit;
pub mod mining;
pub(crate) mod observed;
mod plain_value;
mod spelling_probe;
pub(crate) mod xml_inject;

pub(crate) use mining::detect_injection_context;

use crate::engine_options::EngineOptions;
use crate::target_parser::Target;
use crate::target_parser::session::{CookieJar, send_aside};
use crate::utils::html::segments::RAW_TEXT_ELEMENTS;
pub use discovery::*;
use indicatif::{MultiProgress, ProgressBar, ProgressStyle};
pub use length_limit::LengthLimit;
pub use mining::*;
use serde::{Deserialize, Serialize};
use serde_json::{self, Value};
use std::sync::Arc;
use tokio::sync::{Mutex, Semaphore};

/// Cap on the number of distinct parameters a scan will test. Discovery and
/// mining can produce a very large set, and scanning fans out O(params ×
/// payloads) worker tasks, so every interface bounds the set before scanning.
pub(crate) const MAX_DISCOVERED_PARAMS: usize = 512;

/// Truncate a target's discovered parameter set to [`MAX_DISCOVERED_PARAMS`],
/// returning how many were dropped (0 if already under the cap), with the fields of a
/// JSON body that were too many to be looked at.
pub(crate) fn cap_reflection_params(target: &mut Target) -> usize {
    let dropped = (target.reflection_params.len()).saturating_sub(MAX_DISCOVERED_PARAMS);
    target.reflection_params.truncate(MAX_DISCOVERED_PARAMS);
    dropped + target.session.fields_left_out()
}

/// What is said about the `dropped` parameters of [`cap_reflection_params`].
pub(crate) fn cap_notice(target: &Target, dropped: usize) -> String {
    match target.reflection_params.len() < MAX_DISCOVERED_PARAMS {
        true => format!("{dropped} fields of the JSON body are left out (-p tests the ones named)"),
        false => {
            format!("discovered params capped to {MAX_DISCOVERED_PARAMS} (dropped {dropped})")
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Location {
    Query,
    Body,
    JsonBody,
    MultipartBody,
    /// A GraphQL request whose payload is injected into one string value inside
    /// the `variables` object. The whole request body (query + all variables)
    /// is rebuilt from the param's `pre_encoding_pipeline` (`JsonField` at the
    /// variable's JSON pointer) and sent as `application/json`. Distinct from
    /// `JsonBody`, whose builder puts the payload where the name leads to.
    GraphqlBody,
    /// An XML / SOAP request whose payload is injected into one element text
    /// node or attribute value. The whole body is rebuilt from the param's
    /// `pre_encoding_pipeline` (a `Splice` of the original document around the
    /// injection point) and sent with the request's XML content-type. The
    /// non-target bytes of the document survive verbatim.
    XmlBody,
    Header,
    Path,
    Fragment,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DelimiterType {
    SingleQuote,
    DoubleQuote,
    /// JavaScript template literal (backtick-quoted string). Distinct from
    /// `'` / `"` because the breakout payload is different — inside a
    /// template literal, `${expr}` evaluates the expression with no need
    /// to escape the surrounding quote.
    Backtick,
    Comment,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum InjectionContext {
    Html(Option<DelimiterType>),
    Javascript(Option<DelimiterType>),
    Attribute(Option<DelimiterType>),
    AttributeUrl(Option<DelimiterType>),
    Css(Option<DelimiterType>),
}

/// The copies of the active probe's value on the page, if none of them left a
/// character that a payload could use to get out of its place (see
/// `copies::sealed_copies`). Else all 0.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Sealed {
    pub copies: usize,
    /// How many of them have a `<` as it was sent.
    pub with_raw_lt: usize,
    pub outside: Option<Outside>,
}

/// Which [`WayOut`]s lead out of the copies of a value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WaysOut {
    needed: [bool; WayOut::COUNT],
    /// The raw text elements that a copy is in, one bit for each of
    /// [`RAW_TEXT_ELEMENTS`]. Nothing but its own end tag ends one.
    elements: u16,
    /// A `>` alone ends the comment that a copy is in, which has no other text yet.
    empty_comment: bool,
    /// A copy is in an address behind a path that the server may have put there. It
    /// leaves a value with a scheme of its own alone.
    in_address: bool,
}

/// [`Param::ways_out`] for the answer to a plain value, which may be a page or a script.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PlainWays {
    page: Option<WaysOut>,
    script: Option<WaysOut>,
}

impl WaysOut {
    /// Out of all the places where `page` has the opening marker.
    pub(crate) fn of(page: &str) -> Option<Self> {
        copies::ways_out_of_all(page)
    }

    fn add(&mut self, other: Self) {
        for (needed, other) in self.needed.iter_mut().zip(other.needed) {
            *needed |= other;
        }
        self.elements |= other.elements;
        self.empty_comment |= other.empty_comment;
        self.in_address |= other.in_address;
    }

    /// Whether `payload` may take the place of the address that a copy is in.
    pub(crate) fn is_replaced_by(&self, payload: &str) -> bool {
        self.in_address && crate::scanning::live_code::is_executable_url(payload)
    }

    fn with(mut self, other: Self) -> Self {
        self.add(other);
        self
    }

    pub(crate) fn needs(&self, way: WayOut) -> bool {
        self.needed[way as usize]
    }

    /// Whether `payload` has a character that would lead out of a copy.
    pub(crate) fn is_tried_by(&self, payload: &str) -> bool {
        self.first_in(payload).is_some()
    }

    /// Where the first such character is.
    fn first_in(&self, payload: &str) -> Option<usize> {
        // One bit for each character, all of which are below 64.
        let mut wanted = 0u64;
        for (way, _) in WayOut::ALL
            .iter()
            .zip(self.needed)
            .filter(|(_, needed)| *needed)
        {
            wanted |= way.bytes().iter().fold(0, |bits, byte| bits | 1 << byte);
        }
        let leads_out = |&byte: &u8| byte < 64 && wanted >> byte & 1 == 1;
        payload.as_bytes().iter().position(leads_out)
    }

    /// Where the first such character of `payload` is, if all that it takes to get out
    /// of one of the copies is there.
    pub(crate) fn taken_by(&self, payload: &str) -> Option<usize> {
        self.first_in(payload)
            .filter(|_| self.which_taken_by(payload) != 0)
    }

    /// The raw text elements that a copy is in.
    pub(crate) fn raw_text_elements(self) -> impl Iterator<Item = &'static str> {
        let elements = RAW_TEXT_ELEMENTS.iter().enumerate();
        let elements = elements.filter(move |(bit, _)| self.elements >> bit & 1 == 1);
        elements.map(|(_, name)| *name)
    }

    /// Which ways `payload` takes out of the copies, one bit for each.
    pub(crate) fn which_taken_by(&self, payload: &str) -> u16 {
        let ends_element = || {
            self.raw_text_elements().any(|name| {
                let ends = |(at, _): (usize, &str)| {
                    let rest = &payload.as_bytes()[at + 2..];
                    rest.len() >= name.len()
                        && rest[..name.len()].eq_ignore_ascii_case(name.as_bytes())
                };
                payload.match_indices("</").any(ends)
            })
        };
        let ends_comment =
            || payload.contains('>') && (self.empty_comment || payload.contains("--"));
        let gets_out = |way: WayOut| {
            self.needs(way)
                && match way {
                    WayOut::EndTag => ends_element(),
                    WayOut::Gt => ends_comment(),
                    _ => payload.bytes().any(|byte| way.bytes().contains(&byte)),
                }
        };
        let ways = WayOut::ALL.into_iter().filter(|way| gets_out(*way));
        ways.fold(0, |all, way| all | 1 << way as u16)
    }
}

impl From<WayOut> for WaysOut {
    fn from(way: WayOut) -> Self {
        let mut ways = Self::default();
        ways.needed[way as usize] = true;
        ways
    }
}

/// What stands around the copies of [`Sealed`]: how often the page has each piece
/// of syntax that would lead out of one of them. A page with a payload in it has
/// just as many if the payload got none out, whatever became of its letters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outside {
    needed: WaysOut,
    counts: [usize; WayOut::COUNT],
    /// None of them came back when it was asked for on its own.
    refused: bool,
    /// A `<` comes back, but no start tag: then only those count.
    names_only: bool,
    /// The strings are those of handlers, where a reference to a quote is one.
    in_handlers: bool,
    /// The hash of the page that refuses a value and is the same for all of them.
    refusal: Option<u64>,
}

/// A piece of syntax that ends the place a value is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WayOut {
    /// `<`, in text.
    Tag,
    /// `</` and `<!`, in a script and other elements without markup.
    EndTag,
    /// The `>` that ends a comment.
    Gt,
    DoubleQuote,
    SingleQuote,
    /// A quote without a `\` that escapes it, in a string of a script.
    StringDoubleQuote,
    StringSingleQuote,
    /// White space, in a value without quotes.
    White,
    /// `>`, there.
    ValueGt,
}

impl WayOut {
    const COUNT: usize = 9;

    /// The characters that it may start with.
    fn bytes(self) -> &'static [u8] {
        match self {
            Self::Tag | Self::EndTag => b"<",
            Self::Gt | Self::ValueGt => b">",
            Self::DoubleQuote | Self::StringDoubleQuote => b"\"",
            Self::SingleQuote | Self::StringSingleQuote => b"'",
            Self::White => b" \t\n\x0c\r",
        }
    }

    const ALL: [Self; Self::COUNT] = [
        Self::Tag,
        Self::EndTag,
        Self::Gt,
        Self::DoubleQuote,
        Self::SingleQuote,
        Self::StringDoubleQuote,
        Self::StringSingleQuote,
        Self::White,
        Self::ValueGt,
    ];
}

impl Sealed {
    /// Whether what stands between `before` and `behind` leads out of no place on `page`,
    /// or `None` if the page has not both of them.
    pub(crate) fn holds_between(page: &str, before: &str, behind: &str) -> Option<bool> {
        find_ascii_ci(page, before)?;
        find_ascii_ci(page, behind)?;
        Some(copies::sealed_copies_of_value(page, before, behind).copies > 0)
    }

    #[cfg(test)]
    pub(crate) fn of(page: &str) -> Self {
        copies::sealed_copies(page)
    }

    /// For the page of a harmless value: whether the bulk probe left no more ways out
    /// on its page `own`, if it was not refused. `refused` are the characters that did
    /// not come back on their own.
    fn without_probe(mut self, own: Option<&str>, refused: &[char]) -> Self {
        let Some(outside) = &mut self.outside else {
            return Self::default();
        };
        if own.is_some_and(|page| !outside.is_all_of(page)) {
            return Self::default();
        }
        let mut needed = WayOut::ALL.into_iter().zip(outside.needed.needed);
        let is_refused = |byte: &u8| refused.contains(&char::from(*byte));
        outside.refused = needed.all(|(way, needed)| !needed || way.bytes().iter().all(is_refused));
        self
    }
}

impl Sealed {
    /// For a filter that lets a `<` through, but none of the elements that were asked
    /// for. Their `page` has `copies` copies of the value, which `ways` lead out of.
    pub(crate) fn without_elements(page: &str, copies: usize, mut ways: WaysOut) -> Self {
        // What ends a comment or a `<title>` leads to no more than a place for a tag.
        for way in [WayOut::EndTag, WayOut::Gt] {
            ways.needed[WayOut::Tag as usize] |= std::mem::take(&mut ways.needed[way as usize]);
        }
        Self {
            copies,
            with_raw_lt: 0,
            outside: Some(Outside {
                needed: ways,
                counts: Outside::count_in(page, true),
                refused: false,
                names_only: true,
                in_handlers: false,
                refusal: None,
            }),
        }
    }

    /// For a value that is in strings of the handlers of `page` alone, which `ways` lead out
    /// of. The page is the answer to a harmless value.
    pub(crate) fn in_handlers(self, page: &str, ways: WaysOut) -> Self {
        let mut outside = Outside {
            needed: ways,
            counts: Default::default(),
            refused: false,
            names_only: false,
            in_handlers: true,
            refusal: None,
        };
        outside.counts = outside.counts_of(page);
        Self {
            outside: Some(outside),
            ..self
        }
    }
}

impl Outside {
    /// Whether every way out is a character that the page or a filter refuses.
    pub(crate) fn is_refused(&self) -> bool {
        self.refused
    }

    /// The hash of `page` for [`Self::is_refusal`].
    pub(crate) fn hash_of(page: &str) -> u64 {
        copies::page_hash(page)
    }

    /// Whether `page` is the one that refuses any value.
    pub(crate) fn is_refusal(&self, page: &str) -> bool {
        self.refusal
            .is_some_and(|hash| hash == copies::page_hash(page))
    }

    /// See [`Sealed::without_elements`].
    pub(crate) fn counts_names(&self) -> bool {
        self.names_only
    }

    /// Whether anything leads out: a page may have no copy of the value.
    pub(crate) fn has_ways(&self) -> bool {
        self.needed.needed.contains(&true)
    }

    /// Whether a payload needs an element, maybe behind the end of a comment.
    pub(crate) fn needs_elements(&self) -> bool {
        self.takes_elements() || self.needed.needs(WayOut::Gt)
    }

    /// Whether a start tag leads out of a copy.
    pub(crate) fn takes_elements(&self) -> bool {
        self.needed.needs(WayOut::Tag)
    }

    /// Whether `payload` has a character that would lead out of a copy.
    pub(crate) fn is_tested_by(&self, payload: &str) -> bool {
        self.needed.is_tried_by(payload)
    }

    /// Whether it counts every one of `ways` that `payload` takes. The page of the probe
    /// may have had fewer copies than others.
    pub(crate) fn counts_all(&self, ways: WaysOut, payload: &str) -> bool {
        // See `Sealed::without_elements`.
        let replaced = match self.names_only {
            true => 1 << WayOut::EndTag as u16 | 1 << WayOut::Gt as u16,
            false => 0,
        };
        ways.which_taken_by(payload) & !self.needed.which_taken_by(payload) & !replaced == 0
    }

    /// Whether `page` has no way out that the page of the probe had not.
    pub(crate) fn is_all_of(&self, page: &str) -> bool {
        let counts = self.counts_of(page);
        (0..counts.len()).all(|i| !self.needed.needed[i] || self.counts[i] == counts[i])
    }

    fn counts_of(&self, page: &str) -> [usize; WayOut::COUNT] {
        let mut counts = Self::count_in(page, self.names_only);
        if self.in_handlers {
            let decoded = crate::scanning::check_reflection::decode_html_entities(page);
            let decoded = Self::count_in(&decoded, false);
            for way in [WayOut::StringDoubleQuote, WayOut::StringSingleQuote] {
                counts[way as usize] = decoded[way as usize];
            }
        }
        counts
    }

    fn count_in(text: &str, names_only: bool) -> [usize; WayOut::COUNT] {
        let mut counts = [0; WayOut::COUNT];
        let mut count = |way: WayOut| counts[way as usize] += 1;
        let bytes = text.as_bytes();
        let mut is_escaped = false;
        for (at, &byte) in bytes.iter().enumerate() {
            let was_escaped = is_escaped;
            is_escaped = byte == b'\\' && !was_escaped;
            match byte {
                b'<' => {
                    let next = bytes.get(at + 1).copied().unwrap_or_default();
                    if next.is_ascii_alphabetic() || !names_only {
                        count(WayOut::Tag);
                    }
                    if matches!(next, b'/' | b'!') {
                        count(WayOut::EndTag);
                    }
                }
                b'>' => {
                    let before = &bytes[..at];
                    if before.ends_with(b"--") || before.ends_with(b"--!") {
                        count(WayOut::Gt);
                    }
                    count(WayOut::ValueGt);
                }
                b' ' | b'\t' | b'\n' | b'\x0c' | b'\r' => count(WayOut::White),
                b'"' => {
                    count(WayOut::DoubleQuote);
                    if !was_escaped {
                        count(WayOut::StringDoubleQuote);
                    }
                }
                b'\'' => {
                    count(WayOut::SingleQuote);
                    if !was_escaped {
                        count(WayOut::StringSingleQuote);
                    }
                }
                _ => {}
            }
        }
        counts
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Param {
    pub name: String,
    pub value: String,
    pub location: Location,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub injection_context: Option<InjectionContext>,
    // Special characters that were confirmed reflected unchanged for this parameter
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_specials: Option<Vec<char>>,
    // Special characters that appear to be filtered, encoded, or not reflected
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid_specials: Option<Vec<char>>,
    /// Pre-encoding required before injection (e.g. "base64", "2base64").
    /// When set, payloads are pre-encoded before sending and reflection is
    /// checked against the original (decoded) payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_encoding: Option<String>,
    /// Composable pre-encoding pipeline. Takes precedence over `pre_encoding`
    /// when present. Used for nested encodings that the legacy single-step
    /// field cannot express, e.g. `JsonField{pointer:"/move_url"} → Base64`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_encoding_pipeline: Option<crate::encoding::pipeline::EncodingPipeline>,
    /// HTTP-layer parameter name used when the payload must be inserted at a
    /// different name than this `Param.name`. Set when `name` is a synthetic
    /// nested-field display label (e.g. `qs[move_url]`) but the wire-level
    /// substitution targets the parent parameter (`qs`). When `None`, callers
    /// fall back to `name`.
    ///
    /// Currently honored in the `Location::Query` substitution paths
    /// (`build_injected_url`, `active_probe_param`). `Location::Body`,
    /// `Header`, `JsonBody`, `MultipartBody` still substitute by `name`
    /// because nested-field discovery (`infer_nested_pipelines`) only
    /// emits Query params today. Extend those branches before enabling
    /// nested discovery on other locations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wire_name: Option<String>,
    /// POST target URL resolved from form action attribute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_action_url: Option<String>,
    /// Page URL where the form was discovered (for stored XSS verification).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub form_origin_url: Option<String>,
    /// What it takes to submit the POST form this field was found in: its
    /// token and session. The other fields are in `form_fields`.
    #[serde(default, skip)]
    pub form: Option<Arc<form_context::FormContext>>,
    /// The cookies this parameter's requests share, under `--sxss` and
    /// `--follow-redirects`. A form keeps its own.
    #[serde(default, skip)]
    pub cookies: Option<Arc<crate::target_parser::session::CookieJar>>,
    /// Every field of the form (or the JSON object) this parameter was found
    /// in, with the values a browser would submit: urlencoded, or JSON for a
    /// JSON body. A handler that looks for its submit button or a hidden
    /// `action` field answers a lone parameter with an error page.
    #[serde(default, skip)]
    pub form_fields: Option<Arc<str>>,
    /// A form control that a visitor types anything into.
    #[serde(default, skip)]
    pub free_text: bool,
    /// Where `--sxss` finds the value again.
    #[serde(default, skip)]
    pub stored: Option<Arc<crate::scanning::stored_pages::StoredPages>>,
    /// Framework-specific innerHTML-style sink the marker landed inside
    /// during discovery: `"v-html"`, `"x-html"`, `"data-bind"`, `"ng-bind-html"`,
    /// `"dangerouslySetInnerHTML"`. When set, the reflection is rendered
    /// as raw HTML by the framework at runtime — entity-encoded
    /// payloads also execute because the browser decodes them at
    /// attribute-value parse time before innerHTML assignment. Used to
    /// upgrade the finding's `inject_type` label so users can tell
    /// framework-sink reflections apart from generic attribute echo.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub framework_sink: Option<String>,
    /// Special characters that reflect back only in *escaped* form — the server
    /// inserts a backslash before them (e.g. `"` → `\"`, the classic
    /// JS-string-escaping filter). Distinct from `valid_specials` (reflected
    /// raw) and `invalid_specials` (stripped/encoded): an escaped quote *is*
    /// present in the response but cannot break out raw, so payload synthesis
    /// uses a backslash-prefixed breakout (`\";…`) instead. Populated by the
    /// quote-escape probe in `active_probe_param` (issue #1072).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escaped_specials: Option<Vec<char>>,
    /// Exact JS breakout closer computed from the *observed* inline-`<script>`
    /// source between the enclosing script's content start and this parameter's
    /// reflection point (issue #1073 follow-up). For a reflection nested inside
    /// e.g. `foo({ bar: [ "…" ] })` this carries `"]})` — the minimal sequence
    /// that closes the open string and every unbalanced `([{` to reach an
    /// executable statement position. Computed once at detection time (where the
    /// response body is available) via
    /// [`crate::payload::js_breakout::compute_js_breakout`] and consumed by
    /// payload synthesis, which emits the matching breakout *first* (highest
    /// confidence) ahead of the fixed depth-0–3 catalog. `None` when the
    /// reflection is not inside an inline `<script>` body, or when the observed
    /// prefix already sits at statement position (nothing to close) — in which
    /// case synthesis falls back to the fixed catalog exactly as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_breakout: Option<String>,
    /// True when the reflection is inside a string literal that directly reaches
    /// a JavaScript code-execution sink (e.g. `setTimeout("...", ...)` or
    /// `location = "javascript:..."`) without requiring a quote breakout.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub in_js_exec_sink: bool,
    /// A pre-scan probe already saw this parameter's markers come back.
    ///
    /// Set by [`active_probe_param`], the last stage before scanning, which
    /// sends `OPEN + specials + CLOSE` and reads the echo. The scan worker's
    /// Stage-0 probe asks the *same* question with the *same* markers, so when
    /// this is set it skips its request and takes the answer (one request per
    /// parameter, ~25% of the per-parameter cost on a reflecting target).
    ///
    /// One-directional on purpose: `false` never means "does not reflect", only
    /// "no probe has proved it does". The batched probe is dense with special
    /// characters, so a WAF can block it while the plain marker gets through —
    /// which is exactly why Stage 0 still runs in that case.
    ///
    /// Scan-internal despite being `pub` (the struct's other fields are too,
    /// and integration tests build `Param` literals): `#[serde(skip)]` keeps it
    /// off every output and API surface, and a param deserialized from one
    /// starts out `false`, i.e. gets the pre-existing behaviour.
    #[serde(default, skip)]
    pub marker_echoed: bool,
    /// What tells the page of the active probe from others (`copies::page_traits`).
    /// Set where another parameter has the same name, and scan-internal, like
    /// `marker_echoed`.
    #[serde(default, skip)]
    pub page_traits: Option<Arc<std::collections::BTreeSet<u64>>>,
    /// Page slots (element attributes / text, CSS custom properties) that
    /// held the pre-scan probe's marker, when that probe echoed on a page with
    /// script. The AST phase reads it as proof that the page's JS reading
    /// those slots reads this parameter: Stage 0 is skipped when the probe
    /// echoed, and the attack response it analyses instead has usually broken
    /// out of the very slot it would need to prove. Scan-internal, like
    /// `marker_echoed`.
    #[serde(default, skip)]
    pub reflected_markup: Option<std::sync::Arc<crate::scanning::ast_dom_analysis::PageMarkup>>,
    /// XML response MIME for which the active probe reflected its marker but
    /// the body has no active namespace yet. The scan uses a small, namespaced
    /// XML payload set for this case rather than spending the full HTML catalog
    /// on a document that currently parses as inert XML.
    #[serde(default, skip)]
    pub xml_namespace_candidate: Option<String>,
    /// Explicitly distinguishes a cookie parameter from an HTTP header when
    /// both locations carry the same name. `None` preserves the legacy
    /// target-based inference for params created by older callers.
    #[serde(skip)]
    pub is_cookie: Option<bool>,
    /// Operator-facing filter verdict from the active probe, surfaced on
    /// findings (issue #1515). Separate from `valid_specials` /
    /// `invalid_specials`, which are tuned for recall (an entity-encoded echo
    /// counts as valid, a failed probe as all-invalid) and so misread as a
    /// verdict. `None` when the probe produced no trustworthy reading.
    #[serde(skip)]
    pub filter: Option<FilterFingerprint>,
    /// The probe's closing marker came back in other letters: the server
    /// upper-cases or title-cases what it reflects, so `alert(1)` arrives as
    /// `ALERT(1)`. Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub case_folded: bool,
    /// The page shows a fullwidth `＜` as it was sent, so nothing makes markup of one.
    #[serde(default, skip)]
    pub keeps_fullwidth: bool,
    /// The dense probe was cut off, or refused although its bare markers pass:
    /// a limit on the length of the value explains both. Only decides whether
    /// the few shortest payloads go first. Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub length_limited: bool,
    /// That limit, if it could be measured: what does not fit is not sent.
    /// Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub length_limit: Option<LengthLimit>,
    /// What a payload cannot do without on the page of the probe. Scan-internal, like
    /// `marker_echoed`.
    #[serde(default, skip)]
    pub ways_out: Option<WaysOut>,
    /// Every copy on the page that answers the probe stands in a string of the code that an
    /// attribute has. Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub in_code_string: bool,
    /// The same for the page of the plain value that the parameter was found with, if
    /// that one was looked at. Another page may answer the probe: an error page, which
    /// shows the value elsewhere. Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub plain_ways_out: Option<PlainWays>,
    /// What the scripts of the page do with the plain value that the parameter was found
    /// with. Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub script_uses: Vec<crate::scanning::written_string::Trial>,
    /// That page, if a script in a file may do more with the value. Scan-internal, like
    /// `marker_echoed`.
    #[serde(default, skip)]
    pub plain_page: Option<PlainPage>,
    /// An element the filter lets through with its attributes, although it
    /// removes or escapes other `<` (`strip_tags($v, '<b><i>')`).
    /// Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub allowed_tag: Option<&'static str>,
    /// The filter changes the first `<` of a value and no other. Scan-internal, like
    /// `marker_echoed`.
    #[serde(default, skip)]
    pub changes_first_lt: bool,
    /// End tags to send first: every copy of the value is in an element whose
    /// content never runs (`</title>`, `</template>`). Scan-internal, like
    /// `marker_echoed`.
    #[serde(default, skip)]
    pub inert_closer: Option<String>,
    /// Payloads for the exact place the value came back in (see `observed`),
    /// sent first. Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub observed_payloads: Vec<String>,
    /// A query that has another parameter end the string before this one, and
    /// the payload to send with it (see `observed`). Scan-internal.
    #[serde(default, skip)]
    pub paired_payload: Option<(String, String)>,
    /// A copy of the value is inside `<![CDATA[ … ]]>`, where markup is text
    /// until a `]]>`. Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub in_cdata: bool,
    /// The parameter is reflected, but takes letters and digits only: nothing a
    /// payload is made of gets through, encoded or not (see `plain_value`).
    /// Scan-internal, like `marker_echoed`.
    #[serde(default, skip)]
    pub plain_only: bool,
    #[serde(default, skip)]
    pub sealed: Sealed,
}

/// How a parameter treated each probed special character, read from the
/// batched probe's reflected segment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FilterFingerprint {
    /// Reflected raw.
    pub allowed: Vec<char>,
    /// Reflected only as an HTML entity or `%HH`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub encoded: Vec<char>,
    /// Stripped, or forbidden by the transport.
    pub blocked: Vec<char>,
    /// Reflected only with a backslash in front.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub escaped: Vec<char>,
}

impl FilterFingerprint {
    /// Classify every `probe_chars` entry against the reflected `segment`.
    pub(crate) fn from_segment(segment: &str, probe_chars: &[char]) -> Self {
        static ENCODED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r"&#?[0-9A-Za-z]+;|%[0-9A-Fa-f]{2}").expect("static regex")
        });
        // Without the encoded sequences, so the `;` of `&lt;` is not a raw `;`.
        let raw = ENCODED.replace_all(segment, "");
        // Decode each sequence rather than match known spellings: servers emit
        // `&#039;`, `&#x27;`, `%3c`, ... for the same char.
        let encoded: Vec<char> = ENCODED
            .find_iter(segment)
            .filter_map(|m| match m.as_str().strip_prefix('%') {
                Some(hex) => u8::from_str_radix(hex, 16).ok().map(char::from),
                None => {
                    let decoded =
                        crate::scanning::check_reflection::decode_html_entities(m.as_str());
                    let mut chars = decoded.chars();
                    chars.next().filter(|_| chars.next().is_none())
                }
            })
            .collect();
        let mut out = Self {
            allowed: Vec::new(),
            encoded: Vec::new(),
            blocked: Vec::new(),
            escaped: Vec::new(),
        };
        for &c in probe_chars {
            let bucket = if raw.contains(c) {
                &mut out.allowed
            } else if encoded.contains(&c) {
                &mut out.encoded
            } else {
                &mut out.blocked
            };
            if !bucket.contains(&c) {
                bucket.push(c);
            }
        }
        out.allowed.sort_unstable();
        out.encoded.sort_unstable();
        out.blocked.sort_unstable();
        out
    }

    /// Move `chars` out of `allowed` into `bucket` (escaped or blocked).
    fn demote(&mut self, chars: &[char], to_escaped: bool) {
        for &c in chars {
            self.allowed.retain(|a| *a != c);
            self.encoded.retain(|a| *a != c);
            let bucket = if to_escaped {
                &mut self.escaped
            } else {
                &mut self.blocked
            };
            if !bucket.contains(&c) {
                bucket.push(c);
                bucket.sort_unstable();
            }
        }
    }

    /// One-line form for human-readable reports:
    /// `allowed <>  encoded "'  blocked ()  escaped \`.
    pub fn summary(&self) -> String {
        let field = |v: &[char]| {
            if v.is_empty() {
                "none".to_string()
            } else {
                v.iter().collect()
            }
        };
        let mut out = format!("allowed {}", field(&self.allowed));
        if !self.encoded.is_empty() {
            out.push_str(&format!("  encoded {}", field(&self.encoded)));
        }
        out.push_str(&format!("  blocked {}", field(&self.blocked)));
        if !self.escaped.is_empty() {
            out.push_str(&format!("  escaped {}", field(&self.escaped)));
        }
        out
    }
}

/// Copies of the value whose places are looked at.
const MAX_PLACES: usize = 8;

impl Param {
    /// A parameter with the three identifying fields set and every optional
    /// analysis field unset.
    ///
    /// The optional fields are filled in progressively by discovery, mining,
    /// and the probe stages; almost no call site knows more than one or two of
    /// them. Spelling out the other ten `None`s at each of the ~140
    /// construction sites made every new field an N-site edit (and dragged
    /// patch coverage down for a mechanical change). Set what you know and let
    /// struct update syntax supply the rest:
    ///
    /// ```ignore
    /// Param {
    ///     injection_context: Some(ctx),
    ///     ..Param::new(name, value, Location::Query)
    /// }
    /// ```
    pub fn new(name: impl Into<String>, value: impl Into<String>, location: Location) -> Self {
        Self {
            name: name.into(),
            value: value.into(),
            location,
            injection_context: None,
            valid_specials: None,
            invalid_specials: None,
            pre_encoding: None,
            pre_encoding_pipeline: None,
            wire_name: None,
            form_action_url: None,
            form_origin_url: None,
            form: None,
            cookies: None,
            form_fields: None,
            free_text: false,
            stored: None,
            framework_sink: None,
            escaped_specials: None,
            js_breakout: None,
            in_js_exec_sink: false,
            marker_echoed: false,
            page_traits: None,
            reflected_markup: None,
            xml_namespace_candidate: None,
            is_cookie: None,
            filter: None,
            case_folded: false,
            keeps_fullwidth: false,
            length_limited: false,
            length_limit: None,
            ways_out: None,
            in_code_string: false,
            plain_ways_out: None,
            script_uses: Vec::new(),
            plain_page: None,
            allowed_tag: None,
            changes_first_lt: false,
            inert_closer: None,
            observed_payloads: Vec::new(),
            paired_payload: None,
            in_cdata: false,
            plain_only: false,
            sealed: Sealed::default(),
        }
    }

    /// Set the wire location for a `Header` param when discovery already knows
    /// whether it came from the Cookie header or a named request header.
    pub(crate) fn with_cookie_identity(mut self, is_cookie: bool) -> Self {
        self.is_cookie = Some(is_cookie);
        self
    }

    /// Fill in the analysis fields every reflection probe derives from the
    /// response body its marker came back in: the injection context, the naive
    /// special-character split, and the observed JS breakout closer.
    ///
    /// Discovery and mining probe more than a dozen injection points — query,
    /// header, cookie, path, form (GET / POST / multipart / JSON) and the four
    /// mining wordlist fan-outs — and every one of them reached those four
    /// assignments by hand, which made each new analysis field a ~19-site
    /// mechanical edit. Chain this onto the literal instead, so a site spells
    /// out only the fields that are specific to it:
    ///
    /// ```ignore
    /// Param {
    ///     form_action_url: Some(form_url.to_string()),
    ///     ..Param::new(name, value, Location::Body)
    /// }
    /// .with_reflection_analysis(&text)
    /// ```
    ///
    /// This scans `body` once per call. When one body feeds several params,
    /// compute a [`ReflectionAnalysis`] up front and apply it with
    /// [`Param::with_analysis`] instead.
    pub(crate) fn with_reflection_analysis(self, body: &str) -> Self {
        self.with_analysis(&ReflectionAnalysis::of(body))
    }

    /// [`Param::with_reflection_analysis`] against an analysis already computed
    /// for the body in hand.
    pub(crate) fn with_analysis(mut self, analysis: &ReflectionAnalysis) -> Self {
        self.injection_context = Some(analysis.injection_context.clone());
        self.valid_specials = Some(analysis.valid_specials.clone());
        self.invalid_specials = Some(analysis.invalid_specials.clone());
        self.js_breakout = analysis.js_breakout.clone();
        self.in_js_exec_sink = analysis.in_js_exec_sink;
        self.plain_ways_out = analysis.ways_out;
        self.script_uses = analysis.script_uses.clone();
        self.plain_page = analysis.plain_page.clone();
        self
    }

    /// The context half of [`Param::with_reflection_analysis`], leaving
    /// `valid_specials`/`invalid_specials` unset.
    ///
    /// The pre-encoded query probes (base64 / nested pipeline) skip the
    /// special-character split on purpose: the encoding already carries the
    /// payload past HTTP-level filtering, and leaving the split `None` tells
    /// synthesis to try every payload type rather than adaptively dropping the
    /// ones a raw-reflection probe would have ruled out.
    pub(crate) fn with_reflection_context(mut self, body: &str) -> Self {
        self.injection_context = Some(detect_injection_context(body));
        self.js_breakout = detect_js_breakout(body);
        self.in_js_exec_sink = crate::scanning::js_context_verify::detect_js_exec_sink(body);
        self.plain_ways_out = copies::ways_out_of_plain(body);
        let marker = crate::scanning::markers::open_marker();
        self.script_uses = script_uses(body, marker);
        self.plain_page = PlainPage::of(body, marker, &self.script_uses);
        self
    }

    /// Note where `page`, which answers a probe, has the value. Of several places, one in a
    /// style sheet or in the comment of a script is the last choice: few payloads run there.
    fn find_place(&mut self, page: &str) {
        let marker = crate::scanning::markers::open_marker();
        let other = "x".repeat(marker.len());
        let copies = page.match_indices(marker).take(MAX_PLACES).map(|(at, _)| {
            let behind = page[at + marker.len()..].replace(marker, &other);
            let alone = format!("{}{marker}{behind}", page[..at].replace(marker, &other));
            let context = detect_injection_context_with_marker(&alone, marker);
            (context, detect_js_breakout_with_marker(&alone, marker))
        });
        let best = copies.min_by_key(|(context, js_breakout)| match context {
            InjectionContext::Css(_) => 4,
            _ if js_breakout
                .as_ref()
                .is_some_and(|out| out.starts_with("*/")) =>
            {
                3
            }
            InjectionContext::Javascript(_) => 0,
            InjectionContext::Attribute(_) | InjectionContext::AttributeUrl(_) => 1,
            InjectionContext::Html(_) => 2,
        });
        if let Some((context, js_breakout)) = best {
            self.injection_context = Some(context);
            self.js_breakout = js_breakout;
        }
    }

    /// Record the framework innerHTML-style sink the marker landed inside, if
    /// any (see [`Param::framework_sink`]).
    ///
    /// Only the query and header discovery stages do this; the active probe
    /// fills it in for the rest.
    pub(crate) fn with_framework_sink(mut self, body: &str) -> Self {
        self.framework_sink =
            detect_framework_html_sink(body, crate::scanning::markers::bracketed_marker())
                .map(ToString::to_string);
        self
    }

    /// The body to put this parameter's payload into: its form's, or the one the
    /// target came with.
    /// With the anti-CSRF token as the server last issued it.
    pub(crate) fn body_data<'a>(&'a self, target: &'a Target) -> Option<std::borrow::Cow<'a, str>> {
        let body = self.form_fields.as_deref().or(target.data.as_deref())?;
        Some(match &self.form {
            Some(form) => form.with_tokens(body).into(),
            None => body.into(),
        })
    }

    /// HTTP-level parameter name (parent param when this is a nested-field
    /// virtual param, otherwise `name`).
    pub(crate) fn effective_wire_name(&self) -> &str {
        self.wire_name.as_deref().unwrap_or(&self.name)
    }
}

/// What a reflecting response body says about the injection point it reflected
/// in, computed once for that body and applied to one or more `Param`s.
///
/// See [`Param::with_reflection_analysis`] for the one-shot form; reach for
/// this type only when a single response yields several params (the JSON-form
/// probe posts every field at once and attributes the same body to each).
pub(crate) struct ReflectionAnalysis {
    injection_context: InjectionContext,
    valid_specials: Vec<char>,
    invalid_specials: Vec<char>,
    js_breakout: Option<String>,
    in_js_exec_sink: bool,
    ways_out: Option<PlainWays>,
    script_uses: Vec<crate::scanning::written_string::Trial>,
    plain_page: Option<PlainPage>,
}

/// See [`Param::plain_page`].
#[derive(Debug, Clone)]
pub struct PlainPage {
    /// The page, compressed: each parameter has one of its own.
    packed: Arc<[u8]>,
    /// What the value starts with.
    pub(crate) marker: String,
}

impl PlainPage {
    /// The largest page that is kept, and what it may take, in bytes. A half of all home pages
    /// have more than 300 KiB, and some have 2 MiB. Packed they have 65 KiB, a few 350 KiB.
    const MAX: usize = 2 << 20;
    const MAX_PACKED: usize = 512 << 10;

    /// `body`, if its own scripts are not known to do something with the value (`uses`), and
    /// more may be learned about that.
    fn of(
        body: &str,
        marker: &str,
        uses: &[crate::scanning::written_string::Trial],
    ) -> Option<Self> {
        let is_kept = uses.is_empty()
            && body.len() <= Self::MAX
            && (crate::scanning::page_files::may_have_value(body, marker)
                || copies::ways_out_of_handlers(body, marker).is_some());
        if !is_kept {
            return None;
        }
        use std::io::Read;
        let mut packed = Vec::new();
        let level = flate2::Compression::fast();
        let mut packer = flate2::bufread::DeflateEncoder::new(body.as_bytes(), level);
        packer.read_to_end(&mut packed).ok()?;
        (packed.len() <= Self::MAX_PACKED).then(|| Self {
            packed: packed.into(),
            marker: marker.to_string(),
        })
    }

    pub(crate) fn text(&self) -> String {
        use std::io::Read;
        let mut text = String::new();
        let mut packed = flate2::bufread::DeflateDecoder::new(&*self.packed);
        // It was packed here, so there is nothing that could be wrong with it.
        packed.read_to_string(&mut text).unwrap_or_default();
        text
    }
}

/// Of so many parameters the page is kept. The others are seldom of a page of their own.
const MAX_PLAIN_PAGES: usize = 64;

/// See [`Param::script_uses`]. `marker` starts the value.
fn script_uses(body: &str, marker: &str) -> Vec<crate::scanning::written_string::Trial> {
    crate::scanning::written_string::trials_of_use(body, marker)
}

impl ReflectionAnalysis {
    /// Analyze a response body that already contains the reflection marker.
    pub(crate) fn of(body: &str) -> Self {
        let inner = crate::scanning::markers::inner_marker();
        let marker = if body.contains(inner) {
            inner
        } else {
            crate::scanning::markers::open_marker()
        };
        Self::of_with_marker(body, marker)
    }

    /// Analyze a response body relative to a specific marker occurrence.
    ///
    /// Batched query mining can receive several reflected canaries in one
    /// response. The shared analysis shape is still useful for the special
    /// character split, but the injection context and JS breakout must follow
    /// the canary being turned into a `Param`; otherwise a script reflection
    /// can incorrectly lend its context to a text or attribute reflection in
    /// the same response.
    pub(crate) fn of_with_marker(body: &str, marker: &str) -> Self {
        let (valid_specials, invalid_specials) = classify_special_chars(body);
        let script_uses = script_uses(body, marker);
        Self {
            plain_page: PlainPage::of(body, marker, &script_uses),
            injection_context: detect_injection_context_with_marker(body, marker),
            valid_specials,
            invalid_specials,
            js_breakout: detect_js_breakout_with_marker(body, marker),
            in_js_exec_sink: crate::scanning::js_context_verify::detect_js_exec_sink_with_marker(
                body, marker,
            ),
            ways_out: copies::ways_out_of_plain(body),
            script_uses,
        }
    }
}

/// Set of special characters to probe with patterns like: dalfox'<char>dalfox"
/// Order preserved for deterministic output.
pub(crate) const SPECIAL_PROBE_CHARS: &[char] = &[
    '/', '\\', '\'', '{', '`', '<', '>', '"', '(', ')', ';', '=', '|', '}', '[', '.', ':', ']',
    '+', ',', '$', '-',
];

/// Split `SPECIAL_PROBE_CHARS` into (valid, invalid) by presence alone: a
/// character is valid when it appears anywhere in `body`, whether or not it
/// came from the reflection. Sends no request and does not look at segment
/// boundaries or encoded forms.
///
/// The probe-based classification is `active_probe_param`, which reflects the
/// characters between markers, reads only that segment, and accepts the
/// `encoded_variants` of each one.
pub(crate) fn classify_special_chars(body: &str) -> (Vec<char>, Vec<char>) {
    let mut valid = Vec::new();
    let mut invalid = Vec::new();
    for c in SPECIAL_PROBE_CHARS {
        if body.contains(*c) {
            valid.push(*c);
        } else {
            invalid.push(*c);
        }
    }
    (valid, invalid)
}

/// Return common encoded variants (HTML entities / numeric) for a character.
/// Used to treat encoded reflection as still valid.
pub(crate) fn encoded_variants(c: char) -> Vec<&'static str> {
    match c {
        '<' => vec!["&lt;", "&#60;"],
        '>' => vec!["&gt;", "&#62;"],
        '"' => vec!["&quot;", "&#34;"],
        '\'' => vec!["&#39;", "&apos;"],
        '(' => vec!["&#40;"],
        ')' => vec!["&#41;"],
        '{' => vec!["&#123;"],
        '}' => vec!["&#125;"],
        '[' => vec!["&#91;"],
        ']' => vec!["&#93;"],
        '`' => vec!["&#96;"],
        '/' => vec!["&#47;"],
        '\\' => vec!["&#92;"],
        ';' => vec!["&#59;"],
        '=' => vec!["&#61;"],
        '|' => vec!["&#124;"],
        '+' => vec!["&#43;"],
        ',' => vec!["&#44;"],
        '$' => vec!["&#36;"],
        '-' => vec!["&#45;"],
        '.' => vec!["&#46;"],
        ':' => vec!["&#58;"],
        _ => vec![],
    }
}

/// Byte offset of the first ASCII-case-insensitive occurrence of a non-empty
/// `needle` in `haystack`.
///
/// Markers are `dlx`/`xld` plus 8 hex digits, so case-folding them cannot
/// collide with anything else in a response — while a server that
/// case-normalizes reflected input (title-case, `upcase`, `downcase`) breaks an
/// exact-case `find` and makes the marker look filtered.
fn find_ascii_ci(haystack: &str, needle: &str) -> Option<usize> {
    crate::utils::html::find_ascii_case_insensitive(haystack.as_bytes(), 0, needle.as_bytes())
}

/// Whether `body` carries either probe marker, matched case-insensitively.
fn body_has_probe_marker(body: &str) -> bool {
    find_ascii_ci(body, crate::scanning::markers::open_marker()).is_some()
        || find_ascii_ci(body, crate::scanning::markers::close_marker()).is_some()
}

/// Extract segment between first open marker and subsequent close marker.
///
/// Marker matching is ASCII-case-insensitive: a server that case-normalizes the
/// reflection (`"Dlx1234abcd'\"<>…"` from a title-casing template filter) still
/// reflects every special character raw, and an exact-case `find` would miss the
/// segment and hand the caller the "all specials filtered" verdict — muting the
/// entire angle/quote-bearing payload set for a completely unfiltered sink.
fn extract_reflected_segment(body: &str) -> Option<&str> {
    let open = crate::scanning::markers::open_marker();
    let close = crate::scanning::markers::close_marker();
    let start = find_ascii_ci(body, open)?;
    let after = start + open.len();
    let rest = &body[after..];
    let end_rel = find_ascii_ci(rest, close)?;
    Some(&rest[..end_rel])
}

/// Join up to `MAX_SEGMENTS` marked reflections so each copy contributes to
/// [`FilterFingerprint::from_segment`]. NUL separators prevent an HTML entity
/// from forming across two reflections.
fn joined_reflected_segments(body: &str) -> String {
    const MAX_SEGMENTS: usize = 64;
    let mut segments = Vec::new();
    let mut rest = body;
    let open = crate::scanning::markers::open_marker();
    while segments.len() < MAX_SEGMENTS
        && let Some(mut seg) = extract_reflected_segment(rest)
    {
        // A copy cut off before its CLOSE pairs its OPEN with the next copy's
        // CLOSE, pulling raw page markup in between; keep only the last copy.
        while let Some(k) = find_ascii_ci(seg, open) {
            seg = &seg[k + open.len()..];
        }
        segments.push(seg);
        // `seg` borrows from `rest`; resume after it and its close marker.
        let consumed = seg.as_ptr() as usize - rest.as_ptr() as usize + seg.len();
        rest = &rest[consumed..];
        let close = crate::scanning::markers::close_marker();
        rest = rest.get(close.len()..).unwrap_or("");
    }
    segments.join("\0")
}

/// Whether a copy of the probe is inside a CDATA section.
fn in_cdata(body: &str) -> bool {
    body.split("<![CDATA[")
        .skip(1)
        .filter_map(|rest| rest.split("]]>").next())
        .any(|section| find_ascii_ci(section, crate::scanning::markers::open_marker()).is_some())
}

/// Split the probe characters of an echo that was cut off: the open marker came
/// back, the close marker did not. The characters come back in the order they
/// were sent, so one that is missing in front of another that arrived was
/// filtered, as is one that arrived percent-encoded. The missing rest of the list is
/// behind the cut. Nothing is known about those, and a payload may well fit in front of
/// the cut, so they count as valid. `None` when nothing arrived behind the marker.
fn cut_off_specials(body: &str, probe_chars: &[char]) -> Option<(Vec<char>, Vec<char>)> {
    let open = crate::scanning::markers::open_marker();
    let mut rest = &body[find_ascii_ci(body, open)? + open.len()..];
    let (mut valid, mut invalid, mut missing) = (Vec::new(), Vec::new(), Vec::new());
    for &c in probe_chars {
        let percent = format!("%{:02x}", u32::from(c));
        if (rest.get(..percent.len())).is_some_and(|r| r.eq_ignore_ascii_case(&percent)) {
            rest = &rest[percent.len()..];
            invalid.append(&mut missing);
            invalid.push(c);
            continue;
        }
        let raw = c.to_string();
        let arrived = std::iter::once(&*raw)
            .chain(encoded_variants(c).iter().copied())
            .find(|form| rest.starts_with(form));
        match arrived {
            Some(form) => {
                rest = &rest[form.len()..];
                invalid.append(&mut missing);
                valid.push(c);
            }
            None => missing.push(c),
        }
    }
    if valid.is_empty() && invalid.is_empty() {
        return None;
    }
    valid.append(&mut missing);
    Some((valid, invalid))
}

/// Send one probe request that injects `payload` into `param`'s location and
/// return the response text combined with any redirect Location header. The
/// payload is sent verbatim — pre-encoding must already be applied by the
/// caller. Returns `None` when the request fails, the server returns a status
/// in `target.ignore_return`, or the body cannot be read.
async fn send_probe_request_for_param(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    payload: &str,
) -> Option<String> {
    send_probe_request_detailed(client, target, param, payload)
        .await
        .text
}

/// One probe response, plus whether the scan phases would act on a reflection
/// found in it.
#[derive(Clone)]
pub(crate) struct ProbeResponse {
    /// `Location:` header and body concatenated, exactly what
    /// [`send_probe_request_for_param`] returns; `None` on a transport error or
    /// an `--ignore-return` status.
    text: Option<String>,
    /// The response is one an injection would be judged on: not an inert-data
    /// or `text/plain` content-type, nor one that runs no script. Mirrors the non-Path half of
    /// `check_reflection::injection_response_suppressed`, which is what the
    /// scan worker's Stage-0 probe applies to its own response — so a marker
    /// echoed in a JSON API body is *not* evidence Stage 0 can be skipped on.
    actionable: bool,
    /// True when an XML response reflected the probe markers but its document
    /// did not yet have an active XHTML/SVG namespace. Such a response needs
    /// the small XML namespace-activation payload family.
    xml_candidate_response: bool,
    content_type: String,
    markup_document: bool,
    /// 3xx: `text` starts with the `Location:` value.
    redirect: bool,
    /// `0` when there was no answer to use.
    status: u16,
}

impl ProbeResponse {
    /// A document with markup. In a script nothing of what ends an element or a value
    /// of one says anything.
    fn is_page(&self) -> bool {
        self.markup_document && !crate::utils::is_javascript_content_type(&self.content_type)
    }
}

/// Send one active-probe request (counted + rate-limited), then sleep
/// `--delay` as every discovery and mining probe does.
async fn send_paced_probe(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    payload: &str,
) -> Result<reqwest::Response, reqwest::Error> {
    crate::record_outbound_request().await;
    let sent =
        crate::scanning::url_inject::send_injection(client, target, param, payload, None).await;
    if target.delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(target.delay)).await;
    }
    sent
}

async fn send_probe_request_detailed(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    payload: &str,
) -> ProbeResponse {
    // Send the probe through the canonical injection sender — the same request
    // the reflection / light-verify / DOM-verify paths send — so a special-char probe carries the user's headers, User-Agent, cookies, and
    // Content-Type exactly as the real injection will, at the same
    // form-action-resolved URL and method.
    //
    // This replaces a hand-rolled copy of the Body/JsonBody/MultipartBody/
    // GraphqlBody/XmlBody/Query/Header/Path/Fragment matrix that (1) dropped
    // `target.headers` on every location except Header injection — so
    // `-H "Authorization: ..."` never reached a Body/Query probe, a silent
    // false negative against authed endpoints — (2) appended headers instead of
    // replacing them (duplicate values on imported targets), and (3) emitted
    // only `{name:value}` for JSON bodies with no non-object fallback.
    let ignore_return = target.ignore_return.clone();

    let unusable = ProbeResponse {
        text: None,
        actionable: false,
        xml_candidate_response: false,
        content_type: String::new(),
        markup_document: false,
        redirect: false,
        status: 0,
    };
    let Ok(resp) = send_paced_probe(client, target, param, payload).await else {
        return unusable;
    };
    if !ignore_return.is_empty() && ignore_return.contains(&resp.status().as_u16()) {
        return unusable;
    }
    let status_code = resp.status().as_u16();
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let runs_no_script = crate::utils::http::runs_no_script(resp.headers());
    let redirect_text = if resp.status().is_redirection() {
        resp.headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
    } else {
        None
    };
    let body_text = match crate::utils::http::read_body_counted(resp).await {
        Ok(body) => Some(body),
        Err(e) => {
            crate::dbg_log!("discovery response body read failed: {}", e);
            None
        }
    };
    let markup_document = crate::utils::is_javascript_content_type(&content_type)
        || body_text
            .as_deref()
            .is_some_and(|body| crate::utils::response_has_markup_document(&content_type, body));
    // Path has extra body-dependent suppressions (error pages echo the URL, a
    // marker outside markup) that this check cannot replicate, so a path param
    // is never counted as actionable — Stage 0 keeps judging those. The body
    // check also distinguishes inactive XML documents from XML that already
    // carries an executable XHTML/SVG namespace.
    let actionable = !matches!(param.location, Location::Path)
        && !(300..400).contains(&status_code)
        && !crate::utils::http::content_type_is_never_markup(&content_type)
        && !runs_no_script
        && markup_document;
    let xml_candidate_response = !matches!(param.location, Location::Path)
        && !(300..400).contains(&status_code)
        && crate::utils::xml_content_type_runs_script(&content_type);
    ProbeResponse {
        text: Some(match (redirect_text, body_text) {
            (Some(loc), Some(body)) => format!("{}{}", loc, body),
            (Some(loc), None) => loc,
            (None, Some(body)) => body,
            (None, None) => String::new(),
        }),
        actionable,
        xml_candidate_response,
        content_type,
        markup_document,
        redirect: (300..400).contains(&status_code),
        status: status_code,
    }
}

/// Check whether a single char `c` is observable in the reflected segment,
/// either as the literal char, one of its HTML/numeric entity variants, or
/// its `%HH` URL-encoded form. Matches the legacy per-char classification.
fn char_reflected_in_segment(segment: &str, c: char) -> bool {
    if segment.contains(c) {
        return true;
    }
    for e in encoded_variants(c) {
        if segment.contains(e) {
            return true;
        }
    }
    // Match the `%HH` URL-encoded form case-insensitively (a server may echo
    // `%hh`). The previous `segment.to_ascii_uppercase()` allocated a full copy
    // of the segment *per character* inside the SPECIAL_PROBE_CHARS loop; scan
    // the bytes case-insensitively instead so the hot probe path allocates only
    // the tiny needle.
    let pct = format!("%{:02X}", c as u32);
    find_ascii_ci(segment, &pct).is_some()
}

/// Active probe for one parameter. Sends a single **batched** probe carrying
/// all `SPECIAL_PROBE_CHARS` between the open/close markers, then classifies
/// each char by inspecting the reflected segment of the response. This
/// replaces the previous per-char fan-out (one request per character) with
/// one request per parameter — the dominant request-count reducer at scan
/// time.
///
/// Sentinels that bracket each quote in the quote-escape probe (issue #1072).
/// Alphanumeric so a character filter won't strip them, and distinct so the
/// reflected slice belonging to each quote is unambiguous. Probe value shape:
/// `OPEN + A + " + B + ' + C + CLOSE`.
const ESC_SENT_A: &str = "eqaq7z";
const ESC_SENT_B: &str = "eqbq7z";
const ESC_SENT_C: &str = "eqcq7z";
const ESC_SENT_D: &str = "eqdq7z";

/// Return the substring of `hay` strictly between the first occurrence of `a`
/// and the next occurrence of `b` after it.
fn slice_between<'a>(hay: &'a str, a: &str, b: &str) -> Option<&'a str> {
    let start = hay.find(a)? + a.len();
    let rest = &hay[start..];
    let end = rest.find(b)?;
    Some(&rest[..end])
}

/// True when `slice` ends with `quote` preceded by an ODD number of
/// backslashes — i.e. the quote is backslash-*escaped* (`\"`), not a real
/// closing quote. An even run (`\\"`, a literal backslash then a real quote)
/// is NOT escaped, so this rejects the doubled-backslash false positive.
fn quote_is_backslash_escaped(slice: &str, quote: char) -> bool {
    match slice.rfind(quote) {
        Some(pos) => {
            slice[..pos]
                .chars()
                .rev()
                .take_while(|c| *c == '\\')
                .count()
                % 2
                == 1
        }
        None => false,
    }
}

/// Pure classifier for the quote-escape probe. The probe reflects as
/// `A <dq> B <sq> C <bs> D`, where each `<…>` is the (possibly transformed)
/// region for `"`, `'` and a lone `\`. A quote is reported escaped only when
/// (1) the server leaves a backslash RAW (`<bs>` == `\`) — the `\";…` bypass
/// needs our injected `\` to survive; a server that doubles backslashes
/// (`\` → `\\`) would re-escape it and neutralise the breakout — AND (2) the
/// quote came back with an odd-length backslash prefix (genuinely escaped).
fn classify_escaped_quotes(segment: &str) -> Vec<char> {
    // Precondition: backslash must pass through unchanged.
    let backslash_raw = slice_between(segment, ESC_SENT_C, ESC_SENT_D).is_some_and(|bs| bs == "\\");
    if !backslash_raw {
        return Vec::new();
    }
    let mut out = Vec::new();
    if slice_between(segment, ESC_SENT_A, ESC_SENT_B)
        .is_some_and(|dq| quote_is_backslash_escaped(dq, '"'))
    {
        out.push('"');
    }
    if slice_between(segment, ESC_SENT_B, ESC_SENT_C)
        .is_some_and(|sq| quote_is_backslash_escaped(sq, '\''))
    {
        out.push('\'');
    }
    out
}

/// The quote-escape probe value: `OPEN + A "B 'C \D + CLOSE`. Sentinels bracket
/// the two quotes and a lone backslash so each reflected region is unambiguous.
fn escape_probe_value() -> String {
    format!(
        "{}{}\"{}'{}\\{}{}",
        crate::scanning::markers::open_marker(),
        ESC_SENT_A,
        ESC_SENT_B,
        ESC_SENT_C,
        ESC_SENT_D,
        crate::scanning::markers::close_marker()
    )
}

/// Pure: from a probe response `body`, extract the reflected segment and report
/// which of the `valid` quotes came back backslash-escaped. Returns `None` when
/// the probe didn't reflect (no segment), distinct from an empty vec (reflected
/// but nothing escaped).
fn escaped_quotes_from_response(body: &str, valid: &[char]) -> Option<Vec<char>> {
    let seg = extract_reflected_segment(body)?;
    let mut escaped = classify_escaped_quotes(seg);
    // Only report quotes that were confirmed reflected at all.
    escaped.retain(|q| valid.contains(q));
    Some(escaped)
}

/// Send one quote-escape probe for `param` and classify which valid quotes
/// reflect back backslash-escaped. Returns `None` if the probe didn't reflect.
async fn detect_escaped_quotes_via_probe(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    valid: &[char],
    semaphore: &Arc<Semaphore>,
) -> Option<Vec<char>> {
    let payload = crate::encoding::pre_encoding::apply_param_encoding(&escape_probe_value(), param);
    let permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let resp = send_probe_request_for_param(client, target, param, &payload).await;
    drop(permit);
    escaped_quotes_from_response(resp.as_deref()?, valid)
}

/// One-shot WAF inspection-window-overflow probe. Re-sends the batched
/// special-char probe behind a benign filler prefix (`waf_window_pad`) so the
/// markers + special chars land past a size-limited inspection window (the
/// AWS WAF-style "only the first N bytes are scanned" class). Returns the
/// `(valid, invalid)` special-char split when the padded probe reflects at
/// least one special char raw — the signature of a window-limited WAF — and
/// `None` otherwise (genuine filtering, or no reflection at all).
///
/// Skips params that already carry a pre-encoding transform: the pad rides the
/// `pre_encoding` rail, so applying it would clobber an existing encoding. Such
/// a param keeps the legacy "all invalid" classification.
async fn window_overflow_probe(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    semaphore: &Arc<Semaphore>,
) -> Option<(Vec<char>, Vec<char>)> {
    if param.pre_encoding.is_some() || param.pre_encoding_pipeline.is_some() {
        return None;
    }

    // Use the transport-aware probe set, not raw `SPECIAL_PROBE_CHARS`: for a
    // cookie param the latter still contains `;`, which ends the cookie value
    // on the wire and truncates the probe before the CLOSE marker — so
    // `extract_reflected_segment` finds nothing and this window probe returns
    // `None` even when the special chars *would* reflect past the window. That
    // silently disabled window-limited-WAF detection for every cookie param,
    // the exact inconsistency `probe_chars_for` exists to prevent on the normal
    // path. `;` is folded back into `invalid` centrally via
    // `transport_invalid_chars`, so dropping it here loses no classification.
    let probe_chars = probe_chars_for(target, param);
    let batched_chars: String = probe_chars.iter().collect();
    let probe = format!(
        "{}{}{}{}",
        crate::encoding::pre_encoding::waf_window_pad(),
        crate::scanning::markers::open_marker(),
        batched_chars,
        crate::scanning::markers::close_marker(),
    );

    let permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let resp = send_probe_request_for_param(client, target, param, &probe).await;
    drop(permit);

    let segment = resp.as_deref().and_then(extract_reflected_segment)?;
    let mut valid = Vec::new();
    let mut invalid = Vec::new();
    for &c in &probe_chars {
        if char_reflected_in_segment(segment, c) {
            valid.push(c);
        } else {
            invalid.push(c);
        }
    }
    // Only a window-limited WAF if padding actually recovered special chars;
    // if everything is still stripped, it's genuine filtering, not a window.
    if valid.is_empty() {
        return None;
    }
    Some((valid, invalid))
}

/// Whether `OPEN + CLOSE` with no special char between them reflects. Tells a
/// block page that tripped on the dense probe (it echoes) apart from a param
/// that never reflects in this response (it does not), for one request.
async fn marker_page(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    semaphore: &Arc<Semaphore>,
) -> Option<ProbeResponse> {
    let probe = format!(
        "{}{}",
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker()
    );
    let payload = crate::encoding::pre_encoding::apply_param_encoding(&probe, param);
    let permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let resp = send_probe_request_detailed(client, target, param, &payload).await;
    drop(permit);
    (resp.text.as_deref())
        .is_some_and(|text| extract_reflected_segment(text).is_some())
        .then_some(resp)
}

/// Coverage safety net: if the batched probe is reflected but **no** char
/// survives in the reflected segment (likely the server's WAF tripped on the
/// dense special-char payload, while individual chars would pass), the
/// function falls back to the legacy per-char loop so payload generators
/// still see an accurate valid/invalid split.
/// The special characters worth probing for `param`.
///
/// A cookie value is delimited by `;`, so a `;` inside the batched probe is not
/// "filtered by the application" — it *ends the cookie*. The server then sees a
/// truncated value, the probe's CLOSE marker never comes back,
/// `extract_reflected_segment` finds nothing, and the whole parameter is
/// classified as "no special character survives". That muted the payload
/// generators for **every cookie parameter against every real server**, leaving
/// cookies to fall back to a generic catalog that omits the context-appropriate
/// breakout (measured: 21 targeted requests on a query param vs 4355 generic
/// ones, missing the winning payload, on the identical sink reached via a
/// cookie).
///
/// `;` is therefore dropped from the probe and recorded as invalid up front,
/// which is also simply true: no payload can carry a raw `;` through a cookie.
fn probe_chars_for(target: &Target, param: &Param) -> Vec<char> {
    if crate::scanning::url_inject::param_is_cookie(target, param) {
        SPECIAL_PROBE_CHARS
            .iter()
            .copied()
            .filter(|c| *c != ';')
            .collect()
    } else {
        SPECIAL_PROBE_CHARS.to_vec()
    }
}

/// `chars` for as few probes as will do: a filter that refuses a value for one character
/// mostly looks for those that start markup or end a string. None that is written with a
/// `;` or a `\` when it is escaped is in one group with these, and no two are a pair that a
/// filter may take out in one piece.
fn probe_groups(chars: &[char], in_comment: bool) -> Vec<Vec<char>> {
    // `</` shows whether the value gets out of a `<title>` as well, and it takes all of
    // `-></` to show that for a comment. A `(` counts as a call only behind a letter, so the
    // order matters.
    let (tag, end, rest) = match in_comment {
        true => ("-></", "", ".:,+"),
        false => ("</", ">", ".:,+-"),
    };
    let groups = [tag, end, "\"", "'", "(`", ";\\", ")][}{|$=", rest];
    let groups = groups.iter().map(|group| {
        let is_asked = |c: &char| chars.contains(c);
        group.chars().filter(is_asked).collect::<Vec<char>>()
    });
    groups.filter(|group| !group.is_empty()).collect()
}

/// A page may refuse no more than an odd number of quotes, as an SQL error does.
fn pair_of(quote: char) -> [char; 3] {
    [quote, 'x', quote]
}

/// What stands between the markers in the answer to `chars`, and whether every copy of the
/// value came back without them.
async fn ask_for_chars(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    semaphore: &Semaphore,
    chars: &[char],
    refusal: &Refusal,
) -> CharsAnswer {
    let probe = format!(
        "{}{}{}",
        crate::scanning::markers::open_marker(),
        chars.iter().collect::<String>(),
        crate::scanning::markers::close_marker()
    );
    let value = crate::encoding::pre_encoding::apply_param_encoding(&probe, param);
    let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let answer = send_probe_request_detailed(client, target, param, &value).await;
    let page = refusal.page.and(answer.text.as_deref());
    let is_same_page = page.is_some_and(|page| refusal.page == Some(copies::page_hash(page)));
    if is_same_page || refusal.by_status && answer.status >= 400 {
        return CharsAnswer {
            segment: None,
            only_plain: plain_value::is_verdict(&answer),
            is_same_page,
            page: None,
            lost_its_end: false,
        };
    }
    let context = param.injection_context.as_ref();
    let text = answer.text.as_deref();
    let only_plain = plain_value::is_verdict(&answer)
        && text.is_some_and(|text| plain_value::only_plain_came_back(text, context));
    // Another copy may let through what the first one escapes.
    let open_copy = text.zip(context).and_then(|(text, context)| {
        let copy = copies::best_copy(text, context)?;
        Some(copy.segment)
    });
    let segment = open_copy.or_else(|| text.and_then(extract_reflected_segment));
    CharsAnswer {
        segment: segment.map(str::to_string),
        only_plain,
        is_same_page,
        lost_its_end: text.is_some_and(|text| {
            let has = |marker| find_ascii_ci(text, marker).is_some();
            let [open, close] = [
                crate::scanning::markers::open_marker(),
                crate::scanning::markers::close_marker(),
            ];
            has(open) && !has(close)
        }),
        page: answer.text.filter(|_| answer.markup_document),
    }
}

/// How the page refused the whole probe.
#[derive(Default)]
struct Refusal {
    /// With an error status, on a page that shows the value.
    by_status: bool,
    /// With the page of this hash, which has neither marker.
    page: Option<u64>,
}

/// The answer to a few characters between two markers.
struct CharsAnswer {
    /// What came back between them.
    segment: Option<String>,
    only_plain: bool,
    /// The page is the one that refused the whole probe, so nothing in it is of a value.
    is_same_page: bool,
    /// The first marker came back without the other one.
    lost_its_end: bool,
    page: Option<String>,
}

/// Characters that cannot survive `param`'s transport regardless of what the
/// application does, so they are known-invalid without spending a probe.
fn transport_invalid_chars(target: &Target, param: &Param) -> Vec<char> {
    if crate::scanning::url_inject::param_is_cookie(target, param) {
        vec![';']
    } else {
        Vec::new()
    }
}

pub async fn active_probe_param(target: &Target, param: Param, semaphore: Arc<Semaphore>) -> Param {
    active_probe_param_shared(&Arc::new(target.clone()), param, semaphore, (false, false)).await
}

/// [`active_probe_param`] on a target the caller already shares. Stage 3 runs
/// one of these per discovered parameter, before the parameter cap, and the
/// per-character fallback spawns a task per character: with its own copy of
/// the target (headers, cookies, body) each, 2,000 parameters in fallback
/// against a 500 KiB body held a gigabyte. `is_compared` asks for
/// [`Param::page_traits`], and `is_stored` says that another page shows the value.
async fn active_probe_param_shared(
    target: &Arc<Target>,
    mut param: Param,
    semaphore: Arc<Semaphore>,
    (is_compared, is_stored): (bool, bool),
) -> Param {
    // A fragment never reaches the wire, so a probe could not reflect and would
    // only burn ~2 requests per fragment key. The scan phase skips these too.
    if !crate::scanning::param_is_http_scannable(&param) {
        return param;
    }
    let client = target.build_client_or_default();

    if kept_value::only_digits_came_back(&param)
        && plain_value::takes_only_digits(&client, target, &param, &semaphore).await
    {
        crate::dbg_log!("param {}: takes digits only", param.name);
        param.plain_only = true;
        param.valid_specials = Some(Vec::new());
        param.invalid_specials = Some(SPECIAL_PROBE_CHARS.to_vec());
        return param;
    }

    // Single batched probe — `OPEN + all special chars concatenated + CLOSE`.
    // `extract_reflected_segment` recovers the substring between markers, and
    // `classify_special_chars`-style per-char checks then split it into
    // valid/invalid. One request replaces SPECIAL_PROBE_CHARS.len()
    // requests.
    let probe_chars = probe_chars_for(target, &param);
    let batched_chars: String = probe_chars.iter().collect();
    let batched_probe = format!(
        "{}{}{}",
        crate::scanning::markers::open_marker(),
        batched_chars,
        crate::scanning::markers::close_marker()
    );
    let batched_payload =
        crate::encoding::pre_encoding::apply_param_encoding(&batched_probe, &param);

    let permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let mut batched = send_probe_request_detailed(&client, target, &param, &batched_payload).await;
    drop(permit);

    // An error page that shows the value has it in another place than the page itself.
    let mut own_page = None;
    if batched.status >= 400
        && param.location != Location::Path
        && (batched.text.as_deref()).is_some_and(|page| copies::sealed_copies(page).copies > 0)
    {
        own_page = marker_page(&client, target, &param, &semaphore)
            .await
            .filter(|page| page.is_page() && (200..300).contains(&page.status));
    }
    if let Some(page) = &own_page {
        batched = page.clone();
    }

    // Record the echo for the scan worker's Stage-0 probe (see
    // `Param::marker_echoed`): this request already asked, with the same
    // markers, whether the parameter comes back in a response the scan would
    // act on.
    param.marker_echoed =
        batched.actionable && batched.text.as_deref().is_some_and(body_has_probe_marker);
    if param.marker_echoed {
        param.page_traits = (batched.text.as_deref())
            .filter(|_| is_compared)
            .map(|page| Arc::new(copies::page_traits(page)));
        param.reflected_markup = batched
            .text
            .as_deref()
            .and_then(crate::scanning::ast_integration::reflected_markup_from_html)
            .map(std::sync::Arc::new);
    }
    param.in_cdata = batched.text.as_deref().is_some_and(in_cdata);
    param.inert_closer = batched
        .text
        .as_deref()
        .filter(|_| batched.markup_document)
        .and_then(copies::inert_closer);
    let xml_text_context = !matches!(
        param.injection_context.as_ref(),
        Some(InjectionContext::Javascript(_) | InjectionContext::Css(_))
    );
    let is_page = batched.is_page() && !param.in_cdata;
    let is_script = crate::utils::is_javascript_content_type(&batched.content_type);
    param.xml_namespace_candidate = (xml_text_context
        && batched.xml_candidate_response
        && !batched.markup_document
        && batched.text.as_deref().is_some_and(body_has_probe_marker))
    .then_some(batched.content_type);
    let mut batched_response = batched.text;
    param.sealed = match &batched_response {
        Some(page) if is_page => copies::sealed_copies(page),
        _ => Sealed::default(),
    };
    param.ways_out = match batched_response.as_deref() {
        Some(page) if is_page => copies::ways_out_of_all(page),
        Some(script) if is_script => copies::ways_out_of_strings(script),
        _ => None,
    };
    param.in_code_string = match batched_response.as_deref() {
        Some(page) if is_page => copies::are_in_code_strings(page),
        _ => false,
    };
    // The close marker: `str.capitalize()` touches only the first letter.
    param.case_folded = batched_response.as_deref().is_some_and(|text| {
        let close = crate::scanning::markers::close_marker();
        !text.contains(close) && find_ascii_ci(text, close).is_some()
    });
    if param.framework_sink.is_none()
        && let Some(text) = &batched_response
    {
        param.framework_sink =
            detect_framework_html_sink(text, crate::scanning::markers::open_marker())
                .map(ToString::to_string);
    }
    if !param.in_js_exec_sink
        && let Some(ref text) = batched_response
    {
        param.in_js_exec_sink = crate::scanning::js_context_verify::detect_js_exec_sink(text);
    }

    // The probe itself was refused.
    let is_error_page = own_page.is_some();
    if is_error_page {
        batched_response = None;
    }
    let mut valid: Vec<char> = Vec::new();
    let mut invalid: Vec<char> = Vec::new();
    // A `<` was taken out, with what stood behind it.
    let mut takes_lt_out = false;
    // What came back in another form when it was asked for on its own.
    let mut escaped_alone: Vec<char> = Vec::new();
    let mut raw_alone: Vec<char> = Vec::new();
    let mut need_per_char_fallback = false;
    // The filter answered the bulk probe with a page of its own.
    let mut refused = false;
    // It is the same one for other values.
    let mut is_fixed_page = false;
    let mut echoes = true;
    // The page of a value without any of the characters.
    let mut harmless_page = None;
    // Every copy of the value came back without its special characters.
    let mut plain = batched.status != 0
        && batched_response.as_deref().is_some_and(|text| {
            plain_value::only_plain_came_back(text, param.injection_context.as_ref())
        });

    // One that the operator named has not been looked for.
    let is_unplaced = param.injection_context.is_none() && !is_stored && (is_page || is_script);
    if is_unplaced && let Some(page) = &batched_response {
        param.find_place(page);
    }

    let copy = match (&batched_response, &param.injection_context) {
        (Some(body), Some(context)) => copies::best_copy(body, context),
        _ => None,
    };
    if let Some(copy) = &copy
        && param.injection_context.as_ref() != Some(&copy.context)
    {
        crate::dbg_log!(
            "param {}: context {:?} instead of {:?}, which nothing gets out of",
            param.name,
            copy.context,
            param.injection_context
        );
        param.injection_context = Some(copy.context.clone());
        param.js_breakout = copy.js_breakout.clone();
    }

    match copy.map(|copy| copy.segment).or_else(|| {
        batched_response
            .as_deref()
            .and_then(extract_reflected_segment)
    }) {
        Some(segment) => {
            let all = batched_response
                .as_deref()
                .map(joined_reflected_segments)
                .unwrap_or_default();
            param.filter = Some(FilterFingerprint::from_segment(&all, &probe_chars));
            for &c in &probe_chars {
                if char_reflected_in_segment(segment, c) {
                    valid.push(c);
                } else {
                    invalid.push(c);
                }
            }
            // Coverage safety net: if the server echoed the bracketed marker
            // but stripped every special char from the segment, the dense
            // batched payload likely tripped a WAF rule that wouldn't fire
            // on per-char probes. Re-probe individually to avoid blanket
            // false-positive "all invalid" classifications that would mute
            // the entire payload set during scanning.
            if valid.is_empty() {
                need_per_char_fallback = true;
            }
        }
        None if matches!(param.location, Location::Path) => {
            // Path location: the dense batched probe (every special char
            // concatenated) routinely fails to reflect even on a permissive
            // server, because characters like `/`, `\`, `[`, `]`, `{`, `}`
            // reshape the URL path — extra `/` segments make the request miss
            // its route, encoded slashes get rejected, etc. — so the markers
            // land nowhere. That is a *probe artifact*, NOT a filtering signal.
            // Falling back to the legacy "all invalid" classification here
            // would wrongly mute every angle/paren/quote-bearing payload and
            // miss genuine path XSS (e.g. a path segment reflected inside an
            // HTML comment, which needs `-->…<svg onload=alert(1)>` — `(` `)`
            // `<` `>` all required). Single-character path injections
            // round-trip cleanly through percent-encoding, so re-probe each
            // character individually instead.
            need_per_char_fallback = true;
        }
        None => {
            // No reflected segment — the markers never came back. That can be
            // genuine heavy filtering, a WAF that blocked the whole request
            // because it inspects only the first N bytes of the value and
            // tripped on the leading special chars, or a server that strips a
            // fixed prefix/suffix (partial reflection) so only part of a marker
            // survives.
            //
            // Only the *block* case is a window-overflow (and, failing that, a
            // per-char) candidate. Gate on a genuine block: the batched probe
            // reflected NOTHING, i.e. neither marker survived. A prefix/suffix-stripping server leaves one
            // marker intact (discovery already handles those as partial
            // reflection), and a block page that echoes the payload (e.g. a
            // reflected-block-page WAF) carries the markers too — neither is a
            // size-limited inspection window, so skip the probe for them.
            let genuine_block = batched_response
                .as_deref()
                .is_none_or(|body| !body_has_probe_marker(body));
            let window = if genuine_block && own_page.is_none() {
                // One window-overflow probe: re-send the batched probe behind a
                // benign filler prefix. If the markers + specials now reflect,
                // the param sits behind a size-limited inspection window.
                window_overflow_probe(&client, target, &param, &semaphore).await
            } else {
                None
            };
            match window {
                Some((win_valid, win_invalid)) => {
                    valid = win_valid;
                    invalid = win_invalid;
                    // `marker_echoed` is deliberately NOT set here. This branch
                    // is reached when the batched probe came back with nothing
                    // — including when it simply failed or timed out under load
                    // — and `window_overflow_probe` reports only the
                    // valid/invalid split, not the content-type of the response
                    // it saw. Setting the flag on that made a JSON API case
                    // skip the Stage-0 probe, and with it the inert-data
                    // suppression, whenever the first probe lost the race: an
                    // intermittent `[V]` on a `application/json` body. Stage 0
                    // runs for these (one request, rare path) and judges its
                    // own response.
                    param.pre_encoding = Some(
                        crate::encoding::pre_encoding::PreEncodingType::WafWindowPad
                            .as_str()
                            .to_string(),
                    );
                    // What the block page showed says nothing of a padded value.
                    param.sealed = Sealed::default();
                }
                // A block page says only that *some* char in the dense probe
                // tripped a rule, not which one. A blanket "all invalid" would
                // prune the quote breakouts a `<`-only (or `'`-only) block
                // still lets through (#1662), so classify per char — but only
                // once a bare-marker probe proves the param echoes at all.
                // Without that check a param that never reflects (`-p`, a
                // `--sxss` seed whose write page says "saved", an empty 5xx)
                // would pay ~22 probes, or stored writes, for the same verdict.
                None => {
                    let page = match own_page {
                        Some(page) => Some(page),
                        None if genuine_block => {
                            marker_page(&client, target, &param, &semaphore).await
                        }
                        None => None,
                    };
                    // Two markers may be too long, and then every probe is.
                    let limit = match genuine_block && page.is_none() {
                        true => {
                            length_limit::below_markers(&client, target, &param, &semaphore).await
                        }
                        false => None,
                    };
                    if let Some(page) = page {
                        if param.injection_context.is_none()
                            && !is_stored
                            && page.is_page()
                            && let Some(text) = &page.text
                        {
                            param.find_place(text);
                        }
                        harmless_page = Some(page);
                        need_per_char_fallback = true;
                        refused = true;
                        param.length_limited = true;
                    } else if limit.is_some() {
                        param.length_limited = true;
                        param.length_limit = limit;
                        valid.clone_from(&probe_chars);
                    } else {
                        // Cut off behind the open marker, or never echoes at all,
                        // which keeps the legacy "all invalid" classification.
                        echoes = false;
                        let cut = batched_response
                            .as_deref()
                            .and_then(|body| cut_off_specials(body, &probe_chars));
                        param.length_limited = cut.is_some();
                        if cut.is_some() {
                            harmless_page = marker_page(&client, target, &param, &semaphore).await;
                        }
                        (valid, invalid) = cut.unwrap_or_else(|| (Vec::new(), probe_chars.clone()));
                    }
                }
            }
        }
    }

    if need_per_char_fallback {
        // The dense probe tripped something; its reading is not the filter.
        param.filter = None;
        valid.clear();
        invalid.clear();
        // The page it was refused with may hold no copy of the value at all.
        plain = true;
        let refusal = Refusal {
            by_status: is_error_page,
            page: (batched_response.as_ref())
                .filter(|page| refused && !body_has_probe_marker(page))
                .map(|page| copies::page_hash(page)),
        };
        let mut groups = match param.location {
            // Two of them may be a part of the path of their own.
            Location::Path => probe_chars.iter().map(|&c| vec![c]).collect(),
            _ => {
                let comment = InjectionContext::Html(Some(DelimiterType::Comment));
                probe_groups(
                    &probe_chars,
                    param.injection_context.as_ref() == Some(&comment),
                )
            }
        };
        // The pages with the characters that may lead out, the most useful one first.
        let mut open_pages: Vec<(usize, String)> = Vec::new();
        let mut with_escaped_slash = Vec::new();
        let is_address = matches!(
            param.injection_context,
            Some(InjectionContext::AttributeUrl(_))
        );
        while !groups.is_empty() {
            let answers = groups
                .iter()
                .map(|group| ask_for_chars(&client, target, &param, &semaphore, group, &refusal));
            let answers = futures::future::join_all(answers).await;
            let mut refused = Vec::new();
            for (group, answer) in std::mem::take(&mut groups).into_iter().zip(answers) {
                is_fixed_page |= answer.is_same_page;
                takes_lt_out |= group.contains(&'<') && answer.lost_its_end;
                let came_back = |c: &char| {
                    let segment = answer.segment.as_deref();
                    segment.is_some_and(|segment| char_reflected_in_segment(segment, *c))
                };
                if let [quote, _, _] = group[..]
                    && group == pair_of(quote)
                {
                    let is_raw = |segment: &str| segment.contains(quote);
                    if came_back(&quote) && !answer.segment.as_deref().is_some_and(is_raw) {
                        escaped_alone.push(quote);
                    }
                    let known = if came_back(&quote) {
                        &mut valid
                    } else {
                        &mut invalid
                    };
                    known.push(quote);
                    continue;
                }
                let (passes, fails): (Vec<char>, Vec<char>) =
                    group.iter().copied().partition(came_back);
                if let [quote @ ('"' | '\'')] = group[..]
                    && passes.is_empty()
                    && answer.segment.is_none()
                {
                    refused.push(pair_of(quote).to_vec());
                    continue;
                }
                // One of them may have been too much for the filter.
                if group.len() > 1 && passes.is_empty() {
                    refused.extend(group.into_iter().map(|c| vec![c]));
                    continue;
                }
                plain &= answer.only_plain;
                // A `:` ends a scheme.
                let leads_out = ['<', '"', '\'', '>', '`', ':'];
                let leads_out = if is_address {
                    &leads_out[..]
                } else {
                    &leads_out[..5]
                };
                if group.contains(&'\\')
                    && let Some(page) = &answer.page
                {
                    with_escaped_slash = copies::with_escaped_slash(page);
                }
                let rank = leads_out.iter().position(|c| passes.contains(c));
                let is_raw = |c: &&char| answer.segment.as_deref().is_some_and(|s| s.contains(**c));
                escaped_alone.extend(passes.iter().filter(|c| !is_raw(c)));
                raw_alone.extend(passes.iter().filter(is_raw));
                open_pages.extend(rank.zip(answer.page));
                valid.extend(passes);
                invalid.extend(fails);
            }
            groups = refused;
        }
        // Without the probe, nothing told one copy from another before.
        open_pages.sort_by_key(|(rank, _)| *rank);
        if refused && let Some((_, page)) = open_pages.first() {
            param.inert_closer = copies::inert_closer(page);
            let context = param.injection_context.clone();
            let copies: Vec<copies::ProbeCopy> = open_pages
                .iter()
                .filter_map(|(_, page)| {
                    copies::best_copy_but(page, context.as_ref()?, &with_escaped_slash)
                })
                .collect();
            // No one character leads out of all places.
            let stays = |copy: &&copies::ProbeCopy| Some(&copy.context) == context.as_ref();
            if let Some(copy) = copies.iter().find(stays).or(copies.first()) {
                param.injection_context = Some(copy.context.clone());
                param.js_breakout = copy.js_breakout.clone();
            }
        }
    }

    if param.length_limited
        && param.length_limit.is_none()
        && param.pre_encoding.is_none()
        && param.pre_encoding_pipeline.is_none()
    {
        param.length_limit = length_limit::measure(&client, target, &param, &semaphore).await;
        crate::dbg_log!("param {}: {:?}", param.name, param.length_limit);
        // One character between two markers was too long as well.
        let probe = crate::scanning::markers::open_marker().len()
            + crate::scanning::markers::close_marker().len()
            + 1;
        if refused && param.length_limit.is_some_and(|limit| limit.chars < probe) {
            valid.clone_from(&probe_chars);
            invalid.clear();
        }
    }

    if let Some(page) = harmless_page.as_ref().filter(|page| page.is_page())
        && !param.in_cdata
        && let Some(page) = &page.text
    {
        // What the whole probe left of itself on a page of its own got out of nothing,
        // or it was refused.
        let own = batched_response
            .as_deref()
            .filter(|_| (200..300).contains(&batched.status) && !is_fixed_page);
        let refused: &[char] = if refused { &invalid } else { &[] };
        param.sealed = copies::sealed_copies(page).without_probe(own, refused);
        if let Some(outside) = &mut param.sealed.outside {
            let fixed = batched_response.as_ref().filter(|_| is_fixed_page);
            outside.refusal = fixed.map(|page| copies::page_hash(page));
        }
        param.ways_out = copies::ways_out_of_all(page);
        param.in_code_string = copies::are_in_code_strings(page);
    }

    if param.ways_out.is_some() {
        let mut plain = param.plain_ways_out;
        if plain.is_none() && harmless_page.is_none() {
            let page = marker_page(&client, target, &param, &semaphore).await;
            let page = page.and_then(|page| page.text);
            plain = page.as_deref().and_then(copies::ways_out_of_plain);
        }
        if let Some(plain) = plain {
            let plain = if is_script { plain.script } else { plain.page };
            param.ways_out = param.ways_out.zip(plain).map(|(a, b)| a.with(b));
        }
    }

    // Where the answer to a plain value has it, a payload counts as well.
    let is_elsewhere = param.plain_ways_out.is_some_and(|ways| ways.page.is_some());
    param.in_code_string &= !is_elsewhere;

    let iv = invalid.clone();
    // Fold in the characters the transport itself forbids, so payload
    // generation avoids them rather than learning it the hard way.
    let transport_invalid = transport_invalid_chars(target, &param);
    for &c in &transport_invalid {
        if !invalid.contains(&c) {
            invalid.push(c);
        }
        valid.retain(|v| *v != c);
    }
    if let Some(filter) = param.filter.as_mut() {
        filter.demote(&transport_invalid, false);
    }
    param.valid_specials = Some(valid.clone());
    param.invalid_specials = Some(invalid);

    // Issue #1072: quote-escape detection. A quote that reflects back only in
    // *escaped* form (`"` → `\"`, the classic JS-string-escaping filter) is
    // "valid" by raw presence but cannot break out of a JS string raw — synthesis
    // needs a backslash-prefixed breakout (`\";…`) instead. We only probe in JS
    // string contexts: in an HTML attribute a stray backslash before the quote is
    // inert, so the naive breakout already works there and the extra request would
    // be pure waste.
    if matches!(
        param.injection_context,
        Some(InjectionContext::Javascript(Some(
            DelimiterType::SingleQuote | DelimiterType::DoubleQuote
        )))
    ) && (valid.contains(&'"') || valid.contains(&'\''))
        && let Some(escaped) =
            detect_escaped_quotes_via_probe(&client, target, &param, &valid, &semaphore).await
        && !escaped.is_empty()
    {
        if let Some(filter) = param.filter.as_mut() {
            filter.demote(&escaped, true);
        }
        param.escaped_specials = Some(escaped);
    }
    // A page that refused the whole set was asked for each character on its own.
    if let Some(page) = batched_response
        .as_deref()
        .filter(|_| batched.markup_document)
        .or_else(|| param.filter.is_none().then_some(""))
    {
        let harmless = harmless_page.as_ref().and_then(|page| page.text.as_deref());
        param.observed_payloads = observed::payloads(&param, page, harmless.unwrap_or(page));
    }

    // No raw `<`: look for a spelling the application turns back into one. Skip
    // when a pipeline is already set — the nested encoding is fixed by structure
    // inference — and when not even the bare markers echo. An escaped `<` counts
    // only in a page a finding could come from.
    let (is_actionable, usual_status) = match &harmless_page {
        Some(page) if refused => (page.actionable, page.status),
        _ => (batched.actionable, batched.status),
    };
    // It needs no `<`, and is not to be written in another way.
    let takes_address = matches!(
        param.injection_context,
        Some(InjectionContext::AttributeUrl(_))
    ) && valid.contains(&':')
        && param.ways_out.is_none_or(|ways| ways.in_address);
    // Raw in one copy, where it does not matter, and escaped in another.
    let raw_in_some = (1..param.sealed.copies).contains(&param.sealed.with_raw_lt);
    let lt_escaped = is_actionable
        && match &param.filter {
            Some(filter) => filter.encoded.contains(&'<') || raw_in_some && !takes_address,
            None => escaped_alone.contains(&'<') && !takes_address,
        };
    if param.pre_encoding.is_none()
        && param.pre_encoding_pipeline.is_none()
        && echoes
        && (iv.contains(&'<') || lt_escaped)
    {
        if matches!(param.location, Location::Query | Location::Path) {
            spelling_probe::detect_filter_bypass_spelling(
                &client,
                target,
                &mut param,
                &semaphore,
                usual_status,
                (refused, &escaped_alone),
            )
            .await;
            let is_spelled = param.pre_encoding.is_some() || param.pre_encoding_pipeline.is_some();
            if takes_lt_out && !is_spelled && param.allowed_tag.is_none() {
                spelling_probe::detect_allowed_tag(
                    &client,
                    target,
                    &mut param,
                    &semaphore,
                    usual_status,
                )
                .await;
            }
        } else if !refused && batched.actionable {
            spelling_probe::detect_allowed_tag(
                &client,
                target,
                &mut param,
                &semaphore,
                usual_status,
            )
            .await;
        }
    }

    // Something refused the bulk probe, and behind it the page has a filter of its own.
    if param.filter.is_none() && !escaped_alone.is_empty() {
        param.filter = Some(FilterFingerprint {
            allowed: raw_alone,
            encoded: escaped_alone,
            blocked: Vec::new(),
            escaped: param.escaped_specials.clone().unwrap_or_default(),
        });
    }

    // In a path a character may as well have missed the route.
    if plain
        && echoes
        && plain_value::nothing_useful(&valid, &param)
        && param.location != Location::Path
        && param.pre_encoding.is_none()
        && param.pre_encoding_pipeline.is_none()
        && param.allowed_tag.is_none()
        && plain_value::takes_no_encoding(&client, target, &param, &semaphore).await
    {
        crate::dbg_log!("param {}: takes letters and digits only", param.name);
        param.plain_only = true;
    }

    param
}

pub async fn analyze_parameters(
    target: &mut Target,
    args: &EngineOptions,
    multi_pb: Option<Arc<MultiProgress>>,
) {
    // CLI `-d` bodies are present on both `EngineOptions` and `Target`, but imported
    // raw-HTTP/HAR requests carry their body only on `Target`. The body mining
    // strategies consume `EngineOptions.data`, so give them the captured body when
    // there was no explicit CLI body override.
    let mut effective_args = args.clone();
    if effective_args.data.is_none() {
        effective_args.data.clone_from(&target.data);
    }
    let args = &effective_args;
    find_body_form(target, args).await;

    let pb = if let Some(ref mp) = multi_pb {
        let bar = mp.add(ProgressBar::new_spinner());
        // The message changes as mining moves between sources, and indicatif
        // can't feed the live `{msg}` to a custom key, so the text lives in a
        // shared cell that `{wave}` shimmers and `ShimmerSpinner::set_message`
        // updates. Reserve 2 cols (glyph + space) so a long URL truncates
        // instead of wrapping. The steady tick advances the shimmer.
        let label = std::sync::Arc::new(std::sync::Mutex::new(format!(
            "Analyzing parameters for {}",
            target.url
        )));
        bar.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.cyan} {wave}")
                .expect("valid progress style template")
                .tick_chars(crate::utils::shimmer::TICK_CHARS)
                .with_key(
                    "wave",
                    crate::utils::shimmer::wave_tracker_shared(label.clone(), 2),
                ),
        );
        bar.enable_steady_tick(std::time::Duration::from_millis(
            crate::utils::shimmer::FRAME_MS as u64,
        ));
        Some(crate::utils::shimmer::ShimmerSpinner::new(bar, label))
    } else {
        None
    };

    // === Stage 1: Discovery — identify reflecting parameters ===
    let reflection_params = Arc::new(Mutex::new(Vec::new()));
    let semaphore = Arc::new(Semaphore::new(crate::utils::semaphore_permits(
        target.workers,
    )));
    // One base-page fetch for every stage below that needs it (see
    // `BASE_RESPONSE`).
    BASE_RESPONSE
        .scope(SharedBase::default(), async {
            check_discovery(target, args, reflection_params.clone(), semaphore.clone()).await;

            // === Stage 2: Mining — discover additional parameters from HTML/JS/dict ===
            mine_parameters(
                target,
                args,
                reflection_params.clone(),
                semaphore.clone(),
                pb.clone(),
            )
            .await;

            kept_value::probe_checked_params(target, args, &reflection_params, &semaphore).await;
        })
        .await;
    // Mining can push the same `(name, location)` slot again — most
    // commonly when DOM mining surfaces a param name that the query /
    // form / header discovery already registered. Run the collapse
    // pass here too so by the time payload generation reads
    // `target.reflection_params` every wire slot is unique. (The
    // earlier collapse inside `check_discovery` keeps internal
    // bookkeeping clean before mining starts; this one catches new
    // duplicates introduced by mining.)
    {
        let mut guard = reflection_params.lock().await;
        crate::parameter_analysis::discovery::dedupe_reflection_params(&mut guard, &target.url);
    }
    let mut params = reflection_params.lock().await.clone();
    if !args.ignore_param.is_empty() {
        let ignored = args.ignored_params();
        params.retain(|p| {
            // A `<field>[filename]` upload slot is ignored by its base field.
            let base = if p.location == Location::MultipartBody {
                crate::scanning::url_inject::multipart_slot_base(&p.name)
            } else {
                p.name.as_str()
            };
            !ignored.contains(p.name.as_str()) && !ignored.contains(base)
        });
    }
    if !args.param.is_empty() {
        params = filter_params(params, &args.param, target);
        // Discovery/mining may have been skipped for the location an explicit
        // `-p name:type` targets; synthesize those so a named injection point
        // is always tested regardless of `--skip-*` flags.
        ensure_explicit_params(&mut params, &args.param, target);
    } else if args.sxss {
        // Stored-XSS candidate seeding.
        //
        // Every discovery/mining probe keeps a param only when the marker
        // comes back in the *immediate* response. For a stored sink that is
        // precisely the wrong test: the defining property of `--sxss` is that
        // the write endpoint does not echo — the payload surfaces later, on
        // the retrieval URL. So the documented flow (inject at A, verify at
        // `--sxss-url` B) discovered zero params and reported a clean scan
        // without ever requesting B, even though the SXSS-aware reflection and
        // DOM stages downstream do fetch B correctly.
        //
        // Seed the inputs the request actually carries so those stages get a
        // chance to run. Anything discovery already found keeps its richer
        // probe metadata; these fills are the same shape `-p name:type`
        // synthesizes, which is the path that already worked.
        ensure_sxss_candidate_params(&mut params, target, args);
    }
    let ignored = args.ignored_params();
    let is_missing = |name: &str, location: &Location| {
        let is_found = |p: &Param| {
            p.location == *location
                && (p.name == name || p.effective_wire_name() == name)
                // A form that goes elsewhere may have a field of the same name.
                && (p.form_action_url.as_deref()).is_none_or(|action| target.is_own_page(action))
        };
        let base = match location {
            Location::MultipartBody => crate::scanning::url_inject::multipart_slot_base(name),
            _ => name,
        };
        !ignored.contains(name) && !ignored.contains(base) && !params.iter().any(is_found)
    };
    let takes_all = args.param.is_empty();
    target
        .session
        .retain_unshown(|name, location| takes_all && is_missing(name, location));
    if takes_all && !args.sxss && (args.skip_discovery || args.skip_mining) {
        for (name, location) in params_of_request(target, args).0 {
            if !name.is_empty() && is_missing(&name, &location) {
                target.session.note_unasked(&name, location);
            }
        }
    }
    separate_sessions(target, args, &mut params);
    target.reflection_params = params;

    // === Stage 3: Active Probing — confirm specials, detect pre_encoding ===
    let probe_semaphore = Arc::new(Semaphore::new(crate::utils::semaphore_permits(
        target.workers,
    )));
    let probe_target = Arc::new(target.clone());
    let found = std::mem::take(&mut target.reflection_params);
    let mut with_name: std::collections::HashMap<String, usize> = Default::default();
    for p in found.iter().filter(|p| p.location == Location::Query) {
        *with_name
            .entry(p.effective_wire_name().to_string())
            .or_default() += 1;
    }
    let is_stored = args.sxss;
    let mut probed = Vec::with_capacity(found.len());
    let mut found = found.into_iter().peekable();
    while found.peek().is_some() {
        let handles: Vec<_> = found
            .by_ref()
            .take(PROBE_CHUNK)
            .map(|p| {
                let target_ref = probe_target.clone();
                let sem = probe_semaphore.clone();
                let is_compared = p.location == Location::JsonBody
                    || p.location == Location::Query
                        && with_name
                            .get(p.effective_wire_name())
                            .is_some_and(|n| *n > 1);
                tokio::spawn(crate::with_job_scopes(
                    crate::JobScopes::capture(),
                    async move {
                        active_probe_param_shared(&target_ref, p, sem, (is_compared, is_stored))
                            .await
                    },
                ))
            })
            .collect();
        for h in handles {
            if let Ok(res) = h.await {
                probed.push(res);
            }
        }
    }
    if args.sxss {
        // The active probe judges special characters from the *write*
        // response. A stored sink that does not render the value there (the
        // common "saved" / redirect / JSON-ack shape) comes back with no marker
        // at all, which the probe records as "every special is filtered" — and
        // the adaptive prune then drops every `<`/`>`/quote payload before the
        // retrieval URL is ever checked. That verdict describes a page that
        // never showed the value, not the one that renders it, so discard it
        // and let the full payload set run (the same `None` the multi-URL-decode
        // detection above uses for "the filter verdict does not apply").
        for p in probed.iter_mut().filter(|p| !p.marker_echoed) {
            p.valid_specials = None;
            p.invalid_specials = None;
        }
        // The probe read the write response; findings come from the render
        // page, so its verdict describes a different page.
        for p in probed.iter_mut() {
            p.filter = None;
        }
    } else {
        discovery::fold_alike(&mut probed, &target.url);
        if args.param.is_empty()
            && !args.deep_scan
            && let Some(body) = args.data.as_deref().and_then(crate::utils::json::parse)
        {
            discovery::fold_items(&mut probed, &body);
        }
        if !args.only_custom_payload {
            observed::pair_script_strings(target, &mut probed).await;
        }
    }
    let with_page = probed.iter_mut().filter(|p| p.plain_page.is_some());
    with_page
        .skip(MAX_PLAIN_PAGES)
        .for_each(|p| p.plain_page = None);
    target.reflection_params = probed;

    // Logging parameter analysis (stderr). When an indicatif spinner is active,
    // route through `pb.println` so the redraw doesn't shred each log line.
    if !args.silence {
        for p in &target.reflection_params {
            let valid = p
                .valid_specials
                .as_ref()
                .map_or_else(|| "-".to_string(), |v| v.iter().collect::<String>());
            let invalid = p
                .invalid_specials
                .as_ref()
                .map_or_else(|| "-".to_string(), |v| v.iter().collect::<String>());
            let escaped = p
                .escaped_specials
                .as_ref()
                .map_or_else(|| "-".to_string(), |v| v.iter().collect::<String>());
            let line = format!(
                "[param-analysis] name={} type={:?} reflected=true context={:?} valid_specials=\"{}\" invalid_specials=\"{}\" escaped_specials=\"{}\"",
                p.name, p.location, p.injection_context, valid, invalid, escaped
            );
            if let Some(ref pb) = pb {
                pb.println(line);
            } else {
                crate::ceprintln!("{}", line);
            }
        }
    }

    if let Some(pb) = pb {
        crate::scanning::finish_scan_bar(
            pb.bar(),
            console::style("✓").green().to_string(),
            format!("Completed analyzing parameters for {}", target.url),
        );
    }
}

/// The `-p name:<type>` label for a param's location, matching the `-p`
/// spec grammar. `Location::Header` uses explicit discovery identity when
/// available and falls back to target-cookie membership for synthesized
/// legacy params. Single source of truth shared by `filter_params` and
/// `ensure_explicit_params`.
fn param_type_label(p: &Param, target: &Target) -> &'static str {
    match p.location {
        Location::Query => "query",
        Location::Body => "body",
        Location::JsonBody => "json",
        Location::MultipartBody => "multipart",
        Location::GraphqlBody => "graphql",
        Location::XmlBody => "xml",
        Location::Path => "path",
        Location::Fragment => "fragment",
        Location::Header => {
            if p.is_cookie
                .unwrap_or_else(|| target.cookies.iter().any(|(n, _)| n == &p.name))
            {
                "cookie"
            } else {
                "header"
            }
        }
    }
}

fn filter_params(params: Vec<Param>, param_specs: &[String], target: &Target) -> Vec<Param> {
    if param_specs.is_empty() {
        return params;
    }

    params
        .into_iter()
        .filter(|p| {
            for spec in param_specs {
                // "name:type" → match name + location; extra colons are ignored
                // (parts[0]/parts[1]). A bare "name" matches any location.
                let parts: Vec<&str> = spec.split(':').collect();
                if parts.len() >= 2 {
                    if p.name == parts[0] && param_type_label(p, target) == parts[1] {
                        return true;
                    }
                } else if p.name == *spec {
                    return true;
                }
            }
            false
        })
        .collect()
}

/// Guarantee that every explicit `-p` injection point is present in `params`,
/// synthesizing any that discovery/mining did not seed.
///
/// `-p` is otherwise just a *filter* over discovered params, so a `--skip-*`
/// flag that suppresses the phase which would have seeded a location silently
/// drops the operator's explicit target (the #1044 / #1045 bug class). This is
/// the general guard: a named target is always tested, whatever was skipped.
///
/// Spec forms:
/// - `name:type` — synthesize that exact location (`query`, `body`, `json`,
///   `multipart`, `header`, `cookie`).
/// - bare `name` — if no param with that name is already present, infer a
///   location from the target (URL query → body → cookies → headers) and
///   fall back to `query`. Bare names that already matched via filtering are
///   left alone (any location).
///
/// Synthesized params carry no `injection_context` (scanning then uses the
/// context-agnostic fallback payloads) and no special-char profile (the active
/// probing stage fills that in). `path` and `fragment` are excluded: path
/// segments are positional (`path_segment_N`, not name-addressable) and
/// fragments are never sent to the server, so neither can be seeded by name.
fn ensure_explicit_params(params: &mut Vec<Param>, param_specs: &[String], target: &Target) {
    for spec in param_specs {
        // Parse "name:type" as parts[0]/parts[1] to match `filter_params`.
        let parts: Vec<&str> = spec.split(':').collect();
        let (name, type_str) = match parts.as_slice() {
            [name, ty, ..] if !name.is_empty() && !ty.is_empty() => (*name, Some(*ty)),
            [name] if !name.is_empty() => (*name, None),
            [name, ..] if !name.is_empty() => (*name, None),
            _ => continue,
        };

        if let Some(type_str) = type_str {
            let location = match type_str {
                "query" => Location::Query,
                "body" => Location::Body,
                "json" => Location::JsonBody,
                "multipart" => Location::MultipartBody,
                "header" | "cookie" => Location::Header,
                // path / fragment / unknown: not name-addressable for synthesis
                _ => continue,
            };
            let already = params
                .iter()
                .any(|p| p.name == name && param_type_label(p, target) == type_str);
            if already {
                continue;
            }
            let is_cookie = matches!(type_str, "cookie")
                .then_some(true)
                .or_else(|| (type_str == "header").then_some(false));
            push_synthesized_param(params, name, location, is_cookie);
        } else {
            // Bare name: keep any filtered matches; only synthesize when none.
            if params.iter().any(|p| p.name == name) {
                continue;
            }
            let location = infer_location_for_bare_param(name, target);
            let is_cookie = (location == Location::Header)
                .then(|| target.cookies.iter().any(|(n, _)| n == name));
            push_synthesized_param(params, name, location, is_cookie);
        }
    }
}

/// So many items of a list in a JSON body are tested for a field of theirs that is stored.
const MAX_STORED_ITEMS: usize = 8;

/// Seed stored-XSS candidates from the inputs the request actually carries.
///
/// Only called under `--sxss` with no explicit `-p`. Discovery gates on
/// immediate-response reflection, which a stored sink by definition fails, so
/// without this the scan has nothing to test and silently reports clean. See
/// the call site for the full rationale.
///
/// Deliberately limited to inputs already present on the wire (URL query pairs
/// and `--data` body fields) rather than the mining wordlists: those are the
/// operator's own declared inputs, so seeding them cannot invent traffic the
/// user did not ask for. `--ignore-param` is still honoured.
fn ensure_sxss_candidate_params(params: &mut Vec<Param>, target: &Target, args: &EngineOptions) {
    let (candidates, left_out) = params_of_request(target, args);
    if let Some(left_out) = left_out {
        target.session.note_fields_left_out(left_out);
    }

    // Keep whatever discovery produced for a slot — it carries probed
    // specials / injection context that a bare synthesis does not. A set, not
    // a scan of `params` per candidate: both grow with the URL/body size.
    let mut present: std::collections::HashSet<(String, Location)> = params
        .iter()
        .map(|p| (p.name.clone(), p.location.clone()))
        .collect();
    let ignored = args.ignored_params();
    for (name, location) in candidates {
        let ignore_base = if location == Location::MultipartBody {
            crate::scanning::url_inject::multipart_slot_base(&name)
        } else {
            name.as_str()
        };
        if name.is_empty() || ignored.contains(name.as_str()) || ignored.contains(ignore_base) {
            continue;
        }
        if !present.insert((name.clone(), location.clone())) {
            continue;
        }
        push_synthesized_param(params, &name, location, None);
    }
}

/// The parameters in the query and the body of the request, and how many fields of a JSON body
/// were left out.
fn params_of_request(
    target: &Target,
    args: &EngineOptions,
) -> (Vec<(String, Location)>, Option<usize>) {
    let mut candidates: Vec<(String, Location)> = Vec::new();
    let mut fields_left_out = None;

    for (name, _) in target.url.query_pairs() {
        candidates.push((name.to_string(), Location::Query));
    }

    if let Some(data) = args.data.as_deref() {
        let trimmed = data.trim_start();
        if let Some(parts) = crate::target_parser::raw_multipart_parts(data) {
            // An upload stores both the file and its name; each is a candidate.
            for part in parts {
                if part.filename.is_some() {
                    candidates.push((
                        crate::scanning::url_inject::multipart_filename_slot(&part.name),
                        Location::MultipartBody,
                    ));
                }
                candidates.push((part.name, Location::MultipartBody));
            }
        } else if let Some(body) = crate::utils::json::parse(data) {
            // The fields of an object or array stand for it.
            let is_parent = |value: &Value| match value {
                Value::Object(map) => !map.is_empty(),
                Value::Array(items) => !items.is_empty(),
                _ => false,
            };
            let (mut fields, mut left_out) = crate::utils::json::fields(&body);
            // Each costs a scan, and all items of a list are likely to be stored alike.
            let takes_all = args.deep_scan || !args.param.is_empty();
            let mut items: std::collections::HashMap<String, usize> = Default::default();
            fields.retain(|(name, _)| {
                if takes_all {
                    return true;
                }
                let name = crate::utils::json::name_in_all_items(&body, name);
                let known = name.map(|name| items.entry(name).or_default());
                let is_one_more = known.is_some_and(|known| {
                    *known += 1;
                    *known > MAX_STORED_ITEMS
                });
                left_out += usize::from(is_one_more);
                !is_one_more
            });
            fields_left_out = Some(left_out);
            // The variables of a GraphQL request have a location of their own.
            let is_graphql =
                !crate::encoding::pipeline::infer_graphql_variable_fields(data).is_empty();
            let fields = fields.into_iter().filter(|(name, value)| {
                !is_parent(value) && !(is_graphql && name.starts_with("variables."))
            });
            candidates.extend(fields.map(|(name, _)| (name, Location::JsonBody)));
        } else if !trimmed.starts_with('{') {
            for (name, _) in url::form_urlencoded::parse(data.as_bytes()) {
                candidates.push((name.to_string(), Location::Body));
            }
        }
    }

    (candidates, fields_left_out)
}

fn push_synthesized_param(
    params: &mut Vec<Param>,
    name: &str,
    location: Location,
    is_cookie: Option<bool>,
) {
    let mut param = Param::new(name.to_string(), String::new(), location);
    param.is_cookie = is_cookie;
    params.push(param);
}

/// Infer a wire location for a bare `-p name` when discovery did not seed it.
///
/// Order mirrors how operators usually mean an untyped name: query string
/// first (most common XSS surface), then request body, cookies, headers.
/// Default is `query` so `--skip-discovery -p q` still tests something.
fn infer_location_for_bare_param(name: &str, target: &Target) -> Location {
    // URL query
    if target.url.query_pairs().any(|(k, _)| k.as_ref() == name) {
        return Location::Query;
    }

    // Form / JSON body
    if let Some(data) = target.data.as_deref() {
        let trimmed = data.trim_start();
        if let Some(body) = crate::utils::json::parse(data) {
            if crate::utils::json::has_field(&body, name) {
                return Location::JsonBody;
            }
        } else if !trimmed.starts_with('{')
            && url::form_urlencoded::parse(data.as_bytes()).any(|(k, _)| k.as_ref() == name)
        {
            return Location::Body;
        }
    }

    // Cookies (Header location; `param_type_label` reports "cookie")
    if target.cookies.iter().any(|(n, _)| n == name) {
        return Location::Header;
    }

    // Headers (case-insensitive name match on header names)
    if target
        .headers
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case(name))
    {
        return Location::Header;
    }

    Location::Query
}

/// Return `-p` specs that are still absent from `params` after filtering +
/// synthesis. Used by dry-run to surface agent-visible warnings (e.g. only
/// `path`/`fragment` specs, which cannot be synthesized by name).
pub(crate) fn unresolved_explicit_param_specs(
    params: &[Param],
    param_specs: &[String],
    target: &Target,
) -> Vec<String> {
    let mut missing = Vec::new();
    for spec in param_specs {
        let parts: Vec<&str> = spec.split(':').collect();
        match parts.as_slice() {
            [name, ty, ..] if !name.is_empty() && !ty.is_empty() => {
                let present = params
                    .iter()
                    .any(|p| p.name == *name && param_type_label(p, target) == *ty);
                if !present {
                    missing.push(spec.clone());
                }
            }
            [name, ..] if !name.is_empty() && !params.iter().any(|p| p.name == *name) => {
                missing.push(spec.clone());
            }
            _ => {}
        }
    }
    missing
}

/// `base` with every `name` query pair's value set to `value`, or the pair
/// appended when `name` is absent. Other pairs keep their order.
pub(crate) fn with_query_param(base: &url::Url, name: &str, value: &str) -> url::Url {
    let mut url = base.clone();
    let mut replaced = false;
    {
        let mut pairs = url.query_pairs_mut();
        pairs.clear();
        for (k, v) in base.query_pairs() {
            if k == name {
                pairs.append_pair(&k, value);
                replaced = true;
            } else {
                pairs.append_pair(&k, &v);
            }
        }
        if !replaced {
            pairs.append_pair(name, value);
        }
    }
    url
}

/// Probe tasks a stage keeps alive at once. The request sets how many names a
/// stage probes, and each task holds a few KiB (a whole URL where the name sits
/// in one): 150,000 cookies in a 1 MiB request took over 1 GB when all of them
/// were spawned up front. No lower than the `workers` limit, so it never
/// decides how many requests run in parallel.
pub(crate) const PROBE_CHUNK: usize = 500;

/// Collect `handles` with [`extend_with_joined`] once [`PROBE_CHUNK`] of them
/// have piled up. Called after each spawn.
pub(crate) async fn join_full_chunk(
    reflection_params: &Mutex<Vec<Param>>,
    handles: &mut Vec<tokio::task::JoinHandle<Option<Param>>>,
) {
    if handles.len() >= PROBE_CHUNK {
        extend_with_joined(reflection_params, std::mem::take(handles)).await;
    }
}

/// Await every discovery/mining probe task and append the params they found
/// to `reflection_params` in one lock acquisition, in spawn order.
pub(crate) async fn extend_with_joined(
    reflection_params: &Mutex<Vec<Param>>,
    handles: Vec<tokio::task::JoinHandle<Option<Param>>>,
) {
    let mut batch: Vec<Param> = Vec::new();
    for handle in handles {
        if let Ok(Some(p)) = handle.await {
            batch.push(p);
        }
    }
    if !batch.is_empty() {
        reflection_params.lock().await.extend(batch);
    }
}

/// Send one counted request and read its body; `None` on a send or read error.
pub(crate) async fn fetch_text(
    target: &Target,
    request: reqwest::RequestBuilder,
) -> Option<String> {
    // A probe sent after the shared base page was fetched (form discovery
    // submits its fields) may change what that page returns — a stored
    // comment, a flash message — so the cached copy is no longer a baseline.
    forget_base_response();
    crate::record_outbound_request().await;
    let resp = send_aside(target, None, request, None).await.ok()?;
    crate::utils::http::read_body_counted(resp).await.ok()
}

/// Send `value` at `param`, a field of a form on the page, and read the answer.
/// A form that refuses is noted, see [`TargetSession::refused_submissions`].
///
/// [`TargetSession::refused_submissions`]: crate::target_parser::session::TargetSession::refused_submissions
pub(crate) async fn fetch_injection(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    value: &str,
) -> Option<String> {
    forget_base_response();
    crate::record_outbound_request().await;
    let sent = crate::scanning::url_inject::send_injection(client, target, param, value, None);
    let answer = sent.await.ok()?;
    let status = answer.status().as_u16();
    let text = crate::utils::http::read_body_counted(answer).await.ok()?;
    // JSON is only a guess here, and what the endpoint says to it does not tell
    // whether it takes the form.
    let action = param.form_action_url.as_deref();
    match (&param.location, &param.form) {
        (Location::JsonBody, _) => {}
        (_, Some(form)) => form.record_answer(target, &param.name, status, &text),
        // A form that sends its fields in the query.
        (Location::Query, None) => {
            if let Some(action) = action.and_then(|action| url::Url::parse(action).ok()) {
                let names = [
                    param.name.as_str(),
                    param.form_fields.as_deref().unwrap_or(""),
                ];
                (target.session).record_submission(&action, names, status, &text);
            }
        }
        _ => {}
    }
    Some(text)
}

/// Count and send a probe that carries the operator's body. `build` runs once
/// that body has a token the server still takes, so it has to read the body
/// itself, from [`Target::request_body`].
pub(crate) async fn send_with_body(
    target: &Target,
    build: impl Fn() -> reqwest::RequestBuilder,
) -> Result<reqwest::Response, reqwest::Error> {
    crate::record_outbound_request().await;
    let Some(form) = target.session.data_form() else {
        return send_aside(target, None, build(), None).await;
    };
    let client = target.build_client_or_default();
    Box::pin(form.submit(&client, target, "", None, build)).await
}

/// [`fetch_text`] for a request that carries the operator's body, as
/// [`send_with_body`] sends it.
pub(crate) async fn fetch_text_with_body(
    target: &Target,
    build: impl Fn() -> reqwest::RequestBuilder,
) -> Option<String> {
    forget_base_response();
    let resp = send_with_body(target, build).await.ok()?;
    crate::utils::http::read_body_counted(resp).await.ok()
}

/// Find the page behind an anti-CSRF token in the operator's body, before the
/// first request that carries it.
pub(crate) async fn find_body_form(target: &Target, args: &EngineOptions) {
    target
        .session
        .resolve_data_form(Box::pin(form_context::FormContext::of_request_body(
            target, args,
        )))
        .await;
}

/// Whether the scan looks for what a request leaves in the session: a stored
/// value, or a flash message shown after a redirect.
pub(crate) fn is_stateful(target: &Target, args: &EngineOptions) -> bool {
    args.sxss || target.follow_redirects
}

/// Make every parameter a visitor of its own, before the scan sends payloads
/// through it. One without a form gets cookies only in a stateful scan, for the
/// reason given at [`form_context::FormContext::cookies`].
pub(crate) fn separate_sessions(target: &Target, args: &EngineOptions, params: &mut [Param]) {
    for param in params {
        // A field found in some other form does not go with the operator's body.
        let operators = target
            .session
            .data_form()
            .filter(|_| param.form_action_url.is_none());
        let form = param.form.as_ref().or(operators);
        param.form = form.map(|form| form.in_new_session(target));
        param.cookies = (param.form.is_none() && is_stateful(target, args)).then(Arc::default);
    }
}

/// Read the answer to a probe in the operator's body, noting a refusal.
pub(crate) async fn read_submission(
    target: &Target,
    answer: Result<reqwest::Response, reqwest::Error>,
) -> Option<String> {
    let answer = answer.ok()?;
    let status = answer.status().as_u16();
    let text = crate::utils::http::read_body_counted(answer).await.ok()?;
    if let Some(data) = &target.data {
        // Names are all this looks for, in whichever format the body has.
        target
            .session
            .record_submission(&target.url, [data.as_str()], status, &text);
    }
    Some(text)
}

/// The target's untouched response — its own method, URL and body — with the
/// status and `Location` the analysis stages read.
#[derive(Debug)]
pub(crate) struct BaseResponse {
    pub(crate) status: u16,
    pub(crate) location: Option<String>,
    /// The visitor it was served to. `None` for the one submitting the operator's
    /// body.
    pub(crate) visitor: Option<CookieJar>,
    pub(crate) body: String,
}

impl BaseResponse {
    pub(crate) fn is_server_error(&self) -> bool {
        (500..600).contains(&self.status)
    }
}

type SharedBase = Arc<std::sync::Mutex<Option<Arc<BaseResponse>>>>;

tokio::task_local! {
    /// Form discovery, DOM mining and the dictionary miner's first baseline
    /// sample each sent this identical request, three times per target.
    /// [`analyze_parameters`] scopes one slot around discovery + mining so it
    /// is sent once. Only a successful fetch is stored, so a transient failure
    /// leaves the next stage free to try again, and any later discovery probe
    /// clears it (see [`fetch_text`]). Unset (direct calls, tests): each stage
    /// fetches for itself, as before.
    static BASE_RESPONSE: SharedBase;
}

/// Send the target's untouched request once, outside any sharing.
pub(crate) async fn fetch_base_response(target: &Target) -> Option<Arc<BaseResponse>> {
    let client = target.build_client_or_default();
    let build = || {
        crate::utils::build_request(
            &client,
            target,
            target.parse_method(),
            target.url.clone(),
            target.request_body(),
        )
    };
    let (response, visitor) = if target.session.data_form().is_some() {
        (send_with_body(target, build).await, None)
    } else {
        let visitor = CookieJar::default();
        crate::record_outbound_request().await;
        let response = send_aside(target, Some(&visitor), build(), None).await;
        (response, Some(visitor))
    };
    let response = response.ok()?;
    let status = response.status().as_u16();
    let location = response
        .headers()
        .get("location")
        .and_then(|value| value.to_str().ok())
        .map(ToString::to_string);
    let body = crate::utils::http::read_body_counted(response).await.ok()?;
    Some(Arc::new(BaseResponse {
        status,
        location,
        visitor,
        body,
    }))
}

/// Fetch the target's base response and, inside [`analyze_parameters`], store
/// it for the stages that follow (they read it with [`cached_base_response`]).
pub(crate) async fn base_response(target: &Target) -> Option<Arc<BaseResponse>> {
    let base = fetch_base_response(target).await?;
    keep_base_response(&base);
    Some(base)
}

pub(crate) fn keep_base_response(base: &Arc<BaseResponse>) {
    let _ = BASE_RESPONSE.try_with(|slot| {
        if let Ok(mut slot) = slot.lock() {
            *slot = Some(base.clone());
        }
    });
}

/// The shared base response if an earlier stage already fetched it and no
/// probe has been sent since. Never sends a request: a stage with its own
/// (paced) path for this request keeps that path when there is nothing to
/// reuse.
pub(crate) fn cached_base_response() -> Option<Arc<BaseResponse>> {
    BASE_RESPONSE
        .try_with(|slot| slot.lock().ok().and_then(|slot| slot.clone()))
        .ok()
        .flatten()
}

fn forget_base_response() {
    let _ = BASE_RESPONSE.try_with(|slot| {
        if let Ok(mut slot) = slot.lock() {
            *slot = None;
        }
    });
}

/// Spawn one discovery/mining reflection probe. Under a `semaphore` permit it
/// builds the request (`None` aborts without pacing), sends it, and turns a
/// marker-reflecting body into a param via `make_param`; then sleeps `delay`
/// ms, releases the permit and ticks `pb`. `of_request` names a parameter that the
/// request has, which the report lists also if it does not reflect.
pub(crate) fn spawn_reflection_probe<B, P>(
    target: Arc<Target>,
    semaphore: Arc<Semaphore>,
    delay: u64,
    pb: Option<crate::utils::shimmer::ShimmerSpinner>,
    of_request: Option<(String, Location)>,
    build_request: B,
    make_param: P,
) -> tokio::task::JoinHandle<Option<Param>>
where
    B: Fn() -> reqwest::RequestBuilder + Send + Sync + 'static,
    P: FnOnce(&str) -> Param + Send + 'static,
{
    tokio::spawn(crate::with_job_scopes(
        crate::JobScopes::capture(),
        async move {
            let permit = semaphore.acquire().await.expect("acquire semaphore permit");
            forget_base_response();
            let answer = send_with_body(&target, build_request).await;
            let status = answer.as_ref().ok().map(|resp| resp.status().as_u16());
            let text = read_submission(&target, answer).await;
            // An answer that broke off says nothing of the value.
            let status = status.filter(|_| text.is_some());
            let discovered = text
                .filter(|text| crate::scanning::markers::probe_reflected(text))
                .map(|text| make_param(&text));
            if let Some((name, location)) = of_request.filter(|_| discovered.is_none()) {
                target.session.note_unshown(&name, location, status);
            }
            if delay > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
            drop(permit);
            if let Some(ref pb) = pb {
                pb.inc(1);
            }
            discovered
        },
    ))
}

#[cfg(test)]
mod tests;
