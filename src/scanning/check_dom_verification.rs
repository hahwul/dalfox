//! # Stage 6: DOM Verification
//!
//! Confirms that a reflected payload actually creates exploitable DOM structure
//! (not just textual reflection). This upgrades a finding from type "R"
//! (Reflected) to "V" (DOM-verified).
//!
//! **Input:** `(Param, payload: &str)` — a parameter + payload that already
//! passed Stage 5 reflection check.
//!
//! **Output:** `(bool, Option<String>)` — whether DOM evidence was found, and
//! the response HTML body. Evidence requires *both* reflection *and* one of:
//! - Dalfox marker element (class/id `dlx`-hex or legacy `dalfox`) found via
//!   CSS selector in parsed DOM
//! - Executable URL protocol (`javascript:`, `data:text/html`, `vbscript:`)
//!   reflected into a dangerous attribute (href, src, action, etc.)
//!
//! **Side effects:** One HTTP request (with rate-limit retry). For stored XSS
//! (`--sxss`), sends the injection request then checks a secondary URL for
//! the stored payload. Applies `pre_encoding` as `encoded_payload` for the
//! request but checks DOM evidence against the raw `payload`.

use crate::parameter_analysis::Param;
use crate::target_parser::Target;
use crate::utils::html::{is_in_inert_template, own_text};
use crate::utils::search::find_str;
use reqwest::Client;
use tokio::time::{Duration, sleep};

use super::check_reflection::{Echo, in_sent_case, is_escaped_echo, is_in_srcdoc};
use super::decode_html_entities;
use super::live_code::{
    Element, PayloadCode, is_executable_url, is_handler_name, is_one_line, url_runs,
    url_runs_breakout,
};
use super::selectors;

fn payload_uses_legacy_class_marker(payload: &str) -> bool {
    payload.contains("class=dalfox")
        || payload.contains("class=\"dalfox\"")
        || payload.contains("class='dalfox'")
}

fn payload_uses_legacy_id_marker(payload: &str) -> bool {
    payload.contains("id=dalfox")
        || payload.contains("id=\"dalfox\"")
        || payload.contains("id='dalfox'")
}

/// Whether the payload carries at least one Dalfox marker that warrants a
/// DOM-level selector lookup. When false, the caller can skip HTML parsing.
fn payload_has_any_marker(payload: &str) -> bool {
    let class_marker = crate::scanning::markers::class_marker();
    let id_marker = crate::scanning::markers::id_marker();
    payload.contains(class_marker)
        || payload.contains(id_marker)
        || payload_uses_legacy_class_marker(payload)
        || payload_uses_legacy_id_marker(payload)
}

/// Whether an element carries `marker` as one of its whitespace-separated
/// class tokens under ASCII case-fold comparison.
fn element_class_has(node: scraper::ElementRef, marker: &str) -> bool {
    node.value().attr("class").is_some_and(|cls| {
        cls.split_ascii_whitespace()
            .any(|c| c.eq_ignore_ascii_case(marker))
    })
}

/// Whether an element's `id` attribute equals `marker` (trimmed, ASCII
/// case-fold).
fn element_id_is(node: scraper::ElementRef, marker: &str) -> bool {
    node.value()
        .attr("id")
        .is_some_and(|id| id.trim().eq_ignore_ascii_case(marker))
}

/// Which Dalfox marker forms a payload embeds, derived once from the payload.
/// Sharing this keeps the per-node marker test (`is_marker_element`) cheap — it
/// only checks the forms that can actually be present — and gives the marker
/// gates a single source of truth instead of re-deriving the four booleans.
struct MarkerFlags {
    class: bool,
    legacy_class: bool,
    id: bool,
    legacy_id: bool,
}

impl MarkerFlags {
    fn from_payload(payload: &str) -> Self {
        Self {
            class: payload.contains(crate::scanning::markers::class_marker()),
            legacy_class: payload_uses_legacy_class_marker(payload),
            id: payload.contains(crate::scanning::markers::id_marker()),
            legacy_id: payload_uses_legacy_id_marker(payload),
        }
    }

    fn any(&self) -> bool {
        self.class || self.legacy_class || self.id || self.legacy_id
    }
}

/// Whether `node` carries one of the marker forms the payload embeds (per
/// `flags`). All four comparisons are ASCII case-fold (see `element_class_has`
/// / `element_id_is`), so a server that case-folds reflected input still
/// matches.
fn is_marker_element(node: scraper::ElementRef, flags: &MarkerFlags) -> bool {
    (flags.class && element_class_has(node, crate::scanning::markers::class_marker()))
        || (flags.legacy_class && element_class_has(node, "dalfox"))
        || (flags.id && element_id_is(node, crate::scanning::markers::id_marker()))
        || (flags.legacy_id && element_id_is(node, "dalfox"))
}

/// Whether the payload's marker sits on an element that runs the payload's code.
///
/// The marker alone is not enough: a server can keep it and drop, cut or alter
/// the handler (issue #1118), and a handler can land where it never fires, such
/// as a hidden input (issue #1183). See [`super::live_code`].
fn has_marker_evidence_in_doc(payload: &str, document: &scraper::Html) -> bool {
    let flags = MarkerFlags::from_payload(payload);
    if !flags.any() {
        return false;
    }
    let marked: Vec<_> = document
        .select(selectors::universal())
        .filter(|node| is_marker_element(*node, &flags) && !is_in_inert_template(*node))
        .collect();
    let has_class = |node: &scraper::ElementRef| {
        (flags.class && element_class_has(*node, crate::scanning::markers::class_marker()))
            || (flags.legacy_class && element_class_has(*node, "dalfox"))
    };
    let has_id = |node: &scraper::ElementRef| {
        (flags.id && element_id_is(*node, crate::scanning::markers::id_marker()))
            || (flags.legacy_id && element_id_is(*node, "dalfox"))
    };
    let carries_all = (!(flags.class || flags.legacy_class) || marked.iter().any(has_class))
        && (!(flags.id || flags.legacy_id) || marked.iter().any(has_id));
    if !carries_all && payload.contains('<') {
        return false;
    }
    let code = PayloadCode::of(payload, |node| is_marker_element(node, &flags));
    if carries_all {
        return marked
            .iter()
            .any(|node| code.runs_on(&Element::html(*node), || own_text(*node)));
    }
    // `<input class="field" value="HERE">`: the parser keeps the first `class`
    // and drops the payload's, so the handler alone shows it arrived.
    elements_with_code(document).any(|node| code.arrived_on(&Element::html(node)))
}

/// The elements that can run something of their own: those with an `on*`
/// handler, and scripts.
fn elements_with_code(document: &scraper::Html) -> impl Iterator<Item = scraper::ElementRef<'_>> {
    document.select(selectors::universal()).filter(|node| {
        let element = node.value();
        (element.name().eq_ignore_ascii_case("script")
            || element.attrs().any(|(name, _)| is_handler_name(name)))
            && !is_in_inert_template(*node)
    })
}

fn has_executable_url_attribute_evidence_in_doc(payload: &str, document: &scraper::Html) -> bool {
    if !is_executable_url(payload) {
        return false;
    }

    document
        .select(selectors::universal())
        .filter(|node| {
            node.value()
                .attrs()
                .any(|(_, value)| is_executable_url(value))
                && !is_in_inert_template(*node)
        })
        .any(|node| {
            let element = Element::html(node);
            element
                .attrs
                .iter()
                .any(|&(name, value)| url_runs(&element, name, value, payload))
        })
}

/// True when the payload introduced an `on*` handler or a `<script>` body that
/// runs. "Introduced by the payload" means the parsed value appears verbatim in
/// the payload; otherwise the element belongs to the original page.
///
/// Catches payloads without a Dalfox marker, e.g. `<svg/onload=alert(1)>` or
/// `<script>self['ale'+'rt'](1)</script>`, from the catalog and from custom
/// payload lists.
fn has_html_structural_evidence_in_doc(payload: &str, document: &scraper::Html) -> bool {
    if !payload.contains('<') {
        return false;
    }
    // The raw payload may entity-encode its sink chars for WAF bypass (e.g.
    // `alert&#40;1&#41;`), but scraper decodes the parsed attribute/script text
    // back to `alert(1)`. Compare against the entity-decoded payload too, else a
    // genuine breakout gets downgraded to Reflected in WAF-bypass mode.
    let decoded_payload = decode_html_entities(payload);

    elements_with_code(document).any(|node| {
        let element = Element::html(node);
        has_payload_structural_sink(&element, payload, &decoded_payload, || own_text(node))
    })
}

/// True when an attribute fragment without a marker (`x" onerror="alert(1)`,
/// for a value that may only be short) put its handler on an element. The caller
/// has seen the raw payload in the response, so an element that carries the same
/// code of its own does not pass by accident.
///
/// Only events every element shown gets, or that [`Element::can_fire`] ties to
/// certain elements: `onselect` on an `<img>` never happens.
fn has_unmarked_handler_evidence_in_doc(payload: &str, document: &scraper::Html) -> bool {
    const KNOWN: &[&str] = &[
        "onauxclick",
        "onblur",
        "onclick",
        "oncontentvisibilityautostatechange",
        "oncontextmenu",
        "oncopy",
        "oncut",
        "ondblclick",
        "onerror",
        "oninput",
        "onload",
        "onpaste",
        "onwheel",
    ];
    const KNOWN_KINDS: &[&str] = &["onfocus", "onmouse", "onpointer"];
    if payload.contains('<') {
        return false;
    }
    let code = PayloadCode::of(payload, |_| false);
    elements_with_code(document).any(|node| {
        let element = Element::html(node);
        element.attrs.iter().any(|(name, _)| {
            let name = name.to_ascii_lowercase();
            KNOWN.contains(&name.as_str()) || KNOWN_KINDS.iter().any(|kind| name.starts_with(kind))
        }) && code.arrived_on(&element)
    })
}

/// Shorter code than this that names no sink (`x`, `init()`) may be the page's
/// own and share its few bytes with the payload by accident.
const MIN_UNNAMED_CODE_LEN: usize = 12;

/// Whether `element` got a handler or a script body from the payload: the value
/// appears in it verbatim, parses, and can fire there.
fn has_payload_structural_sink(
    element: &Element,
    payload: &str,
    decoded_payload: &str,
    script_text: impl FnOnce() -> String,
) -> bool {
    use crate::scanning::js_context_verify as js;
    let from_payload = |code: &str| {
        (js::payload_carries_js_sink(code) || code.len() >= MIN_UNNAMED_CODE_LEN)
            && (payload.contains(code) || decoded_payload.contains(code))
    };
    // The rest of a call that lost its parentheses (`confirm` of `confirm(1)`)
    // is still a part of the payload and still parses, but calls nothing.
    let sent = || PayloadCode::of(payload, |_| true);
    element.attrs.iter().any(|&(name, value)| {
        let value = value.trim();
        is_handler_name(name)
            && element.can_fire(name)
            && if from_payload(value) {
                js::handler_runs(value, sent().handler_code())
            } else {
                // `<svg/onload=alert(1)//`: the page goes on in the comment, up to its next
                // white space or `>`.
                value.contains("//")
                    && sent().handler_code().any(|code| {
                        code.ends_with("//")
                            && value.strip_prefix(code).is_some_and(is_one_line)
                            && from_payload(code)
                            && js::handler_runs(code, [code])
                    })
            }
    }) || (element.tag.eq_ignore_ascii_case("script") && {
        let text = script_text();
        from_payload(text.trim()) && js::script_runs(&text, sent().script_code())
    })
}

/// Cheap response-body heuristic: returns false for bodies that look like
/// raw JSON/array payloads where browsers do not render the response as HTML.
/// Used to gate the HTML structural-evidence check, which would otherwise
/// false-positive on JSON responses that scraper happily parses as HTML.
fn body_looks_html_renderable(text: &str) -> bool {
    let trimmed = text.trim_start();
    if trimmed.is_empty() {
        return false;
    }
    let first = trimmed.as_bytes()[0];
    // JSON object / array — would be rendered as text by browsers, not HTML.
    !matches!(first, b'{' | b'[')
}

/// Which evidence path proved the payload exploitable. Returned by
/// `classify_dom_evidence` so callers can surface a human-friendly hint
/// in the V finding (e.g. "JS-context AST" vs "DOM marker").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DomEvidenceKind {
    /// Dalfox marker class/id observed in the parsed DOM.
    Marker,
    /// Executable URL protocol (`javascript:` / `data:`) reflected into a
    /// dangerous attribute (href, src, action, etc.).
    ExecutableUrl,
    /// Parsed HTML element introduced by the payload carries an event-handler
    /// attribute (or `<script>` body) containing a JS sink call.
    HtmlStructural,
    /// JS-context: payload reflected inside `<script>` produced a sink
    /// CallExpression / AssignmentExpression covered by the payload's range.
    JsContext,
    /// Payload landed inside an existing `on*` attribute value (server's
    /// own template, not a payload-introduced tag) and broke out of the
    /// surrounding JS string so a sink call is now part of the handler
    /// expression — the xss-game L4 shape, where `<img onload="startTimer(
    /// 'INJECT')">` becomes `startTimer('';alert(1);'')` once HTML entities
    /// decode at attribute-parse time.
    InlineHandlerBreakout,
}

impl DomEvidenceKind {
    /// Short label suitable for inclusion in V finding messages.
    pub(crate) fn label(&self) -> &'static str {
        match self {
            DomEvidenceKind::Marker => "DOM marker",
            DomEvidenceKind::ExecutableUrl => "javascript: URL in attribute",
            DomEvidenceKind::HtmlStructural => "HTML element with sink",
            DomEvidenceKind::JsContext => "JS-context AST",
            DomEvidenceKind::InlineHandlerBreakout => "inline handler JS breakout",
        }
    }
}

/// Whether `payload` calls something, spelled out or in character references
/// (`&#x61;&#x6c;…`), which a handler gets decoded.
fn carries_js_sink(payload: &str) -> bool {
    use crate::scanning::{check_reflection::decode_html_entities, js_context_verify as js};
    js::payload_carries_js_sink(payload)
        || payload.contains('&') && js::payload_carries_js_sink(&decode_html_entities(payload))
}

/// Returns the evidence kind that confirms the payload is exploitable, or
/// `None` if no evidence was found. Used by `check_dom_verification` to avoid
/// parsing the same response body twice; short-circuits on the marker check
/// when the payload carries one, which is the common case.
///
/// Six evidence paths, probed in this order:
/// - DOM marker (class/id) found via CSS selector — the standard HTML/attr case
/// - Executable URL protocol reflected into a dangerous attribute — `javascript:`/`data:`
/// - HTML structural: parsed element with `on*` handler containing a sink call,
///   OR `<script>` body containing a sink call, where the value/body appears
///   verbatim in the payload (so it was introduced by the injection)
/// - JS-context sink call expression introduced into an existing `<script>` block
///   (e.g. `var x = "<INJECT>"` where the injection produces a real `alert(...)`)
/// - Inline handler breakout: payload lands inside the server's own
///   `on*` attribute and ends the JS string literal so the resulting
///   handler expression contains a sink call (xss-game L4 shape).
/// - Any of the above inside an `<iframe srcdoc>` document.
pub(crate) fn classify_dom_evidence(payload: &str, text: &str) -> Option<DomEvidenceKind> {
    let worth_parsing = super::evidence_scan::can_hold_evidence(payload, text);
    classify_dom_evidence_if(worth_parsing, payload, text)
}

/// [`classify_dom_evidence`]; without `worth_parsing` the DOM is left out.
pub(super) fn classify_dom_evidence_if(
    worth_parsing: bool,
    payload: &str,
    text: &str,
) -> Option<DomEvidenceKind> {
    let needs_markers = payload_has_any_marker(payload);
    // The browser decodes the references of an address before it reads the scheme.
    let decoded = (payload.contains('&') && !payload.contains('<'))
        .then(|| crate::scanning::check_reflection::decode_html_entities(payload));
    let forms = [Some(payload), decoded.as_deref()].into_iter().flatten();
    let addresses: Vec<&str> = forms.filter(|form| is_executable_url(form)).collect();
    let needs_attrs = !addresses.is_empty();
    let needs_html_struct = payload.contains('<') && body_looks_html_renderable(text);
    let needs_js = carries_js_sink(payload);
    if !needs_markers && !needs_attrs && !needs_html_struct && !needs_js {
        return None;
    }
    // One parse shared by the tree checks and the handler-breakout check; the
    // latter used to re-parse the identical body (the common escaped-echo
    // "no V" path paid two full parses per payload response).
    let mut document: Option<scraper::Html> = None;
    if worth_parsing && (needs_markers || needs_attrs || needs_html_struct) {
        let document = document.insert(crate::utils::html::parse_document_bounded(text));
        if needs_markers && has_marker_evidence_in_doc(payload, document) {
            return Some(DomEvidenceKind::Marker);
        }
        let runs = |address: &&str| has_executable_url_attribute_evidence_in_doc(address, document);
        if addresses.iter().any(runs) {
            return Some(DomEvidenceKind::ExecutableUrl);
        }
        if needs_html_struct && has_html_structural_evidence_in_doc(payload, document) {
            return Some(DomEvidenceKind::HtmlStructural);
        }
    }
    // Evidence is a payload occurrence inside a script. An escaped echo, the
    // usual answer here, has none anywhere, so do not go looking for scripts.
    if needs_js
        && find_str(text, payload, 0).is_some()
        && crate::scanning::js_context_verify::has_inline_script_context_evidence(payload, text)
        && !only_in_template_scripts(payload, text, &mut document)
        && !swallows_its_script(payload, text, &mut document)
    {
        return Some(DomEvidenceKind::JsContext);
    }
    if worth_parsing && needs_js && payload.len() >= MIN_INLINE_HANDLER_BREAKOUT_PAYLOAD_LEN {
        let document =
            document.get_or_insert_with(|| crate::utils::html::parse_document_bounded(text));
        if has_inline_handler_breakout_evidence_in_doc(payload, document) {
            return Some(DomEvidenceKind::InlineHandlerBreakout);
        }
        if has_url_breakout_evidence_in_doc(payload, document) {
            return Some(DomEvidenceKind::ExecutableUrl);
        }
        if !needs_markers
            && find_str(text, payload, 0).is_some()
            && has_unmarked_handler_evidence_in_doc(payload, document)
        {
            return Some(DomEvidenceKind::HtmlStructural);
        }
    }
    document
        .as_ref()
        .filter(|_| worth_parsing)
        .and_then(|document| srcdoc_evidence(payload, document))
}

/// Whether an attribute of `payload` is one in the page: its marker as the `class`
/// or `id`, or the code of its handler.
pub(super) fn payload_is_in_a_tag(payload: &str, text: &str) -> bool {
    if !super::evidence_scan::can_hold_evidence(payload, text) {
        return false;
    }
    let flags = MarkerFlags::from_payload(payload);
    let decoded = crate::scanning::check_reflection::decode_html_entities(payload);
    let document = crate::utils::html::parse_document_bounded(text);
    document.select(selectors::universal()).any(|node| {
        is_marker_element(node, &flags)
            || node.value().attrs().any(|(name, code)| {
                // The quote that ended the value before may be the end of it.
                let code = code.trim().trim_end_matches(['"', '\'']);
                is_handler_name(name)
                    && !code.is_empty()
                    && (payload.contains(code) || decoded.contains(code))
            })
    })
}

/// Whether no script of `text` holds the payload, as another copy of it opened a value that
/// goes on into the script: `<input value=';alert(1)//>`.
fn swallows_its_script(payload: &str, text: &str, document: &mut Option<scraper::Html>) -> bool {
    let may_open = payload.contains(['"', '\''])
        && !payload.contains(|c: char| c == '<' || c.is_ascii_control())
        && text.matches(payload).nth(1).is_some();
    may_open && {
        let document =
            document.get_or_insert_with(|| crate::utils::html::parse_document_bounded(text));
        let mut scripts = document.select(selectors::script());
        !scripts.any(|script| own_text(script).contains(payload))
    }
}

/// Whether every script of `text` that holds the payload is in a `<template>`.
fn only_in_template_scripts(
    payload: &str,
    text: &str,
    document: &mut Option<scraper::Html>,
) -> bool {
    use crate::utils::html::{find_ascii_case_insensitive, parse_document_bounded};
    if find_ascii_case_insensitive(text.as_bytes(), 0, b"<template").is_none() {
        return false;
    }
    let mut holders = document
        .get_or_insert_with(|| parse_document_bounded(text))
        .select(selectors::script())
        .filter(|node| own_text(*node).contains(payload))
        .peekable();
    holders.peek().is_some() && holders.all(is_in_inert_template)
}

/// Evidence in the documents `<iframe srcdoc>` attributes hold. Their markup is
/// normally written escaped, which is no protection here: the browser decodes
/// the attribute once and parses the result as a page of the same origin. A
/// frame sandboxed without `allow-scripts` runs nothing.
///
/// Recursion ends because every level is a strict part of the one above it.
fn srcdoc_evidence(payload: &str, document: &scraper::Html) -> Option<DomEvidenceKind> {
    document
        .select(selectors::universal())
        .filter(|node| node.value().name() == "iframe")
        .filter(|node| !crate::scanning::live_code::is_shut_frame(node.value()))
        .filter(|node| !is_in_inert_template(*node))
        .filter_map(|node| node.value().attr("srcdoc"))
        .filter(|inner| inner.contains('<'))
        .find_map(|inner| classify_dom_evidence(payload, inner))
}

fn classify_dom_evidence_in_recovered_xml(
    payload: &str,
    text: &str,
    document: &scraper::Html,
) -> Option<DomEvidenceKind> {
    let needs_markers = payload_has_any_marker(payload);
    let needs_attrs = is_executable_url(payload);
    let needs_html_struct = payload.contains('<') && body_looks_html_renderable(text);
    let needs_js = carries_js_sink(payload);
    if !needs_markers && !needs_attrs && !needs_html_struct && !needs_js {
        return None;
    }
    if needs_markers && has_marker_evidence_in_doc(payload, document) {
        return Some(DomEvidenceKind::Marker);
    }
    if needs_attrs && has_executable_url_attribute_evidence_in_doc(payload, document) {
        return Some(DomEvidenceKind::ExecutableUrl);
    }
    if needs_html_struct && has_html_structural_evidence_in_doc(payload, document) {
        return Some(DomEvidenceKind::HtmlStructural);
    }
    if needs_js
        && crate::scanning::js_context_verify::has_inline_script_context_evidence(payload, text)
    {
        return Some(DomEvidenceKind::JsContext);
    }
    if needs_js && has_inline_handler_breakout_evidence(payload, text) {
        return Some(DomEvidenceKind::InlineHandlerBreakout);
    }
    None
}

/// Classify evidence using the browser's response parser for the supplied
/// Content-Type. JavaScript responses are parsed as JavaScript (preserving
/// callable JSONP sinks); HTML, sniffable unknown-type responses, XHTML, and
/// SVG are parsed as markup only when their browser document is active.
pub(crate) fn classify_dom_evidence_for_response(
    payload: &str,
    text: &str,
    content_type: &str,
) -> Option<DomEvidenceKind> {
    if crate::utils::is_javascript_content_type(content_type) {
        return crate::scanning::js_context_verify::has_javascript_body_evidence(payload, text)
            .then_some(DomEvidenceKind::JsContext);
    }
    match crate::utils::content_type_primary(content_type).as_deref() {
        Some("application/xhtml+xml") => {
            classify_xml_response(payload, text, "http://www.w3.org/1999/xhtml", "html")
        }
        Some("image/svg+xml") => {
            classify_xml_response(payload, text, "http://www.w3.org/2000/svg", "svg")
        }
        Some(primary) if crate::utils::xml_content_type_runs_script(primary) => {
            classify_xml_response_with_active_namespaces(payload, text)
        }
        _ if crate::utils::response_has_markup_document(content_type, text) => {
            classify_dom_evidence(payload, text)
        }
        _ => None,
    }
}

/// Classify a body that has already passed the response-type gate in the
/// reflection fetcher. `ReflectionBody` retains the executable-JavaScript bit
/// because its public shape cannot carry the entire response header map.
pub(crate) fn classify_dom_evidence_for_reflection_body(
    payload: &str,
    text: &str,
    javascript_body: bool,
    xml_body: bool,
) -> Option<DomEvidenceKind> {
    if javascript_body {
        return crate::scanning::js_context_verify::has_javascript_body_evidence(payload, text)
            .then_some(DomEvidenceKind::JsContext);
    }
    if xml_body {
        return classify_xml_response_with_active_namespaces(payload, text);
    }
    classify_dom_evidence(payload, text)
}

fn classify_xml_response(
    payload: &str,
    text: &str,
    namespace: &str,
    root_name: &str,
) -> Option<DomEvidenceKind> {
    match crate::utils::xml::parse_xml_document(text) {
        crate::utils::xml::XmlDocument::Parsed(document) => {
            let root = document.root_element().tag_name();
            (root.namespace() == Some(namespace) && root.name() == root_name)
                .then(|| classify_dom_evidence_in_xml(payload, &document))
                .flatten()
        }
        crate::utils::xml::XmlDocument::Recovered(document)
            if crate::utils::xml::recovered_xml_root_is(text, &document, namespace, root_name)
                && crate::utils::xml::recovered_xml_has_executable_markup_before_error(
                    &document,
                ) =>
        {
            classify_dom_evidence_in_recovered_xml(
                payload,
                document.source_prefix(),
                &document.document,
            )
        }
        crate::utils::xml::XmlDocument::Recovered(_) => None,
    }
}

fn classify_xml_response_with_active_namespaces(
    payload: &str,
    text: &str,
) -> Option<DomEvidenceKind> {
    match crate::utils::xml::parse_xml_document(text) {
        crate::utils::xml::XmlDocument::Parsed(document) => document_has_active_markup(&document)
            .then(|| classify_dom_evidence_in_xml(payload, &document))
            .flatten(),
        crate::utils::xml::XmlDocument::Recovered(document)
            if crate::utils::xml::recovered_xml_has_executable_markup_before_error(&document) =>
        {
            classify_dom_evidence_in_recovered_xml(
                payload,
                document.source_prefix(),
                &document.document,
            )
        }
        crate::utils::xml::XmlDocument::Recovered(_) => None,
    }
}

fn document_has_active_markup(document: &roxmltree::Document<'_>) -> bool {
    document.descendants().any(|node| xml_node_is_active(node))
}

fn xml_node_is_active(node: roxmltree::Node<'_, '_>) -> bool {
    matches!(
        node.tag_name().namespace(),
        Some("http://www.w3.org/1999/xhtml" | "http://www.w3.org/2000/svg")
    )
}

fn xml_node_is_marker(node: roxmltree::Node<'_, '_>, flags: &MarkerFlags) -> bool {
    let class_has = |marker: &str| {
        node.attribute("class")
            .is_some_and(|classes| classes.split_ascii_whitespace().any(|c| c == marker))
    };
    let id_is = |marker: &str| node.attribute("id").is_some_and(|id| id.trim() == marker);
    (flags.class && class_has(crate::scanning::markers::class_marker()))
        || (flags.legacy_class && class_has("dalfox"))
        || (flags.id && id_is(crate::scanning::markers::id_marker()))
        || (flags.legacy_id && id_is("dalfox"))
}

/// The XML counterpart of [`own_text`](crate::utils::html::own_text).
fn xml_node_text(node: roxmltree::Node<'_, '_>) -> String {
    node.children()
        .filter(|child| child.is_text())
        .filter_map(|child| child.text())
        .collect()
}

fn xml_script_type_is_javascript(node: roxmltree::Node<'_, '_>) -> bool {
    let Some(script_type) = node.attribute("type") else {
        return true;
    };
    let script_type = crate::utils::search::ascii_lowercase(script_type.trim());
    script_type.is_empty() || crate::scanning::ast_integration::is_js_mime_essence(&script_type)
}

/// The text of a `<script>` the browser runs, empty for a data block.
fn xml_script_text(node: roxmltree::Node<'_, '_>) -> String {
    if xml_script_type_is_javascript(node) {
        xml_node_text(node)
    } else {
        String::new()
    }
}

fn classify_dom_evidence_in_xml(
    payload: &str,
    document: &roxmltree::Document<'_>,
) -> Option<DomEvidenceKind> {
    // Nothing in a `<template>` runs. It is the only element that keeps code from running in
    // XML: a `<title>` or `<textarea>` does not. Nodes are told apart by number, since what an
    // entity brings has its place in the DTD.
    let mut behind_template = 0;
    let mut elements = document.descendants().filter(move |node| {
        let id = node.id().get_usize();
        if !node.is_element() || !xml_node_is_active(*node) || id < behind_template {
            return false;
        }
        let name = node.tag_name();
        if name.name() == "template" && name.namespace() == Some("http://www.w3.org/1999/xhtml") {
            behind_template = id + node.descendants().len();
        }
        true
    });
    let flags = MarkerFlags::from_payload(payload);
    if flags.any() {
        let nodes: Vec<_> = elements
            .clone()
            .filter(|node| xml_node_is_marker(*node, &flags))
            .collect();
        let class_ok = (!flags.class && !flags.legacy_class)
            || nodes.iter().any(|node| {
                let class = node.attribute("class").unwrap_or("");
                class.split_ascii_whitespace().any(|c| {
                    (flags.class && c == crate::scanning::markers::class_marker())
                        || (flags.legacy_class && c == "dalfox")
                })
            });
        let id_ok = (!flags.id && !flags.legacy_id)
            || nodes.iter().any(|node| {
                let id = node.attribute("id").unwrap_or("").trim();
                (flags.id && id == crate::scanning::markers::id_marker())
                    || (flags.legacy_id && id == "dalfox")
            });
        let code = PayloadCode::of(payload, |node| is_marker_element(node, &flags));
        if class_ok
            && id_ok
            && nodes
                .iter()
                .any(|node| code.runs_on(&Element::xml(*node), || xml_script_text(*node)))
        {
            return Some(DomEvidenceKind::Marker);
        }
    }

    if is_executable_url(payload)
        && elements.clone().any(|node| {
            let element = Element::xml(node);
            element
                .attrs
                .iter()
                .any(|&(name, value)| url_runs(&element, name, value, payload))
        })
    {
        return Some(DomEvidenceKind::ExecutableUrl);
    }

    if payload.contains('<') && crate::scanning::js_context_verify::payload_carries_js_sink(payload)
    {
        let decoded = decode_html_entities(payload);
        if elements.clone().any(|node| {
            has_payload_structural_sink(&Element::xml(node), payload, &decoded, || {
                xml_script_text(node)
            })
        }) {
            return Some(DomEvidenceKind::HtmlStructural);
        }
    }

    if crate::scanning::js_context_verify::payload_carries_js_sink(payload)
        && elements.clone().any(|node| {
            node.tag_name().name() == "script"
                && xml_script_type_is_javascript(node)
                && crate::scanning::js_context_verify::has_javascript_body_evidence(
                    payload,
                    &xml_node_text(node),
                )
        })
    {
        return Some(DomEvidenceKind::JsContext);
    }

    if crate::scanning::js_context_verify::payload_carries_js_sink(payload)
        && elements.any(|node| has_handler_breakout(&Element::xml(node), payload))
    {
        return Some(DomEvidenceKind::InlineHandlerBreakout);
    }
    None
}

/// Minimum payload length required to consider an `on*` substring
/// match as evidence of an injected breakout. Below this length, common
/// page-defined handlers (`onclick="alert('hi')"`) accidentally contain
/// the payload bytes as a substring and we'd up-grade an unrelated R
/// to a fake V. dalfox's real breakout payloads (`'-alert(1)-'`,
/// `"-alert(1)-"`, `'),alert(1),('`, …) are all comfortably longer.
const MIN_INLINE_HANDLER_BREAKOUT_PAYLOAD_LEN: usize = 8;

/// Detects xss-game L4-style inline-handler breakouts: payload lands
/// inside an existing `on*` attribute (the server's template emits
/// `<img onload="startTimer('USER_INPUT')">`), the payload terminates
/// the surrounding JS string literal (`'-alert(1)-'` etc.), and the
/// resulting `on*` attribute value — after HTML-entity decoding the
/// browser performs at attribute parse time — contains a real sink
/// call (`alert(`, `prompt(`, `confirm(`, `eval(`, …).
///
/// Strict on three fronts to avoid false-V on pages whose pre-existing
/// `on*` handlers happen to share substrings with the payload list:
///   * `attr_value.contains(payload)` — payload bytes must literally
///     appear in the entity-decoded handler.
///   * payload length ≥ [`MIN_INLINE_HANDLER_BREAKOUT_PAYLOAD_LEN`]
///     — short payloads like `'` or `");` are too common as legit
///     substrings of page-defined handlers.
///   * the sink call sits *inside* the same handler as the payload,
///     confirmed via the contains-check above.
fn has_inline_handler_breakout_evidence(payload: &str, text: &str) -> bool {
    if payload.len() < MIN_INLINE_HANDLER_BREAKOUT_PAYLOAD_LEN {
        return false;
    }
    // Parse the raw body: the HTML parser decodes attribute entities exactly
    // once, as the browser does (`&#39;` → `'`). Pre-decoding the whole body
    // first decoded twice, turning a server's `&amp;#39;` (a literal `&#39;`
    // in the handler's JS) into a quote that never reaches the JS engine.
    let document = crate::utils::html::parse_document_bounded(text);
    has_inline_handler_breakout_evidence_in_doc(payload, &document)
}

/// [`has_inline_handler_breakout_evidence`] over an already-parsed raw body.
fn has_inline_handler_breakout_evidence_in_doc(payload: &str, document: &scraper::Html) -> bool {
    if payload.len() < MIN_INLINE_HANDLER_BREAKOUT_PAYLOAD_LEN {
        return false;
    }
    // The browser decodes references before it compiles a handler, so
    // `&#39;-alert(1)-&#39;` arrives as `'-alert(1)-'`.
    let decoded = payload
        .contains('&')
        .then(|| crate::scanning::check_reflection::decode_html_entities(payload))
        .filter(|decoded| decoded.len() >= MIN_INLINE_HANDLER_BREAKOUT_PAYLOAD_LEN);
    document.select(selectors::universal()).any(|node| {
        let element = Element::html(node);
        (has_handler_breakout(&element, payload)
            || decoded
                .as_deref()
                .is_some_and(|decoded| has_handler_breakout(&element, decoded)))
            && !is_in_inert_template(node)
    })
}

/// The payload is in a `javascript:` URL of the page and got out of the string
/// literal there: `href="javascript:go('INJECT')"`.
fn has_url_breakout_evidence_in_doc(payload: &str, document: &scraper::Html) -> bool {
    document.select(selectors::universal()).any(|node| {
        node.value()
            .attrs()
            .any(|(_, value)| is_executable_url(value))
            && {
                let element = Element::html(node);
                element
                    .attrs
                    .iter()
                    .any(|&(name, value)| url_runs_breakout(&element, name, value, payload))
            }
            && !is_in_inert_template(node)
    })
}

/// Whether one of the element's handlers that can fire runs the payload's own
/// call, outside every string literal: a payload reflected *inside* the
/// template's quoted argument (`startTimer('<svg onload=alert(1)>')`, or a `"`
/// payload inside a `'…'` string) carries `alert(` as inert text.
fn has_handler_breakout(element: &Element, payload: &str) -> bool {
    element.attrs.iter().any(|&(name, value)| {
        is_handler_name(name)
            && element.can_fire(name)
            && crate::scanning::js_context_verify::handler_payload_hits_sink(value, payload)
    })
}

// The injection request builders live in `url_inject` so the reflection,
// light-verify, and DOM-verify paths cannot drift apart again (they had:
// light-verify was omitting the urlencoded `Content-Type`).
use crate::scanning::stored_pages;
use crate::scanning::url_inject::{cookie_jar, send_injection};

/// Verify DOM evidence in a stored XSS scenario by checking secondary URLs.
async fn verify_sxss_dom(
    client: &Client,
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::engine_options::EngineOptions,
    new_pages: Vec<url::Url>,
) -> DomVerifyEvidenceOutcome {
    stored_pages::note_shown(param, None);
    let check_urls = crate::scanning::check_reflection::with_extra_urls(
        crate::scanning::check_reflection::resolve_sxss_check_urls(target, param, args),
        new_pages.clone(),
    );
    let mut escaped_on = Vec::new();
    let retries = args.sxss_retries.max(1) as u64;
    let skip_payload_retries = crate::scanning::check_reflection::sxss_payload_retries_skipped();
    // Attempt-major, mirroring the reflection retrieval loop, so the retry-skip
    // can weigh the whole first pass over the check URLs.
    'retry: for attempt in 0u64..retries {
        if check_urls.is_empty() {
            break;
        }
        if attempt > 0 {
            // Clamped; see the twin loop in check_reflection.rs.
            sleep(Duration::from_millis(
                (500 * attempt).min(crate::cmd::scan::MAX_SXSS_BACKOFF_MS),
            ))
            .await;
        }
        let mut saw_any_body = false;
        for sxss_url in &check_urls {
            let method = args.sxss_method.parse().unwrap_or(reqwest::Method::GET);
            let check_request =
                crate::utils::build_request(client, target, method, sxss_url.clone(), None);

            crate::record_outbound_request().await;
            // Counts a transport failure itself, so a retrieval URL that never
            // answers is not silently read as "the payload isn't there".
            let jar = cookie_jar(param);
            if let Ok(resp) =
                crate::target_parser::session::send_aside(target, jar, check_request, None).await
            {
                // `--ignore-return`: same gate as the reflection retrieval loop.
                if args.ignore_return.contains(&resp.status().as_u16())
                    || crate::utils::http::runs_no_script(resp.headers())
                {
                    // Final answer, not a transport miss: counts for the early exit.
                    saw_any_body = true;
                    continue;
                }
                let headers = resp.headers().clone();
                let ct = headers
                    .get(reqwest::header::CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if let Ok(text) = crate::utils::http::read_body_counted(resp).await {
                    saw_any_body = true;
                    if crate::scanning::check_reflection::classify_reflection(&text, payload)
                        .is_some()
                        // Credit the stored payload to this parameter only when its
                        // injection increased the payload's occurrence over the
                        // pre-injection baseline — a copy another parameter stored
                        // earlier is already in the retrieval page (see
                        // `check_reflection::SXSS_BASELINE`).
                        && crate::scanning::check_reflection::sxss_injection_credited(
                            &text, payload,
                        )
                        && let Some(evidence_kind) =
                            classify_dom_evidence_for_response(payload, &text, ct)
                    {
                        let blocked = super::confidence::inline_blocked(&headers, payload);
                        stored_pages::note_shown(param, Some(sxss_url));
                        return DomVerifyEvidenceOutcome {
                            outcome: DomVerifyOutcome {
                                verified: true,
                                response_text: Some(text),
                                ..Default::default()
                            },
                            evidence_kind: Some(evidence_kind),
                            inline_blocked: blocked,
                            all_there: Some(false),
                        };
                    }
                    if crate::scanning::check_reflection::sxss_shows_escaped(&text, payload) {
                        escaped_on.push(sxss_url.clone());
                    }
                }
            }
        }
        // See the reflection retrieval loop: once a pass has read the pages and
        // none shows this payload's DOM evidence above the baseline, the backoff
        // retries cannot change that; propagation delay was absorbed once by the
        // store-probe at parameter entry.
        if skip_payload_retries && saw_any_body {
            break 'retry;
        }
    }
    // The answer to the injection is not looked at here, so it has no say.
    let on_a_page = || !escaped_on.is_empty();
    let reflected = stored_pages::is_escaped_everywhere(param, &escaped_on, &new_pages, on_a_page);
    DomVerifyEvidenceOutcome {
        outcome: DomVerifyOutcome {
            reflected,
            ..Default::default()
        },
        ..Default::default()
    }
}

/// Richer result of a single DOM-verification injection (issue #1156).
///
/// Besides `verified` and `response_text`, the `reflected` and `status`
/// fields are threaded out so [`crate::scanning`]'s DOM phase can take a
/// recall-preserving early exit on endpoints that clearly will never verify
/// (a self-/canonical-link echo that reflects every payload inertly, or a
/// server that consistently 5xx/blocks) instead of running the entire DOM
/// payload set.
#[derive(Debug, Default, Clone)]
pub struct DomVerifyOutcome {
    /// Browser-executable DOM evidence was confirmed for this payload.
    pub verified: bool,
    /// Response body — populated only when `verified`, so the full DOM payload
    /// set does not accumulate response bodies in memory.
    pub response_text: Option<String>,
    /// The payload came back in the response — byte-exact, or as a pure
    /// *escaped* echo of the same bytes — but not necessarily in an executable
    /// context. Distinguishes a "reflected-but-inert echo" from a
    /// non-reflecting, sanitized, or blocked response. Always `false` for
    /// redirects and request errors. Under `--sxss`: an escaped echo on every
    /// page known to show the value.
    pub reflected: bool,
    /// The payload came back **byte-exact** (`classify_reflection`), i.e. the
    /// server echoed it live rather than escaping it away.
    ///
    /// Narrower than [`Self::reflected`] on purpose. `reflected` was widened to
    /// include pure escaped echoes so the cumulative inert-echo budget can see a
    /// uniformly-escaping endpoint — but it has a second consumer,
    /// `next_blocked_streak`, whose contract is "spare a 5xx that reflected the
    /// payload, because a later variant may still get through". An *escaped*
    /// echo is exactly the case that cannot get through, and letting it reset
    /// the streak meant a 5xx error page that HTML-escapes the query never
    /// tripped `BLOCKED_STREAK_LIMIT` (64) and instead ran to
    /// `INERT_ECHO_BUDGET` (256) — four times the requests against a server
    /// that is already erroring.
    pub live_reflection: bool,
    /// HTTP status of the injection response, or `0` when the request errored
    /// (or for `--sxss`, whose verification fans out across secondary URLs).
    pub status: u16,
}

/// Internal typed companion used by the scan worker to preserve the parser
/// evidence that actually verified a response without changing the public
/// `DomVerifyOutcome` shape.
#[derive(Debug, Default, Clone)]
pub(crate) struct DomVerifyEvidenceOutcome {
    pub(crate) outcome: DomVerifyOutcome,
    pub(crate) evidence_kind: Option<DomEvidenceKind>,
    pub(crate) inline_blocked: bool,
    /// The response has all of the payload, as it is or escaped in whatever way. Only for the
    /// report: [`DomVerifyOutcome::reflected`] is stricter.
    pub(crate) all_there: Option<bool>,
}

/// Verify DOM evidence from a normal (non-stored) injection response.
///
/// Special-case for 3xx responses: browsers do not render the response body
/// of a redirect — only the `Location:` header drives navigation. So body
/// content can never become an exploitable DOM in a redirect, and any apparent
/// "DOM evidence" inside it is structurally a false positive. `Location:` is
/// not evidence either: modern browsers refuse to navigate to `javascript:`,
/// `data:text/html` and `vbscript:` URLs from a 3xx header (treating them as
/// verified produced High findings no browser fires — xssmaze
/// `/redirect/level{1..4}`), and a payload reflected inside a `?next=…` target
/// merely forwards the bytes; the reflection path still reports it as R. So a
/// redirect never verifies.
///
/// A status the operator excluded with `--ignore-return` is dropped the same
/// way (the reflection phase does this in `injection_response_suppressed`):
/// otherwise a WAF block page that echoes the payload verified here.
async fn verify_normal_dom(
    resp: reqwest::Response,
    payload: &str,
    ignore_return: &[u16],
    (target, param): (&Target, &Param),
) -> DomVerifyEvidenceOutcome {
    let status = resp.status();
    let status_code = status.as_u16();
    let headers = resp.headers().clone();

    if dom_outcome_is_status_only(status_code, ignore_return, &headers) {
        return DomVerifyEvidenceOutcome {
            all_there: (!crate::utils::http::runs_no_script(&headers)).then_some(false),
            ..DomVerifyEvidenceOutcome::status_only(status_code)
        };
    }

    let content_type = headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    // `reflected` is computed independently of the browser-parser check so an
    // inert echo (payload present, but not executable) can still feed the
    // DOM-phase early-exit signal.
    match crate::utils::http::read_body_counted(resp).await {
        Ok(text) => {
            let blocked = super::confidence::inline_blocked(&headers, payload);
            let shown = in_sent_case(&text, payload);
            let mut echo = Echo::new(&shown, payload).with_files(target, param);
            let outcome = verify_dom_response(status_code, content_type, &mut echo)
                .with_inline_blocked(blocked)
                .with_evidence_from(&text);
            outcome.with_all_there(&text, payload)
        }
        Err(_) => DomVerifyEvidenceOutcome::status_only(status_code),
    }
}

/// A redirect, an `--ignore-return` status, or a response that a browser runs
/// no script of (a download, a sandbox) never verifies: its body is not read,
/// only its status counts. The last gate matches the reflection path and the
/// `--sxss` DOM path.
pub(crate) fn dom_outcome_is_status_only(
    status_code: u16,
    ignore_return: &[u16],
    headers: &reqwest::header::HeaderMap,
) -> bool {
    (300..400).contains(&status_code)
        || ignore_return.contains(&status_code)
        || crate::utils::http::runs_no_script(headers)
}

impl DomVerifyEvidenceOutcome {
    pub(crate) fn with_inline_blocked(mut self, blocked: bool) -> Self {
        self.inline_blocked = blocked;
        self
    }

    pub(crate) fn with_all_there(mut self, page: &str, payload: &str) -> Self {
        let is_all_there = || super::shape_proof::is_all_there(page, payload);
        self.all_there = Some(self.outcome.reflected || is_all_there());
        self
    }

    /// The evidence is the page as it came: see [`in_sent_case`].
    pub(crate) fn with_evidence_from(mut self, page: &str) -> Self {
        if let Some(text) = &mut self.outcome.response_text
            && text != page
        {
            *text = page.to_string();
        }
        self
    }

    /// The outcome for a response whose body cannot verify (a redirect, an
    /// `--ignore-return` status, an unreadable body): only the status feeds the
    /// DOM phase's early-exit streaks.
    pub(crate) fn status_only(status: u16) -> Self {
        Self {
            outcome: DomVerifyOutcome {
                status,
                ..Default::default()
            },
            evidence_kind: None,
            inline_blocked: false,
            all_there: Some(false),
        }
    }
}

/// [`verify_normal_dom`]'s verdict over an already-read, non-redirect,
/// non-ignored response body. Split out so the reflection phase can compute
/// the DOM outcome of a wire request the DOM phase would otherwise send again
/// (issue #1661); both paths must reach the same verdict for the same bytes.
pub(crate) fn verify_dom_response(
    status_code: u16,
    content_type: &str,
    echo: &mut Echo,
) -> DomVerifyEvidenceOutcome {
    let (text, payload) = (echo.body, echo.payload);
    // The signal the DOM-phase inert-echo early exit budgets against.
    //
    // Byte-exact reflection is one half. The other half is the *escaped
    // echo*: the server handed our exact payload back, escaped
    // (`&lt;svg …&gt;`, `%3Csvg%20…`), which `classify_reflection`
    // deliberately reports as no reflection because it is not a finding.
    // Budgeting only on the byte-exact form meant a uniformly escaping
    // endpoint — the most common shape on the web — advanced the counter
    // zero times and the phase ran its entire catalog against a body that
    // can never verify (measured: 5394 requests, 0 findings, on the
    // `inert` perf-budget scenario).
    //
    // The recall constraint this used to protect is preserved by
    // `is_escaped_echo` itself, not by abstaining: a *sanitizing* endpoint
    // must never advance the counter, or the early exit can retire before a
    // genuine late verifier (e.g. sanitizer-level3's whitelisted
    // `<a href=javascript:>`) is reached. A whitelisting sanitizer *removes*
    // markup rather than escaping it, so the payload never surfaces whole in
    // any decoded view and `is_escaped_echo` returns false — as it also does
    // for truncated echoes, `+`→space form decoding, event-handler and
    // URL-attribute contexts, and unrelated bodies.
    //
    // 4xx is excluded for the reason `BLOCKED_STREAK_LIMIT` is scoped to
    // 5xx: a WAF block page that echoes the payload is a *block*, and a
    // later payload variant may still bypass it, so it must not consume the
    // budget that keeps the bypass surface alive.
    let live_reflection = echo.kind().is_some();
    let reflected =
        live_reflection || (!(400..500).contains(&status_code) && is_escaped_echo(echo));
    // Not needed below, and each is as large as the body the DOM is built from.
    echo.drop_views();
    // Verification uses a *broader* reflection pre-gate: the byte-exact check
    // misses a payload the server *transforms* — a one-shot angle filter
    // collapsing a doubled-angle bypass (`<<svg class=dlx… onload=…>>`) to a
    // single-angle tag being the motivating case. The payload's unique
    // per-scan marker surviving into the response is an equally valid "this
    // came from us" signal there. It is confined to the `verified` gate (not
    // the inert-echo `reflected` signal above) precisely to preserve that
    // budget's invariant, and `classify_dom_evidence` still independently
    // proves the marker landed on a real sink-carrying element (issue #1118),
    // so an inert marker echo yields no finding. A payload in a `srcdoc` is
    // escaped and still live, so without a marker it is neither of the two.
    let reflected_for_evidence = reflected
        || crate::scanning::check_reflection::payload_marker_present(text, payload)
        || is_in_srcdoc(echo);
    let evidence_kind = reflected_for_evidence
        .then(|| classify_dom_evidence_for_response(payload, text, content_type))
        .flatten();
    if let Some(evidence_kind) = evidence_kind {
        return DomVerifyEvidenceOutcome {
            outcome: DomVerifyOutcome {
                verified: true,
                response_text: Some(text.to_string()),
                reflected: true,
                live_reflection,
                status: status_code,
            },
            evidence_kind: Some(evidence_kind),
            inline_blocked: false,
            all_there: Some(false),
        };
    }
    DomVerifyEvidenceOutcome {
        outcome: DomVerifyOutcome {
            verified: false,
            response_text: None,
            reflected,
            live_reflection,
            status: status_code,
        },
        evidence_kind: None,
        inline_blocked: false,
        all_there: Some(false),
    }
}

/// DOM-verify one injected `payload`: the verdict, response body,
/// reflected/status signals (which drive the DOM phase's recall-preserving early
/// exit, issue #1156) and the typed parser evidence for the finding label.
pub(crate) async fn check_dom_verification_with_evidence(
    client: &Client,
    target: &Target,
    param: &Param,
    payload: &str,
    args: &crate::engine_options::EngineOptions,
) -> DomVerifyEvidenceOutcome {
    if args.skip_xss_scanning {
        return DomVerifyEvidenceOutcome::default();
    }

    // Apply pre-encoding if the parameter requires it.
    // Use encoded_payload for building the HTTP request, but keep `payload`
    // (the raw/original payload) for response body analysis — the server
    // decodes the encoding and reflects the raw content.
    let encoded_payload = crate::encoding::pre_encoding::apply_param_encoding(payload, param);

    // Send the injection request. The send acquires a --rate-limit permit and
    // applies the --retries / --retry-delay policy internally.
    crate::tick_request_count();
    let retry = Some((args.retries, args.retry_delay));
    let inject_resp = send_injection(client, target, param, &encoded_payload, retry).await;

    let pause = crate::utils::rate_limit::inter_request_pause(
        target.delay,
        target.waf_extra_delay_ms,
        args.waf_evasion,
    );
    if !pause.is_zero() {
        sleep(pause).await;
    }

    if args.sxss {
        // Stored-XSS verification fans out across secondary check URLs, so the
        // status of the single injection above says nothing and stays `0`.
        // `reflected` is set only when every page known to show the value has the
        // payload escaped, which is what the DOM-phase early exit counts.
        let mut new_pages = Vec::new();
        if let Ok(resp) = inject_resp
            && stored_pages::reads_answer(target, param)
        {
            let headers = resp.headers().clone();
            let response_url = resp.url().clone();
            if let Ok(text) = crate::utils::http::read_body_counted(resp).await {
                let answer = (&response_url, &headers, &*text);
                new_pages =
                    stored_pages::pages_of_submission(client, target, param, args, answer).await;
            }
        }
        verify_sxss_dom(client, target, param, payload, args, new_pages).await
    } else if let Ok(resp) = inject_resp {
        verify_normal_dom(resp, payload, &args.ignore_return, (target, param)).await
    } else {
        DomVerifyEvidenceOutcome::default()
    }
}

#[cfg(test)]
mod tests;
