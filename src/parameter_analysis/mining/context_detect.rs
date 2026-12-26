//! Mining: context detect. See module docs in `mod.rs`.

use super::*;
use crate::scanning::js_context_verify;
use std::sync::LazyLock;

pub(crate) fn detect_injection_context(text: &str) -> InjectionContext {
    // Inner marker survives every reflection form `probe_reflected` accepts
    // (intact, prefix- or suffix-stripped, inner only), so it's the most
    // reliable anchor for context inference
    // on bracketed probes. Fall back to the open marker for callers that
    // still inject it directly (older tests, legacy probe sites).
    let inner = crate::scanning::markers::inner_marker();
    if text.contains(inner) {
        return detect_injection_context_with_marker(text, inner);
    }
    let open = crate::scanning::markers::open_marker();
    detect_injection_context_with_marker(text, open)
}

/// Compute the exact JS breakout closer (issue #1073 follow-up) from the
/// *observed* response when a probe marker reflects inside an inline `<script>`
/// body. Returns the minimal closer sequence — produced by
/// [`crate::payload::js_breakout::compute_js_breakout`] over the real script
/// source from the enclosing `<script>` content start up to the reflection
/// point — that escapes the open string and every unbalanced `([{` so a
/// following `;<payload>//` reaches executable statement position.
///
/// This is the per-parameter carrier the synthesis layer consumes to emit a
/// breakout matched to the *site's actual nesting* rather than only the fixed
/// depth-0–3 catalog. Returns `None` when the marker is not inside an inline
/// `<script>` body (the script-tag requirement scopes this to script contexts,
/// not event-handler/attribute JS), when no marker is present, or when the
/// observed prefix already sits at statement position (empty closer) — every
/// such case falls back to the fixed catalog, so the result is strictly
/// additive and never removes coverage.
///
/// Mirrors `detect_injection_context`'s marker selection (inner marker
/// preferred, open marker fallback) so the closer is computed for the same
/// reflection the context classifier anchored on. Uses raw response slicing
/// (inline `<script>` content is CDATA-like, not HTML-entity-decoded by the
/// browser), so the prefix matches the JS source the browser actually parses.
pub(crate) fn detect_js_breakout(text: &str) -> Option<String> {
    let inner = crate::scanning::markers::inner_marker();
    let marker = if text.contains(inner) {
        inner
    } else {
        crate::scanning::markers::open_marker()
    };
    detect_js_breakout_with_marker(text, marker)
}

/// `detect_js_breakout` with a caller-supplied marker string (mirrors
/// `detect_injection_context_with_marker`). Used by probes that inject a
/// non-standard marker, e.g. the numeric-only discovery probe.
/// Offset of the last ASCII-case-insensitive occurrence of `needle` in
/// `bytes[..before]`.
///
/// Allocation-free on purpose. The obvious spelling — `text[..mp]
/// .to_ascii_lowercase().rfind(..)` — copies the whole prefix, and that prefix
/// can be the full `read_body_capped` 16 MiB, once per probed parameter.
/// Bounding the search window instead would have cost recall: framework apps
/// routinely inline a serialized state blob or a whole bundle in one
/// `<script>`, and a reflection several hundred KiB into it is ordinary, so any
/// window short enough to be a useful cost bound also silently dropped those
/// reflections back to the fixed catalog. Not allocating removes the need to
/// choose. (`MAX_OPEN_DEPTH` in `js_breakout` remains the guard that stops a
/// hostile prefix from producing a giant closer.)
fn rfind_ascii_case_insensitive(bytes: &[u8], before: usize, needle: &[u8]) -> Option<usize> {
    let before = before.min(bytes.len());
    if needle.is_empty() || needle.len() > before {
        return None;
    }
    (0..=before - needle.len())
        .rev()
        .find(|&start| bytes[start..start + needle.len()].eq_ignore_ascii_case(needle))
}

pub(crate) fn detect_js_breakout_with_marker(text: &str, marker: &str) -> Option<String> {
    let mp = text.find(marker)?;
    // Find the enclosing inline `<script …>` opening tag before the reflection.
    // `<script` (case-insensitive) never matches a closing `</script>` tag (the
    // char after `<` is `/`, not `s`), so the last match is a real opener.
    let open_tag = rfind_ascii_case_insensitive(text.as_bytes(), mp, b"<script")?;
    // Script content begins just after the `>` that ends the opening tag (a
    // `>` inside a quoted attribute value does not end it).
    let content_start = crate::utils::html::open_tag_end(text, open_tag).filter(|&e| e <= mp)?;
    let prefix = &text[content_start..mp];
    // Guard the multi-`<script>` edge: if a `</script>` closes between this
    // opener and the marker, the marker isn't inside this script body — bail to
    // the fixed catalog rather than computing a bogus closer.
    if prefix
        .as_bytes()
        .windows(b"</script".len())
        .any(|w| w.eq_ignore_ascii_case(b"</script"))
    {
        return None;
    }
    let closer = crate::payload::js_breakout::compute_js_breakout(prefix);
    // An empty closer means the prefix already sits at statement position; the
    // raw-JS catalog templates handle that, so carry nothing.
    if closer.is_empty() {
        None
    } else {
        Some(closer)
    }
}

/// True when byte offset `mp` lies inside a closed `<!-- … -->` comment.
/// Walks the comments in document order so a marker in the second or later
/// comment is found, not only one in the first.
fn marker_in_html_comment(text: &str, mp: usize) -> bool {
    let mut pos = 0;
    while let Some(off) = text.get(pos..mp).and_then(|s| s.find("<!--")) {
        let cs = pos + off;
        let Some(end) = text[cs + 4..].find("-->") else {
            return false;
        };
        let ce = cs + 4 + end;
        if mp < ce {
            return true;
        }
        pos = ce + 3;
    }
    false
}

pub(crate) fn is_url_like_attribute(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "src" | "href" | "xlink:href" | "data" | "action" | "formaction" | "poster"
    )
}

pub(crate) fn is_event_handler_attribute(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.starts_with("on") && n.len() > 2
}

/// Whether the attribute `name` holds script at a place after `before`, the
/// start of its value: a handler, or a `javascript:` URL of the page.
pub(crate) fn attribute_holds_script(name: &str, before: &str) -> bool {
    is_event_handler_attribute(name)
        || (is_url_like_attribute(name) && crate::scanning::live_code::is_javascript_url(before))
}

/// The end tags that lead from the reflected `marker` to where a new element
/// runs, if it is in one whose content does not: `<title>`, `<textarea>`,
/// `<template>`, a `<script>` with data, … `None` if any copy of it stands in the open.
pub(crate) fn detect_inert_closer(text: &str, marker: &str) -> Option<String> {
    use scraper::{ElementRef, Node};
    // `<select>` drops what is no option of it.
    const INERT: &[&str] = &[
        "iframe", "noembed", "noframes", "noscript", "select", "textarea", "title", "xmp",
    ];
    let is_inert = |element: &ElementRef| {
        let name = &element.value().name;
        crate::utils::html::is_inert_template(*element)
            || (&*name.ns == "http://www.w3.org/1999/xhtml" && INERT.contains(&&*name.local))
            || (&*name.local == "script"
                && !js_context_verify::is_javascript_element(element.value()))
    };
    if !text.contains(marker) {
        return None;
    }
    let document = crate::utils::html::parse_document_bounded(text);
    let mut closer = None;
    for node in document.tree.nodes() {
        let holds_marker = match node.value() {
            Node::Text(text) => text.contains(marker),
            Node::Comment(text) => text.contains(marker),
            Node::Element(element) => element.attrs().any(|(_, value)| value.contains(marker)),
            _ => false,
        };
        if !holds_marker {
            continue;
        }
        // Its own tag ended, a value in an attribute is in the element itself.
        let mut around = std::iter::once(node)
            .chain(node.ancestors())
            .filter_map(ElementRef::wrap)
            .filter(is_inert)
            .peekable();
        around.peek()?;
        closer.get_or_insert_with(|| {
            around
                .map(|element| format!("</{}>", element.value().name()))
                .collect()
        });
    }
    closer
}

fn quote_around_marker(text: &str, marker: &str) -> Option<DelimiterType> {
    let (before, after) = text.split_once(marker)?;
    quote_around(before, after)
}

/// The string that JS source leaves open.
fn open_string(before: &str) -> Option<(char, DelimiterType)> {
    let quote = crate::payload::js_breakout::enclosing_js_quote(before)?;
    let delimiter = match quote {
        '\'' => DelimiterType::SingleQuote,
        '"' => DelimiterType::DoubleQuote,
        _ => DelimiterType::Backtick,
    };
    Some((quote, delimiter))
}

/// The quote of the string that JS source leaves open.
pub(crate) fn open_quote(before: &str) -> Option<DelimiterType> {
    open_string(before).map(|(_, delimiter)| delimiter)
}

/// Infer the quote delimiter around a place in JS source. The string/template
/// literal actually enclosing it comes from a lexical scan
/// (`enclosing_js_quote`): in `` foo(`a 'MARKER' b`) `` the `'` is template text
/// and the delimiter is the backtick, whose breakout (`${…}`) differs from
/// `'`/`"`'s. When the scan finds no enclosing string, fall back to the
/// *closest* opening quote before the place. Includes backtick template literals
/// so a marker reflected inside `` `…` `` is reported as Backtick rather than
/// falling back to None.
pub(crate) fn quote_around(before: &str, after: &str) -> Option<DelimiterType> {
    if let Some((quote, delimiter)) = open_string(before)
        && after.contains(quote)
    {
        return Some(delimiter);
    }

    let candidates: [(char, DelimiterType); 3] = [
        ('"', DelimiterType::DoubleQuote),
        ('\'', DelimiterType::SingleQuote),
        ('`', DelimiterType::Backtick),
    ];

    let (qch, delim) = candidates
        .iter()
        .filter_map(|(c, d)| before.rfind(*c).map(|p| (*c, d.clone(), p)))
        .max_by_key(|(_, _, p)| *p)
        .map(|(c, d, _)| (c, d))?;

    after.contains(qch).then_some(delim)
}

/// Like `detect_injection_context` but uses a caller-supplied marker string.
/// Useful for probes that don't use the standard alphanumeric marker (e.g. numeric-only probes).
pub(crate) fn detect_injection_context_with_marker(text: &str, marker: &str) -> InjectionContext {
    if !text.contains(marker) {
        return InjectionContext::Html(None);
    }

    // Fast comment check using raw HTML when available
    if let Some(mp) = text.find(marker)
        && marker_in_html_comment(text, mp)
    {
        return InjectionContext::Html(Some(DelimiterType::Comment));
    }

    // Parse HTML and locate marker via element text/attributes/script
    let document = crate::utils::html::parse_document_bounded(text);

    /// The quote around the value of the attribute `name` that holds the marker.
    /// Neither the first marker of the page (`<title>` often has one) nor the
    /// nearest quote (`data-props='{"q":"MARKER"}'`) says anything about it.
    fn attribute_quote(text: &str, name: &str, marker: &str) -> Option<DelimiterType> {
        use crate::utils::html::segments::{SegmentKind, segments};
        for segment in segments(text) {
            match segment.kind {
                SegmentKind::AttrValue { name: found, .. }
                    if found.eq_ignore_ascii_case(name)
                        && text[segment.start..segment.end].contains(marker) =>
                {
                    return match text.as_bytes().get(segment.start.checked_sub(1)?) {
                        Some(b'"') => Some(DelimiterType::DoubleQuote),
                        Some(b'\'') => Some(DelimiterType::SingleQuote),
                        _ => None,
                    };
                }
                SegmentKind::Unparsed => break,
                _ => {}
            }
        }
        infer_attribute_quote_delimiter(text, marker)
    }

    // For the part of a page the segmenter gives no answer for: an attribute is
    // quoted if the opening quote inside the tag before the marker is unclosed (odd count).
    fn infer_attribute_quote_delimiter(text: &str, marker: &str) -> Option<DelimiterType> {
        let pos = text.find(marker)?;
        let tag_start = text[..pos].rfind('<')?;
        let tag_end = text[pos..].find('>').map(|p| pos + p)?;
        if tag_start >= pos || pos >= tag_end {
            return None;
        }

        let before_in_tag = &text[tag_start..pos];
        let after_in_tag = &text[pos + marker.len()..tag_end];

        let dquote_odd = before_in_tag.bytes().filter(|&b| b == b'"').count() % 2 == 1;
        let squote_odd = before_in_tag.bytes().filter(|&b| b == b'\'').count() % 2 == 1;

        if dquote_odd && after_in_tag.contains('"') {
            Some(DelimiterType::DoubleQuote)
        } else if squote_odd && after_in_tag.contains('\'') {
            Some(DelimiterType::SingleQuote)
        } else {
            None
        }
    }

    // 1) JavaScript context: marker appears in any <script> text. One that holds data
    // (`application/ld+json`) is like a <title>: only its end tag leads out of it.
    {
        let sel = selectors::script();
        let runs = |el: &scraper::ElementRef| js_context_verify::is_javascript_element(el.value());
        for el in document.select(sel).filter(runs) {
            let s = crate::utils::html::own_text(el);
            if s.contains(marker) {
                let delim = quote_around_marker(&s, marker);
                return InjectionContext::Javascript(delim);
            }
        }
    }

    // 1b) CSS context: marker appears in any <style> text
    {
        let sel = selectors::style();
        for el in document.select(sel) {
            let s = crate::utils::html::own_text(el);
            if s.contains(marker) {
                let delim = quote_around_marker(&s, marker);
                return InjectionContext::Css(delim);
            }
        }
    }

    // 2) Attribute context: marker in any attribute value.
    //
    // Event-handler attributes (`onload`, `onerror`, `onclick`, …) and
    // `javascript:` URLs (`href="javascript:go('MARKER')"`) hold
    // JavaScript source that the browser feeds into an event handler
    // function — escaping out of the surrounding string literal yields
    // a JS-context XSS, not an HTML one. Classifying these as plain
    // `Attribute(delim)` makes the payload generator emit HTML tag
    // breakouts (`'><svg…>`) that get serialised as inert HTML inside
    // the handler's string. JS-breakout payloads (`',alert(1),'`) are
    // the right strategy, so route on*-attributes through the
    // `Javascript(delim)` branch.
    {
        let any = selectors::universal();
        for el in document.select(any) {
            for (name, v) in el.value().attrs() {
                if v.contains(marker) {
                    let before = v.split(marker).next().unwrap_or_default();
                    if attribute_holds_script(name, before) {
                        let delim = quote_around_marker(v, marker);
                        return InjectionContext::Javascript(delim);
                    }
                    let delim = attribute_quote(text, name, marker);
                    return if is_url_like_attribute(name) {
                        InjectionContext::AttributeUrl(delim)
                    } else {
                        InjectionContext::Attribute(delim)
                    };
                }
            }
            // Marker landed *as* an attribute name (not a value). Example:
            //   <div id='x' MARKER>
            // Scraper parses MARKER as a boolean attribute with empty value,
            // so the value-side scan above misses it. This is the "free
            // attribute slot inside an existing tag" position — HTML-tag
            // breakouts (`<svg…>`) just become more attribute names, but
            // bare event handlers (`onmouseover=alert(1)`) execute as-is.
            // Classify as Attribute(None) so the payload generator emits
            // the unquoted-attribute branch (event handlers + protocols).
            for (name, _v) in el.value().attrs() {
                if name.contains(marker) {
                    return InjectionContext::Attribute(None);
                }
            }
        }
    }

    // 3) HTML text context — deliberately not scanned.
    //
    // There used to be a loop here that walked every element and materialized
    // `el.text()` (that element's *entire subtree* text) looking for the
    // marker, returning `InjectionContext::Html(None)` on a hit. It could not
    // change the answer: the fallback below is the same value, so the loop's
    // only observable effect was its cost — and that cost is quadratic, since
    // each of N elements re-collects the text of everything beneath it. A body
    // of `<div>` × 500 000 with the marker in a *comment* node (which matches
    // no element, so the loop never short-circuits) ran it to completion.
    //
    // Fallback to HTML.
    InjectionContext::Html(None)
}

/// Identify a framework innerHTML-style sink the marker landed inside,
/// if any. Returns the directive/attribute name (`"v-html"`,
/// `"data-bind"`, `"ng-bind-html"`, …) so scanning can:
///   1. Upgrade the finding's `inject_type` to surface the sink class.
///   2. Treat HTML-entity-encoded reflections as exploitable — the
///      framework hands the entity-decoded value to `innerHTML` at
///      runtime, so `&lt;img onerror=…&gt;` still executes.
///
/// Conservative: only returns `Some(_)` when *every* marker occurrence
/// sits inside one of the recognised attributes. A single occurrence in
/// plain text content is enough to fall back to generic HTML payloads —
/// the regular `detect_injection_context` already covers that path.
///
/// Returns `None` when:
///   * the marker isn't present at all,
///   * any occurrence lives outside an HTML attribute (text node,
///     `<script>`, `<style>`), or
///   * the attribute name isn't in the recognised innerHTML-sink set.
pub(crate) fn detect_framework_html_sink(text: &str, marker: &str) -> Option<&'static str> {
    // Every sink below is an attribute name, and html5ever only ASCII-
    // lowercases names, so a body spelling none of them (in any ASCII case)
    // cannot match. Skips a full parse on the per-payload gate path, which
    // calls this for every decoded view that holds the payload. One regex
    // because its literal search is vectorized; this is a whole-body scan.
    static SINK_NAMES: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new("(?i-u)v-html|x-html|ng-bind-html|innerhtml|data-bind")
            .expect("valid sink name regex")
    });
    // Scripts are full of `el.innerHTML = …`, so the name alone says little: the
    // marker has to be in what follows the name as an attribute value.
    let mut bare_to = 0;
    let holds_marker = |hit: regex::Match| {
        let before = &text[..hit.start()];
        let before = before.strip_suffix('[').unwrap_or(before);
        if !before.ends_with(|c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'' | '/')) {
            return false;
        }
        let after = &text[hit.end()..];
        let after = after.strip_prefix(']').unwrap_or(after).trim_ascii_start();
        let Some(value) = after.strip_prefix('=').map(str::trim_ascii_start) else {
            return false;
        };
        for quote in ['"', '\''] {
            if let Some(value) = value.strip_prefix(quote) {
                let end = value.find(quote).unwrap_or(value.len());
                return value[..end].contains(marker);
            }
        }
        // The rest of an unquoted value that was already looked at.
        let start = text.len() - value.len();
        if start < bare_to {
            return false;
        }
        let end = value.find(|c: char| c.is_ascii_whitespace() || c == '>');
        let value = &value[..end.unwrap_or(value.len())];
        bare_to = start + value.len();
        value.contains(marker)
    };
    if marker.is_empty() || !SINK_NAMES.find_iter(text).any(holds_marker) {
        return None;
    }
    let document = crate::utils::html::parse_document_bounded(text);
    let any = selectors::universal();
    let mut found: Option<&'static str> = None;
    for el in document.select(any) {
        for (name, value) in el.value().attrs() {
            if !value.contains(marker) {
                continue;
            }
            let sink = match name.to_ascii_lowercase().as_str() {
                "v-html" => Some("v-html"),
                "x-html" => Some("x-html"),
                "ng-bind-html" | "[innerhtml]" | "innerhtml" => Some("ng-bind-html"),
                // Knockout `data-bind` carries multiple clauses
                // (e.g. `data-bind="text: foo, html: bar"`). Only the
                // `html:` clause is an innerHTML sink, so require the
                // clause to live at a real binding boundary — start of
                // the attribute or after `,` / `;` / whitespace. A bare
                // `value.contains("html:")` false-positives on
                // `data-bind="text: 'html: link'"` and on any string
                // literal that happens to contain `html:`.
                "data-bind" if has_knockout_html_clause(value) => Some("data-bind"),
                _ => None,
            };
            let s = sink?;
            match found {
                Some(prev) if prev != s => return None,
                _ => found = Some(s),
            }
        }
    }
    found
}

/// True when `value` (a Knockout `data-bind` attribute) has an `html:`
/// clause at a real binding boundary — start of the value, or after
/// `,` / `;` / whitespace that separates clauses. Skipping inside
/// quoted strings prevents the dominant false-positive shape:
/// `data-bind="text: 'html: link'"` where `html:` is just data.
pub(crate) fn has_knockout_html_clause(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut i = 0;
    let mut quote: Option<u8> = None;
    let mut at_clause_start = true;
    while i < bytes.len() {
        let b = bytes[i];
        // Track string literal context so an `html:` substring inside a
        // quoted clause value doesn't trigger.
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'"' || b == b'\'' {
            quote = Some(b);
            at_clause_start = false;
            i += 1;
            continue;
        }
        if b == b',' || b == b';' {
            at_clause_start = true;
            i += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if at_clause_start {
            // Check for `html` followed by whitespace + `:`. ASCII-only
            // attribute name, so direct byte comparison is fine.
            let remaining = &bytes[i..];
            if remaining.len() >= 4 && remaining[..4].eq_ignore_ascii_case(b"html") {
                let mut j = i + 4;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b':' {
                    return true;
                }
            }
            at_clause_start = false;
        }
        i += 1;
    }
    false
}
