use scraper::Html;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::selectors;
use crate::scanning::ast_dom_analysis::{
    ParseSkipReason, RequestedUrl, Unparsed, UrlNeed, UrlReach,
};

#[derive(Default)]
pub(crate) struct ModuleImportMap {
    imports: HashMap<String, Option<String>>,
    scopes: Vec<(String, HashMap<String, Option<String>>)>,
}

enum ImportMapResolution {
    NoMatch,
    Blocked,
    Resolved(url::Url),
}

/// Collect the `id` attribute of every `<script>` element in `html`.
///
/// Used to teach the AST DOM analyzer that an inline call like
/// `document.getElementById('scriptTag').innerText = tainted` is writing
/// into a `<script>` body — i.e. an eval-equivalent sink — even when the
/// JS file has no `document.createElement('script')` of its own. The
/// caller threads the returned set into `AstDomAnalyzer::with_script_element_ids`.
pub(crate) fn extract_script_element_ids(html: &str) -> HashSet<String> {
    let document = crate::utils::html::parse_document_bounded(html);
    script_element_ids_from_document(&document)
}

/// Collect the `id` attribute of every `<script>` element in an already-parsed
/// document. Factored out of [`extract_script_element_ids`] so callers that
/// also need the JS blocks can share a single `Html::parse_document` pass via
/// [`extract_js_script_ids_and_reflected_markup`] instead of parsing the (up
/// to 16 MiB) body twice.
fn script_element_ids_from_document(document: &Html) -> HashSet<String> {
    let mut ids = HashSet::new();
    let selector = selectors::script();
    for element in document.select(selector) {
        if let Some(id) = element.value().attr("id") {
            let trimmed = id.trim();
            if !trimmed.is_empty() {
                ids.insert(trimmed.to_string());
            }
        }
    }
    ids
}

/// Parse `html` once and return the JS blocks, the `<script>` element ids
/// (see [`extract_script_element_ids`]) and the [`PageMarkup`] of the same
/// parse, for a response whose request carried a scan marker in the tested
/// parameter.
///
/// [`PageMarkup`]: crate::scanning::ast_dom_analysis::PageMarkup
pub(crate) fn extract_js_script_ids_and_reflected_markup(
    html: &str,
) -> (
    Vec<JsBlock>,
    HashSet<String>,
    crate::scanning::ast_dom_analysis::PageMarkup,
) {
    let document = crate::utils::html::parse_document_bounded(html);
    let js_blocks = js_blocks_with_scope(&document);
    let script_ids = script_element_ids_from_document(&document);
    let markup = reflected_markup_from_document(&document, html);
    (js_blocks, script_ids, markup)
}

/// [`PageMarkup`] of a probe response, or `None` when it has no script
/// to read it back or no slot carries a marker. Used by the pre-scan active
/// probe, whose response is not otherwise kept.
///
/// [`PageMarkup`]: crate::scanning::ast_dom_analysis::PageMarkup
pub(crate) fn reflected_markup_from_html(
    html: &str,
) -> Option<crate::scanning::ast_dom_analysis::PageMarkup> {
    let has_script = html
        .as_bytes()
        .windows(7)
        .any(|w| w.eq_ignore_ascii_case(b"<script"));
    if !has_script || !carries_scan_marker(html) {
        return None;
    }
    let document = crate::utils::html::parse_document_bounded(html);
    Some(reflected_markup_from_document(&document, html)).filter(|m| !m.is_empty())
}

use crate::scanning::markers::carries_scan_marker;

/// Custom-property declarations (`--name: value`) in CSS text whose value
/// carries a scan marker.
fn marker_css_custom_properties(css: &str, out: &mut HashSet<String>) {
    for decl in css.split([';', '{', '}']) {
        let Some((name, value)) = decl.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.starts_with("--") && carries_scan_marker(value) {
            out.insert(name.to_string());
        }
    }
}

/// The slots of `document` (parsed from `raw`) that carry a scan marker:
/// attributes and text of elements with an `id`, and CSS custom properties.
/// See [`PageMarkup`](crate::scanning::ast_dom_analysis::PageMarkup).
fn reflected_markup_from_document(
    document: &Html,
    raw: &str,
) -> crate::scanning::ast_dom_analysis::PageMarkup {
    let mut markup = crate::scanning::ast_dom_analysis::PageMarkup::default();
    for form in document.select(selectors::form()) {
        if let Some(id) = form
            .value()
            .attr("id")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            markup.form_ids.insert(id.to_string());
        }
    }
    for element in document.select(selectors::media_frame_link_with_id()) {
        let el = element.value();
        if let Some(id) = el.attr("id").map(str::trim).filter(|s| !s.is_empty()) {
            markup
                .element_tags
                .insert(id.to_string(), el.name().to_ascii_lowercase());
        }
    }
    // Markers are alphanumeric, so entity encoding cannot hide one from the
    // raw text: no marker there means no slot to find.
    if !carries_scan_marker(raw) {
        return markup;
    }
    for element in document
        .root_element()
        .descendants()
        .filter_map(scraper::ElementRef::wrap)
    {
        let el = element.value();
        if let Some(style) = el.attr("style") {
            marker_css_custom_properties(style, &mut markup.css_custom_properties);
        }
        if el.name() == "style" {
            let css = crate::utils::html::own_text(element);
            marker_css_custom_properties(&css, &mut markup.css_custom_properties);
        }
        let Some(id) = el.attr("id").map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        for (name, value) in el.attrs() {
            if carries_scan_marker(value) {
                markup
                    .attrs
                    .entry(id.to_string())
                    .or_default()
                    .insert(name.to_ascii_lowercase());
            }
        }
    }
    // Every element above a marked text node has it in its `textContent`. An
    // element reached twice has had its ancestors done already.
    let mut seen = HashSet::new();
    for text in document.tree.nodes().filter(|node| {
        node.value()
            .as_text()
            .is_some_and(|t| carries_scan_marker(t))
    }) {
        for ancestor in text.ancestors().take_while(|node| seen.insert(node.id())) {
            if let Some(id) = ancestor.value().as_element().and_then(|el| el.attr("id")) {
                let id = id.trim();
                if !id.is_empty() {
                    markup.text.insert(id.to_string());
                }
            }
        }
    }
    markup
}

/// Extract executable inline JavaScript from a well-formed XML document.
/// Unlike html5ever, this preserves XML's case-sensitive element and
/// attribute names, and only considers elements in active XHTML/SVG
/// namespaces. The caller is responsible for checking the response MIME type
/// and XML document validity before using this path.
pub(crate) fn extract_js_and_script_ids_from_xml(xml: &str) -> (Vec<String>, HashSet<String>) {
    extract_js_and_script_ids_from_xml_document(crate::utils::xml::parse_xml_document(xml))
}

fn extract_js_and_script_ids_from_xml_document(
    document: crate::utils::xml::XmlDocument<'_>,
) -> (Vec<String>, HashSet<String>) {
    const XHTML_NAMESPACE: &str = "http://www.w3.org/1999/xhtml";
    const SVG_NAMESPACE: &str = "http://www.w3.org/2000/svg";

    let mut js_blocks = Vec::new();
    let mut script_ids = HashSet::new();
    let mut seen = HashSet::new();
    // Keep the first copy of each JS body, deduped by its trimmed text.
    let mut push_js = |code: String| {
        let key = code.trim().to_string();
        if !key.is_empty() && seen.insert(key) {
            js_blocks.push(code);
        }
    };

    match document {
        crate::utils::xml::XmlDocument::Parsed(document) => {
            for node in document.descendants().filter(|node| {
                node.is_element()
                    && matches!(
                        node.tag_name().namespace(),
                        Some(XHTML_NAMESPACE | SVG_NAMESPACE)
                    )
            }) {
                let tag = node.tag_name();
                if tag.name() == "script" {
                    if let Some(id) = node.attribute("id") {
                        let trimmed = id.trim();
                        if !trimmed.is_empty() {
                            script_ids.insert(trimmed.to_string());
                        }
                    }
                    let has_external_source = node.attribute("src").is_some()
                        || node
                            .attributes()
                            .any(|attr| attr.name() == "href" && attr.namespace().is_some());
                    let script_type = node.attribute("type").unwrap_or("");
                    if !has_external_source && xml_script_type_is_javascript(script_type) {
                        push_js(
                            node.children()
                                .filter(|child| child.is_text())
                                .filter_map(|child| child.text())
                                .collect(),
                        );
                    }
                }

                for attr in node.attributes() {
                    let href_ok = attr.namespace().is_none()
                        || attr.namespace() == Some("http://www.w3.org/1999/xlink");
                    if let Some(code) = xml_attr_js(attr.name(), attr.value(), href_ok) {
                        push_js(code.to_string());
                    }
                }
            }
        }
        crate::utils::xml::XmlDocument::Recovered(document)
            if crate::utils::xml::recovered_xml_has_active_markup(&document) =>
        {
            for node in document
                .document
                .root_element()
                .descendent_elements()
                .filter(|node| crate::utils::xml::recovered_element_is_active_xml(&document, *node))
            {
                if !crate::utils::xml::recovered_xml_element_is_complete(&document, node) {
                    continue;
                }
                let element = node.value();
                if element.name() == "script" {
                    if let Some(id) = element.attr("id") {
                        let trimmed = id.trim();
                        if !trimmed.is_empty() {
                            script_ids.insert(trimmed.to_string());
                        }
                    }
                    if element.attr("src").is_none() && script_type_is_javascript(element) {
                        push_js(crate::utils::html::own_text(node));
                    }
                }

                for (name, value) in element.attrs() {
                    if let Some(code) = xml_attr_js(name, value, true) {
                        push_js(code.to_string());
                    }
                }
            }
        }
        crate::utils::xml::XmlDocument::Recovered(_) => {}
    }

    (js_blocks, script_ids)
}

/// The JS an XML attribute carries: an `on*` handler's (trimmed) body, or the
/// body of a `javascript:` `href` when `href_ok` (the attribute's namespace
/// allows it to navigate).
fn xml_attr_js<'v>(name: &str, value: &'v str, href_ok: bool) -> Option<&'v str> {
    let value = value.trim();
    if name.starts_with("on") && name.len() > 2 {
        Some(value)
    } else if name == "href"
        && href_ok
        && value
            .get(..11)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("javascript:"))
    {
        Some(value[11..].trim())
    } else {
        None
    }
}

fn xml_script_type_is_javascript(script_type: &str) -> bool {
    let script_type = script_type
        .trim_matches(|c| matches!(c, '\t' | '\n' | '\u{000C}' | '\r' | ' '))
        .to_ascii_lowercase();
    script_type.is_empty() || is_js_mime_essence(&script_type)
}

/// How a JS block of a page relates to the page's global scope.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum JsScope {
    /// A classic `<script>`: its top-level bindings are the page's globals.
    Shared,
    /// A module, an inline handler or a `javascript:` URL: it reads the
    /// page's globals, and its own bindings stay its own.
    Own,
    /// Where a classic `<script>` repeats an earlier body (listed once, by
    /// its first copy). It ran again here: a small one keeps its `code` and
    /// is walked again for what it does to the globals, its findings being
    /// the first copy's; past [`MAX_REPEAT_WALKS`] or [`MAX_REPEAT_BYTES`]
    /// `code` is empty and the effect is unknown.
    Repeat,
}

/// One JS block of a page (see [`js_blocks_with_scope`]).
#[derive(Debug)]
pub(crate) struct JsBlock {
    pub(crate) code: String,
    pub(crate) scope: JsScope,
    /// Which script of the document it is, if it runs while the rest is not there yet.
    pub(crate) nth_script: Option<usize>,
}

impl JsBlock {
    /// A block of a document whose scripts are not followed across blocks.
    pub(crate) fn own(code: String) -> Self {
        Self {
            code,
            scope: JsScope::Own,
            nth_script: None,
        }
    }

    /// Whether it is a handler or a module, which run after the scripts of the page.
    pub(crate) fn is_own_scope(&self) -> bool {
        self.scope == JsScope::Own
    }

    /// Whether this block's findings are another block's (see
    /// [`JsScope::Repeat`]).
    pub(crate) fn is_repeat(&self) -> bool {
        self.scope == JsScope::Repeat
    }

    /// The globals this block is analyzed with: the page's for a classic
    /// script, a copy for a block with a scope of its own. `None` when there
    /// is nothing to analyze: a repeat whose effect is unknown, which makes
    /// the page forget what it carried.
    pub(crate) fn globals<'g>(
        &self,
        page: &'g mut crate::scanning::ast_dom_analysis::CarriedGlobals,
        own: &'g mut crate::scanning::ast_dom_analysis::CarriedGlobals,
    ) -> Option<&'g mut crate::scanning::ast_dom_analysis::CarriedGlobals> {
        match self.scope {
            JsScope::Shared => Some(page),
            JsScope::Own => {
                *own = page.for_own_scope();
                Some(own)
            }
            JsScope::Repeat if self.code.is_empty() => {
                page.forget();
                None
            }
            JsScope::Repeat => Some(page),
        }
    }
}

/// The repeats of a page's scripts walked again for their effect on the
/// globals, and the largest one that is. The page chooses how often it
/// repeats a script (an ad slot's one-liner, dozens of times).
const MAX_REPEAT_WALKS: usize = 32;
const MAX_REPEAT_BYTES: usize = 2 * 1024;

/// Extract JS blocks (inline `<script>` bodies, `on*` handler bodies, and
/// `javascript:` href bodies) from an already-parsed document, so callers can
/// share a single parse.
pub(crate) fn js_blocks_from_document(document: &Html) -> Vec<String> {
    js_blocks_with_scope(document)
        .into_iter()
        .filter(|block| block.scope != JsScope::Repeat)
        .map(|block| block.code)
        .collect()
}

/// [`js_blocks_from_document`] with each block's [`JsScope`]: scripts in
/// document order, then the handlers and `javascript:` URLs, which run after
/// them.
pub(crate) fn js_blocks_with_scope(document: &Html) -> Vec<JsBlock> {
    use std::collections::HashSet;
    let mut js_code = Vec::new();
    let mut seen = HashSet::new();
    let mut repeat_walks = 0;

    // Extract from <script> tags
    {
        let selector = selectors::script();
        for (nth, element) in document.select(selector).enumerate() {
            // With src present the browser ignores child text, even when src
            // is empty or fails to load. Data blocks are not JavaScript.
            if !script_type_is_javascript(element.value()) || element.value().attr("src").is_some()
            {
                continue;
            }
            let text = crate::utils::html::own_text(element);
            if text.trim().is_empty() {
                continue;
            }
            let module = element
                .value()
                .attr("type")
                .is_some_and(|ty| ty.trim().eq_ignore_ascii_case("module"));
            let first = seen.insert(text.trim().to_string());
            if module {
                if first {
                    js_code.push(JsBlock::own(text));
                }
            } else if first {
                js_code.push(JsBlock {
                    code: text,
                    scope: JsScope::Shared,
                    nth_script: Some(nth),
                });
            } else {
                // A repeat of a classic body, or the classic copy of a
                // module's text.
                let walk = text.len() <= MAX_REPEAT_BYTES && repeat_walks < MAX_REPEAT_WALKS;
                repeat_walks += usize::from(walk);
                js_code.push(JsBlock {
                    code: if walk { text } else { String::new() },
                    scope: JsScope::Repeat,
                    nth_script: Some(nth),
                });
            }
        }
    }

    // Extract inline event handler attributes (on*) and javascript: URLs
    {
        let all = selectors::universal();
        for node in document.select(all) {
            let attrs = node.value().attrs();
            for (name, value) in attrs {
                let lname = name.to_ascii_lowercase();
                let v = value;
                if v.trim().is_empty() {
                    continue;
                }
                if lname.starts_with("on") {
                    // Inline handler body as JS snippet
                    let snippet = v.trim().to_string();
                    if seen.insert(snippet.clone()) {
                        js_code.push(JsBlock::own(snippet));
                    }
                } else if lname == "href" {
                    let vv = v.trim();
                    if vv.len() >= 11
                        && vv.is_char_boundary(11)
                        && vv[..11].eq_ignore_ascii_case("javascript:")
                    {
                        let js = vv[11..].trim();
                        if !js.is_empty() {
                            let snippet = js.to_string();
                            if seen.insert(snippet.clone()) {
                                js_code.push(JsBlock::own(snippet));
                            }
                        }
                    }
                }
            }
        }
    }

    js_code
}

/// How many scripts a document loads with `<script src>`.
pub(crate) fn linked_script_count(html: &str) -> usize {
    crate::utils::html::parse_document_bounded(html)
        .select(selectors::script())
        .filter(|script| {
            script_type_is_javascript(script.value())
                && script
                    .value()
                    .attr("src")
                    .is_some_and(|src| !src.trim().is_empty())
        })
        .count()
}

/// HTML's script preparation rules use a MIME *essence match*, not a
/// Content-Type parser: parameters such as `; charset=utf-8` are invalid here.
/// https://html.spec.whatwg.org/multipage/scripting.html#prepare-the-script-element
pub(crate) fn script_type_is_javascript(element: &scraper::node::Element) -> bool {
    let script_type = match element.attr("type") {
        Some("") => return true,
        Some(value) => trim_html_ascii_whitespace(value).to_ascii_lowercase(),
        None => match element.attr("language") {
            None | Some("") => return true,
            Some(language) => format!("text/{}", language.to_ascii_lowercase()),
        },
    };
    is_js_mime_essence(&script_type)
}

fn script_type_is_module(element: &scraper::node::Element) -> bool {
    element
        .attr("type")
        .is_some_and(|value| trim_html_ascii_whitespace(value).eq_ignore_ascii_case("module"))
}

fn trim_html_ascii_whitespace(value: &str) -> &str {
    value.trim_matches(|c| matches!(c, '\t' | '\n' | '\u{000C}' | '\r' | ' '))
}

/// Whether a lowercased, trimmed script `type` is a JavaScript MIME essence
/// (or `module`) per HTML's script preparation rules.
pub(crate) fn is_js_mime_essence(script_type: &str) -> bool {
    matches!(
        script_type,
        "module"
            | "application/ecmascript"
            | "application/javascript"
            | "application/x-ecmascript"
            | "application/x-javascript"
            | "text/ecmascript"
            | "text/javascript"
            | "text/javascript1.0"
            | "text/javascript1.1"
            | "text/javascript1.2"
            | "text/javascript1.3"
            | "text/javascript1.4"
            | "text/javascript1.5"
            | "text/jscript"
            | "text/livescript"
            | "text/x-ecmascript"
            | "text/x-javascript"
    )
}

/// Collect resolved, deduped, same-origin `<script src>` URLs from `html`,
/// resolved relative to the document's first `<base href>` or response URL.
/// Cross-origin srcs are dropped.
pub(crate) fn extract_same_origin_script_srcs(html: &str, base: &url::Url) -> Vec<url::Url> {
    let document = crate::utils::html::parse_document_bounded(html);
    let document_base = document_base_url(&document, base);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    push_same_origin_script_srcs(&document, &document_base, base, &mut seen, &mut out);
    out
}

/// The scripts the external-JS preflight pass fetches: the same-origin
/// `<script src>` URLs in document order, then the same-origin
/// `<link rel="modulepreload" href>` URLs not already listed.
///
/// Bundlers such as Vite list the chunks an entry module imports only as
/// `modulepreload` links, so without them the code in those chunks is never
/// read. Preloads go last so that a page with many of them cannot push a
/// `<script src>` past the fetch cap, and a URL listed both ways is kept once,
/// at its `<script src>` position.
#[cfg(test)]
pub(crate) fn extract_same_origin_external_js_urls(html: &str, base: &url::Url) -> Vec<url::Url> {
    extract_same_origin_external_js_urls_with_module_info(html, base).0
}

pub(crate) fn extract_same_origin_external_js_urls_with_module_info(
    html: &str,
    base: &url::Url,
) -> (Vec<url::Url>, HashSet<String>, ModuleImportMap) {
    let document = crate::utils::html::parse_document_bounded(html);
    let document_base = document_base_url(&document, base);
    let import_map = parse_module_import_map(&document, &document_base);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut module_urls = HashSet::new();
    for element in document.select(selectors::script()) {
        let element = element.value();
        if !script_type_is_javascript(element) {
            continue;
        }
        if let Some(src) = element.attr("src") {
            if script_type_is_module(element)
                && let Some(resolved) = resolve_same_origin_url(src, &document_base, base)
            {
                module_urls.insert(resolved.as_str().to_string());
            }
            push_same_origin_url(src, &document_base, base, &mut seen, &mut out);
        }
    }
    for element in document.select(selectors::link_with_rel_and_href()) {
        let element = element.value();
        if !link_is_script_modulepreload(element) {
            continue;
        }
        if let Some(href) = element.attr("href") {
            if let Some(resolved) = resolve_same_origin_url(href, &document_base, base) {
                module_urls.insert(resolved.as_str().to_string());
            }
            push_same_origin_url(href, &document_base, base, &mut seen, &mut out);
        }
    }
    // An inline module is a graph entry point too. Resolve its dependencies
    // against the document base, after direct scripts and preloads so roots
    // keep priority under the shared fetch cap.
    for element in document.select(selectors::script()) {
        let value = element.value();
        if !script_type_is_module(value) || value.attr("src").is_some() {
            continue;
        }
        let source = crate::utils::html::own_text(element);
        let mut imports = Vec::new();
        push_same_origin_module_dependencies(
            &source,
            &document_base,
            base,
            &import_map,
            &mut seen,
            &mut imports,
            usize::MAX,
            |_| true,
        );
        module_urls.extend(imports.iter().map(|url| url.as_str().to_string()));
        out.extend(imports);
    }
    (out, module_urls, import_map)
}

fn document_base_url(document: &Html, response_url: &url::Url) -> url::Url {
    document
        .select(selectors::base_with_href())
        .next()
        .and_then(|element| element.value().attr("href"))
        .and_then(|href| response_url.join(href).ok())
        .unwrap_or_else(|| response_url.clone())
}

fn parse_module_import_map(document: &Html, document_base: &url::Url) -> ModuleImportMap {
    let mut parsed = ModuleImportMap::default();
    for element in document.select(selectors::script()) {
        if !element
            .value()
            .attr("type")
            .is_some_and(|kind| trim_html_ascii_whitespace(kind).eq_ignore_ascii_case("importmap"))
        {
            continue;
        }
        let source = crate::utils::html::own_text(element);
        let Ok(import_map) = serde_json::from_str::<serde_json::Value>(&source) else {
            continue;
        };
        if let Some(entries) = import_map
            .get("imports")
            .and_then(serde_json::Value::as_object)
        {
            merge_import_map_entries(&mut parsed.imports, entries, document_base);
        }
        if let Some(scopes) = import_map
            .get("scopes")
            .and_then(serde_json::Value::as_object)
        {
            for (scope, entries) in scopes {
                let Some(entries) = entries.as_object() else {
                    continue;
                };
                let Ok(scope_url) = document_base.join(scope) else {
                    continue;
                };
                let scope_url = scope_url.to_string();
                let index = parsed
                    .scopes
                    .iter()
                    .position(|(existing, _)| existing == &scope_url)
                    .unwrap_or_else(|| {
                        parsed.scopes.push((scope_url.clone(), HashMap::new()));
                        parsed.scopes.len() - 1
                    });
                merge_import_map_entries(&mut parsed.scopes[index].1, entries, document_base);
            }
        }
    }
    parsed
}

fn merge_import_map_entries(
    imports: &mut HashMap<String, Option<String>>,
    entries: &serde_json::Map<String, serde_json::Value>,
    document_base: &url::Url,
) {
    for (specifier, target) in entries {
        let normalized_specifier = if is_url_like_module_specifier(specifier) {
            let Ok(normalized) = document_base.join(specifier) else {
                continue;
            };
            normalized.to_string()
        } else {
            specifier.clone()
        };
        if target.is_null() {
            imports.entry(normalized_specifier).or_insert(None);
            continue;
        }
        let Some(target) = target.as_str() else {
            continue;
        };
        if specifier.ends_with('/') && !target.ends_with('/') {
            continue;
        }
        let Ok(target_url) = document_base.join(target) else {
            continue;
        };
        imports
            .entry(normalized_specifier)
            .or_insert_with(|| Some(target_url.to_string()));
    }
}

fn resolve_module_specifier(
    specifier: &str,
    base: &url::Url,
    import_map: &ModuleImportMap,
) -> Option<url::Url> {
    let normalized_specifier = if is_url_like_module_specifier(specifier) {
        base.join(specifier).ok()?.to_string()
    } else {
        specifier.to_string()
    };
    let mut scopes: Vec<_> = import_map
        .scopes
        .iter()
        .filter(|(scope, _)| base.as_str().starts_with(scope))
        .collect();
    scopes.sort_unstable_by_key(|(scope, _)| std::cmp::Reverse(scope.len()));
    for (_, mappings) in scopes {
        match resolve_import_map_entry(&normalized_specifier, mappings) {
            ImportMapResolution::NoMatch => {}
            ImportMapResolution::Blocked => return None,
            ImportMapResolution::Resolved(resolved) => return Some(resolved),
        }
    }
    match resolve_import_map_entry(&normalized_specifier, &import_map.imports) {
        ImportMapResolution::NoMatch => {}
        ImportMapResolution::Blocked => return None,
        ImportMapResolution::Resolved(resolved) => return Some(resolved),
    }
    is_url_like_module_specifier(specifier)
        .then(|| base.join(specifier).ok())
        .flatten()
}

fn resolve_import_map_entry(
    specifier: &str,
    mappings: &HashMap<String, Option<String>>,
) -> ImportMapResolution {
    if let Some(target) = mappings.get(specifier) {
        return target
            .as_deref()
            .and_then(|target| url::Url::parse(target).ok())
            .map(ImportMapResolution::Resolved)
            .unwrap_or(ImportMapResolution::Blocked);
    }
    let Some((prefix, target)) = mappings
        .iter()
        .filter(|(prefix, _)| prefix.ends_with('/') && specifier.starts_with(prefix.as_str()))
        .max_by_key(|(prefix, _)| prefix.len())
    else {
        return ImportMapResolution::NoMatch;
    };
    target
        .as_ref()
        .and_then(|target| url::Url::parse(&format!("{target}{}", &specifier[prefix.len()..])).ok())
        .map(ImportMapResolution::Resolved)
        .unwrap_or(ImportMapResolution::Blocked)
}

/// Append same-origin URLs referenced by module imports and re-exports.
/// Literal dynamic imports are followed too. URL-like specifiers resolve
/// against the referring module; bare specifiers use the document import map.
///
/// The origin is compared with `page_url`, the scanned page, never with `base`:
/// `<base href>` lets the page pick that one, and each fetch carries the
/// operator's headers and cookies.
#[allow(clippy::too_many_arguments)]
pub(crate) fn push_same_origin_module_dependencies(
    source_code: &str,
    base: &url::Url,
    page_url: &url::Url,
    import_map: &ModuleImportMap,
    seen: &mut HashSet<String>,
    out: &mut Vec<url::Url>,
    max_new: usize,
    mut in_scope: impl FnMut(&str) -> bool,
) -> usize {
    let mut seen_in_source = HashSet::new();
    let mut skipped_in_scope = 0;
    for specifier in crate::scanning::ast_dom_analysis::module_dependencies(source_code) {
        let Some(resolved) = resolve_module_specifier(&specifier, base, import_map) else {
            continue;
        };
        if !crate::utils::http::is_same_origin(&resolved, page_url) {
            continue;
        }
        let url = resolved.as_str();
        if seen.contains(url) || !seen_in_source.insert(url.to_string()) {
            continue;
        }
        if out.len() < max_new {
            seen.insert(url.to_string());
            out.push(resolved);
        } else if in_scope(url) && seen.insert(url.to_string()) {
            skipped_in_scope += 1;
        }
    }
    skipped_in_scope
}

fn is_url_like_module_specifier(specifier: &str) -> bool {
    specifier.starts_with('/')
        || specifier.starts_with("./")
        || specifier.starts_with("../")
        || specifier
            .get(..7)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("http://"))
        || specifier
            .get(..8)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"))
}

/// A `<link>` whose `rel` token list holds `modulepreload` (ASCII
/// case-insensitive) and whose `as`, if given, is `script`. Another `as`
/// (`worker`, say) preloads a module that cannot touch the page's DOM.
fn link_is_script_modulepreload(element: &scraper::node::Element) -> bool {
    let is_modulepreload = element.attr("rel").is_some_and(|rel| {
        rel.split_ascii_whitespace()
            .any(|token| token.eq_ignore_ascii_case("modulepreload"))
    });
    let as_script = match element.attr("as") {
        None => true,
        Some(value) => {
            let value = value.trim_ascii();
            value.is_empty() || value.eq_ignore_ascii_case("script")
        }
    };
    is_modulepreload && as_script
}

fn push_same_origin_script_srcs(
    document: &Html,
    base: &url::Url,
    page_url: &url::Url,
    seen: &mut HashSet<String>,
    out: &mut Vec<url::Url>,
) {
    for element in document.select(selectors::script()) {
        if !script_type_is_javascript(element.value()) {
            continue;
        }
        if let Some(src) = element.value().attr("src") {
            push_same_origin_url(src, base, page_url, seen, out);
        }
    }
}

/// Resolve `raw` against `base` and push it when it is non-empty, parses,
/// is same-origin with `page_url` and has not been seen yet.
fn push_same_origin_url(
    raw: &str,
    base: &url::Url,
    page_url: &url::Url,
    seen: &mut HashSet<String>,
    out: &mut Vec<url::Url>,
) {
    let Some(resolved) = resolve_same_origin_url(raw, base, page_url) else {
        return;
    };
    if seen.insert(resolved.as_str().to_string()) {
        out.push(resolved);
    }
}

fn resolve_same_origin_url(raw: &str, base: &url::Url, page_url: &url::Url) -> Option<url::Url> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    let resolved = base.join(raw).ok()?;
    if !crate::utils::http::is_same_origin(&resolved, page_url) {
        return None;
    }
    Some(resolved)
}

/// Generate an executable POC payload based on the source and sink
/// Returns (payload, description)
fn extract_search_param_chain(source: &str) -> Option<Vec<&str>> {
    param_chain(source.strip_prefix("URLSearchParams.get(")?)
}

/// The same for a parameter read from the fragment:
/// `URLSearchParams(location.hash).get(a)`.
fn extract_fragment_param_chain(source: &str) -> Option<Vec<&str>> {
    param_chain(source.strip_prefix("URLSearchParams(location.hash).get(")?)
}

/// The keys of `a).get(b)`.
fn param_chain(mut rest: &str) -> Option<Vec<&str>> {
    let mut keys = Vec::new();

    loop {
        let end = rest.find(')')?;
        keys.push(&rest[..end]);
        rest = &rest[end + 1..];
        if rest.is_empty() {
            return Some(keys);
        }
        rest = rest.strip_prefix(".get(")?;
    }
}

fn extract_search_param_key(source: &str) -> Option<&str> {
    extract_search_param_chain(source)?.last().copied()
}

/// Page-level security posture that bears on whether an AST-detected flow is
/// actually exploitable with dalfox's payloads.
///
/// A `Copy` struct rather than loose booleans so a future signal is additive at
/// one definition instead of at every AST entry point. Derived from the
/// response CSP — either the already-parsed [`CspAnalysis`] the CLI stores on
/// the target, or straight from response headers on the server / MCP paths,
/// which do not build a `Target`.
///
/// [`CspAnalysis`]: crate::payload::xss_csp_bypass::CspAnalysis
#[derive(Debug, Clone, Copy)]
pub(crate) struct PageSecurityPosture {
    /// `require-trusted-types-for 'script'` is enforced, so the browser routes
    /// every DOM-XSS sink string through a Trusted Types policy.
    pub trusted_types_enforced: bool,
    /// An injected event-handler attribute (`<img onerror=…>`) would execute.
    /// False under an enforcing CSP that does not permit inline script.
    pub inline_script_allowed: bool,
    /// The page's script may request any URL. False under an enforcing CSP
    /// whose `connect-src` (or `default-src`) lists where it may.
    pub connects_anywhere: bool,
}

impl Default for PageSecurityPosture {
    /// No CSP observed: nothing restricts an injected handler.
    fn default() -> Self {
        Self {
            trusted_types_enforced: false,
            inline_script_allowed: true,
            connects_anywhere: true,
        }
    }
}

impl PageSecurityPosture {
    pub(crate) fn from_csp(csp: Option<&crate::payload::xss_csp_bypass::CspAnalysis>) -> Self {
        // A report-only policy enforces nothing, so it must not lower
        // confidence — its directives describe intent, not a restriction.
        let Some(csp) = csp.filter(|c| !c.report_only) else {
            return Self::default();
        };
        Self {
            trusted_types_enforced: csp.require_trusted_types_for,
            inline_script_allowed: csp.runs_inline(),
            connects_anywhere: !csp.restricts_connections,
        }
    }

    pub(crate) fn from_target(target: &crate::target_parser::Target) -> Self {
        Self::from_csp(target.csp_analysis.as_ref())
    }
}

/// Sinks that run their argument as script regardless of whether inline
/// event-handler attributes are permitted, so a restrictive CSP does not by
/// itself make the flow unexploitable. `unsafe-eval` gates some of these, but
/// the payload shape does not depend on injecting a handler attribute.
fn sink_executes_without_inline_handler(sink: &str) -> bool {
    const SCRIPT_EXECUTING: [&str; 7] = [
        "eval",
        "Function",
        "setTimeout",
        "setInterval",
        "document.write",
        "document.writeln",
        "execScript",
    ];
    SCRIPT_EXECUTING.iter().any(|s| sink.contains(s))
        // `script.text` / `.textContent` / `.innerHTML` on a <script> element
        // runs as JS once appended — the analyzer tracks these separately.
        || (sink.contains("script") && sink.contains("text"))
}

/// True when the payload can be delivered by handing someone a URL. Sources
/// outside this set (`window.name`, `document.referrer`, `postMessage`,
/// storage, `history.state`) need an attacker-controlled driver page first —
/// the flow is real, but it is not reachable by sending a link, so dalfox
/// cannot claim it without that setup.
///
/// The origin-fixed parts of the URL (`location.host`, `document.domain`) need
/// no exception here: the analyzer never names one as a source.
fn source_is_url_carried(source: &str) -> bool {
    const URL_CARRIED: [&str; 6] = [
        "location",
        "document.URL",
        "documentURI",
        "URLSearchParams",
        "baseURI",
        "URL(",
    ];
    URL_CARRIED.iter().any(|s| source.contains(s))
}

/// Grade an AST DOM-XSS finding on the confidence axis: can dalfox claim this
/// is a vulnerability, or is it a signal an operator has to confirm?
///
/// `High` needs all of: a URL-carried source, a payload the page's CSP would
/// let execute, and no Trusted Types interception. Anything else grades `Low` —
/// the conservative direction, since `Low` means "look at this yourself", not
/// "discarded".
///
/// Two signals are deliberately *not* criteria:
///
/// * **Sanitizers.** The analyzer treats them as taint clearers, so a finding
///   existing already means no recognised sanitizer was on the path.
/// * **`guarded`.** It comes from `branch_depth`, which cannot tell an
///   attacker-satisfiable presence check (`if (q) { el.innerHTML = q }` — the
///   dominant shape in real code, and no mitigation at all since the attacker
///   supplies `q`) apart from a guard on state the attacker does not control.
///   Grading on it made nearly every real finding `Low`, which is worse than
///   useless: it would push the whole class to `Review` at the tier flip.
///   Separating the two needs analysis of the condition expression, which is
///   deferred with the handler-context work. Until then it is reported as a
///   note and never changes the grade.
pub(crate) fn grade_ast_finding(
    source: &str,
    sink: &str,
    guarded: bool,
    bootstrapped_from_url: bool,
    posture: PageSecurityPosture,
) -> (crate::scanning::result::Confidence, String) {
    use crate::scanning::result::Confidence;

    let mut blockers: Vec<&str> = Vec::new();
    let mut reasons: Vec<&str> = Vec::new();

    if source_is_url_carried(source) {
        reasons.push("URL-carried source");
    } else if source.starts_with("markup:") {
        // The pre-scan saw this request's marker in the slot being read.
        reasons.push("reads back markup the server filled from the parameter");
    } else if bootstrapped_from_url {
        // The page seeds this non-URL source from a query parameter itself, so
        // no attacker-controlled driver page is needed after all — a link is
        // still enough. Detected by `has_self_bootstrap_verification_normalized`, which is
        // exactly the "bootstraps a DOM source from a predictable query param"
        // check. Using it for reachability is sound; using it to promote the
        // *tier* (as the legacy paths do) is what is being retired.
        reasons.push("non-URL source seeded from a query parameter by the page");
    } else {
        blockers.push("source needs an attacker-controlled page to set up");
    }

    let sink_needs_inline = !sink_executes_without_inline_handler(sink);
    if !sink_needs_inline {
        reasons.push("sink executes script directly");
    } else if posture.inline_script_allowed {
        reasons.push("inline script permitted");
    } else {
        blockers.push("CSP does not permit inline script");
    }

    if posture.trusted_types_enforced && sink_needs_inline {
        blockers.push("Trusted Types enforced for this sink");
    }

    // Informational only — see the `guarded` note above.
    if guarded {
        reasons.push("flow sits inside a conditional branch");
    }

    if blockers.is_empty() {
        (Confidence::High, reasons.join("; "))
    } else {
        (Confidence::Low, blockers.join("; "))
    }
}

/// Reporting label for the input that carries a DOM-XSS source.
///
/// AST findings used to report `param: "-"`, which threw away triage
/// information the analyzer already had — it derives the query key to build
/// the POC URL in the first place (issue #1238). Query-backed sources report
/// the key that actually appears in the POC URL (`q`); every other source
/// reports the browser surface an operator has to control to reproduce the
/// finding (`location.hash`, `window.name`, …).
pub(crate) fn dom_source_param_label(source: &str) -> String {
    // `chain[0]` — not the innermost key — because `build_dom_xss_poc_url`
    // nests a chained `URLSearchParams.get(a).get(b)` under the outermost
    // query parameter, so that is the name on the wire.
    if let Some(chain) =
        extract_search_param_chain(source).or_else(|| extract_fragment_param_chain(source))
        && let Some(key) = chain.first()
    {
        return (*key).to_string();
    }
    source.to_string()
}

fn extract_parenthesized_suffix<'a>(source: &'a str, prefix: &str) -> Option<&'a str> {
    let rest = source.strip_prefix(prefix)?;
    rest.strip_suffix(')')
}

fn extract_search_param_value<'a>(payload: &'a str, key: &str) -> &'a str {
    if let Some(rest) = payload.strip_prefix(key) {
        rest.strip_prefix('=').unwrap_or(payload)
    } else {
        payload
    }
}

pub(crate) fn generate_dom_xss_poc(source: &str, sink: &str) -> (String, String) {
    let payload = place_payload(source, sink_payload(sink));
    let description = format!("DOM-based XSS via {source} to {sink}");
    (payload, description)
}

/// [`generate_dom_xss_poc`] for a flow that starts at a response: the payload
/// goes to the input that picks the request's URL.
fn generate_request_poc(source: &str, sink: &str, request: &RequestedUrl) -> (String, String) {
    let value = match request.reach {
        // Any endpoint of the site: `?` cuts off what the page appends.
        UrlReach::Path | UrlReach::Query => {
            format!("../../../../{}?", crate::scanning::markers::class_marker())
        }
        UrlReach::Whole => {
            let body = sink_payload(sink);
            let body = match source {
                // A JSON string; the page may want it inside an object.
                "Response.json" => serde_json::Value::from(body).to_string(),
                // `.load(url selector)` splits at the first space.
                _ if sink == "jQuery.load" => body.replace(' ', "%20"),
                _ => body,
            };
            format!("data:,{body}")
        }
    };
    let picked = match request.reach {
        UrlReach::Whole => "URL",
        UrlReach::Path | UrlReach::Query => "path",
    };
    let description = if source == request.source {
        format!("DOM-based XSS via {source} to {sink}, as the path of a script URL")
    } else {
        format!(
            "DOM-based XSS via {source} to {sink}, from a request whose {picked} {} picks",
            request.source
        )
    };
    (place_payload(&request.source, value), description)
}

/// A payload that runs when `sink` receives it.
fn sink_payload(sink: &str) -> String {
    let marker = crate::scanning::markers::class_marker();
    let target = crate::scanning::ast_dom_analysis::attribute_sink_target(sink);
    // Sink-aware payload shape:
    //   * URL-attribute sinks (`src`, `href`, `xlink:href`, …) receive an
    //     executable URL scheme (`data:text/javascript,…`) so they fire
    //     when the framework assigns the value to a real DOM property
    //     — xss-game L6 is the canonical case (hash → `script.src`).
    //   * `setAttribute` / `eval` / `Function` / `setTimeout` /
    //     `setInterval` accept JS source directly.
    //   * Everything else (`innerHTML`, jQuery `html()`, `document.write`,
    //     …) renders the payload as HTML, so a tag + event-handler combo
    //     wins.
    // `import` takes a module *specifier* (a URL), so the same executable
    // `data:text/javascript,…` payload as a URL-attribute sink loads and runs
    // an attacker module — group it with the URL-attribute shape.
    let is_url_attr_sink = matches!(
        target,
        "src" | "poster" | "background" | "import" | "$.getScript" | "jQuery.getScript"
    );
    // Sinks whose value is fed directly to a JS evaluator. `script.text` /
    // `script.textContent` / `script.innerText` are listed alongside the
    // classic eval family because once the created script element is
    // appended to the DOM the browser parses the assigned value as JS
    // source verbatim — same effective shape as `eval(payload)`.
    // An `on*` attribute set through `setAttribute` / jQuery `attr` runs as JS.
    let is_js_eval_sink = (target != sink && target.starts_with("on"))
        || matches!(
            target,
            "eval"
                | "Function"
                | "setTimeout"
                | "setInterval"
                | "execScript"
                | "execCommand"
                | "script.text"
                | "script.textContent"
                | "script.innerText"
                | "script.innerHTML"
                | "$.globalEval"
                | "jQuery.globalEval"
        );
    // Navigation sinks (`location.href`, `a.href`, `window.open`, a form
    // action, …): only a `javascript:` URL runs there — a top-level `data:`
    // navigation is blocked, and an HTML payload is just a relative path.
    if crate::scanning::ast_dom_analysis::is_navigation_sink(sink) {
        format!("javascript:alert(1)//{marker}")
    } else if is_url_attr_sink {
        format!("data:text/javascript,alert(1)/*{marker}*/")
    } else if is_js_eval_sink {
        format!("alert(1)/*{marker}*/")
    } else {
        format!("<img src=x onerror=alert(1) class={marker}>")
    }
}

/// Where `source` reads a value from decides how it is written.
fn place_payload(source: &str, shape: String) -> String {
    if let Some(chain) = extract_fragment_param_chain(source) {
        format!("#{}={shape}", chain.join("="))
    } else if source.contains("location.hash") {
        format!("#{shape}")
    } else if let Some(param_name) = extract_search_param_key(source) {
        format!("{param_name}={shape}")
    } else if source.contains("location.search") {
        format!("xss={shape}")
    } else if source.contains("location.href") || source.contains("document.URL") {
        // URL-based - could be anywhere
        format!("#{shape}")
    } else {
        shape
    }
}

fn source_uses_bootstrap_query_param(source: &str) -> bool {
    source.contains("window.name")
        || source.contains("window.opener")
        || source.contains("document.referrer")
        || source.contains("localStorage")
        || source.contains("sessionStorage")
        // IndexedDB records sit in the same trust class as web storage: the
        // page seeds them on one visit and renders them on the next, so a
        // link that carries the seed is still the delivery vehicle.
        || source.contains("indexedDB")
        || source.contains("history.state")
        || source.contains("event.data")
        || source.contains(".message")
        || source.contains("event.newValue")
        || source.contains("event.oldValue")
        || source.contains("postMessage")
}

/// Replace or optionally insert a query parameter in a URL.
/// When `insert_if_missing` is false, returns the original URL unchanged if the key is not found.
fn modify_query_param(
    mut url: url::Url,
    key: &str,
    value: &str,
    insert_if_missing: bool,
) -> String {
    let mut replaced = false;
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            if k == key {
                replaced = true;
                (k.into_owned(), value.to_string())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();

    if !replaced {
        if !insert_if_missing {
            return url.to_string();
        }
        pairs.push((key.to_string(), value.to_string()));
    }

    url.query_pairs_mut().clear().extend_pairs(pairs);
    // A page that takes its query apart by hand decodes `%20`, not `+`.
    let query = url.query().map(|query| query.replace('+', "%20"));
    url.set_query(query.as_deref());
    url.to_string()
}

fn set_query_param(url: url::Url, key: &str, value: &str) -> String {
    modify_query_param(url, key, value, false)
}

fn upsert_query_param(url: url::Url, key: &str, value: &str) -> String {
    modify_query_param(url, key, value, true)
}

fn build_nested_search_param_value(chain: &[&str], payload: &str) -> Option<String> {
    let innermost = chain.last().copied()?;
    let mut value = extract_search_param_value(payload, innermost).to_string();
    for key in chain.iter().skip(1).rev() {
        value = format!("{key}={value}");
    }
    Some(value)
}

/// Build a browser-usable PoC URL for DOM-XSS findings when the source is carried
/// in the URL itself (for example `location.hash` or `location.search`) or when
/// the page bootstraps browser state from a known query parameter such as `seed`.
pub(crate) fn build_dom_xss_poc_url(base_url: &str, source: &str, payload: &str) -> String {
    let Ok(mut url) = url::Url::parse(base_url) else {
        return base_url.to_string();
    };

    if let Some(chain) = extract_search_param_chain(source) {
        if chain.len() > 1 {
            if let Some(value) = build_nested_search_param_value(&chain, payload) {
                return upsert_query_param(url, chain[0], &value);
            }
        } else if let Some(param_name) = chain.first().copied() {
            return upsert_query_param(
                url,
                param_name,
                extract_search_param_value(payload, param_name),
            );
        }
    }

    if source.contains("location.hash") {
        let fragment = payload.strip_prefix('#').unwrap_or(payload);
        url.set_fragment(Some(fragment));
        return url.to_string();
    }

    if source.contains("location.search") {
        let query = payload.strip_prefix('?').unwrap_or(payload);
        url.set_query(Some(query));
        return url.to_string();
    }

    if source.contains("location.href") || source.contains("document.URL") {
        if payload.starts_with('#') {
            let fragment = payload.strip_prefix('#').unwrap_or(payload);
            url.set_fragment(Some(fragment));
            return url.to_string();
        }
        if payload.starts_with('?') || payload.contains('=') {
            let query = payload.strip_prefix('?').unwrap_or(payload);
            url.set_query(Some(query));
            return url.to_string();
        }
    }

    if source.contains("location.pathname") {
        if let Ok(mut segments) = url.path_segments_mut() {
            segments.pop_if_empty();
            segments.push(payload);
        }
        return url.to_string();
    }

    if source_uses_bootstrap_query_param(source) {
        let seeded = set_query_param(url.clone(), "seed", payload);
        if seeded != url.to_string() {
            return seeded;
        }
    }

    base_url.to_string()
}

/// [`build_dom_xss_poc_url`] for a flow, on a link that also gets past the
/// tests around it.
pub(crate) fn build_flow_poc_url(
    page_url: &str,
    vuln: &crate::scanning::ast_dom_analysis::DomXssVulnerability,
    payload: &str,
) -> String {
    let url = build_dom_xss_poc_url(page_url, vuln.input(), payload);
    meet_url_needs(url, vuln)
}

/// Add what the tests around a flow look for to `url` (see [`UrlNeed`]).
fn meet_url_needs(
    url: String,
    vuln: &crate::scanning::ast_dom_analysis::DomXssVulnerability,
) -> String {
    let Ok(mut parsed) = url::Url::parse(&url) else {
        return url;
    };
    for need in &vuln.url_needs {
        let UrlNeed::Query(key, value) = need else {
            continue;
        };
        let present = parsed.query_pairs().find(|(k, _)| k == key);
        let met = present.as_ref().is_some_and(|(_, has)| match value {
            Some(value) => has == value,
            None => !has.is_empty(),
        });
        let value = value.as_deref().unwrap_or("1");
        if met {
            continue;
        }
        if present.is_none() {
            // Appended as text: the payload keeps its encoding.
            parsed.query_pairs_mut().append_pair(key, value);
        } else if let Ok(changed) = url::Url::parse(&set_query_param(parsed.clone(), key, value)) {
            parsed = changed;
        }
    }
    // A payload in the fragment already comes after them.
    if !source_is_in_fragment(vuln.input()) {
        let (wanted, params) = fragment_needs(vuln);
        let start = match (wanted, parsed.fragment().unwrap_or_default()) {
            (Some(Some(text)), _) if params.starts_with(text) => "",
            (Some(Some(text)), _) => text,
            (Some(None), "") if params.is_empty() => "1",
            (_, own) => own,
        };
        if wanted.is_some() || !params.is_empty() {
            let fragment = join_fragment(start, &params);
            parsed.set_fragment(Some(&fragment));
        }
    }
    parsed.into()
}

/// The text that the fragment must have, `Some(None)` for any, and its parameters.
fn fragment_needs(
    vuln: &crate::scanning::ast_dom_analysis::DomXssVulnerability,
) -> (Option<Option<&str>>, String) {
    let text = vuln.url_needs.iter().find_map(|need| match need {
        UrlNeed::Fragment(text) => Some(text.as_deref()),
        _ => None,
    });
    let params: Vec<String> = (vuln.url_needs.iter())
        .filter_map(|need| match need {
            UrlNeed::FragmentParam(key, value) => Some(fragment_pair(key, value.as_deref())),
            _ => None,
        })
        .collect();
    (text, params.join("&"))
}

/// `params` after `start`, which may be a route, a flag or a parameter, so that a
/// script reads both: `#/report?debug=1`, `#view&debug=1`.
fn join_fragment(start: &str, params: &str) -> String {
    let between = match start.chars().last() {
        None | Some('?' | '&') => "",
        _ if params.is_empty() => "",
        Some('=') => "1&",
        _ if start.starts_with(['/', '!']) && !start.contains('?') => "?",
        _ => "&",
    };
    format!("{start}{between}{params}")
}

fn fragment_pair(key: &str, value: Option<&str>) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .append_pair(key, value.unwrap_or("1"))
        .finish()
}

/// The payload of a flow from `source` goes in the fragment (see
/// [`generate_dom_xss_poc`]).
fn source_is_in_fragment(source: &str) -> bool {
    source.contains("location.hash")
        || (extract_search_param_chain(source).is_none()
            && !source.contains("location.search")
            && (source.contains("location.href") || source.contains("document.URL")))
}

/// `if (location.hash.startsWith('#msg='))`, or a test on another parameter of
/// the fragment: the payload follows what they look for.
fn payload_past_fragment_test(
    payload: String,
    vuln: &crate::scanning::ast_dom_analysis::DomXssVulnerability,
) -> String {
    let Some(rest) = payload
        .strip_prefix('#')
        .filter(|_| source_is_in_fragment(vuln.input()))
    else {
        return payload;
    };
    let (wanted, params) = fragment_needs(vuln);
    let wanted = wanted.flatten().unwrap_or_default();
    let is_param = extract_fragment_param_chain(vuln.input()).is_some();
    // `startsWith('#/search?q=')` with the payload in `q`.
    let own_key = (is_param.then(|| rest.split_inclusive('=').next()).flatten()).unwrap_or("=");
    if let Some(before) = wanted.strip_suffix(own_key)
        && (before.is_empty() || before.ends_with(['?', '&', '/', '!', '#']))
    {
        let between = if params.is_empty() { "" } else { "&" };
        return format!("#{before}{rest}{between}{params}");
    }
    let rest = match params.as_str() {
        "" => rest.to_string(),
        params => format!("{params}&{rest}"),
    };
    if rest.starts_with(wanted) {
        return format!("#{rest}");
    }
    // Text goes on right after what a test looks for, a parameter must stay one.
    if is_param || !params.is_empty() {
        return format!("#{}", join_fragment(wanted, &rest));
    }
    format!("#{wanted}{rest}")
}

/// Grade a flow (see [`grade_ast_finding`]), naming what its PoC link sets
/// besides the payload.
pub(crate) fn grade_flow(
    vuln: &crate::scanning::ast_dom_analysis::DomXssVulnerability,
    bootstrapped_from_url: bool,
    posture: PageSecurityPosture,
) -> (crate::scanning::result::Confidence, String) {
    use crate::scanning::result::Confidence;

    let (mut confidence, mut reason) = grade_ast_finding(
        vuln.input(),
        &vuln.sink,
        vuln.guarded,
        bootstrapped_from_url,
        posture,
    );
    if let Some(request) = &vuln.request {
        let missing = match request.reach {
            UrlReach::Whole if posture.connects_anywhere => None,
            UrlReach::Whole => Some("CSP limits which URLs the page may request"),
            UrlReach::Path | UrlReach::Query => Some(
                "the input picks only the path (`../`): needs a same-origin URL that answers with attacker text",
            ),
        };
        match missing {
            None => reason.push_str("; the page requests the URL it is given and uses the answer"),
            // A flow that only this holds back drops the reasons it was High for.
            Some(missing) if confidence == Confidence::High => {
                confidence = Confidence::Low;
                reason = missing.to_string();
            }
            Some(missing) => reason = format!("{reason}; {missing}"),
        }
    }
    let needs: Vec<String> = vuln
        .url_needs
        .iter()
        .map(|need| match need {
            UrlNeed::Query(key, value) => format!("{key}={}", value.as_deref().unwrap_or("1")),
            UrlNeed::Fragment(text) => format!("#{}", text.as_deref().unwrap_or("1")),
            UrlNeed::FragmentParam(key, value) => {
                format!("#{key}={}", value.as_deref().unwrap_or("1"))
            }
            UrlNeed::OwnHost(host) => host.clone(),
        })
        .collect();
    if !needs.is_empty() {
        reason.push_str(&format!(
            "; the page tests the URL for {}",
            needs.join(", ")
        ));
    }
    (confidence, reason)
}

/// Build a concise manual reproduction hint for DOM-XSS sources that are not
/// naturally carried in the URL itself.
pub(crate) fn build_dom_xss_manual_poc_hint(
    base_url: &str,
    source: &str,
    payload: &str,
) -> Option<String> {
    let quoted_url = serde_json::to_string(base_url).ok()?;
    let quoted_payload = serde_json::to_string(payload).ok()?;

    if source.contains("window.name") {
        return Some(format!(
            "const w = window.open('about:blank'); w.name = {}; w.location = {};",
            quoted_payload, quoted_url
        ));
    }

    if source.contains("window.opener") {
        return Some(format!(
            "from a same-origin page set window.name = {0}; window.__xssmazePreview = {{ html: {0} }}; window.open({1}, '_blank');",
            quoted_payload, quoted_url
        ));
    }

    if source.contains("document.referrer") {
        return Some(format!(
            "open {} from an attacker-controlled page whose URL/referrer carries {};",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("document.cookie") {
        return Some(format!(
            "set a same-origin cookie whose value carries {} (cookie-safe variant may be needed), then open {};",
            quoted_payload, quoted_url
        ));
    }

    if source.contains("indexedDB") {
        return Some(format!(
            "open {} once with a query parameter carrying {} so the page persists it to IndexedDB, then reopen the page (the record renders on every later visit);",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("history.state") {
        return Some(format!(
            "open {}, run history.replaceState({}, '', location.pathname), then reload or re-trigger the sink in the same tab;",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("event.newValue") || source.contains("event.oldValue") {
        return Some(format!(
            "open {} in one tab, then from another same-origin tab run localStorage.setItem('dalfox', {}) or update/remove that key to fire a storage event;",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("BroadcastChannel.message") {
        return Some(format!(
            "open {}, then from the page context reuse the page's BroadcastChannel name and call postMessage({});",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("MessagePort.message") {
        return Some(format!(
            "open {}, then from the page context post {} through the paired MessagePort used by the page;",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("ServiceWorker.message") {
        return Some(format!(
            "open {}, then from the page context run navigator.serviceWorker.controller?.postMessage({});",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("Worker.message") || source.contains("SharedWorker.message") {
        return Some(format!(
            "open {}, then from the page context call the page's worker postMessage({}) or re-trigger the worker bootstrap;",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("WebSocket.message") {
        return Some(format!(
            "open {}, then have the connected WebSocket receive {} or invoke its onmessage handler with {{ data: {} }};",
            quoted_url, quoted_payload, quoted_payload
        ));
    }

    if source.contains("EventSource.message") {
        return Some(format!(
            "open {}, then have the connected EventSource emit {} from the server or dispatch a MessageEvent carrying {} into the page's EventSource handler;",
            quoted_url, quoted_payload, quoted_payload
        ));
    }

    if source.contains("event.data") || source.contains("e.data") || source.contains("postMessage")
    {
        return Some(format!(
            "const w = window.open({}); setTimeout(() => w.postMessage({}, '*'), 500);",
            quoted_url, quoted_payload
        ));
    }

    if source.contains("localStorage") {
        if let Some(key) = extract_parenthesized_suffix(source, "localStorage.getItem(") {
            let quoted_key = serde_json::to_string(key).ok()?;
            return Some(format!(
                "localStorage.setItem({}, {}); open {};",
                quoted_key, quoted_payload, quoted_url
            ));
        }
        return Some(format!(
            "prime localStorage with {} before opening {};",
            quoted_payload, quoted_url
        ));
    }

    if source.contains("sessionStorage") {
        if let Some(key) = extract_parenthesized_suffix(source, "sessionStorage.getItem(") {
            let quoted_key = serde_json::to_string(key).ok()?;
            return Some(format!(
                "sessionStorage.setItem({}, {}); open {};",
                quoted_key, quoted_payload, quoted_url
            ));
        }
        return Some(format!(
            "prime sessionStorage with {} before opening {};",
            quoted_payload, quoted_url
        ));
    }

    None
}

/// Whitespace-stripped form of a script block that
/// [`has_self_bootstrap_verification_normalized`] matches against. Callers
/// checking several findings from one block normalize it once and reuse it.
pub(crate) fn normalize_js_for_pattern_matching(js_code: &str) -> String {
    js_code.chars().filter(|c| !c.is_whitespace()).collect()
}

fn contains_any(haystack: &str, needles: &[&str]) -> bool {
    needles.iter().any(|needle| haystack.contains(needle))
}

fn has_seed_query_bootstrap(normalized_js: &str) -> bool {
    contains_any(
        normalized_js,
        &[
            "searchParams.get('seed')",
            "searchParams.get(\"seed\")",
            ".get('seed')",
            ".get(\"seed\")",
        ],
    )
}

fn has_storage_bootstrap(normalized_js: &str, storage_api: &str, key: &str) -> bool {
    let single = format!("{storage_api}.setItem('{key}',seed)");
    let double = format!("{storage_api}.setItem(\"{key}\",seed)");
    normalized_js.contains(&single) || normalized_js.contains(&double)
}

/// Confirm pages that bootstrap a non-URL DOM source from a predictable query
/// parameter in the same script block, which lets Dalfox emit a stronger result
/// for deterministic self-triggering xssmaze-style flows.
///
/// Takes the block already passed through
/// [`normalize_js_for_pattern_matching`], so a block with many findings is
/// normalized once instead of once per finding.
pub(crate) fn has_self_bootstrap_verification_normalized(
    normalized_js: &str,
    source: &str,
) -> bool {
    if !has_seed_query_bootstrap(normalized_js) {
        return false;
    }

    if source.contains("window.name") {
        return normalized_js.contains("window.name=seed");
    }

    if source.contains("window.opener") {
        return normalized_js.contains("window.opener")
            && normalized_js.contains("window.open(location.pathname")
            && (normalized_js.contains("window.name=seed")
                || normalized_js.contains("window.__xssmazePreview={html:seed}"));
    }

    if source.contains("document.referrer") {
        // Relay-based bootstrap (iframe relay pattern)
        let relay_pattern = normalized_js.contains("document.referrer")
            && contains_any(
                normalized_js,
                &[
                    "searchParams.set('child','1')",
                    "searchParams.set(\"child\",\"1\")",
                ],
            )
            && contains_any(
                normalized_js,
                &[
                    "document.getElementById('relay').src=",
                    "document.getElementById(\"relay\").src=",
                    ".src=relayUrl.pathname+",
                ],
            );
        // Direct document.write bootstrap pattern
        let write_pattern = normalized_js.contains("document.write(document.referrer)")
            && contains_any(
                normalized_js,
                &[
                    "searchParams.set('child','1')",
                    "searchParams.set(\"child\",\"1\")",
                ],
            )
            && contains_any(
                normalized_js,
                &[
                    "searchParams.delete('seed')",
                    "searchParams.delete(\"seed\")",
                ],
            );
        return relay_pattern || write_pattern;
    }

    if source.contains("localStorage.getItem(") {
        if let Some(key) = extract_parenthesized_suffix(source, "localStorage.getItem(") {
            return has_storage_bootstrap(normalized_js, "localStorage", key);
        }
        return normalized_js.contains("localStorage.setItem(") && normalized_js.contains("seed");
    }

    if source.contains("sessionStorage.getItem(") {
        if let Some(key) = extract_parenthesized_suffix(source, "sessionStorage.getItem(") {
            return has_storage_bootstrap(normalized_js, "sessionStorage", key);
        }
        return normalized_js.contains("sessionStorage.setItem(") && normalized_js.contains("seed");
    }

    if source.contains("history.state") {
        return contains_any(
            normalized_js,
            &[
                "history.replaceState(seed",
                "history.pushState(seed",
                "history.replaceState({html:seed}",
                "history.pushState({html:seed}",
            ],
        );
    }

    if source.contains("event.newValue") || source.contains("event.oldValue") {
        return contains_any(
            normalized_js,
            &[
                "addEventListener('storage',",
                "addEventListener(\"storage\",",
                "onstorage=",
            ],
        ) && normalized_js.contains("localStorage.setItem(")
            && normalized_js.contains("seed");
    }

    if source.contains("ServiceWorker.message") {
        return contains_any(
            normalized_js,
            &[
                "serviceWorker.dispatchEvent(newMessageEvent('message'",
                "serviceWorker.dispatchEvent(newMessageEvent(\"message\"",
                "controller?.postMessage(",
            ],
        ) && normalized_js.contains("seed");
    }

    if source.contains("BroadcastChannel.message")
        || source.contains("MessagePort.message")
        || source.contains("Worker.message")
        || source.contains("SharedWorker.message")
        || source.contains("event.data")
        || source.contains("postMessage")
    {
        return normalized_js.contains("postMessage(") && normalized_js.contains("seed");
    }

    if source.contains("WebSocket.message") || source.contains("EventSource.message") {
        return contains_any(
            normalized_js,
            &[
                "dispatchEvent(newMessageEvent('message'",
                "dispatchEvent(newMessageEvent(\"message\"",
                "onmessage({data:seed})",
                "onmessage({data:JSON.stringify(",
            ],
        ) && normalized_js.contains("seed");
    }

    false
}

/// Analyze JavaScript code for DOM XSS vulnerabilities using AST analysis,
/// returning (vulnerability, payload, description) tuples. Supplies the AST
/// analyzer with the set of `<script>` element IDs observed in the surrounding HTML
/// so inline `getElementById('id').innerText = tainted` shapes resolve to
/// a JS-eval sink. Use `extract_script_element_ids(html)` to build the set.
///
/// `trusted_types_enforced` reflects the response CSP's
/// `require-trusted-types-for 'script'`; when set, a strict `'default'`
/// Trusted Types policy in the page suppresses the (now false-positive)
/// TrustedHTML-sink findings it neutralizes.
pub(crate) fn analyze_javascript_for_dom_xss_with_html_context(
    js_code: &str,
    script_element_ids: &Arc<HashSet<String>>,
    reflected_markup: &Arc<crate::scanning::ast_dom_analysis::PageMarkup>,
    trusted_types_enforced: bool,
    globals: &mut crate::scanning::ast_dom_analysis::CarriedGlobals,
) -> Vec<(
    crate::scanning::ast_dom_analysis::DomXssVulnerability,
    String,
    String,
)> {
    let analyzer = crate::scanning::ast_dom_analysis::AstDomAnalyzer::new()
        .with_script_element_ids(Arc::clone(script_element_ids))
        .with_reflected_markup(Arc::clone(reflected_markup))
        .with_trusted_types_enforced(trusted_types_enforced);
    // A script that does not parse (too complex, malformed) has no findings.
    analyzer
        .analyze_after(js_code, globals)
        .flows
        .into_iter()
        .map(ScriptFinding::new)
        .map(|found| (found.vuln, found.payload, found.description))
        .collect()
}

/// One DOM-XSS flow of a script, with the payload and text a report shows.
pub(crate) struct ScriptFinding {
    pub vuln: crate::scanning::ast_dom_analysis::DomXssVulnerability,
    pub payload: String,
    pub description: String,
}

impl ScriptFinding {
    pub(crate) fn new(vuln: crate::scanning::ast_dom_analysis::DomXssVulnerability) -> Self {
        let (payload, description) = match &vuln.request {
            Some(request) => generate_request_poc(&vuln.source, &vuln.sink, request),
            None => generate_dom_xss_poc(&vuln.source, &vuln.sink),
        };
        Self {
            payload: payload_past_fragment_test(payload, &vuln),
            vuln,
            description,
        }
    }
}

/// [`analyze_javascript_for_dom_xss_with_html_context`] for a script that is
/// analyzed once per target: it may be a large bundle, and the caller learns
/// why one was not analyzed, or not to its end.
pub(crate) fn script_findings(
    js_code: &str,
    script_element_ids: &Arc<HashSet<String>>,
    reflected_markup: &Arc<crate::scanning::ast_dom_analysis::PageMarkup>,
    trusted_types_enforced: bool,
    globals: &mut crate::scanning::ast_dom_analysis::CarriedGlobals,
) -> (Vec<ScriptFinding>, Option<Unparsed>) {
    let analysis = crate::scanning::ast_dom_analysis::AstDomAnalyzer::new()
        .with_script_element_ids(Arc::clone(script_element_ids))
        .with_reflected_markup(Arc::clone(reflected_markup))
        .with_trusted_types_enforced(trusted_types_enforced)
        .with_bundles()
        .analyze_after(js_code, globals);
    let findings = analysis.flows.into_iter().map(ScriptFinding::new);
    (findings.collect(), analysis.unread)
}

/// Build a DOM-XSS `Result` from a single AST finding, applying the
/// self-bootstrap upgrade (Verified / High severity) when statically
/// confirmed. Shared by the initial-HTML pass and the external-JS pass so
/// both surfaces emit identically shaped findings. `evidence` and `message`
/// are caller-supplied because they differ per source (inline vs external).
///
/// `confidence` is graded from the flow's own shape, so the self-bootstrap
/// upgrade below can leave `result_type` at `Verified` while the grade says
/// `Low`. That disagreement is deliberate during the tier migration: the grade
/// reports what dalfox can actually claim, the tier reports what it has
/// historically emitted.
pub(crate) struct AstDomFinding<'a> {
    pub target_url: &'a str,
    pub target_method: &'a str,
    /// Carries source / sink / `guarded` — the analyzer's own output, passed
    /// whole so a new signal on it doesn't grow this call again.
    pub vuln: &'a crate::scanning::ast_dom_analysis::DomXssVulnerability,
    pub payload: String,
    pub evidence: String,
    pub message: String,
    pub self_bootstrap_verified: bool,
    pub posture: PageSecurityPosture,
}

pub(crate) fn build_ast_dom_xss_result(
    finding: AstDomFinding<'_>,
) -> crate::scanning::result::Result {
    let AstDomFinding {
        target_url,
        target_method,
        vuln,
        payload,
        evidence,
        message,
        self_bootstrap_verified,
        posture,
    } = finding;
    let poc_url = build_flow_poc_url(target_url, vuln, &payload);
    let (confidence, confidence_reason) = grade_flow(vuln, self_bootstrap_verified, posture);
    let mut ast_result =
        crate::scanning::result::Result::builder(crate::scanning::result::FindingType::AstDetected)
            .inject_type("DOM-XSS")
            .method(target_method.to_string())
            .confidence(confidence, confidence_reason)
            .data(poc_url)
            .param(dom_source_param_label(vuln.input()))
            .payload(payload)
            .evidence(evidence)
            .cwe("CWE-79")
            .severity("Medium")
            .message_id(0)
            .message_str(message)
            .build();
    // `poc_url` above already carries the payload in the fragment / query /
    // path picked for this source, so the POC renderer must leave it alone.
    ast_result.poc_url_complete = true;
    if self_bootstrap_verified {
        ast_result.result_type = crate::scanning::result::FindingType::Verified;
        ast_result.severity = "High".to_string();
        ast_result.message_str = format!(
            "{} [static self-bootstrap confirmed]",
            ast_result.message_str
        );
    }
    ast_result
}

/// Run the "initial response" AST DOM-XSS analysis used to seed scans
/// with findings that don't require an active payload injection — the
/// JavaScript already wires a known source (e.g. `location.hash`) to a
/// dangerous sink (e.g. `innerHTML`). Returns the list of result
/// records ready to be pushed onto the shared findings vector.
///
/// Extracted from `cmd/scan.rs` so server (`dalfox server`) and MCP
/// (`scan_with_dalfox`) can run the same first-pass DOM analysis as
/// CLI does — they previously skipped it because they didn't run the
/// preflight step that produced the response body, so identical
/// targets produced 0 findings via API but multiple via CLI.
///
/// Runs only when the response is a browser-active markup document. `text/html` and sniffable unknown types use the HTML
/// parser; XML response types use the namespace-aware XML extractor.
pub(crate) fn run_initial_ast_dom_analysis_for_response(
    response_text: &str,
    content_type: &str,
    target_url: &str,
    target_method: &str,
    posture: PageSecurityPosture,
) -> Vec<crate::scanning::result::Result> {
    run_initial_ast_dom_analysis_with_skips(
        response_text,
        content_type,
        target_url,
        target_method,
        posture,
    )
    .0
}

/// Scripts the AST pass did not read to their end, by reason. A page whose only real code
/// was skipped otherwise reads exactly like a clean one.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct AstSkips {
    /// Over the analyzer's (or the external-JS fetch's) size cap.
    pub size: usize,
    /// Nested deeper than the parser is allowed to recurse.
    pub nesting: usize,
    /// In syntax the check before the parse cannot follow.
    pub syntax: usize,
    /// No memory for the parse.
    pub memory: usize,
    /// Read, but the analysis stopped before their end.
    pub work: usize,
    /// External scripts that did not arrive in full.
    pub download: usize,
    /// In-scope external scripts past the per-page fetch cap, never fetched.
    pub limit: usize,
    /// The page itself did not arrive in full, with whatever scripts it has.
    pub page: usize,
}

impl AstSkips {
    pub(crate) fn count(&mut self, reason: ParseSkipReason) {
        *match reason {
            ParseSkipReason::Size => &mut self.size,
            ParseSkipReason::Nesting => &mut self.nesting,
            ParseSkipReason::Syntax => &mut self.syntax,
            ParseSkipReason::Memory => &mut self.memory,
            ParseSkipReason::Work => &mut self.work,
        } += 1;
    }
    pub(crate) fn add(&mut self, other: AstSkips) {
        self.size += other.size;
        self.nesting += other.nesting;
        self.syntax += other.syntax;
        self.memory += other.memory;
        self.work += other.work;
        self.download += other.download;
        self.limit += other.limit;
        self.page += other.page;
    }
    /// How many scripts each reason kept from being read, and the reason as
    /// `meta.ast_skipped` and as the log of a scan name it.
    pub(crate) fn reasons(self) -> impl Iterator<Item = (usize, &'static str, &'static str)> {
        [
            (self.size, "size", "over the size cap"),
            (self.nesting, "nesting", "nested too deeply"),
            (self.syntax, "syntax", "in syntax not supported"),
            (self.memory, "memory", "short of memory"),
            (self.work, "work", "cut off at the analysis limit"),
            (self.download, "download", "not downloaded in full"),
            (self.limit, "limit", "past the external-script cap"),
            (self.page, "page", "in a page that did not arrive in full"),
        ]
        .into_iter()
        .filter(|(count, ..)| *count > 0)
    }
    pub(crate) fn total(&self) -> usize {
        self.reasons().map(|(count, ..)| count).sum()
    }
    /// `{"scripts": n, "reasons": {"size": a, "nesting": b, "limit": c}}`,
    /// zero reasons left out.
    pub(crate) fn to_json(self) -> serde_json::Value {
        let reasons: serde_json::Map<_, _> = self
            .reasons()
            .map(|(count, name, _)| (name.to_string(), count.into()))
            .collect();
        serde_json::json!({ "scripts": self.total(), "reasons": reasons })
    }
}

/// [`run_initial_ast_dom_analysis_for_response`], plus the scripts it skipped.
pub(crate) fn run_initial_ast_dom_analysis_with_skips(
    response_text: &str,
    content_type: &str,
    target_url: &str,
    target_method: &str,
    posture: PageSecurityPosture,
) -> (Vec<crate::scanning::result::Result>, AstSkips) {
    let mut out: Vec<crate::scanning::result::Result> = Vec::new();
    let read = walk_document_scripts(
        response_text,
        content_type,
        posture.trusted_types_enforced,
        |script, found| {
            let evidence = format!(
                "{}:{}:{} - {} (Source: {}, Sink: {})",
                target_url,
                found.vuln.line,
                found.vuln.column,
                found.description,
                found.vuln.source,
                found.vuln.sink
            );
            out.push(build_ast_dom_xss_result(AstDomFinding {
                target_url,
                target_method,
                message: page_finding_message(target_url, &found),
                vuln: &found.vuln,
                payload: found.payload,
                evidence,
                self_bootstrap_verified: script.self_bootstraps(&found.vuln.source),
                posture,
            }));
        },
    );
    (out, read.skips)
}

/// The message of a finding in a page's own script: what it is, and how to
/// reproduce it when a link alone does not.
pub(crate) fn page_finding_message(page_url: &str, found: &ScriptFinding) -> String {
    let description = &found.description;
    let page_url = meet_url_needs(page_url.to_string(), &found.vuln);
    match build_dom_xss_manual_poc_hint(&page_url, found.vuln.input(), &found.payload) {
        Some(hint) => format!("{description} (needs runtime confirmation) [manual POC: {hint}]"),
        // URL-carried sources need no setup hint — the POC URL on the
        // finding is the reproduction step. The old
        // `[light check: no parameter]` suffix here was internal
        // wording that read like a scan result (#1238).
        None => format!("{description} (needs runtime confirmation)"),
    }
}

/// A script being reported on by [`walk_document_scripts`].
pub(crate) struct ScriptText<'a> {
    /// Its position among the document's scripts.
    pub index: usize,
    pub code: &'a str,
    /// Normalized once per script, not once per finding. `None` for a script
    /// that cannot start its own flow.
    bootstrap: std::cell::OnceCell<Option<String>>,
}

impl<'a> ScriptText<'a> {
    pub(crate) fn new(index: usize, code: &'a str) -> Self {
        Self {
            index,
            code,
            bootstrap: std::cell::OnceCell::new(),
        }
    }

    /// See [`has_self_bootstrap_verification_normalized`].
    pub(crate) fn self_bootstraps(&self, source: &str) -> bool {
        let bootstrap = self.bootstrap.get_or_init(|| {
            Some(normalize_js_for_pattern_matching(self.code))
                .filter(|normalized| has_seed_query_bootstrap(normalized))
        });
        bootstrap.as_deref().is_some_and(|normalized| {
            has_self_bootstrap_verification_normalized(normalized, source)
        })
    }
}

/// How much of a document [`walk_document_scripts`] read.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct DocumentRead {
    pub skips: AstSkips,
    /// Scripts that are not valid JavaScript, as in a page template.
    pub unparsed: usize,
}

/// Analyze every script of a document in the order it runs them, handing each
/// finding to `found` together with the script it is in.
pub(crate) fn walk_document_scripts(
    text: &str,
    content_type: &str,
    trusted_types_enforced: bool,
    mut found: impl FnMut(&ScriptText<'_>, ScriptFinding),
) -> DocumentRead {
    let mut read = DocumentRead::default();
    // An unmarked body: the markup only contributes element facts (form ids).
    let (js_blocks, script_element_ids, page_markup) =
        if crate::utils::is_xml_content_type(content_type) {
            let document = crate::utils::xml::parse_xml_document(text);
            if !crate::utils::xml::document_has_markup_for_content_type(
                content_type,
                text,
                &document,
            ) {
                return read;
            }
            let (js_blocks, script_ids) = extract_js_and_script_ids_from_xml_document(document);
            let js_blocks = js_blocks.into_iter().map(JsBlock::own).collect();
            (js_blocks, script_ids, Default::default())
        } else {
            if !crate::utils::response_has_markup_document(content_type, text) {
                return read;
            }
            extract_js_script_ids_and_reflected_markup(text)
        };
    // Shared across blocks: a per-block clone is O(blocks x ids).
    let (script_element_ids, page_markup) = (Arc::new(script_element_ids), Arc::new(page_markup));
    // The page's classic scripts share one global scope, in this order.
    let mut page_globals = crate::scanning::ast_dom_analysis::CarriedGlobals::new();
    for (index, block) in js_blocks.into_iter().enumerate() {
        let mut own_globals = Default::default();
        let Some(globals) = block.globals(&mut page_globals, &mut own_globals) else {
            continue;
        };
        let (findings, unread) = script_findings(
            &block.code,
            &script_element_ids,
            &page_markup,
            trusted_types_enforced,
            globals,
        );
        if block.is_repeat() {
            continue;
        }
        let script = ScriptText::new(index, &block.code);
        findings.into_iter().for_each(|one| found(&script, one));
        match unread {
            Some(Unparsed::Skipped(reason)) => read.skips.count(reason),
            Some(Unparsed::Invalid(_)) => read.unparsed += 1,
            None => {}
        }
    }
    read
}

#[cfg(test)]
mod tests;
