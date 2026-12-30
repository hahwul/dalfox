//! JS-context exploit verification via static AST analysis.
//!
//! HTML-DOM-marker verification (in `check_dom_verification`) cannot flag
//! payloads that exploit JavaScript string contexts (e.g. `var x = "<INJECT>"`)
//! because no DOM element is created. This module fills that gap: it locates
//! the reflected payload inside `<script>` blocks, parses the script with oxc,
//! and reports a positive verification when a known XSS sink call expression
//! (`alert`, `prompt`, `confirm`, `print`, `eval`, `setTimeout`, `setInterval`,
//! `Function`) appears within the byte range covered by the payload — meaning
//! the injection introduced an executable sink call.
//!
//! Strict overlap on the call's `Span` keeps this from firing on script blocks
//! whose original (un-injected) source already calls `alert(...)`.

use crate::scanning::ast_dom_analysis::{guarded_parse, may_parse_within};
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use regex::Regex;
use std::collections::HashMap;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, PoisonError};

mod sink_names;
use sink_names::SinkNames;
pub(crate) use sink_names::{Harm, PageSinks};

/// Identifier or member-property names whose call we treat as an XSS sink.
/// Includes the obvious dialog/eval/timer family plus the DOM mutation sinks
/// most commonly reached through reflected JavaScript injection
/// (`document.write`, `el.insertAdjacentHTML`).
const JS_SINK_NAMES: &[&str] = &[
    "alert",
    "prompt",
    "confirm",
    "print",
    "eval",
    "setTimeout",
    "setInterval",
    "Function",
    "write",
    "writeln",
    "insertAdjacentHTML",
    // Modern Sanitizer-API opt-out: explicitly parses its argument as
    // HTML with no sanitization, so a payload that names it is almost
    // certainly attempting code execution through that path.
    "setHTMLUnsafe",
    // parseHTMLUnsafe (and bare parseHTMLUnsafe) is the no-sanitizer
    // Document.parse sibling, modeled as DOM-XSS sink in AST analysis.
    // Include here so JS-context / structural evidence classification
    // recognizes reflected injections that introduce calls to it.
    "parseHTMLUnsafe",
];

/// Properties whose assignment from injected content is itself an XSS sink
/// regardless of the right-hand value: the browser always parses the value
/// as HTML and runs any embedded event handlers.
const ASSIGNMENT_SINK_PROPERTIES_HTML: &[&str] = &["innerHTML", "outerHTML", "srcdoc"];

/// Navigation properties whose assignment is only a sink when the right-hand
/// value is a `javascript:` URL literal. Without this guard the heuristic
/// would falsely flag harmless redirects like `el.href = '/about'`.
const ASSIGNMENT_SINK_PROPERTIES_NAV: &[&str] = &["location", "href"];

/// Bare identifiers whose assignment behaves as `window.<id> = …` in the
/// browser. Same `javascript:` guard applies as for navigation properties.
const ASSIGNMENT_SINK_IDENTIFIERS_NAV: &[&str] = &["location"];

/// Quick filter: does the payload look like it carries a JavaScript sink that
/// could fire when reflected into a script context?
pub(crate) fn payload_carries_js_sink(payload: &str) -> bool {
    // The parts of a name, as in `self['al'+'ert']` or `/al/.source+/ert/.source`, count as
    // the name.
    static JOIN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:['"`]|/\.source)\s*\+\s*['"`/]"#).expect("a valid pattern")
    });
    // In a string, `\e` is an `e`.
    let decoded = payload
        .contains('\\')
        .then(|| without_escapes(payload).replace('\\', ""));
    let payload = decoded.as_deref().unwrap_or(payload);
    let payload = if payload.contains('+') {
        &*JOIN.replace_all(payload, "")
    } else {
        payload
    };
    JS_SINK_NAMES.iter().any(|s| payload.contains(s))
        || ASSIGNMENT_SINK_PROPERTIES_HTML
            .iter()
            .any(|s| payload.contains(s))
        || (payload.contains("javascript:")
            && (ASSIGNMENT_SINK_PROPERTIES_NAV
                .iter()
                .any(|s| payload.contains(s))
                || ASSIGNMENT_SINK_IDENTIFIERS_NAV
                    .iter()
                    .any(|s| payload.contains(s))))
}

/// `text` with the escapes for characters in it decoded that a script may have in a name or
/// a string.
pub(crate) fn without_escapes(text: &str) -> String {
    static ESCAPE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\\(?:u\{([0-9a-fA-F]+)\}|u([0-9a-fA-F]{4})|x([0-9a-fA-F]{2}))")
            .expect("static regex")
    });
    let decoded = ESCAPE.replace_all(text, |found: &regex::Captures| {
        let code = (1..4).find_map(|at| found.get(at));
        code.and_then(|code| u32::from_str_radix(code.as_str(), 16).ok())
            .and_then(char::from_u32)
            .map_or_else(|| found[0].to_string(), String::from)
    });
    decoded.into_owned()
}

fn script_block_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(&format!(
            r"(?is)({})(.*?)</script\s*>",
            crate::utils::html::SCRIPT_OPEN_TAG_PATTERN
        ))
        .expect("valid script block regex")
    })
}

/// Iterate `<script>` blocks in the HTML response as `(open_tag, body)` —
/// what [`script_block_re`] captures, found positionally. The capturing lazy
/// regex ran on the slow engine and cost ~10 ns/byte, paid on every payload
/// response of a page that inlines a multi-MiB bundle.
fn script_blocks(html: &str) -> impl Iterator<Item = (&str, &str)> {
    use crate::utils::html::{find_ascii_case_insensitive, open_tag_end};
    let bytes = html.as_bytes();
    let mut from = 0;
    let mut in_svg = false;
    let mut svg_read_to = 0;
    std::iter::from_fn(move || {
        loop {
            let lt = find_ascii_case_insensitive(bytes, from, b"<script")?;
            from = lt + 1;
            // `\b`: `<scripts>` / `<script-x>` are other tags.
            if bytes
                .get(lt + 7)
                .is_some_and(|&b| b.is_ascii_alphanumeric() || b == b'_')
            {
                continue;
            }
            // A tag that never ends swallows the rest of the document, so no
            // later `<script` opens a block either.
            let body_start = open_tag_end(html, lt)?;
            // `</script\s*>`
            let mut close = body_start;
            let body_end = loop {
                let at = find_ascii_case_insensitive(bytes, close, b"</script")?;
                let mut gt = at + 8;
                while bytes.get(gt).is_some_and(u8::is_ascii_whitespace) {
                    gt += 1;
                }
                if bytes.get(gt) == Some(&b'>') {
                    from = gt + 1;
                    break at;
                }
                close = at + 1;
            };
            let body = &html[body_start..body_end];
            // The code of an SVG `<script>` can be written as one CDATA section.
            // An HTML one has none; there the same text is a syntax error.
            let cdata = body
                .trim()
                .strip_prefix("<![CDATA[")
                .and_then(|code| code.strip_suffix("]]>"));
            let body = match cdata {
                Some(code) => {
                    in_svg = svg_is_open(&bytes[svg_read_to..lt], in_svg);
                    svg_read_to = lt;
                    if in_svg { code } else { body }
                }
                None => body,
            };
            return Some((&html[lt..body_start], body));
        }
    })
}

/// Whether an `<svg` is open after `html`, given whether one was before it.
pub(crate) fn svg_is_open(html: &[u8], before: bool) -> bool {
    html.iter()
        .enumerate()
        .rev()
        .filter(|&(_, &byte)| byte == b'<')
        .find_map(|(at, _)| {
            let is = |tag: &[u8]| {
                html[at..]
                    .get(..tag.len())
                    .is_some_and(|w| w.eq_ignore_ascii_case(tag))
            };
            (is(b"<svg") || is(b"</svg")).then(|| is(b"<svg"))
        })
        .unwrap_or(before)
}

/// Apply HTML's script-type rules to a raw `<script …>` open tag: false for
/// data blocks the browser never runs (`type="text/template"`,
/// `application/json`, `application/ld+json`, …). Babel-standalone blocks
/// (`text/babel`, `text/jsx`) are not JS to the browser but an in-page loader
/// transpiles and runs them, so they count as executing.
pub(crate) fn open_tag_is_javascript(open_tag: &str) -> bool {
    // Cheap path for the common attribute-less / type-less tag.
    if !open_tag
        .as_bytes()
        .windows(4)
        .any(|w| w.eq_ignore_ascii_case(b"type") || w.eq_ignore_ascii_case(b"lang"))
    {
        return true;
    }
    let fragment = crate::utils::html::parse_fragment_bounded(&format!("{open_tag}</script>"));
    fragment
        .select(crate::scanning::selectors::script())
        .next()
        .is_none_or(|el| is_javascript_element(el.value()))
}

/// [`open_tag_is_javascript`] for a `<script>` element.
pub(crate) fn is_javascript_element(script: &scraper::node::Element) -> bool {
    crate::scanning::ast_integration::script_type_is_javascript(script)
        || script.attr("type").is_some_and(|t| {
            let t = t.trim();
            t.eq_ignore_ascii_case("text/babel") || t.eq_ignore_ascii_case("text/jsx")
        })
}

/// Soft cap on cached entries. Beyond this we drop a quarter of the cache
/// (cheap FIFO-ish eviction) to keep memory bounded for long-running scans
/// hitting many distinct `<script>` blocks.
const SINK_CACHE_CAPACITY: usize = 1024;

/// Most span data the cache keeps. The entry count alone does not bound it: a
/// 512 KiB script of `"","",…` has 2 MB of spans, and a page that echoes each
/// payload into such a script makes every response a new entry. A server or MCP
/// process keeps the cache for its whole life.
const SINK_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Parsed-spans bundle for a `<script>` body, or `None` when the body
/// failed to parse (and is therefore treated as inert). The first vector
/// holds sink-call spans, the second holds string-literal spans (used to
/// gate sink hits that sit *inside* a string).
///
/// Wrapped in `Arc` so a cache hit is an O(1) refcount bump rather than a deep
/// copy of both span vectors: a single large `<script>` can hold tens of
/// thousands of `(u32, u32)` spans, and this is on the per-payload JS-context
/// hot path, so cloning the whole bundle under the cache mutex on every hit was
/// a real (avoidable) cost.
type ParsedSpans = Option<Arc<SpanIndex>>;

/// Sink-call and string-literal spans of one parsed block, sorted by start so
/// each payload occurrence is answered by binary search. A linear scan of both
/// lists per occurrence made a block echoing the payload K times cost
/// O(K × spans) (16 000 echoes: ~2 s per payload response).
#[derive(Debug, PartialEq)]
struct SpanIndex {
    sinks: Vec<(u32, u32)>,
    strings: Vec<(u32, u32)>,
    /// `strings_max_end[i]` = largest end among `strings[..=i]`. String spans
    /// can nest (a literal inside a template `${…}`), so the latest-starting
    /// literal alone does not decide containment.
    strings_max_end: Vec<u32>,
    /// The same running maximum over `sinks`, for "is this range inside a
    /// sink call or assignment".
    sinks_max_end: Vec<u32>,
    /// See [`PageSinks`]. Worked out when first asked for.
    names: OnceLock<SinkNames>,
}

/// Running maximum of span ends, for containment queries on spans sorted by
/// start.
fn running_max_end(spans: &[(u32, u32)]) -> Vec<u32> {
    spans
        .iter()
        .scan(0u32, |max, &(_, e)| {
            *max = (*max).max(e);
            Some(*max)
        })
        .collect()
}

/// How far back [`SpanIndex::enclosing_string`] looks for the literal that
/// holds a range. Literals nest only through template substitutions, so the
/// holder is normally the nearest one.
const MAX_ENCLOSING_STRING_STEPS: usize = 64;

impl SpanIndex {
    /// Strict containment: some string literal with `s < start` and `e > end`,
    /// so the range consumed neither of its quotes.
    fn range_strictly_inside_string(&self, start: u32, end: u32) -> bool {
        let before = self.strings.partition_point(|&(s, _)| s < start);
        before > 0 && self.strings_max_end[before - 1] > end
    }

    fn new(mut sinks: Vec<(u32, u32)>, mut strings: Vec<(u32, u32)>) -> Self {
        sinks.sort_unstable();
        strings.sort_unstable();
        sinks.shrink_to_fit();
        strings.shrink_to_fit();
        let strings_max_end = running_max_end(&strings);
        let sinks_max_end = running_max_end(&sinks);
        Self {
            sinks,
            strings,
            strings_max_end,
            sinks_max_end,
            names: OnceLock::new(),
        }
    }

    /// Heap bytes the spans take up.
    fn heap_bytes(&self) -> usize {
        let per_span = size_of::<(u32, u32)>() + size_of::<u32>();
        (self.sinks.len() + self.strings.len()) * per_span
    }

    /// The innermost recorded string literal that strictly contains the range.
    fn enclosing_string(&self, start: u32, end: u32) -> Option<(u32, u32)> {
        let before = self.strings.partition_point(|&(s, _)| s < start);
        self.strings[..before]
            .iter()
            .rev()
            .take(MAX_ENCLOSING_STRING_STEPS)
            .find(|&&(_, e)| e > end)
            .copied()
    }

    /// Whether the range lies inside a sink call or a sink assignment:
    /// `eval(…)`, `document.write(…)`, `el.innerHTML = …`, and the rest of
    /// what the walk records as a sink.
    fn range_inside_sink(&self, start: u32, end: u32) -> bool {
        let before = self.sinks.partition_point(|&(s, _)| s <= start);
        before > 0 && self.sinks_max_end[before - 1] >= end
    }

    /// Returns true when the payload range introduced a real sink call into
    /// the parsed script. Two guards:
    ///
    /// - String-literal containment: if the payload range sits *strictly*
    ///   inside any string literal (i.e. the payload did not consume the
    ///   opening or closing quote), the reflection never broke out of the
    ///   string. Any sink-call token inside is just string content the JS
    ///   engine will not evaluate. Without this guard, a reflection like
    ///   `decodeURIComponent("…'-alert(1)-'…")` — where the payload is a
    ///   literal `'-alert(1)-'` inside a *double-quoted* string — would be
    ///   verified, because the payload bytes happen to overlap a sink span
    ///   that lives inside the surrounding string literal.
    /// - Sink containment: a sink-call span lies fully within the payload's
    ///   byte range, meaning the payload itself produced the call.
    fn payload_range_hits_sink(&self, payload_start: u32, payload_end: u32) -> bool {
        if self.range_strictly_inside_string(payload_start, payload_end) {
            return false;
        }
        let first = self.sinks.partition_point(|&(s, _)| s < payload_start);
        self.sinks[first..]
            .iter()
            .take_while(|&&(s, _)| s <= payload_end)
            .any(|&(_, e)| e <= payload_end)
    }
}

#[derive(Default)]
struct SinkCache {
    spans: HashMap<u64, ParsedSpans>,
    /// Sum of [`SpanIndex::heap_bytes`] over `spans`.
    bytes: usize,
}

impl SinkCache {
    /// Add an entry, dropping a quarter of the others at a time while the cache
    /// is over [`SINK_CACHE_CAPACITY`] or [`SINK_CACHE_MAX_BYTES`].
    fn insert(&mut self, key: u64, value: ParsedSpans) {
        let size = |spans: &ParsedSpans| spans.as_ref().map_or(0, |s| s.heap_bytes());
        let added = size(&value);
        while !self.spans.is_empty()
            && (self.spans.len() >= SINK_CACHE_CAPACITY
                || self.bytes + added > SINK_CACHE_MAX_BYTES)
        {
            let drop_n = self.spans.len().div_ceil(4);
            let to_drop: Vec<u64> = self.spans.keys().take(drop_n).copied().collect();
            for k in to_drop {
                self.bytes -= self.spans.remove(&k).as_ref().map_or(0, size);
            }
        }
        self.bytes += added;
        self.bytes -= self.spans.insert(key, value).as_ref().map_or(0, size);
    }
}

fn sink_cache() -> &'static Mutex<SinkCache> {
    static CACHE: OnceLock<Mutex<SinkCache>> = OnceLock::new();
    CACHE.get_or_init(Mutex::default)
}

fn hash_block(script_src: &str) -> u64 {
    let mut h = DefaultHasher::new();
    script_src.hash(&mut h);
    h.finish()
}

/// Parse `script_src` once and collect every sink-call span and every
/// string-literal span. Returns `None` when the source has parser errors
/// (treated as inert — injected JS that breaks parsing won't execute), or when
/// [`guarded_parse`] skipped it as too large or too deeply nested to parse
/// safely.
fn collect_parsed_spans(script_src: &str, source_type: SourceType) -> ParsedSpans {
    guarded_parse(script_src, |types| {
        types
            .contains(&source_type)
            .then(|| collect_spans_on_stack(script_src, source_type))
    })
    .flatten()
    .flatten()
}

/// Parse `script_src` and collect every sink-call span and every string-literal
/// span. Factored out of [`collect_parsed_spans`] so it can run behind
/// [`guarded_parse`].
fn collect_spans_on_stack(script_src: &str, source_type: SourceType) -> ParsedSpans {
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, script_src, source_type).parse();
    if !ret.errors.is_empty() {
        return None;
    }
    let mut sinks: Vec<(u32, u32)> = Vec::new();
    let mut strings: Vec<(u32, u32)> = Vec::new();
    for stmt in &ret.program.body {
        gather_sink_spans_in_statement(stmt, script_src, &mut sinks, &mut strings);
    }
    Some(Arc::new(SpanIndex::new(sinks, strings)))
}

/// Cached `collect_parsed_spans`. The same `<script>` body often appears
/// across many per-payload responses (page boilerplate, inline framework
/// setup); each distinct block is parsed at most once across the whole
/// process.
fn cached_parsed_spans(script_src: &str, source_type: SourceType) -> ParsedSpans {
    let key = hash_block(script_src) ^ u64::from(source_type.is_script());
    // Recover from poisoning instead of propagating it. The guard only ever
    // covers a map get/insert — there is no invariant a panicking holder could
    // leave broken — so re-panicking here would turn one unrelated task panic
    // into a permanent, scan-wide failure of every later JS-context check.
    // Matches the posture of every other `std::sync::Mutex` in the crate
    // (`payload::remote`, `oob::registry`, `utils::rate_limit`, `mcp`, …).
    {
        let cache = sink_cache().lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(v) = cache.spans.get(&key) {
            return v.clone();
        }
    }
    let result = collect_parsed_spans(script_src, source_type);
    sink_cache()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(key, result.clone());
    result
}

fn callee_is_js_sink(call: &CallExpression<'_>) -> bool {
    callee_identifier_is_sink(&call.callee) || hands_dialog_to_array(call)
}

/// `[1].find(alert)`: the method calls it for the items of the array.
fn hands_dialog_to_array(call: &CallExpression<'_>) -> bool {
    const CALLS_IT: &[&str] = &[
        "every",
        "filter",
        "find",
        "findIndex",
        "forEach",
        "map",
        "some",
    ];
    const DIALOGS: &[&str] = &["alert", "confirm", "print", "prompt"];
    let Expression::StaticMemberExpression(method) = &call.callee else {
        return false;
    };
    let has_items = matches!(&method.object, Expression::ArrayExpression(items)
        if items.elements.iter().any(|item| item.as_expression().is_some()));
    let first = call.arguments.first().and_then(Argument::as_expression);
    has_items
        && CALLS_IT.contains(&method.property.name.as_str())
        && matches!(first, Some(Expression::Identifier(id)) if DIALOGS.contains(&id.name.as_str()))
}

/// True when an AssignmentExpression's right-hand side is a string literal
/// that begins with `javascript:` (case-insensitive). Used to gate the
/// navigation-sink rule so harmless redirects like `el.href = '/about'` are
/// not flagged.
fn rhs_is_javascript_url(right: &Expression<'_>) -> bool {
    match right {
        Expression::StringLiteral(lit) => {
            let trimmed = lit.value.trim_start();
            trimmed.len() >= "javascript:".len()
                && trimmed.as_bytes()[..11].eq_ignore_ascii_case(b"javascript:")
        }
        Expression::ParenthesizedExpression(p) => rhs_is_javascript_url(&p.expression),
        Expression::BinaryExpression(b) => {
            // Loose check: any concatenation chain producing a string starting
            // with `javascript:` like `'jav' + 'ascript:' + …`.
            // Conservative — only check left operand's literal prefix.
            rhs_is_javascript_url(&b.left)
        }
        _ => false,
    }
}

/// Whether an `AssignmentExpression` is itself an XSS sink. Combines the
/// HTML-parsing properties (always sink) with the navigation properties
/// (sink only when the right-hand value is a `javascript:` URL).
fn assignment_is_sink(assign: &AssignmentExpression<'_>) -> bool {
    match &assign.left {
        AssignmentTarget::AssignmentTargetIdentifier(id) => {
            ASSIGNMENT_SINK_IDENTIFIERS_NAV.contains(&id.name.as_str())
                && rhs_is_javascript_url(&assign.right)
        }
        AssignmentTarget::StaticMemberExpression(m) => {
            let name = m.property.name.as_str();
            if ASSIGNMENT_SINK_PROPERTIES_HTML.contains(&name) {
                return true;
            }
            if ASSIGNMENT_SINK_PROPERTIES_NAV.contains(&name) {
                return rhs_is_javascript_url(&assign.right);
            }
            false
        }
        AssignmentTarget::ComputedMemberExpression(m) => {
            if let Expression::StringLiteral(lit) = &m.expression {
                let name = lit.value.as_str();
                if ASSIGNMENT_SINK_PROPERTIES_HTML.contains(&name) {
                    return true;
                }
                if ASSIGNMENT_SINK_PROPERTIES_NAV.contains(&name) {
                    return rhs_is_javascript_url(&assign.right);
                }
            }
            false
        }
        _ => false,
    }
}

/// The string that `expr` stands for, if it is made of literals: `"al" + `ert``.
fn constant_string<'a>(expr: &Expression<'a>) -> Option<std::borrow::Cow<'a, str>> {
    match expr {
        Expression::StringLiteral(lit) => Some(lit.value.as_str().into()),
        Expression::TemplateLiteral(lit) if lit.expressions.is_empty() => {
            Some(lit.quasis.first()?.value.cooked?.as_str().into())
        }
        Expression::ParenthesizedExpression(p) => constant_string(&p.expression),
        // `/al/.source`, which needs no quote.
        Expression::StaticMemberExpression(m) if m.property.name == "source" => {
            let Expression::RegExpLiteral(lit) = &m.object else {
                return None;
            };
            Some(lit.regex.pattern.text.as_str().into())
        }
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            Some((constant_string(&b.left)?.into_owned() + &constant_string(&b.right)?).into())
        }
        _ => None,
    }
}

fn callee_identifier_is_sink(callee: &Expression<'_>) -> bool {
    match callee {
        Expression::Identifier(id) => JS_SINK_NAMES.contains(&id.name.as_str()),
        Expression::StaticMemberExpression(member) => {
            JS_SINK_NAMES.contains(&member.property.name.as_str())
        }
        Expression::ComputedMemberExpression(member) => {
            // foo["alert"](1), foo["al" + "ert"](1): string-keyed dynamic dispatch
            if constant_string(&member.expression)
                .is_some_and(|name| JS_SINK_NAMES.contains(&&*name))
            {
                return true;
            }
            // [alert][0](1) — array-then-index bypass: object is an
            // ArrayExpression whose first element is a sink identifier and
            // the indexer is the literal numeric 0.
            if let Expression::ArrayExpression(arr) = &member.object
                && let Expression::NumericLiteral(num) = &member.expression
                && num.value == 0.0
                && let Some(first) = arr.elements.first()
                && let Some(first_expr) = first.as_expression()
                && callee_identifier_is_sink(first_expr)
            {
                return true;
            }
            false
        }
        Expression::ParenthesizedExpression(p) => callee_identifier_is_sink(&p.expression),
        // (0,alert)(1) / (_,alert)(1) — comma-operator bypass: only the last
        // expression in the sequence determines the call target.
        Expression::SequenceExpression(seq) => seq
            .expressions
            .last()
            .is_some_and(callee_identifier_is_sink),
        _ => false,
    }
}

/// `window.eval(…)` is the global; `calc.eval(…)` / `timer.setTimeout(…)` are
/// some library's method and do not run their string argument as JavaScript.
/// Chains of globals count too (`window.top.eval`, `document.defaultView`).
/// Recognizes explicit globals. Alias resolution requires binding information.
fn is_global_object(expr: &Expression<'_>) -> bool {
    const GLOBALS: &[&str] = &["window", "self", "globalThis", "top", "parent", "frames"];
    match expr {
        Expression::Identifier(id) => GLOBALS.contains(&id.name.as_str()),
        Expression::StaticMemberExpression(m) => {
            let prop = m.property.name.as_str();
            (GLOBALS.contains(&prop) && is_global_object(&m.object))
                || (prop == "defaultView"
                    && matches!(&m.object, Expression::Identifier(id) if id.name == "document"))
        }
        Expression::ParenthesizedExpression(p) => is_global_object(&p.expression),
        _ => false,
    }
}

fn callee_matches_name(callee: &Expression<'_>, name: &str) -> bool {
    match callee {
        Expression::Identifier(id) => id.name.as_str() == name,
        Expression::StaticMemberExpression(m) => {
            m.property.name.as_str() == name && is_global_object(&m.object)
        }
        Expression::ComputedMemberExpression(m) => {
            constant_string(&m.expression).is_some_and(|key| key == name)
                && is_global_object(&m.object)
        }
        Expression::ParenthesizedExpression(p) => callee_matches_name(&p.expression, name),
        _ => false,
    }
}

fn expr_is_location_object(expr: &Expression<'_>) -> bool {
    match expr {
        Expression::Identifier(id) => id.name.as_str() == "location",
        Expression::StaticMemberExpression(m) => m.property.name.as_str() == "location",
        Expression::ComputedMemberExpression(m) => {
            if let Expression::StringLiteral(lit) = &m.expression {
                lit.value.as_str() == "location"
            } else {
                false
            }
        }
        Expression::ParenthesizedExpression(p) => expr_is_location_object(&p.expression),
        _ => false,
    }
}

fn callee_is_location_nav_call(callee: &Expression<'_>) -> bool {
    let method = match callee {
        Expression::StaticMemberExpression(m) => m.property.name.as_str(),
        Expression::ComputedMemberExpression(m) => {
            if let Expression::StringLiteral(lit) = &m.expression {
                lit.value.as_str()
            } else {
                return false;
            }
        }
        _ => return false,
    };
    if method != "replace" && method != "assign" {
        return false;
    }
    match callee {
        Expression::StaticMemberExpression(m) => expr_is_location_object(&m.object),
        Expression::ComputedMemberExpression(m) => expr_is_location_object(&m.object),
        _ => false,
    }
}

fn assign_target_is_location_or_href(target: &AssignmentTarget<'_>) -> bool {
    match target {
        AssignmentTarget::AssignmentTargetIdentifier(id) => id.name.as_str() == "location",
        AssignmentTarget::StaticMemberExpression(m) => {
            let name = m.property.name.as_str();
            name == "location" || name == "href"
        }
        AssignmentTarget::ComputedMemberExpression(m) => {
            if let Expression::StringLiteral(lit) = &m.expression {
                let name = lit.value.as_str();
                name == "location" || name == "href"
            } else {
                false
            }
        }
        _ => false,
    }
}

fn collect_addition_leaves<'a>(expr: &'a Expression<'a>, leaves: &mut Vec<&'a Expression<'a>>) {
    match expr {
        Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
            collect_addition_leaves(&b.left, leaves);
            collect_addition_leaves(&b.right, leaves);
        }
        Expression::ParenthesizedExpression(p) => {
            collect_addition_leaves(&p.expression, leaves);
        }
        other => leaves.push(other),
    }
}

/// Parses a string literal's contents found during a walk. Not routed through
/// [`guarded_parse`]: it only runs inside a walk that is already guarded, and
/// `inner_src` is a substring of that walked source, so it inherits its length
/// bound and its stack. What it costs the parser [`may_parse_within`] checks.
fn try_parse_exec_sink_code(
    inner_src: &str,
    code_offset: u32,
    out: &mut Vec<(u32, u32)>,
    strings: &mut Vec<(u32, u32)>,
) -> bool {
    if !may_parse_within(inner_src) {
        return false;
    }
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, inner_src, SourceType::script()).parse();
    if !ret.errors.is_empty() {
        return false;
    }
    let mut inner_sinks = Vec::new();
    let mut inner_strings = Vec::new();
    for stmt in &ret.program.body {
        gather_sink_spans_in_statement(stmt, inner_src, &mut inner_sinks, &mut inner_strings);
    }
    for (s, e) in inner_sinks {
        out.push((code_offset + s, code_offset + e));
    }
    for (s, e) in inner_strings {
        strings.push((code_offset + s, code_offset + e));
    }
    true
}

/// Prefix bytes one concatenation may have re-read by [`prefix_is_code`]. The
/// prefix is read from its start for every literal, so `eval("a;"+"a;"+…)`
/// costs the square of its length.
const MAX_PREFIX_RESCAN_BYTES: usize = 256 * 1024;

/// The concatenated literals before this one leave the code at a position
/// where the next literal is parsed as code: not inside a string, and not
/// inside a comment (`eval("/*" + "…" + "*/")`). Past the rescan budget the
/// answer is "no", which only leaves the literal read as a plain string.
fn prefix_is_code(accumulated: &str, rescanned: &mut usize) -> bool {
    *rescanned += accumulated.len();
    *rescanned <= MAX_PREFIX_RESCAN_BYTES
        && crate::payload::js_breakout::ends_in_js_code(accumulated)
}

fn process_exec_sink_expression(
    expr: &Expression<'_>,
    script_src: &str,
    is_javascript_url: bool,
    out: &mut Vec<(u32, u32)>,
    strings: &mut Vec<(u32, u32)>,
) {
    let mut leaves = Vec::new();
    collect_addition_leaves(expr, &mut leaves);

    let mut accumulated = String::new();
    let mut rescanned = 0usize;
    let mut saw_js_protocol = !is_javascript_url;

    for leaf in leaves {
        match leaf {
            Expression::StringLiteral(lit) => {
                let lit_start = lit.span.start;
                let lit_end = lit.span.end;
                if lit_end <= lit_start + 1 {
                    accumulated.push_str(&lit.value);
                    continue;
                }

                let lit_val = &lit.value;
                let mut parsed_as_code = false;

                if is_javascript_url {
                    if !saw_js_protocol {
                        let trimmed = lit_val.trim_start();
                        if trimmed.len() >= 11
                            && trimmed.as_bytes()[..11].eq_ignore_ascii_case(b"javascript:")
                        {
                            saw_js_protocol = true;
                            if let Some(colon_pos) = lit_val.find(':') {
                                let code_offset = lit_start + 1 + (colon_pos as u32) + 1;
                                let inner_code_end = lit_end - 1;
                                if inner_code_end > code_offset {
                                    let inner_src =
                                        &script_src[code_offset as usize..inner_code_end as usize];
                                    parsed_as_code = try_parse_exec_sink_code(
                                        inner_src,
                                        code_offset,
                                        out,
                                        strings,
                                    );
                                }
                                accumulated.push_str(&lit_val[colon_pos + 1..]);
                            } else {
                                accumulated.push_str(lit_val);
                            }
                        } else {
                            accumulated.push_str(lit_val);
                        }
                    } else {
                        if prefix_is_code(&accumulated, &mut rescanned) {
                            let code_offset = lit_start + 1;
                            let inner_code_end = lit_end - 1;
                            if inner_code_end > code_offset {
                                let inner_src =
                                    &script_src[code_offset as usize..inner_code_end as usize];
                                parsed_as_code =
                                    try_parse_exec_sink_code(inner_src, code_offset, out, strings);
                            }
                        }
                        accumulated.push_str(lit_val);
                    }
                } else {
                    if prefix_is_code(&accumulated, &mut rescanned) {
                        let code_offset = lit_start + 1;
                        let inner_code_end = lit_end - 1;
                        if inner_code_end > code_offset {
                            let inner_src =
                                &script_src[code_offset as usize..inner_code_end as usize];
                            parsed_as_code =
                                try_parse_exec_sink_code(inner_src, code_offset, out, strings);
                        }
                    }
                    accumulated.push_str(lit_val);
                }

                if !parsed_as_code {
                    strings.push((lit_start, lit_end));
                }
            }
            other => {
                gather_sink_spans_in_expression(other, script_src, out, strings);
            }
        }
    }
}

/// Walk the AST once and accumulate every sink CallExpression / NewExpression
/// / TaggedTemplateExpression span and every StringLiteral span. Range filtering
/// happens at lookup time against the cached span list, so the heavy parse runs
/// at most once per distinct script body.
fn gather_sink_spans_in_statement(
    stmt: &Statement<'_>,
    script_src: &str,
    out: &mut Vec<(u32, u32)>,
    strings: &mut Vec<(u32, u32)>,
) {
    match stmt {
        Statement::ExpressionStatement(es) => {
            gather_sink_spans_in_expression(&es.expression, script_src, out, strings)
        }
        Statement::VariableDeclaration(decl) => {
            for d in &decl.declarations {
                if let Some(init) = &d.init {
                    gather_sink_spans_in_expression(init, script_src, out, strings);
                }
            }
        }
        Statement::BlockStatement(b) => {
            for s in &b.body {
                gather_sink_spans_in_statement(s, script_src, out, strings);
            }
        }
        Statement::IfStatement(s) => {
            gather_sink_spans_in_expression(&s.test, script_src, out, strings);
            gather_sink_spans_in_statement(&s.consequent, script_src, out, strings);
            if let Some(alt) = &s.alternate {
                gather_sink_spans_in_statement(alt, script_src, out, strings);
            }
        }
        Statement::ForStatement(s) => {
            if let Some(init) = &s.init {
                match init {
                    ForStatementInit::VariableDeclaration(decl) => {
                        for d in &decl.declarations {
                            if let Some(e) = &d.init {
                                gather_sink_spans_in_expression(e, script_src, out, strings);
                            }
                        }
                    }
                    expr => {
                        if let Some(e) = expr.as_expression() {
                            gather_sink_spans_in_expression(e, script_src, out, strings);
                        }
                    }
                }
            }
            if let Some(t) = &s.test {
                gather_sink_spans_in_expression(t, script_src, out, strings);
            }
            if let Some(u) = &s.update {
                gather_sink_spans_in_expression(u, script_src, out, strings);
            }
            gather_sink_spans_in_statement(&s.body, script_src, out, strings);
        }
        Statement::WhileStatement(s) => {
            gather_sink_spans_in_expression(&s.test, script_src, out, strings);
            gather_sink_spans_in_statement(&s.body, script_src, out, strings);
        }
        Statement::DoWhileStatement(s) => {
            gather_sink_spans_in_statement(&s.body, script_src, out, strings);
            gather_sink_spans_in_expression(&s.test, script_src, out, strings);
        }
        Statement::ReturnStatement(s) => {
            if let Some(arg) = &s.argument {
                gather_sink_spans_in_expression(arg, script_src, out, strings);
            }
        }
        Statement::FunctionDeclaration(f) => {
            if let Some(body) = &f.body {
                for s in &body.statements {
                    gather_sink_spans_in_statement(s, script_src, out, strings);
                }
            }
        }
        Statement::TryStatement(t) => {
            for s in &t.block.body {
                gather_sink_spans_in_statement(s, script_src, out, strings);
            }
            if let Some(handler) = &t.handler {
                for s in &handler.body.body {
                    gather_sink_spans_in_statement(s, script_src, out, strings);
                }
            }
            if let Some(finalizer) = &t.finalizer {
                for s in &finalizer.body {
                    gather_sink_spans_in_statement(s, script_src, out, strings);
                }
            }
        }
        Statement::SwitchStatement(s) => {
            gather_sink_spans_in_expression(&s.discriminant, script_src, out, strings);
            for case in &s.cases {
                if let Some(t) = &case.test {
                    gather_sink_spans_in_expression(t, script_src, out, strings);
                }
                for s in &case.consequent {
                    gather_sink_spans_in_statement(s, script_src, out, strings);
                }
            }
        }
        Statement::ForOfStatement(s) => {
            gather_for_left(&s.left, script_src, out, strings);
            gather_sink_spans_in_expression(&s.right, script_src, out, strings);
            gather_sink_spans_in_statement(&s.body, script_src, out, strings);
        }
        Statement::ForInStatement(s) => {
            gather_for_left(&s.left, script_src, out, strings);
            gather_sink_spans_in_expression(&s.right, script_src, out, strings);
            gather_sink_spans_in_statement(&s.body, script_src, out, strings);
        }
        Statement::WithStatement(s) => {
            gather_sink_spans_in_expression(&s.object, script_src, out, strings);
            gather_sink_spans_in_statement(&s.body, script_src, out, strings);
        }
        Statement::LabeledStatement(s) => {
            gather_sink_spans_in_statement(&s.body, script_src, out, strings)
        }
        Statement::ThrowStatement(s) => {
            if sets_dialog_as_error_handler(&s.argument, script_src.starts_with(HANDLER_PREFIX)) {
                push_span(out, s.argument.span());
            }
            gather_sink_spans_in_expression(&s.argument, script_src, out, strings)
        }
        _ => {}
    }
}

/// `throw onerror=alert,1`: a call that needs neither parentheses nor
/// backticks. The uncaught error runs the window's error handler, which the
/// thrown expression has just replaced.
///
/// In an `on*` attribute a bare `onerror` is the element's own property, which
/// an exception never reaches; there only `window.onerror` will do.
fn sets_dialog_as_error_handler(thrown: &Expression<'_>, in_handler: bool) -> bool {
    match thrown {
        Expression::SequenceExpression(seq) => seq
            .expressions
            .iter()
            .any(|e| sets_dialog_as_error_handler(e, in_handler)),
        Expression::ParenthesizedExpression(p) => {
            sets_dialog_as_error_handler(&p.expression, in_handler)
        }
        Expression::AssignmentExpression(a) => {
            callee_identifier_is_sink(&a.right)
                && match &a.left {
                    AssignmentTarget::AssignmentTargetIdentifier(id) => {
                        id.name == "onerror" && !in_handler
                    }
                    AssignmentTarget::StaticMemberExpression(m) => {
                        m.property.name == "onerror" && is_global_object(&m.object)
                    }
                    _ => false,
                }
        }
        _ => false,
    }
}

/// Whether handler code assigns to a bare `onerror`: see
/// [`sets_dialog_as_error_handler`].
fn sets_own_onerror(handler: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?:^|[^\w$.])onerror\s*=[^=]").expect("static regex"))
        .is_match(handler)
}

fn gather_for_left(
    left: &ForStatementLeft<'_>,
    script_src: &str,
    out: &mut Vec<(u32, u32)>,
    strings: &mut Vec<(u32, u32)>,
) {
    if let ForStatementLeft::VariableDeclaration(decl) = left {
        for d in &decl.declarations {
            if let Some(e) = &d.init {
                gather_sink_spans_in_expression(e, script_src, out, strings);
            }
        }
    }
}

/// Call / `new` arguments, including `...spread` ones (which
/// `Argument::as_expression` does not yield).
fn gather_arguments(
    args: &[Argument<'_>],
    script_src: &str,
    out: &mut Vec<(u32, u32)>,
    strings: &mut Vec<(u32, u32)>,
) {
    for arg in args {
        match arg {
            Argument::SpreadElement(s) => {
                gather_sink_spans_in_expression(&s.argument, script_src, out, strings)
            }
            _ => {
                if let Some(e) = arg.as_expression() {
                    gather_sink_spans_in_expression(e, script_src, out, strings);
                }
            }
        }
    }
}

fn push_span(out: &mut Vec<(u32, u32)>, span: oxc_span::Span) {
    out.push((span.start, span.end));
}

fn gather_sink_spans_in_expression(
    expr: &Expression<'_>,
    script_src: &str,
    out: &mut Vec<(u32, u32)>,
    strings: &mut Vec<(u32, u32)>,
) {
    // String literals are leaves — record their full source span (quotes
    // included, as produced by the oxc parser) so the lookup stage can
    // tell when a payload landed strictly inside a string and never
    // escaped its delimiters.
    if let Expression::StringLiteral(lit) = expr {
        push_span(strings, lit.span);
        return;
    }
    match expr {
        Expression::CallExpression(call) => {
            if callee_matches_name(&call.callee, "setTimeout")
                || callee_matches_name(&call.callee, "setInterval")
                || callee_matches_name(&call.callee, "eval")
            {
                if callee_is_js_sink(call) {
                    push_span(out, call.span());
                }
                gather_sink_spans_in_expression(&call.callee, script_src, out, strings);
                if let Some(first) = call.arguments.first() {
                    match first {
                        Argument::SpreadElement(s) => {
                            gather_sink_spans_in_expression(&s.argument, script_src, out, strings);
                        }
                        _ => {
                            if let Some(e) = first.as_expression() {
                                process_exec_sink_expression(e, script_src, false, out, strings);
                            }
                        }
                    }
                }
                if call.arguments.len() > 1 {
                    gather_arguments(&call.arguments[1..], script_src, out, strings);
                }
                return;
            }
            if callee_matches_name(&call.callee, "Function") {
                if callee_is_js_sink(call) {
                    push_span(out, call.span());
                }
                gather_sink_spans_in_expression(&call.callee, script_src, out, strings);
                for arg in &call.arguments {
                    match arg {
                        Argument::SpreadElement(s) => {
                            gather_sink_spans_in_expression(&s.argument, script_src, out, strings);
                        }
                        _ => {
                            if let Some(e) = arg.as_expression() {
                                process_exec_sink_expression(e, script_src, false, out, strings);
                            }
                        }
                    }
                }
                return;
            }
            if callee_is_location_nav_call(&call.callee) {
                gather_sink_spans_in_expression(&call.callee, script_src, out, strings);
                if let Some(first) = call.arguments.first() {
                    match first {
                        Argument::SpreadElement(s) => {
                            gather_sink_spans_in_expression(&s.argument, script_src, out, strings);
                        }
                        _ => {
                            if let Some(e) = first.as_expression() {
                                if rhs_is_javascript_url(e) {
                                    push_span(out, call.span());
                                    process_exec_sink_expression(e, script_src, true, out, strings);
                                } else {
                                    gather_sink_spans_in_expression(e, script_src, out, strings);
                                }
                            }
                        }
                    }
                }
                if call.arguments.len() > 1 {
                    gather_arguments(&call.arguments[1..], script_src, out, strings);
                }
                return;
            }

            if callee_is_js_sink(call) {
                push_span(out, call.span());
            }
            gather_sink_spans_in_expression(&call.callee, script_src, out, strings);
            gather_arguments(&call.arguments, script_src, out, strings);
        }
        Expression::TaggedTemplateExpression(t) => {
            if callee_identifier_is_sink(&t.tag) {
                push_span(out, t.span());
            }
            gather_sink_spans_in_expression(&t.tag, script_src, out, strings);
            for e in &t.quasi.expressions {
                gather_sink_spans_in_expression(e, script_src, out, strings);
            }
        }
        Expression::NewExpression(ne) => {
            if callee_matches_name(&ne.callee, "Function") {
                if callee_identifier_is_sink(&ne.callee) {
                    push_span(out, ne.span());
                }
                gather_sink_spans_in_expression(&ne.callee, script_src, out, strings);
                for arg in &ne.arguments {
                    match arg {
                        Argument::SpreadElement(s) => {
                            gather_sink_spans_in_expression(&s.argument, script_src, out, strings);
                        }
                        _ => {
                            if let Some(e) = arg.as_expression() {
                                process_exec_sink_expression(e, script_src, false, out, strings);
                            }
                        }
                    }
                }
                return;
            }
            if callee_identifier_is_sink(&ne.callee) {
                push_span(out, ne.span());
            }
            gather_sink_spans_in_expression(&ne.callee, script_src, out, strings);
            gather_arguments(&ne.arguments, script_src, out, strings);
        }
        Expression::AssignmentExpression(a) => {
            if assign_target_is_location_or_href(&a.left) && rhs_is_javascript_url(&a.right) {
                push_span(out, a.span());
                match &a.left {
                    AssignmentTarget::StaticMemberExpression(m) => {
                        gather_sink_spans_in_expression(&m.object, script_src, out, strings)
                    }
                    AssignmentTarget::ComputedMemberExpression(m) => {
                        gather_sink_spans_in_expression(&m.object, script_src, out, strings);
                        gather_sink_spans_in_expression(&m.expression, script_src, out, strings);
                    }
                    _ => {}
                }
                process_exec_sink_expression(&a.right, script_src, true, out, strings);
                return;
            }
            if assignment_is_sink(a) {
                push_span(out, a.span());
            }
            // The target's receiver is evaluated too:
            // `document.getElementById(X).style.display = …`, `window[X] = …`.
            match &a.left {
                AssignmentTarget::StaticMemberExpression(m) => {
                    gather_sink_spans_in_expression(&m.object, script_src, out, strings)
                }
                AssignmentTarget::ComputedMemberExpression(m) => {
                    gather_sink_spans_in_expression(&m.object, script_src, out, strings);
                    gather_sink_spans_in_expression(&m.expression, script_src, out, strings);
                }
                _ => {}
            }
            gather_sink_spans_in_expression(&a.right, script_src, out, strings);
        }
        Expression::AwaitExpression(a) => {
            gather_sink_spans_in_expression(&a.argument, script_src, out, strings)
        }
        Expression::YieldExpression(y) => {
            if let Some(arg) = &y.argument {
                gather_sink_spans_in_expression(arg, script_src, out, strings);
            }
        }
        Expression::SequenceExpression(s) => {
            for e in &s.expressions {
                gather_sink_spans_in_expression(e, script_src, out, strings);
            }
        }
        Expression::BinaryExpression(b) => {
            gather_sink_spans_in_expression(&b.left, script_src, out, strings);
            gather_sink_spans_in_expression(&b.right, script_src, out, strings);
        }
        Expression::LogicalExpression(l) => {
            gather_sink_spans_in_expression(&l.left, script_src, out, strings);
            gather_sink_spans_in_expression(&l.right, script_src, out, strings);
        }
        Expression::ConditionalExpression(c) => {
            gather_sink_spans_in_expression(&c.test, script_src, out, strings);
            gather_sink_spans_in_expression(&c.consequent, script_src, out, strings);
            gather_sink_spans_in_expression(&c.alternate, script_src, out, strings);
        }
        Expression::UnaryExpression(u) => {
            gather_sink_spans_in_expression(&u.argument, script_src, out, strings)
        }
        Expression::UpdateExpression(_) => {}
        Expression::ParenthesizedExpression(p) => {
            gather_sink_spans_in_expression(&p.expression, script_src, out, strings)
        }
        Expression::ArrayExpression(a) => {
            for el in &a.elements {
                match el {
                    ArrayExpressionElement::SpreadElement(s) => {
                        gather_sink_spans_in_expression(&s.argument, script_src, out, strings)
                    }
                    _ => {
                        if let Some(e) = el.as_expression() {
                            gather_sink_spans_in_expression(e, script_src, out, strings);
                        }
                    }
                }
            }
        }
        Expression::ObjectExpression(o) => {
            for prop in &o.properties {
                match prop {
                    ObjectPropertyKind::ObjectProperty(p) => {
                        if let Some(k) = p.key.as_expression() {
                            gather_sink_spans_in_expression(k, script_src, out, strings);
                        }
                        gather_sink_spans_in_expression(&p.value, script_src, out, strings);
                    }
                    ObjectPropertyKind::SpreadProperty(s) => {
                        gather_sink_spans_in_expression(&s.argument, script_src, out, strings)
                    }
                }
            }
        }
        Expression::TemplateLiteral(t) => {
            for e in &t.expressions {
                gather_sink_spans_in_expression(e, script_src, out, strings);
            }
        }
        Expression::ArrowFunctionExpression(f) => {
            for s in &f.body.statements {
                gather_sink_spans_in_statement(s, script_src, out, strings);
            }
        }
        Expression::FunctionExpression(f) => {
            if let Some(body) = &f.body {
                for s in &body.statements {
                    gather_sink_spans_in_statement(s, script_src, out, strings);
                }
            }
        }
        Expression::StaticMemberExpression(m) => {
            gather_sink_spans_in_expression(&m.object, script_src, out, strings)
        }
        Expression::ComputedMemberExpression(m) => {
            gather_sink_spans_in_expression(&m.object, script_src, out, strings);
            gather_sink_spans_in_expression(&m.expression, script_src, out, strings);
        }
        Expression::ChainExpression(c) => {
            if let ChainElement::CallExpression(call) = &c.expression {
                if callee_is_js_sink(call) {
                    push_span(out, call.span());
                }
                gather_sink_spans_in_expression(&call.callee, script_src, out, strings);
                gather_arguments(&call.arguments, script_src, out, strings);
            }
        }
        _ => {}
    }
}

/// True when *any* occurrence of `payload` within `src` introduces a JS sink
/// call. A benign in-string reflection (e.g. `var s = "…alert(1)…"`) can precede
/// the genuinely executable breakout occurrence in the same `<script>` block, so
/// every occurrence is checked — not just `find()`'s first, which downgraded a
/// real finding to Reflected.
pub(crate) fn script_payload_hits_sink(src: &str, payload: &str) -> bool {
    if payload.is_empty() {
        return false;
    }
    // Look the block up once, not per occurrence: the lookup hashes the whole
    // block, so per-occurrence lookups were O(occurrences × block).
    let mut occurrences = src.match_indices(payload).peekable();
    if occurrences.peek().is_none() {
        return false;
    }
    // Module first, then classic script — the same retry as
    // `ast_dom_analysis`: inline blocks and JSONP bodies are classic scripts,
    // and sloppy-only syntax (`<!--` comments, `with`) is a module parse error.
    let Some(spans) = script_spans(src) else {
        return false;
    };
    occurrences.any(|(start, _)| {
        let end = start + payload.len();
        spans.payload_range_hits_sink(start as u32, end as u32)
    })
}

/// The variable that the string literal starting at `lit_start` is assigned to
/// (`var q = "…"`, `q = "…"`), or an empty name if it is the first argument of a
/// `console.*` call. There a script only *keeps* the string.
///
/// Everything else is `None`, because the literal may be handed to something
/// that interprets it and the span index only knows the sinks it models: a
/// member assignment (`s.text = "…"`), any other call argument
/// (`$.globalEval("…")`, `el.setAttribute("onclick", "…")`,
/// `setTimeout.call(window, "…")`, `(0, eval)("…")`), a conditional or a
/// concatenation, an object property, a `return`.
///
/// Textual on purpose: it reads the bytes before the literal, so it needs no
/// knowledge of which callee names are dangerous.
fn variable_of_literal(src: &str, lit_start: usize) -> Option<&str> {
    let bytes = src.as_bytes();
    let skip_space_back = |mut i: usize| {
        while i > 0 && bytes[i - 1].is_ascii_whitespace() {
            i -= 1;
        }
        i
    };
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
    let i = skip_space_back(lit_start.min(bytes.len()));
    if i == 0 {
        return None;
    }
    match bytes[i - 1] {
        b'=' => {
            // `==`, `!=`, `<=`, `+=` and friends are not a plain assignment.
            if i >= 2 && !is_ident(bytes[i - 2]) && !bytes[i - 2].is_ascii_whitespace() {
                return None;
            }
            let name_end = skip_space_back(i - 1);
            let mut name_start = name_end;
            while name_start > 0 && is_ident(bytes[name_start - 1]) {
                name_start -= 1;
            }
            if name_start == name_end {
                return None;
            }
            // A member (`a.b = …`) is not a bare identifier.
            let before_name = skip_space_back(name_start);
            let member = before_name > 0 && bytes[before_name - 1] == b'.';
            (!member).then(|| &src[name_start..name_end])
        }
        b'(' => {
            let callee_end = skip_space_back(i - 1);
            let mut callee_start = callee_end;
            while callee_start > 0
                && (is_ident(bytes[callee_start - 1]) || bytes[callee_start - 1] == b'.')
            {
                callee_start -= 1;
            }
            src[callee_start..callee_end]
                .strip_prefix("console.")
                .filter(|method| !method.is_empty() && method.bytes().all(is_ident))
                .map(|_| "")
        }
        _ => None,
    }
}

/// Whether every occurrence of `text` in `block`, the body of an inline script, is
/// in a string literal that `is_kept` accepts, given its span, and that is outside
/// every sink call or sink assignment. The script assigns it to a variable or logs
/// it ([`variable_of_literal`]), and no sink of the page has that variable.
///
/// Stricter than "no sink call in the payload range": a block that does not
/// parse, an echo the walk did not see as a string (a comment, a template
/// literal, a position the walk does not descend into), and a literal passed
/// to anything answers `false`.
fn is_only_in_kept_strings(
    block: &str,
    text: &str,
    reaches_sink: impl Fn(&str) -> bool,
    is_kept: impl Fn(u32, u32) -> bool,
) -> bool {
    let spans = || script_spans(block);
    is_only_in_strings(block, text, (spans, 0), Sinks::Outside, |start, end| {
        variable_of_literal(block, start as usize).is_some_and(|name| !reaches_sink(name))
            && is_kept(start, end)
    })
}

/// Whether a string that is given to a sink counts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sinks {
    /// It has to be outside every sink.
    Outside,
    Unasked,
}

/// Whether every occurrence of `text` in `code` is in a string literal that `is_kept`
/// accepts, given its span in `code`. `spans` are those of `code` with `shift` bytes in front
/// of it.
fn is_only_in_strings(
    code: &str,
    text: &str,
    (spans, shift): (impl FnOnce() -> ParsedSpans, usize),
    sinks: Sinks,
    is_kept: impl Fn(u32, u32) -> bool,
) -> bool {
    if text.is_empty() || !code.contains(text) {
        return false;
    }
    let Some(spans) = spans() else {
        return false;
    };
    let shift = shift as u32;
    // A literal may have the text many times.
    let mut kept = None;
    code.match_indices(text).all(|(start, _)| {
        let start = start as u32 + shift;
        let end = start + text.len() as u32;
        if sinks == Sinks::Outside && spans.range_inside_sink(start, end) {
            return false;
        }
        let Some(literal) = spans.enclosing_string(start, end) else {
            return false;
        };
        kept == Some(literal) || {
            kept = Some(literal);
            literal.0 >= shift && is_kept(literal.0 - shift, literal.1 - shift)
        }
    })
}

/// Whether `code`, an attribute that a browser or a framework runs, has the payload in
/// string literals alone, and whole: the value of each that has `anchor`, a part of the
/// payload, has one of `variants`. What becomes of the string is not looked at.
/// It is not looked at either whether a sink gets it, if those are [`Sinks::Unasked`].
pub(crate) fn is_string_of_attribute(
    code: &str,
    anchor: &str,
    variants: &[String],
    sinks: Sinks,
) -> bool {
    let is_whole = |start: u32, end: u32| {
        let literal = code.get(start as usize..end as usize).unwrap_or_default();
        // The server took the quotes of the payload out, and the page has the same.
        variants.iter().any(|v| v == literal)
            || (literal.get(1..literal.len().saturating_sub(1)))
                .and_then(js_string_value)
                .is_some_and(|value| variants.iter().any(|v| value.contains(v.as_str())))
    };
    // `{ a: b }` is an object, and so is `a: b` in some.
    [("(", "\n)"), ("({", "\n})")].iter().any(|(open, close)| {
        let spans = || script_spans(&format!("{open}{code}{close}"));
        is_only_in_strings(code, anchor, (spans, open.len()), sinks, is_whole)
    }) || is_only_in_strings(
        code,
        anchor,
        (|| handler_spans(code), HANDLER_PREFIX.len()),
        sinks,
        is_whole,
    )
}

/// [`is_only_in_kept_strings`] for a `payload` that came back as it is.
pub(crate) fn echo_is_string_data(
    block: &str,
    payload: &str,
    reaches_sink: impl Fn(&str) -> bool,
) -> bool {
    is_only_in_kept_strings(block, payload, reaches_sink, |_, _| true)
}

/// [`is_only_in_kept_strings`] for `anchor`, a part of the payload, in literals
/// whose value has all of the payload: one of `variants`, escaped by the server
/// (`<\/script>`, `\u003csvg`, `\"`) and kept in one piece.
pub(crate) fn echo_is_escaped_string_data(
    block: &str,
    anchor: &str,
    variants: &[String],
    reaches_sink: impl Fn(&str) -> bool,
) -> bool {
    is_only_in_kept_strings(block, anchor, reaches_sink, |start, end| {
        block
            .get(start as usize + 1..(end as usize).saturating_sub(1))
            .and_then(js_string_value)
            .is_some_and(|value| variants.iter().any(|v| value.contains(v.as_str())))
    })
}

/// The variables of `block` that get a string literal with one of `variants` in its
/// value, whatever the server escaped for the string. `anchor` is a part of the
/// payload that is never escaped.
pub(crate) fn variables_with<'a>(
    block: &'a str,
    anchor: &str,
    variants: &[&str],
) -> impl Iterator<Item = &'a str> {
    let spans = script_spans(block);
    block.match_indices(anchor).filter_map(move |(at, found)| {
        let (start, end) = (at as u32, (at + found.len()) as u32);
        let (start, end) = spans.as_ref()?.enclosing_string(start, end)?;
        let (start, end) = (start as usize, end as usize);
        let value = js_string_value(block.get(start + 1..end.saturating_sub(1))?)?;
        let whole = variants.iter().any(|v| value.contains(v));
        variable_of_literal(block, start).filter(|name| whole && !name.is_empty())
    })
}

/// The value of a string literal, given what is between its quotes. `None` for an
/// escape that this does not read.
pub(crate) fn js_string_value(source: &str) -> Option<String> {
    let mut out = String::with_capacity(source.len());
    let mut chars = source.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let hex = |digits: Option<&str>| {
            digits
                .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                .and_then(char::from_u32)
        };
        match chars.next()? {
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            escape @ ('u' | 'x') => {
                let len = if escape == 'u' { 4 } else { 2 };
                let rest = chars.as_str();
                out.push(hex(rest.get(..len))?);
                chars = rest[len..].chars();
            }
            'b' | 'f' | 'v' | '0'..='9' => return None,
            literal => out.push(literal),
        }
    }
    Some(out)
}

/// True when `payload`, reflected into an inline `on*` handler body, produces a
/// JS sink call of its own — i.e. it broke out of any string literal the
/// server's template wrapped it in. `handler` is the attribute value as the
/// browser sees it (entities already decoded by the HTML parser).
///
/// The handler is parsed as a sloppy-mode function body, as the browser
/// compiles it, so a top-level `return` or a `with (…)` block in the server's
/// template does not read as a parse error.
pub(crate) fn handler_payload_hits_sink(handler: &str, payload: &str) -> bool {
    if payload.is_empty() {
        return false;
    }
    let mut occurrences = handler.match_indices(payload).peekable();
    if occurrences.peek().is_none() {
        return false;
    }
    let Some(spans) = handler_spans(handler) else {
        return false;
    };
    occurrences.any(|(start, _)| {
        let start = HANDLER_PREFIX.len() + start;
        let end = start + payload.len();
        spans.payload_range_hits_sink(start as u32, end as u32)
    })
}

const HANDLER_PREFIX: &str = "function __dlx_handler(){\n";

/// The spans of an `on*` handler's code, compiled as a browser does.
fn handler_spans(handler: &str) -> ParsedSpans {
    let src = format!("{HANDLER_PREFIX}{handler}\n}}");
    cached_parsed_spans(&src, SourceType::script())
}

/// The spans of a script's text. Module first, then classic script: see
/// [`script_payload_hits_sink`].
fn script_spans(source: &str) -> ParsedSpans {
    cached_parsed_spans(source, SourceType::default())
        .or_else(|| cached_parsed_spans(source, SourceType::script()))
}

/// Whether `handler`, an attribute value as the browser reads it, runs the
/// payload: it parses, and either holds one of `whole` (the payload's own
/// handler code, unchanged) or still calls a sink.
pub(crate) fn handler_runs<'a>(handler: &str, whole: impl IntoIterator<Item = &'a str>) -> bool {
    handler_spans(handler).is_some_and(|spans| {
        !spans.sinks.is_empty()
            || (whole.into_iter().any(|code| handler.contains(code)) && !sets_own_onerror(handler))
    })
}

/// [`handler_runs`] for the text of a `<script>` element. Nothing decodes the
/// references that are left in it: `'aler'+'t&#40;1&#41;'` never becomes a call.
pub(crate) fn script_runs<'a>(source: &str, whole: impl IntoIterator<Item = &'a str>) -> bool {
    let decoded = |code: &str| super::decode_html_entities(code) == code;
    script_spans(source).is_some_and(|spans| {
        !spans.sinks.is_empty()
            || whole
                .into_iter()
                .any(|code| source.contains(code) && decoded(code))
    })
}

/// Whether `source` is a script without a syntax error.
pub(crate) fn script_parses(source: &str) -> bool {
    script_spans(source).is_some()
}

/// Maximum body size (bytes) for which we attempt full-body JS parsing as a
/// JSONP-context fallback. Large transpiled bundles are skipped to keep
/// per-payload overhead bounded.
const JSONP_PARSE_MAX_BYTES: usize = 64 * 1024;

/// Check whether an entire response body served as JavaScript contains a
/// sink call introduced by `payload`. This is separate from HTML inline-script
/// checking: a raw JavaScript response only executes when used as a script
/// resource (the JSONP case), and must never be treated as markup.
pub(crate) fn has_javascript_body_evidence(payload: &str, body: &str) -> bool {
    payload_carries_js_sink(payload)
        && body.len() <= JSONP_PARSE_MAX_BYTES
        && script_payload_hits_sink(body, payload)
}

/// Check only executable inline script blocks in an HTML/XML document. The
/// raw-body fallback below is reserved for responses whose Content-Type says
/// JavaScript; text between HTML tags is not executable JavaScript.
pub(crate) fn has_inline_script_context_evidence(payload: &str, html: &str) -> bool {
    if !payload_carries_js_sink(payload) {
        return false;
    }
    script_blocks(html).any(|(open_tag, block)| {
        block.contains(payload)
            && open_tag_is_javascript(open_tag)
            && script_payload_hits_sink(block, payload)
    })
}

/// Public entry point: returns true when the payload, reflected inside any
/// `<script>` block of `html`, parses cleanly and produces a JS sink call
/// whose span sits inside the payload range.
///
/// Falls back to parsing the entire body as JavaScript when the response
/// contains no `<script>` blocks — this handles JSONP / pure-JS responses
/// where the payload is reflected as the callable identifier (e.g.
/// `callback=alert(1);foo` reflected as `alert(1);foo({…})`).
pub(crate) fn has_js_context_evidence(payload: &str, html: &str) -> bool {
    has_inline_script_context_evidence(payload, html)
        || (!script_block_re().is_match(html) && has_javascript_body_evidence(payload, html))
}

fn is_marker_in_exec_sink(script_src: &str, marker: &str) -> bool {
    guarded_parse(script_src, |types| {
        types
            .iter()
            .any(|source_type| marker_in_exec_sink_on_stack(script_src, *source_type, marker))
    })
    .unwrap_or(false)
}

fn marker_in_exec_sink_on_stack(script_src: &str, source_type: SourceType, marker: &str) -> bool {
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, script_src, source_type).parse();
    ret.errors.is_empty() && check_marker_in_statements(&ret.program.body, script_src, marker)
}

fn check_marker_in_statements(stmts: &[Statement<'_>], script_src: &str, marker: &str) -> bool {
    stmts
        .iter()
        .any(|s| check_marker_in_statement(s, script_src, marker))
}

fn check_marker_in_statement(stmt: &Statement<'_>, script_src: &str, marker: &str) -> bool {
    match stmt {
        Statement::ExpressionStatement(es) => {
            check_marker_in_expression(&es.expression, script_src, marker)
        }
        Statement::VariableDeclaration(decl) => decl.declarations.iter().any(|d| {
            d.init
                .as_ref()
                .is_some_and(|e| check_marker_in_expression(e, script_src, marker))
        }),
        Statement::BlockStatement(b) => check_marker_in_statements(&b.body, script_src, marker),
        Statement::IfStatement(s) => {
            check_marker_in_expression(&s.test, script_src, marker)
                || check_marker_in_statement(&s.consequent, script_src, marker)
                || s.alternate
                    .as_ref()
                    .is_some_and(|alt| check_marker_in_statement(alt, script_src, marker))
        }
        Statement::ForStatement(s) => {
            s.init.as_ref().is_some_and(|init| match init {
                ForStatementInit::VariableDeclaration(decl) => decl.declarations.iter().any(|d| {
                    d.init
                        .as_ref()
                        .is_some_and(|e| check_marker_in_expression(e, script_src, marker))
                }),
                expr => expr
                    .as_expression()
                    .is_some_and(|e| check_marker_in_expression(e, script_src, marker)),
            }) || s
                .test
                .as_ref()
                .is_some_and(|t| check_marker_in_expression(t, script_src, marker))
                || s.update
                    .as_ref()
                    .is_some_and(|u| check_marker_in_expression(u, script_src, marker))
                || check_marker_in_statement(&s.body, script_src, marker)
        }
        Statement::WhileStatement(s) => {
            check_marker_in_expression(&s.test, script_src, marker)
                || check_marker_in_statement(&s.body, script_src, marker)
        }
        Statement::DoWhileStatement(s) => {
            check_marker_in_statement(&s.body, script_src, marker)
                || check_marker_in_expression(&s.test, script_src, marker)
        }
        Statement::ReturnStatement(s) => s
            .argument
            .as_ref()
            .is_some_and(|arg| check_marker_in_expression(arg, script_src, marker)),
        Statement::FunctionDeclaration(f) => f
            .body
            .as_ref()
            .is_some_and(|body| check_marker_in_statements(&body.statements, script_src, marker)),
        Statement::TryStatement(t) => {
            check_marker_in_statements(&t.block.body, script_src, marker)
                || t.handler
                    .as_ref()
                    .is_some_and(|h| check_marker_in_statements(&h.body.body, script_src, marker))
                || t.finalizer
                    .as_ref()
                    .is_some_and(|f| check_marker_in_statements(&f.body, script_src, marker))
        }
        Statement::SwitchStatement(s) => {
            check_marker_in_expression(&s.discriminant, script_src, marker)
                || s.cases.iter().any(|c| {
                    c.test
                        .as_ref()
                        .is_some_and(|t| check_marker_in_expression(t, script_src, marker))
                        || check_marker_in_statements(&c.consequent, script_src, marker)
                })
        }
        _ => false,
    }
}

fn check_marker_in_expression(expr: &Expression<'_>, script_src: &str, marker: &str) -> bool {
    match expr {
        Expression::CallExpression(call) => {
            if callee_matches_name(&call.callee, "setTimeout")
                || callee_matches_name(&call.callee, "setInterval")
                || callee_matches_name(&call.callee, "eval")
            {
                if let Some(first) = call.arguments.first()
                    && let Some(e) = first.as_expression()
                    && check_exec_sink_candidate_for_marker(e, script_src, false, marker)
                {
                    return true;
                }
            } else if callee_matches_name(&call.callee, "Function") {
                for arg in &call.arguments {
                    if let Some(e) = arg.as_expression()
                        && check_exec_sink_candidate_for_marker(e, script_src, false, marker)
                    {
                        return true;
                    }
                }
            } else if callee_is_location_nav_call(&call.callee)
                && let Some(first) = call.arguments.first()
                && let Some(e) = first.as_expression()
                && rhs_is_javascript_url(e)
                && check_exec_sink_candidate_for_marker(e, script_src, true, marker)
            {
                return true;
            }
            check_marker_in_expression(&call.callee, script_src, marker)
                || call.arguments.iter().any(|arg| {
                    arg.as_expression()
                        .is_some_and(|e| check_marker_in_expression(e, script_src, marker))
                })
        }
        Expression::NewExpression(ne) => {
            if callee_matches_name(&ne.callee, "Function") {
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression()
                        && check_exec_sink_candidate_for_marker(e, script_src, false, marker)
                    {
                        return true;
                    }
                }
            }
            check_marker_in_expression(&ne.callee, script_src, marker)
                || ne.arguments.iter().any(|arg| {
                    arg.as_expression()
                        .is_some_and(|e| check_marker_in_expression(e, script_src, marker))
                })
        }
        Expression::AssignmentExpression(a) => {
            if assign_target_is_location_or_href(&a.left)
                && rhs_is_javascript_url(&a.right)
                && check_exec_sink_candidate_for_marker(&a.right, script_src, true, marker)
            {
                return true;
            }
            check_marker_in_expression(&a.right, script_src, marker)
        }
        Expression::BinaryExpression(b) => {
            check_marker_in_expression(&b.left, script_src, marker)
                || check_marker_in_expression(&b.right, script_src, marker)
        }
        Expression::ParenthesizedExpression(p) => {
            check_marker_in_expression(&p.expression, script_src, marker)
        }
        Expression::SequenceExpression(s) => s
            .expressions
            .iter()
            .any(|e| check_marker_in_expression(e, script_src, marker)),
        Expression::LogicalExpression(l) => {
            check_marker_in_expression(&l.left, script_src, marker)
                || check_marker_in_expression(&l.right, script_src, marker)
        }
        Expression::ConditionalExpression(c) => {
            check_marker_in_expression(&c.test, script_src, marker)
                || check_marker_in_expression(&c.consequent, script_src, marker)
                || check_marker_in_expression(&c.alternate, script_src, marker)
        }
        // `$(function(){ setTimeout("…") })`, `addEventListener("load", () => …)`.
        Expression::FunctionExpression(f) => f
            .body
            .as_ref()
            .is_some_and(|b| check_marker_in_statements(&b.statements, script_src, marker)),
        Expression::ArrowFunctionExpression(f) => {
            check_marker_in_statements(&f.body.statements, script_src, marker)
        }
        _ => false,
    }
}

fn check_exec_sink_candidate_for_marker(
    expr: &Expression<'_>,
    script_src: &str,
    is_javascript_url: bool,
    marker: &str,
) -> bool {
    let mut leaves = Vec::new();
    collect_addition_leaves(expr, &mut leaves);

    let mut accumulated = String::new();
    let mut rescanned = 0usize;
    let mut saw_js_protocol = !is_javascript_url;

    for leaf in leaves {
        if let Expression::StringLiteral(lit) = leaf {
            let lit_start = lit.span.start;
            let lit_end = lit.span.end;
            if lit_end <= lit_start + 1 {
                accumulated.push_str(&lit.value);
                continue;
            }
            let lit_val = &lit.value;
            let leaf_content = if (lit_start + 1) as usize <= (lit_end - 1) as usize
                && (lit_end - 1) as usize <= script_src.len()
            {
                &script_src[(lit_start + 1) as usize..(lit_end - 1) as usize]
            } else {
                lit_val.as_str()
            };

            if is_javascript_url {
                if !saw_js_protocol {
                    let trimmed = lit_val.trim_start();
                    if trimmed.len() >= 11
                        && trimmed.as_bytes()[..11].eq_ignore_ascii_case(b"javascript:")
                    {
                        saw_js_protocol = true;
                        if let Some(colon_pos) = lit_val.find(':') {
                            let after_colon = &lit_val[colon_pos + 1..];
                            if let Some(marker_idx) = after_colon.find(marker) {
                                let prefix = &after_colon[..marker_idx];
                                if prefix_is_code(prefix, &mut rescanned) {
                                    return true;
                                }
                            }
                            accumulated.push_str(after_colon);
                        } else {
                            accumulated.push_str(lit_val);
                        }
                    } else {
                        accumulated.push_str(lit_val);
                    }
                } else {
                    if let Some(marker_idx) = leaf_content.find(marker) {
                        let prefix = format!("{}{}", accumulated, &leaf_content[..marker_idx]);
                        if prefix_is_code(&prefix, &mut rescanned) {
                            return true;
                        }
                    }
                    accumulated.push_str(lit_val);
                }
            } else {
                if let Some(marker_idx) = leaf_content.find(marker) {
                    let prefix = format!("{}{}", accumulated, &leaf_content[..marker_idx]);
                    if prefix_is_code(&prefix, &mut rescanned) {
                        return true;
                    }
                }
                accumulated.push_str(lit_val);
            }
        }
    }
    false
}

/// Detect whether `marker` reflects inside a JavaScript code-execution sink
/// (e.g. `setTimeout("...", ...)` or `location = "javascript:..."`) in any
/// executable inline `<script>` block in `text`.
pub(crate) fn detect_js_exec_sink_with_marker(text: &str, marker: &str) -> bool {
    if marker.is_empty() || !text.contains(marker) {
        return false;
    }
    script_blocks(text).any(|(open_tag, block)| {
        block.contains(marker)
            && open_tag_is_javascript(open_tag)
            && is_marker_in_exec_sink(block, marker)
    })
}

/// Detect whether any default reflection marker reflects inside a JavaScript
/// code-execution sink in `text`.
pub(crate) fn detect_js_exec_sink(text: &str) -> bool {
    let inner = crate::scanning::markers::inner_marker();
    if text.contains(inner) {
        return detect_js_exec_sink_with_marker(text, inner);
    }
    let open = crate::scanning::markers::open_marker();
    detect_js_exec_sink_with_marker(text, open)
}

#[cfg(test)]
mod tests;
