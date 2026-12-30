//! Whether a payload that came back in code of an attribute is no more than data there:
//! `onclick="go('…')"`, `x-data="{ q: '…' }"`.
//!
//! It has to be in a string, whole, and nothing on the page may do something with that. For
//! a handler the scripts of the page are run to see ([`written_string::do_nothing`]). Of the
//! attributes that a framework reads, only the signs of a sink are known.

use super::{Echo, decode_html_entities, handlers_with, page_scripts, payload_anchor};
use crate::scanning::framework_code::open_string;
use crate::scanning::{js_context_verify as js, written_string};
use regex::Regex;
use std::cell::{Cell, OnceCell};
use std::sync::LazyLock;

/// Attributes of one page that are looked at. In more of them, a payload is not data.
const MAX_ATTRIBUTES: usize = 64;

/// Code of such attributes that is kept to look at, in bytes.
const MAX_CODE: usize = 256 << 10;

/// What [`Echo`] keeps of a page, once one attribute has asked for it.
#[derive(Default)]
pub(super) struct Known {
    handlers: OnceCell<bool>,
    page: OnceCell<PageFacts>,
    asked: Cell<usize>,
}

/// What the page may do with a string that is in an attribute of a framework.
struct PageFacts {
    /// Write it as HTML.
    writes: bool,
    /// Go to it, or load it.
    loads: bool,
    /// Run it as code.
    runs: bool,
    /// All that the page has in such attributes, but for the payload. `None` if that is much.
    code: Option<String>,
    sinks: js::PageSinks,
    /// It loads a script, which is not read.
    has_external: bool,
}

impl PageFacts {
    fn of(html: &str, variants: &[String]) -> Self {
        static WRITES: LazyLock<Regex> = LazyLock::new(|| {
            regex(
                r#"(?i)\b(?:x-html|v-html|ng-bind-html|hx-swap-oob)|[\s"'](?:v-bind|x-bind)?[:.]inner-?html|["'\s,{]html\s*:"#,
            )
        });
        // An address with a start of its own is none that runs: `:href="'/u/' + id"`.
        static LOADS: LazyLock<Regex> = LazyLock::new(|| {
            regex(concat!(
                r#"(?i)(?::|\bng-|\bv-bind:|\bx-bind:)(?:href|action|formaction|srcdoc)\s*=\s*["']?\s*(?:[\w$.({\[!]|`\$\{|``|'')"#,
                r#"|<(?:i?frame|script|embed|object)\b[^>]*(?::|\bng-)(?:src|data)\s*="#,
                r#"|["'\s,{](?:href|attr)["']?\s*:"#,
            ))
        });
        static EXTERNAL: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<script\b[^>]*\bsrc\s*="));
        static FRAMEWORK: LazyLock<Regex> = LazyLock::new(|| {
            regex(
                r#"(?i)[\s"'](?:x-|v-|ng-|hx-|data-bind|[:@])[\w.:-]*\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+))"#,
            )
        });
        let mut writes = WRITES.is_match(html);
        let mut loads = LOADS.is_match(html);
        // The page has a language of its own for what an attribute does.
        static CUSTOM: LazyLock<Regex> =
            LazyLock::new(|| regex(r"\.directive\s*\(|\bbindingHandlers\b"));
        let is_custom = CUSTOM.is_match(html);
        writes |= is_custom;
        loads |= is_custom;
        let mut runs = is_custom;
        let mut all = Some(String::new());
        for code in FRAMEWORK.captures_iter(html) {
            let Some(code) = code.get(1).or(code.get(2)).or(code.get(3)) else {
                continue;
            };
            let code = without(&decode_html_entities(code.as_str()), variants);
            writes |= writes_html(&code);
            loads |= goes_to_address(&code);
            runs |= code.contains("eval(") || code.contains("Function(");
            if let Some(own) = all.as_mut().filter(|all| all.len() < MAX_CODE) {
                own.push_str(&code);
                own.push('\n');
            } else {
                all = None;
            }
        }
        Self {
            writes,
            loads,
            runs,
            code: all,
            sinks: js::PageSinks::of(page_scripts(html)),
            has_external: EXTERNAL.is_match(html),
        }
    }
}

impl PageFacts {
    /// Whether an attribute gives the variable `key` to a function, which may do anything.
    fn hands_on(&self, key: &str) -> bool {
        static CALL: LazyLock<Regex> = LazyLock::new(|| regex(r"([\w$.]+)\s*\(([^()]*)\)"));
        /// These tell something of a value, or make a text of it.
        const HARMLESS: &[&str] = &[
            "if",
            "while",
            "switch",
            "encodeURIComponent",
            "encodeURI",
            "includes",
            "indexOf",
            "startsWith",
            "endsWith",
            "stringify",
            "String",
            "Number",
            "parseInt",
            "log",
            "gtag",
            "fbq",
        ];
        let Some(code) = &self.code else { return true };
        CALL.captures_iter(code).any(|call| {
            let name = call[1].rsplit('.').next().unwrap_or_default();
            !HARMLESS.contains(&name)
                // `fetch('/s?q=' + q)`
                && !(name == "fetch" && call[2].trim_start().starts_with(['\'', '"', '`']))
                && has_word(&call[2], key)
        })
    }
}

fn writes_html(code: &str) -> bool {
    static SINK: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"(?i)\b(?:innerhtml|outerhtml|insertadjacenthtml|srcdoc|write|writeln|eval|function)\b",
            r"|\.\s*(?:html|append|prepend|before|after|replacewith|wrap\w*)\s*\(|\$\s*\(",
        ))
    });
    SINK.is_match(code)
}

fn goes_to_address(code: &str) -> bool {
    static SINK: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?i)\b(?:location|open|navigate|assign|setattribute|attr|prop)\b|\b(?:href|src|action)\s*=[^=]",
        )
    });
    SINK.is_match(code)
}

/// Whether each handler that has the payload has it as text of a string that no script does
/// something with.
pub(super) fn is_data_in_handlers(echo: &Echo) -> bool {
    *echo.known.handlers.get_or_init(|| {
        let variants = echo.variants();
        let mut codes: Vec<String> = Vec::new();
        for (code, is_quoted) in handlers_with(echo.body, variants) {
            // A space ends the value of the others.
            if !is_quoted || codes.len() > MAX_ATTRIBUTES {
                return false;
            }
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        let Some(first) = codes.first() else {
            return false;
        };
        codes
            .iter()
            .all(|code| is_string_in_handler(code, variants))
            && do_nothing(echo, &[], first)
    })
}

/// Whether `code`, a handler, has the payload in a string, whole. An `alert('…')` shows it:
/// what others do with it is not told here.
pub(super) fn is_string_in_handler(code: &str, variants: &[String]) -> bool {
    let (text, _) = shown(code, variants);
    js::is_string_of_attribute(code, text, variants, js::Sinks::Unasked)
}

/// The same for `code`, the attribute `name` of an `element`, as a browser reads it.
pub(super) fn is_data_of_attribute(echo: &Echo, element: &str, name: &str, code: &str) -> bool {
    let known = &echo.known;
    known.asked.set(known.asked.get() + 1);
    if known.asked.get() > MAX_ATTRIBUTES {
        return false;
    }
    let variants = echo.variants();
    let (text, _) = shown(code, variants);
    if !js::is_string_of_attribute(code, text, variants, js::Sinks::Outside) {
        return false;
    }
    let page = known
        .page
        .get_or_init(|| PageFacts::of(echo.body, variants));
    // What the payload has is not of the page.
    let own = without(code, variants);
    let is_markup = variants.iter().any(|v| v.contains('<'));
    // Another payload has a scheme.
    let is_address = starts_string(code, variants);
    if is_markup && (page.writes || writes_html(&own))
        || is_address && (page.loads || goes_to_address(&own))
    {
        return false;
    }
    let key = key_of(code, text);
    if page.runs || key.is_some_and(|key| page.hands_on(key)) {
        return false;
    }
    // `<card :body="'…'">`: its template may be anywhere.
    if is_component(element) && page.has_external && !name.starts_with("x-") {
        return false;
    }
    let harm = js::Harm::new(is_markup, is_address);
    let has_sink = match key {
        Some(key) => page_scripts(echo.body).any(|script| has_word(script, key)),
        None => true,
    };
    if has_sink && page.sinks.have_any(harm) {
        return false;
    }
    if !own.contains('(') {
        return true;
    }
    // Something may be called with it.
    let code = match code.trim_start().chars().next() {
        _ if name.eq_ignore_ascii_case("data-bind") => format!("({{{code}\n}})"),
        Some('{' | '[') => format!("({code}\n)"),
        _ => code.to_string(),
    };
    do_nothing(echo, &[&code], &code)
}

/// Whether an `element` is none of HTML.
fn is_component(element: &str) -> bool {
    /// Those that are no place for markup.
    const OTHERS: &[&str] = &[
        "area", "audio", "br", "canvas", "col", "colgroup", "data", "datalist", "embed", "hr",
        "iframe", "img", "input", "link", "map", "meta", "meter", "noscript", "object", "optgroup",
        "option", "path", "picture", "progress", "select", "source", "style", "template",
        "textarea", "time", "title", "track", "u", "use", "var", "video", "wbr",
    ];
    let element = element.to_ascii_lowercase();
    element.contains('-')
        || !OTHERS.contains(&&*element)
            && !crate::scanning::ast_dom_analysis::is_markup_element_name(&element)
}

fn do_nothing(echo: &Echo, more: &[&str], code: &str) -> bool {
    let (marker, value) = shown(code, echo.variants());
    let is_shown_by = |page: &str| written_string::do_nothing(page, more, value, marker);
    // The files may have a library, of which not all is understood.
    is_shown_by(echo.body) || echo.whole().is_some_and(is_shown_by)
}

/// `code` without the payload.
fn without(code: &str, variants: &[String]) -> String {
    let mut own = code.to_string();
    for variant in variants.iter().filter(|v| !v.is_empty()) {
        if own.contains(variant.as_str()) {
            own = own.replace(variant.as_str(), "");
        }
    }
    own
}

/// What the payload is found by in `code`, and the variant of it that is there.
///
/// What the server escapes for the string is found by its anchor. A payload of references
/// alone has another one there than what they stand for.
fn shown<'v>(code: &str, variants: &'v [String]) -> (&'v str, &'v str) {
    let anchor = payload_anchor(variants);
    let whole = variants.iter().find(|v| code.contains(v.as_str()));
    let first = variants.first().map_or("", |v| v.as_str());
    // A word of the payload may be one of the page: `confirm('Delete …?')`. The rest of the
    // payload stands behind it only in a copy.
    let is_of_page = |whole: &str| {
        let call = whole.find(anchor).map(|at| &whole[at..]);
        // `confirm(1`
        let call = call.and_then(|call| call.get(..anchor.len() + 2));
        let own = without(code, variants);
        !own.contains(anchor) || call.is_some_and(|call| !own.contains(call))
    };
    match whole {
        Some(whole) if !code.contains(anchor) || is_of_page(whole) => {
            // Its quotes may be those of the page.
            let inner = ['"', '\'']
                .iter()
                .find_map(|&quote| whole.strip_prefix(quote)?.strip_suffix(quote))
                .filter(|inner| !inner.is_empty());
            let text = inner.unwrap_or(whole);
            (text, text)
        }
        whole => (anchor, whole.map_or(first, |v| v.as_str())),
    }
}

/// Whether the payload is where the scheme of an address would be, in a string of `code`.
fn starts_string(code: &str, variants: &[String]) -> bool {
    let (text, _) = shown(code, variants);
    let own = variants.iter().filter_map(|v| v.find(text)).max();
    code.match_indices(text).any(|(at, _)| {
        let start = open_string(&code[..at]).map(|(_, start)| start + 1);
        let lead = start.and_then(|start| js::js_string_value(&code[start..at]));
        let Some(lead) = lead else { return true };
        let before = lead.len().saturating_sub(own.unwrap_or(0));
        !lead
            .get(..before)
            .is_some_and(|lead| lead.contains(['/', '?', '#']))
    })
}

/// `q` of `{ q: '…' }`, for the string that has `text`.
fn key_of<'c>(code: &'c str, text: &str) -> Option<&'c str> {
    let (_, start) = open_string(&code[..code.find(text)?])?;
    let before = code[..start].trim_end();
    let before = before.strip_suffix([':', '='])?.trim_end();
    let before = before.trim_end_matches(['"', '\'']);
    let key = before.rsplit(|c| !is_name(c)).next()?;
    (!key.is_empty()).then_some(key)
}

fn has_word(script: &str, word: &str) -> bool {
    script.match_indices(word).any(|(at, _)| {
        !script[..at].ends_with(is_name) && !script[at + word.len()..].starts_with(is_name)
    })
}

fn is_name(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$')
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}
