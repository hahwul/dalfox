//! Which variables of a page's inline scripts a sink gets. A string that the server
//! writes into one of them is more than data.

use super::{SpanIndex, script_spans};
use crate::scanning::live_code::is_executable_url;
use regex::Regex;
use std::cmp::Reverse;
use std::collections::HashSet;
use std::sync::{Arc, LazyLock};

/// Longer sinks than this are left out: most of what they hold is not what they
/// write.
const MAX_SINK_LEN: usize = 4096;

/// A function with a word like this in its name makes a string harmless.
const ENCODER_WORDS: &[&str] = &["esc", "enc", "sanit", "purif"];

/// What stands before such a word when a name has no capitals.
const ENCODED_THINGS: &[&str] = &["html", "url", "uri", "xml", "json", "js", "attr"];

/// Sinks that run their argument as a script.
const CODE_CALLS: &[&str] = &["eval", "setTimeout", "setInterval", "Function"];

/// Sinks that show their argument as text.
const TEXT_CALLS: &[&str] = &["alert", "confirm", "prompt", "print"];

/// The inline scripts of a page.
pub(crate) struct PageSinks(Vec<Arc<SpanIndex>>);

/// The variables that the sinks of one script have as code, not in a string.
#[derive(Debug, Default, PartialEq)]
pub(super) struct SinkNames {
    /// For a sink that runs the text.
    code: HashSet<Box<str>>,
    /// For a sink that parses it as HTML.
    markup: HashSet<Box<str>>,
    /// For one that loads it.
    url: HashSet<Box<str>>,
    /// Parameters of functions: one with the name of a variable hides it.
    params: HashSet<Box<str>>,
}

/// What a sink could do with a value.
#[derive(Clone, Copy)]
pub(crate) struct Harm {
    markup: bool,
    url: bool,
}

impl Harm {
    pub(crate) fn of(forms: &[String]) -> Self {
        Self {
            markup: forms.iter().any(|form| form.contains('<')),
            url: forms.iter().any(|form| is_executable_url(form)),
        }
    }

    pub(crate) fn new(markup: bool, url: bool) -> Self {
        Self { markup, url }
    }
}

impl PageSinks {
    pub(crate) fn of<'a>(blocks: impl Iterator<Item = &'a str>) -> Self {
        let scripts = blocks.filter_map(|block| {
            let spans = script_spans(block)?;
            spans.names.get_or_init(|| SinkNames::of(block, &spans));
            Some(spans)
        });
        Self(scripts.collect())
    }

    /// Whether a sink that can do something with the value gets `variable`:
    /// `searchTerm` in `el.innerHTML = "Results for " + searchTerm`. Not if it goes
    /// through an encoder first.
    pub(crate) fn have(&self, variable: &str, harm: Harm) -> bool {
        self.0.iter().filter_map(|s| s.names.get()).any(|names| {
            names.code.contains(variable)
                || (harm.markup && names.markup.contains(variable))
                || (harm.url && names.url.contains(variable))
        })
    }

    /// Whether a sink that can do something with a value gets any variable.
    pub(crate) fn have_any(&self, harm: Harm) -> bool {
        self.0.iter().filter_map(|s| s.names.get()).any(|names| {
            !names.code.is_empty()
                || (harm.markup && !names.markup.is_empty())
                || (harm.url && !names.url.is_empty())
        })
    }

    /// Whether one of the scripts writes `variable` as HTML, and means the same
    /// variable by that name.
    pub(crate) fn write_as_markup(&self, variable: &str) -> bool {
        self.0
            .iter()
            .filter_map(|s| s.names.get())
            .any(|names| names.markup.contains(variable) && !names.params.contains(variable))
    }
}

impl SinkNames {
    fn of(block: &str, spans: &SpanIndex) -> Self {
        // `.html(…)` is not among the sinks of a payload, nor is `$(name)`, which
        // makes elements of a string that has a tag.
        static JQUERY: LazyLock<Regex> = LazyLock::new(|| {
            regex(concat!(
                r"\.(?:html|append|prepend|before|after|replaceWith)\s*(\([^;{}]{1,200})",
                r"|(?:^|[^\w$.])(?:\$|jQuery)\s*(\(\s*[\w$]+\s*\))",
            ))
        });
        // The start of the value decides what it loads.
        static LOADED: LazyLock<Regex> = LazyLock::new(|| {
            regex(concat!(
                r"\b(?:location|href|src|action)\s*=\s*([\w$.]+)",
                r"|\b(?:location\s*\.\s*(?:assign|replace)|open)\s*\(\s*([\w$.]+)",
            ))
        });
        static PARAMS: LazyLock<Regex> = LazyLock::new(|| {
            regex(concat!(
                r"\bfunction\b[\s\w$*]*\(([^()]*)\)",
                r"|\(([^()]*)\)\s*=>",
                r"|([\w$]+)\s*=>",
            ))
        });
        static ASSIGNED: LazyLock<Regex> =
            LazyLock::new(|| regex(r"([\w$]+)\s*=\s*([^=;\s][^;\n]{0,300})"));

        let mut names = Self::default();
        let mut sinks = spans.sinks.clone();
        sinks.sort_unstable_by_key(|&(start, end)| (start, Reverse(end)));
        // Up to where each kind is read: a sink may be in another one.
        let (mut code_end, mut markup_end) = (0, 0);
        for (start, end) in sinks {
            let Some(sink) = block.get(start as usize..end as usize) else {
                continue;
            };
            let head = sink.split(['(', '`']).next().unwrap_or_default();
            let callee = head.rsplit(|c| !is_ident(c)).find(|name| !name.is_empty());
            let is_one_of = |calls: &[&str]| callee.is_some_and(|name| calls.contains(&name));
            let runs_code = is_one_of(CODE_CALLS);
            let markup = !runs_code && MARKUP.is_match(sink);
            let (read_end, into) = match markup {
                true => (&mut markup_end, &mut names.markup),
                false => (&mut code_end, &mut names.code),
            };
            if end <= *read_end
                || sink.len() > MAX_SINK_LEN
                || is_one_of(TEXT_CALLS)
                || (runs_code && has_callback(sink, start, spans))
            {
                continue;
            }
            *read_end = end;
            read(sink, start, spans, into);
        }
        for call in JQUERY.captures_iter(block) {
            if let Some(args) = call.get(1).or(call.get(2)) {
                read(args.as_str(), args.start() as u32, spans, &mut names.markup);
            }
        }
        for load in LOADED.captures_iter(block) {
            if let Some(value) = load.get(1).or(load.get(2)) {
                read(value.as_str(), value.start() as u32, spans, &mut names.url);
            }
        }
        for function in PARAMS.captures_iter(block) {
            let list = function.iter().skip(1).flatten().next();
            let list = list.map_or("", |list| list.as_str());
            let params = list.split(|c| !is_ident(c)).filter(|name| !name.is_empty());
            names.params.extend(params.map(Box::from));
        }
        // `var html = "<b>" + searchTerm; el.innerHTML = html;`
        let (mut code, mut markup) = (HashSet::new(), HashSet::new());
        for assigned in ASSIGNED.captures_iter(block) {
            let (Some(name), Some(value)) = (assigned.get(1), assigned.get(2)) else {
                continue;
            };
            let at = value.start() as u32;
            if names.code.contains(name.as_str()) {
                read(value.as_str(), at, spans, &mut code);
            }
            if names.markup.contains(name.as_str()) {
                read(value.as_str(), at, spans, &mut markup);
            }
        }
        names.code.extend(code);
        names.markup.extend(markup);
        names
    }
}

static MARKUP: LazyLock<Regex> = LazyLock::new(|| {
    regex(concat!(
        r"\b(?:innerHTML|outerHTML|srcdoc|write|writeln|insertAdjacentHTML",
        r"|setHTMLUnsafe|parseHTMLUnsafe)\b"
    ))
});

/// Add the variables in `text`, which starts at `start` of the script.
fn read(text: &str, start: u32, spans: &SpanIndex, names: &mut HashSet<Box<str>>) {
    let mut at = 0;
    while let Some(found) = text[at..].find(is_ident) {
        let from = at + found;
        let name = &text[from..];
        let name = &name[..name.find(|c| !is_ident(c)).unwrap_or(name.len())];
        at = from + name.len();
        let before = text[..from].trim_end();
        let encoded = before
            .strip_suffix('(')
            .and_then(|callee| callee.rsplit(|c| !is_ident(c)).next())
            .is_some_and(is_encoder);
        let member = before.ends_with('.') && !before.ends_with("window.");
        if !encoded && !member && !in_string(start + from as u32, spans) {
            names.insert(name.into());
        }
    }
}

/// `setTimeout(function () { … })`: the function runs, not a string.
fn has_callback(sink: &str, start: u32, spans: &SpanIndex) -> bool {
    ["function", "=>"].iter().any(|word| {
        sink.match_indices(word)
            .any(|(at, _)| !in_string(start + at as u32, spans))
    })
}

fn in_string(at: u32, spans: &SpanIndex) -> bool {
    spans.enclosing_string(at, at).is_some()
}

fn is_encoder(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ENCODER_WORDS.iter().any(|word| {
        lower.match_indices(word).any(|(at, _)| {
            let starts_word = name[at..].starts_with(|c: char| c.is_ascii_uppercase())
                || !name[..at].ends_with(|c: char| c.is_ascii_lowercase());
            starts_word
                || ENCODED_THINGS
                    .iter()
                    .any(|thing| lower[..at].ends_with(thing))
        })
    })
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || c == '$'
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}
