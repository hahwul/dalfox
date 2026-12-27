//! Looks for a payload that a filter lets through which refuses a value as a whole.
//!
//! [`super::rewrite`] learns from what a filter makes of a payload. A WAF makes nothing of
//! it: it sends a page of its own, for one thing in the payload or another. So here each
//! answer is one bit, and what it says is spread over the words and signs of the value that
//! got it: if a value passes, all of them pass, and if it is refused, one of them is to
//! blame, most likely one that others were refused with as well. What is asked next is the
//! payload that is least likely to be refused then. It is made of a frame, which leads to
//! where code runs, and a call. Each is asked for on its own too, with a harmless word for
//! the other, as few payloads tell which of the two was refused.

use super::js_context_verify::without_escapes;
use super::rewrite::{Asking, Way, in_references};
use super::xss_common::apply_custom_alert_substitution;
use super::*;
use crate::scanning::check_dom_verification::DomVerifyEvidenceOutcome;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Values that are sent at most.
const QUESTIONS: usize = 100;

/// Values that are sent at a time. More of them would be asked for before the answers to
/// the others are known.
const AT_ONCE: usize = 4;

/// Whole payloads are asked for at first: most filters let one of them through.
const WHOLE_FIRST: usize = 4;

/// Frames, and calls, that are put together for the next question.
const BEST: usize = 12;

/// Payloads that came back and did not run. The place is not what it was taken for.
const IN_VAIN: usize = 3;

/// Payloads of the catalog that are kept, to begin with what is known of the filter.
pub(super) const REMEMBERED: usize = 16;

const QUOTES: [char; 2] = ['"', '\''];

/// Stands for the other part of a payload.
pub(super) const HARMLESS: &str = "zq7";

/// How the browser reads what stands in a frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reads {
    /// With its character references decoded.
    Markup,
    Script,
    /// As a part of an expression.
    Expression,
}

/// Frames that a filter is likely to have one rule for. While none is known to pass, one of
/// each kind is asked for in turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Style {
    Handler,
    /// White space before the `=`.
    SpacedHandler,
    /// Behind an attribute with a `>`, where many a pattern takes the tag to end.
    HiddenHandler,
    Link,
    /// With something in the scheme that the browser drops or decodes.
    BrokenLink,
    LinkInReferences,
    Script,
    Code,
}

#[derive(Clone, Debug)]
struct Frame {
    before: String,
    after: String,
    reads: Reads,
    style: Style,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Expression,
    Statement,
    /// Only where references are decoded.
    References,
}

const CALLS: &[(&str, Kind)] = &[
    ("alert(1)", Kind::Expression),
    ("confirm(1)", Kind::Expression),
    ("prompt(1)", Kind::Expression),
    ("print()", Kind::Expression),
    ("alert`1`", Kind::Expression),
    ("prompt`1`", Kind::Expression),
    ("(alert)(1)", Kind::Expression),
    ("(confirm)`1`", Kind::Expression),
    ("alert?.(1)", Kind::Expression),
    ("alert/**/(1)", Kind::Expression),
    ("alert(/1/)", Kind::Expression),
    ("[1].find(alert)", Kind::Expression),
    ("[1].map(confirm)", Kind::Expression),
    ("self[`al`+`ert`](1)", Kind::Expression),
    ("top[`al`+`ert`]`1`", Kind::Expression),
    ("top[`al`+`\\ert`](1)", Kind::Expression),
    ("frames[`con`+`firm`](1)", Kind::Expression),
    ("self[/al/.source+/ert/.source](1)", Kind::Expression),
    ("self[`\\x61lert`](1)", Kind::Expression),
    ("globalThis[`\\x61lert`]?.(1)", Kind::Expression),
    ("\\u0061lert(1)", Kind::Expression),
    ("\\u{61}lert(1)", Kind::Expression),
    ("\\u{61}lert`1`", Kind::Expression),
    ("\\u{61}lert?.(1)", Kind::Expression),
    ("(\\u{70}rint)()", Kind::Expression),
    ("parent.alert(1)", Kind::Expression),
    ("setTimeout`alert\\x281\\x29`", Kind::Expression),
    // The `onerror` of a handler is that of its element.
    ("throw/x/,parent.onerror=alert,1", Kind::Statement),
    ("&#97;lert(1)", Kind::References),
    ("alert&#40;1&#41;", Kind::References),
    ("alert&lpar;1&rpar;", Kind::References),
    ("al&#x65;rt&lpar;1&rpar;", Kind::References),
    ("alert&grave;1&grave;", Kind::References),
    ("\\u{61}lert&lpar;1&rpar;", Kind::References),
    (
        "self[&grave;al&grave;+&grave;ert&grave;]&lpar;1&rpar;",
        Kind::References,
    ),
    ("&lpar;alert&rpar;&lpar;1&rpar;", Kind::References),
    ("print&lpar;&rpar;", Kind::References),
];

/// Calls that are written in numeric references from end to end as well.
const IN_REFERENCES: &[&str] = &["alert(1)", "self[`al`+`ert`](1)", "\\u{61}lert?.(1)"];

/// Elements, what they need for it, and a handler that they call.
const ELEMENTS: &[(&str, &[&str], &str)] = &[
    ("svg", &[], "onload"),
    ("img", &["src"], "onerror"),
    ("details", &["open"], "ontoggle"),
    ("video", &["src"], "onerror"),
    ("audio", &["src"], "onerror"),
    ("iframe", &[], "onload"),
    ("style", &[], "onload"),
    ("body", &[], "onpageshow"),
    ("input", &["autofocus"], "onfocus"),
    ("select", &["autofocus"], "onfocus"),
    ("button", &["autofocus"], "onfocusin"),
    ("x", &["autofocus", "tabindex=1"], "onfocusin"),
    (
        "x",
        &["style=display:block;content-visibility:auto"],
        "oncontentvisibilityautostatechange",
    ),
    ("x", &[], "onclick"),
    ("x", &[], "onmouseover"),
    ("x", &[], "onpointerenter"),
    ("x", &[], "onpointerrawupdate"),
    ("x", &[], "onauxclick"),
    ("x", &[], "onwheel"),
    ("a", &[], "onauxclick"),
];

/// What a tag that the value is in needs for a handler, and the handler.
const HANDLERS: &[(&str, &str)] = &[
    ("", "onclick"),
    ("", "onmouseover"),
    ("", "onpointerenter"),
    ("", "onpointerrawupdate"),
    ("", "onauxclick"),
    ("", "onwheel"),
    ("autofocus", "onfocus"),
    ("autofocus", "onfocusin"),
    (
        "style=content-visibility:auto",
        "oncontentvisibilityautostatechange",
    ),
    ("accesskey=x", "onclick"),
];

/// What may stand between two attributes.
const SEPARATORS: &[&str] = &[" ", "/", "\n", "\x0c"];

/// The same with an attribute that has a `>` in it.
const WITH_AN_END: &[&str] = &["/x=\">\"/", "\nx='>'\n"];

/// The same with one that has a quote where a pattern looks for white space.
const WITH_A_QUOTE: &[&str] = &[" x=''", "/x=\"\""];

const SCHEMES: &[(&str, Style)] = &[
    ("javascript:", Style::Link),
    ("JaVaScRiPt:", Style::Link),
    ("java\tscript:", Style::BrokenLink),
    ("java&#9;script:", Style::BrokenLink),
    ("java&Tab;script&colon;", Style::BrokenLink),
    ("&#106;avascript:", Style::BrokenLink),
    ("javascript&colon;", Style::BrokenLink),
    ("java&NewLine;script&colon;", Style::BrokenLink),
    ("\x01javascript:", Style::BrokenLink),
];

const LINKS: &[(&str, &str, &str)] = &[
    ("<a", "href", ">x"),
    ("<form><button", "formaction", ">x"),
    ("<iframe", "src", ">"),
];

const SCRIPTS: &[(&str, &str)] = &[
    ("<script>", "</script>"),
    ("<ScRiPt>", "</ScRiPt>"),
    ("<script\n>", "</script>"),
    ("<script/x>", "</script>"),
    ("<script x=\">\">", "</script>"),
];

/// Operators around a call behind the end of a string. `true` for a quote behind the
/// second one, which opens the rest of the string again.
const OPERATORS: &[(&str, &str, Reads)] = &[
    ("-", "-", Reads::Expression),
    ("+", "+", Reads::Expression),
    ("*", "*", Reads::Expression),
    ("^", "^", Reads::Expression),
    ("||", "||", Reads::Expression),
    ("[", "]+", Reads::Expression),
    (" in[", "]+", Reads::Expression),
];

/// Statements behind the end of a string, and what hides the rest of the line.
const STATEMENTS: &[(&str, &str)] = &[(";", "//"), ("\n", "//"), (";", "<!--")];

fn mixed_case(text: &str) -> String {
    let letters = text.chars().enumerate();
    letters
        .map(|(at, c)| {
            if at % 2 == 1 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

/// `attribute` for a tag with `separator` in it: without quotes, a value goes on behind a `/`.
fn attribute(attribute: &str, separator: char, quote: char) -> String {
    match attribute.split_once('=') {
        Some((name, value)) if separator == '/' => format!("{name}={quote}{value}{quote}"),
        _ => attribute.to_string(),
    }
}

/// An element with a handler, a link or a script, behind `closer`.
fn add_elements(closer: &str, frames: &mut Vec<Frame>) {
    // The page may count them.
    let quote = if closer.starts_with('\'') { '\'' } else { '"' };
    let separators = SEPARATORS.iter().map(|separator| (*separator, false));
    let hidden = WITH_AN_END.iter().chain(WITH_A_QUOTE);
    let separators = separators.chain(hidden.map(|separator| (*separator, true)));
    for (separator, is_hidden) in separators {
        let first = separator.chars().next().unwrap_or(' ');
        for (tag, needs, handler) in ELEMENTS {
            let needs = needs.iter().map(|need| attribute(need, first, '\''));
            let needs: String = needs.map(|need| format!("{first}{need}")).collect();
            for (assign, is_mixed, quoted) in WRITTEN {
                let (tag, handler) = match is_mixed {
                    true => (mixed_case(tag), mixed_case(handler)),
                    false => (tag.to_string(), handler.to_string()),
                };
                let quote = if *quoted {
                    quote.to_string()
                } else {
                    String::new()
                };
                frames.push(Frame {
                    before: format!("{closer}<{tag}{needs}{separator}{handler}{assign}{quote}"),
                    after: format!("{quote}>"),
                    reads: Reads::Markup,
                    style: match (is_hidden, *assign) {
                        (true, _) => Style::HiddenHandler,
                        (false, "=") => Style::Handler,
                        _ => Style::SpacedHandler,
                    },
                });
            }
        }
    }
    let class = crate::scanning::markers::class_marker();
    let in_references = in_references("javascript:");
    let schemes = SCHEMES.iter().copied();
    let schemes = schemes.chain([(in_references.as_str(), Style::LinkInReferences)]);
    for (scheme, style) in schemes {
        for separator in SEPARATORS {
            for (assign, (tag, name, end)) in ["=", " ="]
                .iter()
                .flat_map(|a| LINKS.iter().map(move |l| (a, l)))
            {
                // Without quotes, a `/` is a part of the address, and white space ends it.
                let takes_bare = *separator != "/" && !scheme.contains(char::is_whitespace);
                let quotes = [Some(quote), None];
                for quote in quotes.iter().filter(|quote| quote.is_some() || takes_bare) {
                    let quote = quote.map(String::from).unwrap_or_default();
                    frames.push(Frame {
                        before: format!("{closer}{tag}{separator}{name}{assign}{quote}{scheme}"),
                        after: format!("{quote}{separator}class={quote}{class}{quote}{end}"),
                        reads: Reads::Markup,
                        style,
                    });
                }
            }
        }
    }
    for (start, end) in SCRIPTS {
        for (svg, reads) in [("", Reads::Script), ("<svg>", Reads::Markup)] {
            frames.push(Frame {
                before: format!("{closer}{svg}{start}"),
                after: end.to_string(),
                reads,
                style: Style::Script,
            });
        }
    }
}

/// How a handler is written: what is behind its name, whether in mixed case, and whether
/// with quotes around the code.
const WRITTEN: &[(&str, bool, bool)] = &[
    ("=", false, false),
    ("=", false, true),
    ("=", true, false),
    ("=", true, true),
    (" =", false, false),
    (" =", false, true),
    (" =", true, false),
    (" =", true, true),
    ("\n=", false, false),
];

/// A handler for the tag that the value is in, behind `quote`: a space if it has none.
fn add_handlers(quote: char, frames: &mut Vec<Frame>) {
    let is_bare = quote == ' ';
    let inner = if quote == '"' { '\'' } else { '"' };
    let lead = if is_bare { 'x' } else { quote };
    // Behind a value without quotes, a `/` is a part of it.
    let separators = SEPARATORS.iter().filter(|s| !is_bare || **s != "/");
    for separator in separators {
        let first = separator.chars().next().unwrap_or(' ');
        for (need, handler) in HANDLERS {
            let need = match need.is_empty() {
                true => String::new(),
                false => format!("{}{separator}", attribute(need, first, inner)),
            };
            for (assign, is_mixed, quoted) in WRITTEN {
                let handler = match is_mixed {
                    true => mixed_case(handler),
                    false => handler.to_string(),
                };
                let around = if *quoted {
                    inner.to_string()
                } else {
                    String::new()
                };
                let end = match (is_bare, *separator, quoted) {
                    (true, ..) => separator.to_string(),
                    // It would be a part of the code.
                    (false, "/", false) => "//".to_string(),
                    _ => format!("{separator}x={quote}"),
                };
                frames.push(Frame {
                    before: format!("{lead}{separator}{need}{handler}{assign}{around}"),
                    after: format!("{around}{end}"),
                    reads: Reads::Markup,
                    style: Style::Handler,
                });
            }
        }
    }
}

/// Code behind the end of a string, or between `before` and `after` where the value is in
/// none.
fn add_code(before: &str, after: &str, frames: &mut Vec<Frame>) {
    let mut add = |before: String, after: String, reads| {
        frames.push(Frame {
            before,
            after,
            reads,
            style: Style::Code,
        });
    };
    let quote = before.chars().next().filter(|c| matches!(c, '"' | '\''));
    let Some(quote) = quote else {
        add(before.to_string(), after.to_string(), Reads::Expression);
        if before == "${" {
            add("${[".to_string(), "]}".to_string(), Reads::Expression);
            add("`-".to_string(), "-`".to_string(), Reads::Expression);
            add("`;".to_string(), "//".to_string(), Reads::Script);
        }
        return;
    };
    for (left, right, reads) in OPERATORS {
        add(format!("{quote}{left}"), format!("{right}{quote}"), *reads);
    }
    for (left, right) in STATEMENTS {
        add(format!("{quote}{left}"), right.to_string(), Reads::Script);
    }
    add(format!("{quote};"), format!(";{quote}"), Reads::Script);
}

/// What `closer` may be written as.
fn closers(closer: &str) -> Vec<String> {
    let mut all = vec![closer.to_string()];
    if closer == "-->" {
        all.push("--!>".to_string());
    }
    if let Some(name) = closer.strip_prefix("</").and_then(|c| c.strip_suffix('>'))
        && name.chars().all(|c| c.is_ascii_alphanumeric())
    {
        all.push(format!("</{name}/x>"));
        all.push(format!("</{}>", mixed_case(name)));
    }
    all
}

/// Every frame for the place that `ways` lead out of, `closer` being what an element needs
/// in front.
fn frames(ways: &[Way], closer: &str) -> Vec<Frame> {
    let mut frames = Vec::new();
    for way in ways {
        match way {
            Way::Element => {
                for closer in closers(closer) {
                    add_elements(&closer, &mut frames);
                }
            }
            Way::Handler(quote) => add_handlers(*quote, &mut frames),
            Way::Code(before, after) => add_code(before, after, &mut frames),
            Way::Address => {
                let in_references = in_references("javascript:");
                let schemes = SCHEMES.iter().copied();
                let schemes = schemes.chain([(in_references.as_str(), Style::LinkInReferences)]);
                frames.extend(schemes.map(|(scheme, style)| Frame {
                    before: scheme.to_string(),
                    after: String::new(),
                    reads: Reads::Markup,
                    style,
                }));
            }
        }
    }
    frames
}

/// Every call as `change` makes it.
fn calls_with(change: impl Fn(String) -> String) -> Vec<(String, Kind)> {
    let written = IN_REFERENCES
        .iter()
        .map(|call| (in_references(call), Kind::References));
    let calls = CALLS.iter().map(|(call, kind)| (call.to_string(), *kind));
    let calls = calls.chain(written);
    calls.map(|(call, kind)| (change(call), kind)).collect()
}

/// `call` with the value that the operator wants to see in it.
fn with_operator_value(call: String, args: &EngineOptions) -> String {
    const ARGUMENTS: [&str; 7] = [
        "(1)",
        "`1`",
        "&lpar;1&rpar;",
        "&#40;1&#41;",
        "&grave;1&grave;",
        "\\x281\\x29",
        "[1]",
    ];
    let known = apply_custom_alert_substitution(vec!["alert(1)".to_string()], args).concat();
    let value = known.trim_start_matches("alert(").trim_end_matches(')');
    let argument = ARGUMENTS.iter().find(|argument| call.contains(**argument));
    match argument.filter(|_| value != "1") {
        Some(argument) => call.replace(argument, &argument.replacen('1', value, 1)),
        None => call,
    }
}

impl Frame {
    fn takes(&self, kind: Kind) -> bool {
        match self.reads {
            Reads::Markup => true,
            Reads::Script => kind != Kind::References,
            Reads::Expression => kind == Kind::Expression,
        }
    }

    fn around(&self, code: &str) -> String {
        format!("{}{code}{}", self.before, self.after)
    }
}

/// What a pattern may look at in a text, by its number in [`Model`].
type Traits = Vec<u32>;

/// What is known of a filter, and what is taken to be likely.
#[derive(Default)]
struct Model {
    ids: HashMap<u64, u32>,
    /// How likely it is that a filter looks for it, before anything is known.
    prior: Vec<f64>,
    /// The same with the answers so far. Nothing for what passed.
    blame: Vec<f64>,
    passes: Vec<bool>,
    refused: Vec<Traits>,
}

/// A word, a run of white space or a sign, and the class that a pattern may name it by.
struct Token<'a> {
    text: &'a str,
    class: Option<&'static str>,
}

impl Token<'_> {
    fn is_word(&self) -> bool {
        self.text.len() > 1
            && self
                .text
                .starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
    }

    /// Its text and its class.
    fn names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.text).chain(self.class)
    }
}

/// `text`, which is in lower case, in pieces.
fn tokens(text: &str) -> Vec<Token<'_>> {
    let kind = |c: char| match c {
        _ if c.is_ascii_alphanumeric() || matches!(c, '_' | '$') => 0,
        _ if c.is_ascii_whitespace() => 1,
        _ => 2,
    };
    let mut pieces: Vec<&str> = Vec::new();
    let mut start = 0;
    for (at, c) in text.char_indices() {
        let last = text[start..at].chars().next_back();
        let goes_on = last.is_some_and(|last| kind(last) == kind(c) && kind(c) != 2);
        if at > start && !goes_on {
            pieces.push(&text[start..at]);
            start = at;
        }
    }
    pieces.extend(Some(&text[start..]).filter(|rest| !rest.is_empty()));
    let class = |at: usize| {
        let (piece, next) = (pieces[at], pieces.get(at + 1).copied());
        let is_name = piece.starts_with(|c: char| c.is_ascii_alphabetic());
        match piece {
            _ if live_code::is_handler_name(piece) && piece.len() > 4 => Some("on*"),
            _ if piece.starts_with(|c: char| c.is_ascii_whitespace()) => Some("space"),
            _ if at > 0 && pieces[at - 1] == "<" => Some("tag"),
            _ if is_name && matches!(next, Some("(" | "`")) => Some("call"),
            _ => None,
        }
    };
    (0..pieces.len())
        .map(|at| Token {
            text: pieces[at],
            class: class(at),
        })
        .collect()
}

impl Model {
    fn id(&mut self, key: impl Hash, prior: f64, out: &mut Traits) {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        let next = self.prior.len() as u32;
        let id = *self.ids.entry(hasher.finish()).or_insert(next);
        if id == next {
            self.prior.push(prior);
            self.blame.push(prior);
            self.passes.push(false);
        }
        out.push(id);
    }

    /// What a pattern may look at in `text`, as it is sent and with its escapes decoded.
    fn traits(&mut self, text: &str) -> Traits {
        const WORD: f64 = 0.1;
        const SIGN: f64 = 0.02;
        const PAIR: f64 = 0.03;
        let decoded = without_escapes(&decode_html_entities(text)).to_ascii_lowercase();
        let text = text.to_ascii_lowercase();
        let mut out = Traits::new();
        let views = [(&text, 1.0), (&decoded, 0.6)];
        let views = views.iter().take(1 + usize::from(decoded != text));
        for (view, (text, share)) in views.enumerate() {
            let tokens = tokens(text);
            for (at, token) in tokens.iter().enumerate() {
                for name in token.names() {
                    let is_word = token.is_word() && name == token.text || name == "on*";
                    let prior = if is_word { WORD } else { SIGN };
                    self.id((view, name), prior * share, &mut out);
                }
                let Some(before) = at.checked_sub(1).map(|at| &tokens[at]) else {
                    continue;
                };
                for left in before.names() {
                    for right in token.names() {
                        self.id((view, left, right), PAIR * share, &mut out);
                    }
                }
                if before.class == Some("on*") && at > 1 {
                    let short = |token: &Token| token.class.unwrap_or(token.text).to_string();
                    let key = (view, short(&tokens[at - 2]), "on*", short(token));
                    self.id(key, PAIR * share, &mut out);
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// The logarithm of how likely it is that a value with `traits` passes. Less for one
    /// that has much of what the filter is `asked` at the same time.
    fn chance(&self, traits: &Traits, asked: &HashSet<u32>) -> f64 {
        let each = traits.iter().map(|&id| {
            let blame = self.blame[id as usize];
            let again = match asked.contains(&id) {
                true => blame / (blame + 0.05),
                false => 0.0,
            };
            (1.0 - blame).ln() - again
        });
        each.sum()
    }

    fn note(&mut self, traits: Traits, passes: bool) {
        if !passes {
            self.refused.push(traits);
            return;
        }
        for id in traits {
            self.passes[id as usize] = true;
        }
    }

    /// Spread the blame for all that was refused over what it had. A few rounds, as each
    /// takes from the others what one of them explains.
    fn learn(&mut self) {
        const ROUNDS: usize = 8;
        const WEIGHT_OF_PRIOR: f64 = 0.1;
        const MOST: f64 = 0.98;
        self.blame.clone_from(&self.prior);
        for (blame, _) in (self.blame.iter_mut().zip(&self.passes)).filter(|(_, passes)| **passes) {
            *blame = 0.0;
        }
        let mut times = vec![0u32; self.prior.len()];
        for &id in self.refused.iter().flatten() {
            times[id as usize] += 1;
        }
        for _ in 0..ROUNDS {
            let mut share = vec![0.0; self.prior.len()];
            for traits in &self.refused {
                let passes = traits.iter().map(|&id| 1.0 - self.blame[id as usize]);
                let refused = 1.0 - passes.product::<f64>();
                if refused > 0.0 {
                    for &id in traits {
                        share[id as usize] += (self.blame[id as usize] / refused).min(1.0);
                    }
                }
            }
            for (id, &times) in times.iter().enumerate() {
                if times > 0 && !self.passes[id] {
                    let sum = self.prior[id] * WEIGHT_OF_PRIOR + share[id];
                    self.blame[id] = (sum / (WEIGHT_OF_PRIOR + f64::from(times))).min(MOST);
                }
            }
        }
    }
}

/// What a value is that was asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Asked {
    Payload,
    /// A frame around a harmless word.
    Frame(Style),
    /// A call behind one.
    Call,
}

/// A value to ask for.
struct Question {
    asked: Asked,
    text: String,
    traits: Traits,
}

/// A part of a payload.
struct Part {
    text: String,
    traits: Traits,
    chance: f64,
}

/// The payloads that may be asked for, and what is known of the filter.
struct Search {
    frames: Vec<Frame>,
    calls: Vec<(String, Kind)>,
    model: Model,
    /// Each frame around a harmless word, and each call behind one.
    parts: [Vec<Part>; 2],
    sent: HashSet<String>,
    /// How many frames, and calls, passed on their own.
    passed: [usize; 2],
    /// How many frames of a style were refused.
    refused_styles: HashMap<Style, usize>,
    limit: Option<usize>,
}

impl Search {
    /// `None` if the server changes a sign that every payload needs. `keeps` tells which it
    /// leaves as they are.
    fn new(
        mut frames: Vec<Frame>,
        calls: Vec<(String, Kind)>,
        keeps: impl Fn(char) -> bool,
        limit: Option<usize>,
    ) -> Option<Self> {
        let is_kept = |text: &str| text.chars().all(&keeps);
        frames.retain(|frame| is_kept(&frame.before) && is_kept(&frame.after));
        let mut calls = calls;
        calls.retain(|(call, _)| is_kept(call));
        if frames.is_empty() || calls.is_empty() {
            return None;
        }
        let mut model = Model::default();
        let mut part = |text: String| Part {
            traits: model.traits(&text),
            text,
            chance: 0.0,
        };
        let of_frames = frames.iter().map(|frame| part(frame.around(HARMLESS)));
        let of_frames = of_frames.collect();
        let of_calls = calls
            .iter()
            .map(|(call, _)| part(format!("{HARMLESS} {call}")));
        let of_calls = of_calls.collect();
        Some(Self {
            frames,
            calls,
            model,
            parts: [of_frames, of_calls],
            sent: HashSet::new(),
            passed: [0; 2],
            refused_styles: HashMap::new(),
            limit,
        })
    }

    /// The filter refused `value`, which was sent before.
    fn refused_before(&mut self, value: &str) {
        let traits = self.model.traits(value);
        self.model.note(traits, false);
    }

    /// Drop the frames that begin with one of `refused`. `false` if none is left.
    fn drop_closers(&mut self, refused: &[String]) -> bool {
        self.drop_frames(|frame| refused.iter().any(|end| frame.before.starts_with(end)))
    }

    /// Drop the frames that run nothing in the tag that the value is in. `false` if none is
    /// left.
    fn drop_dead(&mut self, tag: &DeadEnd) -> bool {
        self.drop_frames(|frame| {
            let payload = frame.around("alert(1)");
            !dead_end::may_bring_a_tag(&payload) && tag.runs_nothing(&payload)
        })
    }

    /// The page has a `\` in front of each quote. The first one ends the value that it is in
    /// all the same, and no other one is of use.
    fn keep_to_one_quote(&mut self) {
        self.drop_frames(|frame| frame.before.chars().skip(1).any(|c| QUOTES.contains(&c)));
        for (frame, part) in self.frames.iter_mut().zip(&mut self.parts[0]) {
            // The one of the page may stand alone behind white space.
            if let Some(after) = frame.after.strip_suffix(QUOTES) {
                frame.after = after.trim_end_matches("x=").to_string();
                part.text = frame.around(HARMLESS);
                part.traits = self.model.traits(&part.text);
            }
        }
    }

    fn drop_frames(&mut self, is_useless: impl Fn(&Frame) -> bool) -> bool {
        let keeps: Vec<bool> = self.frames.iter().map(|frame| !is_useless(frame)).collect();
        let mut kept = keeps.iter();
        self.frames.retain(|_| *kept.next().unwrap_or(&true));
        let mut kept = keeps.iter();
        self.parts[0].retain(|_| *kept.next().unwrap_or(&true));
        !self.frames.is_empty()
    }

    /// What the question number `at` is to be about.
    fn next_kind(&self, at: usize) -> Asked {
        let [frames, calls] = self.passed;
        match at % AT_ONCE {
            _ if at < WHOLE_FIRST => Asked::Payload,
            // A payload has no chance while there is no frame for it.
            2 if frames == 0 && calls == 0 => Asked::Call,
            3 if frames == 0 && at < WHOLE_FIRST * 4 => Asked::Payload,
            _ if frames == 0 => Asked::Frame(Style::Handler),
            1 if frames < 2 => Asked::Frame(Style::Handler),
            2 if calls < 2 => Asked::Call,
            _ => Asked::Payload,
        }
    }

    /// The best next questions, `sent` having been asked.
    fn next(&mut self, sent: usize, count: usize) -> Vec<Question> {
        self.model.learn();
        let none = HashSet::new();
        for part in self.parts.iter_mut().flatten() {
            part.chance = self.model.chance(&part.traits, &none);
        }
        let [frames, calls] = [0, 1].map(|which: usize| {
            let parts = &self.parts[which];
            let mut order: Vec<usize> = (0..parts.len()).collect();
            order.sort_by(|&a, &b| parts[b].chance.total_cmp(&parts[a].chance));
            order
        });
        let mut payloads: Option<Vec<Question>> = None;
        let mut asked = HashSet::new();
        let mut out: Vec<Question> = Vec::new();
        for at in sent..sent + count {
            let kind = self.next_kind(at);
            let question = match kind {
                Asked::Payload => {
                    let pool = payloads.get_or_insert_with(|| self.payloads(&frames, &calls));
                    let chances = pool.iter().map(|q| self.model.chance(&q.traits, &asked));
                    let best = chances.enumerate().max_by(|a, b| a.1.total_cmp(&b.1));
                    best.map(|(at, _)| pool.swap_remove(at))
                }
                Asked::Frame(_) => self.next_frame(&frames, &asked, self.passed[0] == 0),
                Asked::Call => self.best_part(1, calls.iter().copied(), &asked),
            };
            let Some(question) = question else {
                continue;
            };
            asked.extend(question.traits.iter().copied());
            self.sent.insert(question.text.clone());
            if let Asked::Frame(style) = question.asked {
                *self.refused_styles.entry(style).or_default() += 1;
            }
            out.push(question);
        }
        out
    }

    /// The frame to ask for next, of the style that was asked for least if they take turns.
    fn next_frame(
        &self,
        frames: &[usize],
        asked: &HashSet<u32>,
        take_turns: bool,
    ) -> Option<Question> {
        let times = |at: usize| {
            let style = self.frames[at].style;
            self.refused_styles.get(&style).copied().unwrap_or(0)
        };
        let is_new = |at: &usize| !self.sent.contains(&self.parts[0][*at].text);
        let left = || frames.iter().copied().filter(is_new);
        let least = left().map(times).min()?;
        let turn = left().filter(|&at| !take_turns || times(at) == least);
        self.best_part(0, turn.take(2 * BEST), asked)
    }

    /// The best of the frames (0) or calls (1) at `places`.
    fn best_part(
        &self,
        which: usize,
        places: impl Iterator<Item = usize>,
        asked: &HashSet<u32>,
    ) -> Option<Question> {
        let new = places.filter(|&at| !self.sent.contains(&self.parts[which][at].text));
        let chances = new.map(|at| (at, self.model.chance(&self.parts[which][at].traits, asked)));
        let (at, _) = chances.max_by(|a, b| a.1.total_cmp(&b.1))?;
        Some(Question {
            asked: match which {
                0 => Asked::Frame(self.frames[at].style),
                _ => Asked::Call,
            },
            text: self.parts[which][at].text.clone(),
            traits: self.parts[which][at].traits.clone(),
        })
    }

    /// The best frames with the best calls.
    fn payloads(&mut self, frames: &[usize], calls: &[usize]) -> Vec<Question> {
        let mut out = Vec::new();
        let mut used = 0;
        for &frame in frames {
            let before = out.len();
            let calls = calls.iter().map(|&at| &self.calls[at]);
            let fitting = calls.filter(|(_, kind)| self.frames[frame].takes(*kind));
            for (call, _) in fitting.take(BEST) {
                let text = self.frames[frame].around(call);
                let is_short = self.limit.is_none_or(|limit| text.len() <= limit);
                if is_short && !self.sent.contains(&text) {
                    out.push(Question {
                        asked: Asked::Payload,
                        traits: self.model.traits(&text),
                        text,
                    });
                }
            }
            used += usize::from(out.len() > before);
            if used == BEST {
                break;
            }
        }
        // What is new in them has no blame yet, but a prior.
        out
    }

    /// Fold in the answer to `question`.
    fn note(&mut self, question: Question, passes: bool) {
        if passes {
            match question.asked {
                Asked::Frame(_) => self.passed[0] += 1,
                Asked::Call => self.passed[1] += 1,
                Asked::Payload => {}
            }
        }
        self.model.note(question.traits, passes);
    }
}

/// The answer to a question.
enum Answer {
    Runs(Box<DomVerifyEvidenceOutcome>),
    Passes,
    Refused,
}

impl ScanWorkerCtx {
    /// Look for a payload that the filter of `asking` lets through and that runs in the place
    /// that `ways` lead out of. `refused` are values that it did not let through. `Err` with
    /// whether there is likely none: not if the place is another one.
    pub(super) async fn search_around(
        &self,
        asking: &Asking<'_>,
        ways: &[Way],
        closer: &str,
        limit: Option<usize>,
        refused: &[String],
    ) -> Result<(Payload, DomVerifyEvidenceOutcome), bool> {
        let param = asking.param;
        let changed = param.filter.iter().flat_map(|filter| {
            let changed = [&filter.encoded, &filter.escaped, &filter.blocked];
            changed.into_iter().flatten().copied()
        });
        let changed: Vec<char> = changed.collect();
        // No header takes them.
        let in_header = param.location == crate::parameter_analysis::Location::Header;
        let keeps = |c: char| !changed.contains(&c) && !(in_header && c.is_ascii_control());
        // With what the operator wants in it.
        let calls = calls_with(|call| with_operator_value(call, &self.args));
        let frames = frames(ways, closer);
        let mut search = Search::new(frames, calls, keeps, limit).ok_or(true)?;
        for value in refused {
            search.refused_before(value);
        }
        let at_once = self.request_concurrency().min(AT_ONCE);
        let (mut sent, mut in_vain) = (0, 0);
        let mut knows_tag = false;
        let mut ends = match closer.is_empty() {
            true => Vec::new(),
            false => closers(closer),
        };
        while sent < QUESTIONS && in_vain < IN_VAIN && !self.cancelled() {
            if sent >= WHOLE_FIRST * 2 && search.passed[0] == 0 && !ends.is_empty() {
                // All of them may be refused for what leads out of the place.
                let mut refused = Vec::new();
                for end in std::mem::take(&mut ends) {
                    let question = format!("{end}{HARMLESS}");
                    let page = self.page_for(param, question.clone(), asking.waf_streak);
                    let passes = page.await.contains(&question);
                    let traits = search.model.traits(&question);
                    search.model.note(traits, passes);
                    sent += 1;
                    if !passes {
                        refused.push(end);
                    }
                }
                crate::dbg_log!("param {}: {refused:?} lead nowhere", param.name);
                if !search.drop_closers(&refused) {
                    return Err(true);
                }
            }
            let questions = search.next(sent, at_once.min(QUESTIONS - sent));
            sent += at_once;
            if questions.is_empty() {
                // Those of another kind may be left.
                match sent < WHOLE_FIRST * 2 {
                    true => continue,
                    false => break,
                }
            }
            let answers = questions
                .iter()
                .map(|question| self.answer(asking, question));
            let answers = futures::future::join_all(answers).await;
            for (question, answer) in questions.into_iter().zip(answers) {
                let is_payload = question.asked == Asked::Payload;
                let passes = !matches!(answer, Answer::Refused);
                crate::dbg_log!(
                    "param {}: {:?} {}",
                    param.name,
                    question.text,
                    if passes { "passes" } else { "is refused" }
                );
                if let Answer::Runs(verdict) = answer {
                    return Ok((Payload::new(question.text), *verdict));
                }
                if is_payload && passes {
                    in_vain += 1;
                    if !std::mem::replace(&mut knows_tag, true) {
                        // Most events never reach a tag that is not shown.
                        let page = self.page_for(param, question.text.clone(), asking.waf_streak);
                        let page = page.await;
                        sent += 1;
                        if let Some(tag) = DeadEnd::of(&question.text, &page, 200) {
                            in_vain = 0;
                            if !search.drop_dead(&tag) {
                                return Err(true);
                            }
                        }
                        // The quote ends the value, but one with a `\` ends nothing else.
                        let slashed = format!("\\{}", question.text);
                        if question.text.starts_with(QUOTES) && page.contains(&slashed) {
                            search.keep_to_one_quote();
                        }
                    }
                }
                search.note(question, passes);
            }
        }
        Err(in_vain < IN_VAIN)
    }

    async fn answer(&self, asking: &Asking<'_>, question: &Question) -> Answer {
        let text = question.text.as_str();
        if question.asked != Asked::Payload {
            let page = self.page_for(asking.param, text.to_string(), asking.waf_streak);
            return match page.await.contains(text) {
                true => Answer::Passes,
                false => Answer::Refused,
            };
        }
        match self.prove(asking, text, text).await {
            Ok(verdict) => Answer::Runs(Box::new(verdict)),
            Err(true) => Answer::Passes,
            Err(false) => Answer::Refused,
        }
    }
}

#[cfg(test)]
mod tests;
