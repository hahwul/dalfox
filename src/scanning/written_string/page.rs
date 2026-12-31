//! What the scripts of a page do with a value that it shows them, in one of their strings or
//! in an element that they read: whether they go to it, run it, or write it as HTML.
//!
//! [`super::follow`] judges a payload that has a tag. Here the value may be any, and what a
//! script needs for its payload is told from a harmless one.

use super::*;
use crate::scanning::framework_code::open_string;
use scraper::{ElementRef, Html, Selector};
use std::collections::HashSet;

/// Uses that are told at most.
const MAX_USES: usize = 8;
/// Values that are looked at for that of the parameter.
const MAX_SHOWN: usize = 256;
/// Scripts that are run at most, in bytes.
const MAX_CODE: usize = 512 << 10;
/// Elements that are read at most for one selector.
const MAX_FOUND: usize = 64;
/// Markup of a template that is known as text, in bytes.
const MAX_TEMPLATE: usize = 8 << 10;
/// How often the function of an interval runs: it may count down to something.
const MAX_ROUNDS_OF_INTERVAL: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The page goes to the address that the value starts.
    Address,
    /// It is run as code, in a string of it if that has a quote.
    Code(Option<char>),
    /// It is written as HTML, in an attribute if that has a quote. A space stands for none.
    Markup(Option<char>),
    /// The page loads a script from the address that the value starts.
    Script,
}

/// Something that a script does with the value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Use {
    pub kind: Kind,
    pub sink: &'static str,
    /// All that the sink gets.
    pub text: String,
    /// Something decides about it that is not known.
    pub guarded: bool,
}

impl Kind {
    /// What calls `alert` with `number` there. It has the class marker.
    pub(crate) fn payload(self, number: u32) -> String {
        let marker = markers::class_marker();
        match self {
            Self::Address => format!("javascript:alert({number})//{marker}"),
            Self::Code(None) => format!("alert({number})/*{marker}*/"),
            Self::Code(Some('`')) => format!("${{alert({number})}}{marker}"),
            Self::Code(Some(quote)) => format!("{quote}+alert({number})+{quote}{marker}"),
            Self::Markup(quote) => {
                let end = match quote {
                    None => String::new(),
                    Some(' ') => ">".to_string(),
                    Some(quote) => format!("{quote}>"),
                };
                format!("{end}<img src=x onerror=alert({number}) class={marker}>")
            }
            // Any origin may be one: this needs no server.
            Self::Script => format!("data:text/javascript,alert({number})//{marker}"),
        }
    }
}

impl Trial {
    /// Where a script of `page` runs [`Self::payload`], which stands in it for the value.
    pub(crate) fn runs(&self, page: &str, number: u32) -> Option<Use> {
        let payload = self.payload(number);
        let mut uses = match self.is_hidden() {
            true => {
                let plain = self.kind.payload(number);
                if !may_use(page) || !page.contains(&payload) {
                    return None;
                }
                let read = read(page, &[], &plain, markers::class_marker(), false);
                read.map_or_else(Vec::new, |(_, uses)| uses)
            }
            false => uses(page, &payload).1,
        };
        uses.sort_by_key(|found| found.guarded);
        uses.into_iter()
            .find(|found| self.runs_in(&payload, found, number))
    }

    fn runs_in(&self, payload: &str, found: &Use, number: u32) -> bool {
        let call = format!("alert({number})");
        match (self.kind, found.kind) {
            (Kind::Address, Kind::Address) => {
                is_javascript(&found.text) && runs_as_address(&found.text, &call)
            }
            (Kind::Script, Kind::Script) => {
                let text = found.text.trim_start();
                let code = text.strip_prefix("data:text/javascript,");
                code.is_some_and(|code| code.starts_with(&call))
            }
            (Kind::Code(_), Kind::Code(_)) => {
                let decoded = urlencoding::decode(payload).unwrap_or(payload.into());
                let payload = match found.text.contains(payload) {
                    true => payload,
                    false => &*decoded,
                };
                // The sinks that the parser knows call it with 1.
                let plain = payload.replace(&format!("({number})"), "(1)");
                let mut code = found.text.replace(payload, &plain);
                if found.sink == "Function" {
                    code = format!("(function(){{\n{code}\n}})()");
                }
                code.contains(&plain) && crate::scanning::framework_code::calls(&code, &plain)
            }
            (Kind::Markup(_), Kind::Markup(_)) => {
                use crate::scanning::check_dom_verification::classify_dom_evidence;
                classify_dom_evidence(payload, &found.text).is_some()
                    || has_own_call(&found.text, &call)
            }
            _ => false,
        }
    }
}

/// Whether the address `text` makes the call, and not only in a comment.
fn runs_as_address(text: &str, call: &str) -> bool {
    let Some((_, code)) = text.split_once(':') else {
        return false;
    };
    // The browser decodes it first.
    let code = urlencoding::decode(code).map_or_else(|_| code.to_string(), |code| code.into());
    let plain = code.replace(call, "alert(1)");
    crate::scanning::framework_code::calls(&plain, "alert(1)")
}

/// Whether an element of `html` runs `call` by itself: what is left of the payload may have
/// no marker, or another case.
fn has_own_call(html: &str, call: &str) -> bool {
    if html.len() > MAX_SINK_TEXT {
        return false;
    }
    let document = crate::utils::html::parse_document_bounded(html);
    let mut elements = document.tree.nodes().filter_map(ElementRef::wrap);
    elements.any(|element| {
        let element = element.value();
        let has = |name: &str| element.attr(name).is_some();
        let runs = |name: &str| element.attr(name).is_some_and(|code| code.trim() == call);
        let goes = |name: &str| {
            let address = element.attr(name).filter(|address| is_javascript(address));
            address.is_some_and(|address| runs_as_address(address, call))
        };
        let by_itself = match element.name() {
            "img" => has("src") && runs("onerror"),
            "svg" => runs("onload"),
            "a" | "area" => goes("href"),
            _ => false,
        };
        // `onclick="go('…')"` in the markup that a script writes.
        let mut attrs = element.attrs();
        let is_in_code = attrs.any(|(name, code)| {
            let plain = || code.replace(call, "alert(1)");
            name.starts_with("on")
                && code.contains(markers::class_marker())
                && crate::scanning::framework_code::calls(&plain(), "alert(1)")
        });
        if is_in_code {
            return true;
        }
        // What takes the focus needs no more than that.
        by_itself || has("autofocus") && has("tabindex") && runs("onfocus")
    })
}

/// The payloads for what the scripts of `page` do with the value that `marker` starts, the
/// best ones first.
pub(crate) fn trials_of_use(page: &str, marker: &str) -> Vec<Trial> {
    if !may_use(page) {
        return Vec::new();
    }
    let (is_data, kinds) = kinds_of_use(page, marker);
    match is_data {
        true => Vec::new(),
        false => super::trial::trials(page, marker, &kinds),
    }
}

/// How the scripts of `page` use the value that is `marker`, each kind once, and whether they
/// are sure to do nothing with any other one either.
pub(crate) fn kinds_of_use(page: &str, marker: &str) -> (bool, Vec<Kind>) {
    let mut kinds = Vec::new();
    let (outcome, mut uses) = uses(page, marker);
    let is_data = uses.is_empty() && outcome == Outcome::Harmless;
    uses.sort_by_key(|found| found.guarded);
    for found in uses {
        if !kinds.contains(&found.kind) {
            kinds.push(found.kind);
        }
    }
    (is_data, kinds)
}

/// For a run that only reads.
#[derive(Default)]
pub(super) struct Reads {
    uses: Vec<Use>,
    /// Addresses that an element got, `Id` and the name of its property. They count if the
    /// element is on the page in the end.
    addresses: Vec<(Id, &'static str, Use)>,
    document: Option<Html>,
    /// The elements that the page has, each by its address in the document.
    nodes: HashMap<Id, usize>,
    ids: HashMap<usize, Id>,
    /// Those that a script put on the page, or clicked.
    placed: HashSet<Id>,
    /// What jQuery has for a selector without an element.
    absent: HashSet<Id>,
    /// All that jQuery found, by the first of them.
    groups: HashMap<Id, Vec<Id>>,
    /// The first script that is a handler.
    first_handler: usize,
    /// The elements with a handler, by its code.
    handlers: Option<HashMap<String, usize>>,
    /// Nothing is taken for known that a script which is not read may have changed.
    is_strict: bool,
    /// Functions that count only if the page has none of that name yet (`f = f || …`).
    others: HashSet<Id>,
    /// The names that had the value before the first handler ran.
    kept: Option<HashSet<String>>,
    /// Which script of the document each block is, if it runs before the rest is there.
    places: HashMap<usize, usize>,
    /// The one of them that runs now.
    running: Option<usize>,
    /// How much of the page is no script, in bytes.
    markup: usize,
}

impl Reads {
    pub(super) fn into_uses(self) -> Vec<Use> {
        let is_there = |id: &Id| self.nodes.contains_key(id) || self.placed.contains(id);
        let addresses = self.addresses.into_iter();
        let there = addresses.filter(|(id, ..)| is_there(id));
        let mut uses = self.uses;
        uses.extend(there.map(|(_, _, found)| found));
        uses
    }

    fn document(&mut self, page: &str) -> &Html {
        self.document
            .get_or_insert_with(|| crate::utils::html::parse_document_bounded(page))
    }
}

/// What the scripts of `page` do with `value`, which the server escaped for its place, and
/// [`Outcome::Harmless`] if they do not even look at it.
fn uses(page: &str, value: &str) -> (Outcome, Vec<Use>) {
    let marker = match value.contains(markers::class_marker()) {
        true => markers::class_marker(),
        false => value,
    };
    // One without a marker may be written in another way.
    let is_there = marker == value && value.contains('<') || page.contains(marker);
    if !may_use(page) || !is_there {
        return (Outcome::Unclear, Vec::new());
    }
    let read = read(page, &[], value, marker, false);
    let (outcome, mut uses) = read.unwrap_or((Outcome::Unclear, Vec::new()));
    uses.extend(script_of_page(page, value));
    uses.extend(code_of_link(page, marker));
    (outcome, uses)
}

/// `<script src="…">` with an address that the value starts.
fn script_of_page(page: &str, value: &str) -> Option<Use> {
    static SOURCE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"(?i)<script\b[^>]*\ssrc\s*=").expect("static regex")
    });
    let marker = markers::open_marker();
    let starts = |text: &str| {
        let text = text.trim_start();
        [text, text.strip_prefix(marker).unwrap_or(text)]
            .iter()
            .any(|text| text.starts_with(value))
    };
    SOURCE.find(page)?;
    let document = crate::utils::html::parse_document_bounded(page);
    let mut elements = document.tree.nodes().filter_map(ElementRef::wrap);
    let text = elements.find_map(|element| {
        let kind = element.value().attr("type").unwrap_or_default().trim();
        let is_code = kind.is_empty()
            || kind.eq_ignore_ascii_case("module")
            || crate::utils::search::contains_ascii_case_insensitive(kind, "javascript");
        let src = element.value().attr("src")?;
        // Another integrity would refuse it.
        let is_open = is_code && element.value().attr("integrity").is_none();
        (element.value().name() == "script" && is_open && !is_stored(element) && starts(src))
            .then(|| src.to_string())
    })?;
    Some(Use {
        kind: Kind::Script,
        sink: "script src",
        text,
        guarded: false,
    })
}

/// `<a href="javascript:go('…')">` with the value in a string.
fn code_of_link(page: &str, marker: &str) -> Option<Use> {
    static LINK: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"(?i)\s(?:href|action|formaction|src)\s*=\s*["']?\s*javascript:"#)
            .expect("static regex")
    });
    LINK.find(page)?;
    let document = crate::utils::html::parse_document_bounded(page);
    let elements = document.tree.nodes().filter_map(ElementRef::wrap);
    let mut links = elements.filter_map(|element| {
        let name = match element.value().name() {
            "a" | "area" => "href",
            "form" => "action",
            "button" | "input" => "formaction",
            "iframe" | "frame" if !crate::scanning::live_code::is_shut_frame(element.value()) => {
                "src"
            }
            _ => return None,
        };
        let address = element.value().attr(name)?;
        (is_javascript(address) && !is_stored(element)).then_some(address)
    });
    links.find_map(|address| {
        let (_, code) = address.split_once(':')?;
        // The browser decodes it before it runs.
        let code = urlencoding::decode(code).ok()?.into_owned();
        let at = code.find(marker)?;
        let (quote, _) = open_string(&code[..at])?;
        Some(Use {
            kind: Kind::Code(Some(quote)),
            sink: "javascript: link",
            text: code,
            guarded: false,
        })
    })
}

/// Whether the scripts of `page` are sure to do nothing with `value` but to show it as text,
/// whatever it is. `marker` is a part of it that no server escapes. `handlers` are more of
/// the code that has it, as the browser reads it.
pub(crate) fn do_nothing(page: &str, handlers: &[&str], value: &str, marker: &str) -> bool {
    matches!(read(page, handlers, value, marker, true), Some((Outcome::Harmless, uses)) if uses.is_empty())
}

/// Whether `code` is the snippet of a service that counts visits. Nearly every page has one,
/// and it does more with `window` than can be told here. What else is in it is not known then.
fn is_tracker(code: &str) -> bool {
    const MAX_SNIPPET: usize = 4096;
    static SERVICES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let services = concat!(
            r"googletagmanager\.com/|google-analytics\.com/|dataLayer\.push\(\s*arguments\s*\)",
            r"|connect\.facebook\.net/|static\.hotjar\.com/|clarity\.ms/|snap\.licdn\.com/",
            r"|bat\.bing\.com/|\b_(?:gaq|paq|hsq)\.push\(",
        );
        regex::Regex::new(services).expect("static regex")
    });
    static FUNCTIONS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"\bfunction\s+([\w$]+)").expect("static regex")
    });
    // The page may call one that it defines there.
    let mut functions = FUNCTIONS.captures_iter(code);
    code.len() <= MAX_SNIPPET && SERVICES.is_match(code) && functions.all(|name| &name[1] == "gtag")
}

fn read(
    page: &str,
    handlers: &[&str],
    value: &str,
    marker: &str,
    is_strict: bool,
) -> Option<(Outcome, Vec<Use>)> {
    let (scripts, ..) =
        crate::scanning::ast_integration::extract_js_script_ids_and_reflected_markup(page);
    // A handler runs once the scripts have.
    let (late, first): (Vec<_>, Vec<_>) = scripts.iter().partition(|script| script.is_own_scope());
    let is_left_out = |code: &str| {
        is_strict && is_tracker(code) && !code.contains(marker) && !code.contains(value)
    };
    let first: Vec<_> = first
        .into_iter()
        .filter(|script| !is_left_out(&script.code))
        .collect();
    // What a library does is only good for a use, which has to be shown by a payload.
    let (before, behind) = match is_strict {
        true => Default::default(),
        false => super::shims::of(page),
    };
    let first_handler = first.len() + 2;
    let places = first.iter().enumerate();
    // One stands before the scripts of the page.
    let places = places.filter_map(|(at, script)| Some((at + 1, script.nth_script?)));
    let places: HashMap<usize, usize> = places.collect();
    let first = first.into_iter().map(|script| &*script.code);
    let late = late.into_iter().map(|script| &*script.code);
    let codes = [&*before].into_iter().chain(first).chain([&*behind]);
    let codes = codes.chain(late).chain(handlers.iter().copied());
    let mut blocks: Vec<(usize, &str)> = codes.enumerate().collect();
    let is_known = |code: &str| !code.contains(marker) && !code.contains(value);
    let code: usize = blocks.iter().map(|(_, code)| code.len()).sum();
    let mut rest = code;
    while rest > MAX_CODE {
        // The largest one is seldom the code of the page itself.
        let others = blocks.iter().enumerate();
        let others = others.filter(|(_, (_, code))| !is_strict && is_known(code));
        let (largest, _) = others.max_by_key(|(_, (_, code))| code.len())?;
        rest -= blocks.remove(largest).1.len();
    }
    let run_all = |blocks: &[(usize, &str)]| {
        let all: Vec<&str> = blocks.iter().map(|(_, code)| *code).collect();
        guarded_parse(&all.join("\n;\n"), |types| {
            let reads = Reads {
                first_handler,
                is_strict,
                markup: page.len().saturating_sub(code),
                places: HashMap::clone(&places),
                ..Reads::default()
            };
            run((page, blocks), types, value, marker, Some(reads))
        })
    };
    run_all(&blocks).or_else(|| {
        // One that cannot be read may hide where the next one starts.
        let all = blocks.len();
        blocks.retain(|(_, code)| may_parse_within(code));
        (!is_strict && blocks.len() < all).then(|| run_all(&blocks))?
    })
}

/// Whether `page` has a word of a place where a value may run. Cheap.
fn may_use(page: &str) -> bool {
    static WORDS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let words = concat!(
            r"\blocation\b|\bopen\s*\(|\beval\b|\bFunction\s*\(|\bset(?:Timeout|Interval)\b",
            r"|\.(?:src|href|action|srcdoc|formAction)\s*\+?=|\b(?:inner|outer)HTML\b",
            r"|createContextualFragment|parseFromString",
            r"|insertAdjacentHTML|document\.write|\.(?:html|append|prepend|before|after|attr|prop)\s*\(",
            r"|setAttribute\s*\(|\bimport\s*\(|\.(?:replaceWith|wrap|wrapAll|wrapInner|appendTo)\s*\(",
            r"|\bhtml\s*:|\.(?:globalEval|getScript|parseHTML)\s*\(|dangerouslySetInnerHTML",
            r"|<script\b[^>]*\ssrc\s*=|=\s*[\x22']?\s*javascript:|\.(?:tooltip|popover)\s*\(|\b[vx]-html\b|[\s:](?:href|src|srcdoc)\s*=|\battr\s*:",
        );
        regex::Regex::new(words).expect("static regex")
    });
    let find = crate::utils::search::find_ascii_case_insensitive;
    let has_code = find(page.as_bytes(), 0, b"<script").is_some()
        || find(page.as_bytes(), 0, b"javascript:").is_some()
        || page.contains("on");
    has_code && (WORDS.is_match(page) || super::shims::has_dialog(page))
}

impl Use {
    /// Whether a policy without `unsafe-eval` stops it: a string is run as code, or the
    /// framework that writes the value cannot read its attributes.
    pub(crate) fn needs_eval(&self) -> bool {
        const EVAL: &[&str] = &[
            "eval",
            "setTimeout",
            "setInterval",
            "Function",
            "jQuery.globalEval",
            "v-html",
            "x-html",
            "html binding",
        ];
        EVAL.contains(&self.sink)
    }
}

impl Run<'_, '_> {
    /// `sink` gets `value`, if the code there runs and nothing unknown has looked at it.
    pub(super) fn note_use(&mut self, kind: Kind, sink: &'static str, value: &Value) {
        let found = self.use_of(kind, sink, value);
        if let Some(reads) = &mut self.reads {
            reads.uses.extend(found);
        }
    }

    /// Whether the value is the start of `text`.
    pub(super) fn starts_with_value(&self, text: &str) -> bool {
        let text = text.trim_start();
        let rest = text.strip_prefix(markers::open_marker()).unwrap_or(text);
        [text, rest]
            .iter()
            .any(|text| text.starts_with(self.payload))
    }

    /// Whether something that lives on has the value, for a script that is not read.
    pub(super) fn is_kept_for_others(&self) -> bool {
        let Some(reads) = self.reads.as_ref().filter(|reads| reads.is_strict) else {
            return false;
        };
        let before = reads.kept.as_ref();
        let is_new = |name: &String| before.is_none_or(|kept| !kept.contains(name));
        self.names_with_value().any(is_new)
    }

    /// The names of the page that have the value, or something with it.
    fn names_with_value(&self) -> impl Iterator<Item = &String> {
        /// What an element shows as text.
        const TEXTS: &[&str] = &[
            "textContent",
            "innerText",
            "nodeValue",
            "title",
            "alt",
            "placeholder",
            "value",
        ];
        let is_text = |name: &str| {
            name.rsplit_once('.')
                .is_some_and(|(_, key)| TEXTS.contains(&key) && !self.may_be_read_as_markup(key))
        };
        let natives = self.natives.iter().filter(move |(name, _)| !is_text(name));
        let all = self.globals.iter().chain(natives);
        let with_value = all.filter(|(name, value)| {
            // An element shows what the page has, which is not looked at here.
            let is_shown = matches!(value, Value::Object(id) if self.is_element(*id));
            *name != "event" && !is_shown && self.carries(value)
        });
        with_value.map(|(name, _)| name)
    }

    /// Whether another script may have changed the object `id`, and that counts.
    pub(super) fn is_open_to_others(&self, id: Id) -> bool {
        let object = &self.objects[id];
        self.is_strict()
            && object.was_lent
            && matches!(object.kind, super::Kind::Plain | super::Kind::List(_))
    }

    pub(super) fn is_strict(&self) -> bool {
        self.reads.as_ref().is_some_and(|reads| reads.is_strict)
    }

    /// `name = name || id`: the page may have another one, with functions of its own.
    pub(super) fn note_other(&mut self, id: Id) {
        if !self.is_strict() {
            return;
        }
        self.steps += self.objects[id].props.len();
        let own = self.objects[id]
            .props
            .values()
            .filter_map(|value| match value {
                Value::Object(id) => Some(*id),
                _ => None,
            });
        let functions = own.chain([id]).filter(|id| self.is_callable(*id));
        let functions: Vec<Id> = functions.collect();
        if let Some(reads) = &mut self.reads {
            reads.others.extend(functions);
        }
    }

    /// The function `id` gets `args`.
    pub(super) fn note_call(&mut self, id: Id, this: &Value, args: &[Value]) {
        let is_other = |reads: &Reads| reads.others.contains(&id);
        if self.reads.as_ref().is_some_and(is_other) {
            self.has_leaked |= self.carries(this) || self.any_carries(args);
        }
    }

    /// Whether the list `id` is one that a service reads, which counts visits.
    pub(super) fn is_for_tracker(&self, id: Id) -> bool {
        let is_it = |name: &&str| matches!(self.globals.get(*name), Some(Value::Object(list)) if *list == id);
        self.is_strict() && ["dataLayer", "_gaq", "_paq", "_hsq"].iter().any(is_it)
    }

    /// Whether something unknown was asked about the value, and decides about this place.
    fn is_vetted(&self) -> bool {
        self.vetting > 0 || self.was_vetted || self.has_returned
    }

    /// Whether something else that is not known decides about it.
    fn is_guarded(&self) -> bool {
        self.unsure > 0 || self.left[..BY_THROW].iter().any(Option::is_some)
    }

    /// Whether a sink that gets `value` may do something with that of the parameter, now or
    /// if this was another one.
    fn may_be_used(&self, kind: Kind, value: &Value) -> bool {
        let Value::Text(text) = value else {
            return self.carries(value) || self.has_leaked && self.is_open(value);
        };
        // What stands before it makes an address of the page.
        let is_led = |text: &str| {
            let start = text.trim_start_matches(|c: char| c <= ' ');
            let is_path = |lead: &str| lead.contains(['/', '?', '#']);
            // `'/items/' + encodeURIComponent(value)`
            if start.starts_with('/') && !self.payload.starts_with(['/', '\\']) {
                return true;
            }
            let lead = start.find(self.payload).or_else(|| {
                // Encoded: what stands before the marker has a part of the value.
                let marker = self.marker_in(start)?.start;
                let own = self.payload.split(self.marker).next().unwrap_or_default();
                (!is_path(own)).then_some(marker)
            });
            lead.is_some_and(|at| is_path(&start[..at])) && !is_javascript(start)
        };
        self.has_marker(text) && !(kind == Kind::Address && is_led(text))
            || self.has_leaked && text.contains(HOLE)
    }

    fn is_open(&self, value: &Value) -> bool {
        matches!(value, Value::Unknown(_) | Value::Object(_))
    }

    fn use_of(&mut self, kind: Kind, sink: &'static str, value: &Value) -> Option<Use> {
        self.reads.as_ref()?;
        self.is_unclear |= self.may_be_used(kind, value);
        let reads = self.reads.as_ref()?;
        let is_full = reads.uses.len() + reads.addresses.len() >= MAX_USES;
        if is_full || self.is_dead || self.is_vetted() || self.has_thrown {
            return None;
        }
        let Value::Text(text) = self.as_text(value) else {
            return None;
        };
        let marker = self.marker_in(&text)?;
        if text.len() > MAX_SINK_TEXT {
            return None;
        }
        let mut code = 0;
        let kind = match kind {
            Kind::Address => {
                // A browser leaves these out in front of an address.
                let start = text.trim_start_matches(|c: char| c <= ' ');
                // The harmless value may be a part of one that starts with this.
                let rest = start.strip_prefix(markers::open_marker()).unwrap_or(start);
                let is_first = [start, rest]
                    .iter()
                    .any(|text| text.starts_with(self.payload));
                match start.split_once(':').filter(|_| is_javascript(start)) {
                    _ if is_first => Kind::Address,
                    // The page has the scheme, and the value is a part of the code.
                    Some((scheme, _)) => {
                        code = text.len() - start.len() + scheme.len() + 1;
                        Kind::Code(None)
                    }
                    None => return None,
                }
            }
            kind => kind,
        };
        let kind = match kind {
            Kind::Code(_) if code > marker.start => return None,
            Kind::Code(_) => {
                Kind::Code(open_string(&text[code..marker.start]).map(|(quote, _)| quote))
            }
            Kind::Markup(_) => Kind::Markup(open_attribute(&text[..marker.start])),
            Kind::Script if !self.starts_with_value(&text) => return None,
            kind => kind,
        };
        Some(Use {
            kind,
            sink,
            text: text[code..].to_string(),
            guarded: self.is_guarded() || self.has_chosen,
        })
    }

    /// A script asks something about `values`, or gives them to a function of the browser: if
    /// one has the value of the parameter, another one may be let through or be decoded.
    pub(super) fn note_asked<'v>(&self, values: impl IntoIterator<Item = &'v Value>) {
        if self.asks_for_uses() && !self.was_asked.get() {
            let mut values = values.into_iter();
            self.was_asked
                .set(values.any(|value| self.shows(value, 2, &mut { MAX_SHOWN })));
        }
    }

    /// Whether a sink that gets `value` may show that of the parameter: what is not known
    /// shows nothing, and there is a lot of that in the libraries of a page.
    pub(super) fn is_shown_by(&self, value: &Value) -> bool {
        !self.asks_for_uses() || self.shows(value, 4, &mut { MAX_SHOWN })
    }

    /// Whether the value is known to be in `value`, not deeper than `depth` and in one of the
    /// first `left` values there.
    fn shows(&self, value: &Value, depth: usize, left: &mut usize) -> bool {
        let Some(rest) = left.checked_sub(1) else {
            return false;
        };
        *left = rest;
        match value {
            Value::Text(text) => self.has_marker(text),
            Value::Object(id) | Value::Wrapped(id) if depth > 0 => {
                let object = &self.objects[*id];
                let items: &[Value] = match &object.kind {
                    super::Kind::List(items) => items,
                    _ => &[],
                };
                let mut all = items.iter().chain(object.props.values());
                all.any(|value| self.shows(value, depth - 1, left))
            }
            _ => false,
        }
    }

    /// `answer` to a question about something. If that has the value, what is not known
    /// depends on it, and counts as the value itself.
    pub(super) fn about(&self, answer: Value, has_value: impl FnOnce(&Self) -> bool) -> Value {
        let is_open = match answer {
            Value::Unknown(false) => self.reads.is_some(),
            // Another value gets another answer.
            Value::Bool(_) | Value::Number(_) => self.is_strict(),
            _ => false,
        };
        match is_open && has_value(self) {
            true => Value::Unknown(true),
            false => answer,
        }
    }

    /// Whether `object.key` tells something of the value.
    pub(super) fn is_told_by(&self, object: &Value, key: &str) -> bool {
        /// What an element makes of its address or its text.
        const PARTS: &[&str] = &[
            "host",
            "hostname",
            "protocol",
            "origin",
            "pathname",
            "port",
            "search",
            "hash",
            "username",
            "password",
            "validity",
            "checkValidity",
            "reportValidity",
        ];
        match object {
            Value::Object(id) | Value::Wrapped(id) if self.is_element(*id) => {
                PARTS.contains(&key) && self.carries(object)
            }
            Value::Native(_) | Value::Global => false,
            object => self.carries(object),
        }
    }

    /// `value` as something else gets it here. Behind a question about the value of the
    /// parameter, it is not known what it is.
    pub(super) fn settled(&self, value: Value) -> Value {
        let is_open = self.reads.is_some() && !self.is_dead && self.is_vetted();
        let is_object = matches!(value, Value::Object(_) | Value::Wrapped(_));
        match is_open && (!is_object || self.carries(&value)) {
            true => Value::Unknown(true),
            false => value,
        }
    }

    /// The one of two values that `test` takes, which is not known.
    pub(super) fn chosen_by(&mut self, test: &Value, first: Value, second: Value) -> Value {
        match self.reads.is_some() && matches!(test, Value::Unknown(true)) {
            true => Value::Unknown(true),
            false => self.either(first, second),
        }
    }

    /// Whether a function for `this` is sure to be called later. `None` if nothing is known
    /// of it.
    pub(super) fn registers(&self, this: &Value) -> Option<bool> {
        if self.reads.is_none() {
            return Some(true);
        }
        let is_absent = matches!(this, Value::Object(id) if self.is_absent(*id));
        (!is_absent && !self.is_vetted()).then(|| !self.is_guarded())
    }

    /// How often the browser calls the function that `path` gets.
    pub(super) fn rounds_of(&self, path: &str, function: Id) -> usize {
        /// A longer one does something else than to count.
        const MAX_BODY: u32 = 1000;
        let is_short = match &self.objects[function].kind {
            super::Kind::Function(code) => code.body.is_some_and(|b| b.span.size() < MAX_BODY),
            _ => false,
        };
        match self.reads.is_some() && path == "setInterval" && is_short {
            true => MAX_ROUNDS_OF_INTERVAL,
            false => 1,
        }
    }

    /// `new Function(args)`
    pub(super) fn function_of(&mut self, args: &[Value]) -> Option<Value> {
        self.reads.as_ref()?;
        let code = self.as_text(args.last()?);
        let function = self.object(super::Kind::Plain);
        self.objects[function].props.insert("@code".into(), code);
        Some(Value::Object(function))
    }

    /// Whether `function` is one of [`Self::function_of`], which is called.
    pub(super) fn runs_code_of(&mut self, function: Id) -> bool {
        let code = self.reads.as_ref().and(self.find_prop(function, "@code"));
        if let Some(code) = &code {
            self.note_use(Kind::Code(None), "Function", code);
        }
        code.is_some()
    }

    /// A script puts the elements in `values` somewhere on the page, or clicks them.
    pub(super) fn note_place(&mut self, values: &[Value]) {
        if self.reads.is_none() || self.is_vetted() {
            return;
        }
        for value in values {
            let mut ids = match value {
                Value::Object(id) | Value::Wrapped(id) => vec![*id],
                _ => continue,
            };
            if let super::Kind::List(items) = &self.objects[ids[0]].kind {
                let items = items.iter().filter_map(|item| match item {
                    Value::Object(id) | Value::Wrapped(id) => Some(*id),
                    _ => None,
                });
                ids = items.take(MAX_FOUND).collect();
            }
            ids.retain(|id| self.is_element(*id));
            self.note_held(&ids);
            if let Some(reads) = &mut self.reads {
                reads.placed.extend(ids);
            }
        }
    }

    pub(super) fn absent_element(&mut self) -> Id {
        let id = self.element("", false);
        if let Some(reads) = &mut self.reads {
            reads.absent.insert(id);
        }
        id
    }

    pub(super) fn is_absent(&self, id: Id) -> bool {
        let reads = self.reads.as_ref();
        reads.is_some_and(|reads| reads.absent.contains(&id))
    }

    /// All that jQuery has with `id`.
    pub(super) fn group_of(&self, id: Id) -> Vec<Id> {
        let reads = self.reads.as_ref();
        let group = reads.and_then(|reads| reads.groups.get(&id));
        group.cloned().unwrap_or_else(|| vec![id])
    }

    /// Whether the first of the handlers is next.
    pub(super) fn starts_handlers(&self) -> bool {
        let first = self.reads.as_ref().map(|reads| reads.first_handler);
        self.asks_for_uses() && first == Some(self.block)
    }

    /// The block of a handler starts: `this` is its element.
    pub(super) fn enter_handler(&mut self, code: &str) {
        let page = self.page;
        self.element = Value::Global;
        let block = self.block;
        let Some(reads) = self.reads.as_mut().filter(|r| block >= r.first_handler) else {
            return;
        };
        if reads.is_strict && reads.kept.is_none() {
            let kept = self.names_with_value().cloned().collect();
            if let Some(reads) = &mut self.reads {
                reads.kept = Some(kept);
            }
        }
        let Some(reads) = &mut self.reads else { return };
        if reads.handlers.is_none() {
            let mut handlers = HashMap::new();
            let nodes = reads.document(page).tree.nodes();
            for element in nodes.filter_map(ElementRef::wrap) {
                for (name, code) in element.value().attrs() {
                    if name.starts_with("on") && !handlers.contains_key(code) {
                        handlers.insert(code.to_string(), address_of(element));
                    }
                }
            }
            reads.handlers = Some(handlers);
        }
        let handlers = reads.handlers.as_ref();
        let Some(node) = handlers.and_then(|handlers| handlers.get(code)).copied() else {
            return;
        };
        self.note_markup(1);
        let Some(read) = self.read_node(node) else {
            return;
        };
        self.element = Value::Object(self.element_of(read));
        if let Some(event) = self.event_of(&self.element.clone()) {
            self.set_global("event", event);
        }
    }

    /// All elements were looked at, `times` times.
    fn note_markup(&self, times: usize) {
        let markup = self.reads.as_ref().map_or(0, |reads| reads.markup);
        self.note_read(markup.saturating_mul(times));
    }

    fn read_node(&self, node: usize) -> Option<Read> {
        let document = self.reads.as_ref()?.document.as_ref()?;
        let mut elements = document.tree.nodes().filter_map(ElementRef::wrap);
        let element = elements.find(|element| address_of(*element) == node)?;
        Some(Read::of(element, self.marker))
    }

    /// The script `block` runs now. No element that comes behind it is there yet.
    pub(super) fn note_script(&mut self, block: Option<usize>) {
        if let Some(reads) = &mut self.reads {
            reads.running = block.and_then(|block| reads.places.get(&block).copied());
        }
    }

    /// `document.currentScript`, if a script of the page runs now that is no module.
    pub(super) fn running_script(&mut self) -> Option<Value> {
        let page = self.page;
        let reads = self.reads.as_mut()?;
        let nth = reads.running?;
        let mut scripts = (reads.document(page)).select(crate::scanning::selectors::script());
        let script = scripts.nth(nth)?;
        let node = address_of(script);
        self.note_markup(1);
        let read = self.read_node(node)?;
        Some(Value::Object(self.element_of(read)))
    }

    /// Do `what` as if all of the page was there.
    pub(super) fn with_all_of_page<T>(&mut self, what: impl FnOnce(&mut Self) -> T) -> T {
        let running = self.running();
        self.set_running(None);
        let result = what(self);
        self.set_running(running);
        result
    }

    pub(super) fn running(&self) -> Option<usize> {
        self.reads.as_ref()?.running
    }

    pub(super) fn set_running(&mut self, running: Option<usize>) {
        if let Some(reads) = &mut self.reads {
            reads.running = running;
        }
    }

    /// The event that a function for `this` gets.
    pub(super) fn event_of(&mut self, this: &Value) -> Option<Value> {
        self.reads.as_ref()?;
        let is_element = matches!(this, Value::Object(id) if self.is_element(*id));
        if !is_element {
            return None;
        }
        // Nothing is known of the rest of it.
        let event = self.element("", false);
        for name in ["target", "currentTarget", "srcElement"] {
            let props = &mut self.objects[event].props;
            props.insert(name.into(), this.clone());
        }
        Some(Value::Object(event))
    }

    /// Whether `value` is set to where the page is, `object.key`.
    pub(super) fn goes_to(&mut self, object: &str, key: &str, value: &Value) -> bool {
        let is_place = match object {
            "" | "document" => key == "location",
            // `$(location).attr("href", …)`
            "location" | "document.location" => matches!(key, "href" | "@href"),
            _ => false,
        };
        if is_place && self.reads.is_some() {
            self.note_use(Kind::Address, "location", value);
            return true;
        }
        false
    }

    /// Whether this run asks what may be done with the value, and proves nothing by itself.
    pub(super) fn asks_for_uses(&self) -> bool {
        self.reads.is_some() && !self.is_strict()
    }

    /// The element that a script gets by its `id` alone.
    pub(super) fn element_named(&mut self, name: &str) -> Option<Value> {
        /// Those that every page has something of its own for.
        const OWN: &[&str] = &[
            "location",
            "document",
            "history",
            "name",
            "status",
            "open",
            "$",
            "navigator",
            "screen",
            "event",
            "origin",
            "length",
            "closed",
            "external",
            "performance",
        ];
        if !self.asks_for_uses() || OWN.contains(&name) {
            return None;
        }
        let css = format!("#{name}");
        self.tag_of(&css)?;
        self.page_elements(Some(&css))?.into_iter().next()
    }

    pub(super) fn text_of_title(&mut self) -> Value {
        let title = self.page_elements(Some("title"));
        let title = title.and_then(|found| found.into_iter().next());
        title.map_or(Value::Unknown(false), |title| {
            self.get(&title, "textContent")
        })
    }

    /// `$(location).attr("href", value)`, `$(window).attr("location", value)`
    pub(super) fn sets_place(&mut self, id: Id, name: &str, value: &Value) -> bool {
        let of = match self.objects[id].props.get("@of") {
            Some(Value::Global) => "",
            Some(Value::Native(_)) => "location",
            _ => return false,
        };
        self.goes_to(of, name, value)
    }

    /// What the element `id` shows once it has the markup `value`, and what a template gives
    /// for its `content`.
    pub(super) fn read_markup(&mut self, id: Id, value: &Value) -> (Value, Value) {
        let unknown = (Value::Unknown(true), Value::Unknown(true));
        let super::Kind::Element { tag, .. } = &self.objects[id].kind else {
            return unknown;
        };
        let (Value::Text(html), true) = (value, self.asks_for_uses()) else {
            return unknown;
        };
        if html.len() > MAX_SINK_TEXT || html.contains(HOLE) {
            return unknown;
        }
        self.note_read(html.len());
        let holds_text = matches!(tag.as_str(), "textarea" | "title");
        let text = match holds_text {
            true => crate::scanning::check_reflection::decode_html_entities(html),
            false => {
                let document = crate::utils::html::parse_document_bounded(html);
                document.root_element().text().collect()
            }
        };
        let held = self.element("", true);
        self.objects[held]
            .props
            .insert("@held".into(), value.clone());
        (self.text(text), Value::Object(held))
    }

    /// The markup of a template gets into the page with its nodes.
    fn note_held(&mut self, ids: &[Id]) {
        for id in ids {
            if let Some(held) = self.objects[*id].props.get("@held").cloned() {
                self.note_use(Kind::Markup(None), "innerHTML", &held);
            }
        }
    }

    /// `frame.sandbox.add(…)`: any list of what it may do keeps scripts out.
    pub(super) fn note_sandbox(&mut self, frame: &Value) {
        let Value::Object(id) = *frame else { return };
        if self.reads.is_some() && self.is_element(id) && self.find_prop(id, "sandbox").is_none() {
            self.note_address(id, "sandbox", &Value::Nothing);
            let props = &mut self.objects[id].props;
            props.insert("sandbox".into(), Value::Unknown(false));
        }
    }

    /// The element `id` gets the property or the attribute (`@href`) `key`.
    pub(super) fn note_address(&mut self, id: Id, key: &str, value: &Value) {
        if self.reads.is_none() {
            return;
        }
        let super::Kind::Element { tag, .. } = &self.objects[id].kind else {
            return;
        };
        let name = key.trim_start_matches('@');
        if self.is_strict() && self.may_be_read_as_markup(name) {
            self.is_unclear |= self.carries(value);
        }
        let sink = match (&**tag, name) {
            ("iframe" | "frame", "src") if !self.is_sandboxed(id) => "iframe.src",
            ("iframe" | "frame", "sandbox") => {
                if let Some(reads) = &mut self.reads {
                    reads.addresses.retain(|(other, ..)| *other != id);
                }
                return;
            }
            ("script", "src") => {
                self.is_unclear |= self.carries(value);
                "script.src"
            }
            ("a" | "area", "href") => "a.href",
            ("form", "action") => "form.action",
            // An element that is not on the page may be any.
            ("", "href" | "src" | "action")
            | ("" | "button" | "input", "formAction" | "formaction") => {
                self.is_unclear |= self.may_be_used(Kind::Address, value);
                return;
            }
            _ => return,
        };
        // One that is set after a look at the value is what that led to.
        let is_sure = !self.is_guarded() || self.is_vetted();
        if let Some(reads) = &mut self.reads {
            // The last one counts.
            let is_other = |other: Id, name: &str| other != id || name != sink;
            let addresses = &mut reads.addresses;
            addresses.retain(|(other, name, _)| !is_sure || is_other(*other, name));
        }
        let kind = match sink {
            "script.src" => Kind::Script,
            _ => Kind::Address,
        };
        let found = self.use_of(kind, sink, value);
        if let Some(reads) = &mut self.reads {
            reads.addresses.extend(found.map(|found| (id, sink, found)));
        }
    }

    /// Whether a plugin of the page may write the attribute `name` as HTML, as
    /// `.tooltip({html: true})` does with a title.
    fn may_be_read_as_markup(&self, name: &str) -> bool {
        static WRITES: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
            regex::Regex::new(r#"\bhtml["']?\s*:\s*(?:true|!0)|\bdata-(?:bs-)?html\b"#)
                .expect("static regex")
        });
        let is_text = matches!(
            name,
            "title"
                | "data-title"
                | "data-original-title"
                | "data-bs-title"
                | "data-bs-original-title"
                | "data-content"
                | "data-bs-content"
        );
        is_text && {
            self.note_markup(1);
            WRITES.is_match(self.page)
        }
    }

    /// The browser's function `path` gets `first`.
    pub(super) fn note_native_use(&mut self, path: &str, args: &[Value]) {
        let Some(first @ Value::Text(_)) = args.first().filter(|_| self.reads.is_some()) else {
            return;
        };
        let path = path.strip_prefix("document.").unwrap_or(path);
        let markup = Kind::Markup(None);
        let (kind, sink) = match path {
            // Of `shims.rs`.
            "$sink_v_html" => (markup, "v-html"),
            "$sink_x_html" => (markup, "x-html"),
            "$sink_ko_html" => (markup, "html binding"),
            "$sink_react" => (markup, "dangerouslySetInnerHTML"),
            "$sink_srcdoc" => (markup, "srcdoc"),
            "$sink_dialog" => (markup, "dialog HTML"),
            "$sink_href" => (Kind::Address, "href"),
            "$.globalEval" => (Kind::Code(None), "jQuery.globalEval"),
            "$.getScript" => (Kind::Script, "jQuery.getScript"),
            "location.assign" => (Kind::Address, "location.assign"),
            "location.replace" => (Kind::Address, "location.replace"),
            "open" => {
                // A window that does not know this one runs no `javascript:`.
                let is_alone = |arg: &Value| match arg {
                    Value::Text(features) => {
                        features.contains("noopener") || features.contains("noreferrer")
                    }
                    _ => false,
                };
                if args.get(2).is_some_and(is_alone) {
                    return;
                }
                (Kind::Address, "window.open")
            }
            "eval" => (Kind::Code(None), "eval"),
            "setTimeout" => (Kind::Code(None), "setTimeout"),
            "setInterval" => (Kind::Code(None), "setInterval"),
            _ => return,
        };
        self.note_use(kind, sink, first);
    }

    /// The elements that the page has for `selector`, with what they show of the value.
    /// `None` if that is not known.
    pub(super) fn page_elements(&mut self, selector: Option<&str>) -> Option<Vec<Value>> {
        let running = self.reads.as_ref()?.running;
        let css = match selector?.split_once(' ') {
            Some(("document.querySelectorAll" | "document.getElementsByTagName", css)) => {
                css.to_string()
            }
            Some(("document.getElementsByClassName", names)) => {
                let names = names.split_ascii_whitespace();
                names.map(|name| format!(".{name}")).collect()
            }
            Some(("document.getElementsByName", name)) => format!("[name=\"{name}\"]"),
            _ => selector?.to_string(),
        };
        let steps = steps_of(&css)?;
        let css = Selector::parse(&css).ok()?;
        let (page, marker) = (self.page, self.marker);
        // All of the page may have to be looked at, and for each element those around it.
        self.note_markup(1 + 4 * steps);
        let document = self.reads.as_mut()?.document(page);
        let last = running.and_then(|nth| {
            let mut scripts = document.select(crate::scanning::selectors::script());
            scripts.nth(nth).map(address_of)
        });
        // The parser has them in the order of the page.
        let is_there = |found: &ElementRef<'_>| last.is_none_or(|last| address_of(*found) <= last);
        let found = document.select(&css);
        let found = found.filter(|found| !is_stored(*found) && is_there(found));
        let found: Vec<Read> = found
            .take(MAX_FOUND)
            .map(|found| Read::of(found, marker))
            .collect();
        let ids: Vec<Id> = found
            .into_iter()
            .map(|read| self.element_of(read))
            .collect();
        if let (Some(reads), [first, _, ..]) = (&mut self.reads, &*ids) {
            reads.groups.insert(*first, ids.clone());
        }
        Some(ids.into_iter().map(Value::Object).collect())
    }

    fn element_of(&mut self, read: Read) -> Id {
        let reads = self.reads.as_ref();
        if let Some(id) = reads.and_then(|reads| reads.ids.get(&read.node)) {
            return *id;
        }
        let id = self.element(&read.tag, false);
        if let Some(text) = read.template.filter(|_| self.asks_for_uses()) {
            let text = self.text(text);
            for name in ["innerHTML", "textContent", "text"] {
                self.objects[id].props.insert(name.into(), text.clone());
            }
        }
        for (name, value) in read.props {
            let value = self.text(value);
            self.objects[id].props.insert(name.as_str().into(), value);
        }
        if !read.data.is_empty() {
            let data = self.object(super::Kind::Plain);
            for (name, value) in read.data {
                let value = self.text(value);
                self.objects[data].props.insert(name.as_str().into(), value);
            }
            let props = &mut self.objects[id].props;
            props.insert("dataset".into(), Value::Object(data));
        }
        if let Some(reads) = &mut self.reads {
            reads.nodes.insert(id, read.node);
            reads.ids.insert(read.node, id);
        }
        id
    }

    /// The form that `path` names: `document.search`, `document.forms.search`,
    /// `document.forms.0`.
    pub(super) fn form_of(&mut self, path: &str) -> Option<Value> {
        self.reads.as_ref()?;
        let name = path.strip_prefix("document.")?;
        let name = name.strip_prefix("forms.").unwrap_or(name);
        let is_name = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
        if name.is_empty() || !name.chars().all(is_name) {
            return None;
        }
        let selector = match name {
            // Every script asks for these.
            "body" | "head" | "cookie" | "title" | "location" | "forms" | "write"
            | "getElementById" | "querySelector" => return None,
            _ if name.bytes().all(|b| b.is_ascii_digit()) => {
                let at: usize = name.parse().ok()?;
                return self.read_nth_form(at);
            }
            _ => format!("form[name=\"{name}\"], form[id=\"{name}\"]"),
        };
        self.page_elements(Some(&selector))?.into_iter().next()
    }

    fn read_nth_form(&mut self, at: usize) -> Option<Value> {
        let css = Selector::parse("form").ok()?;
        let (page, marker) = (self.page, self.marker);
        self.note_markup(1);
        let document = self.reads.as_mut()?.document(page);
        let read = Read::of(document.select(&css).nth(at)?, marker);
        Some(Value::Object(self.element_of(read)))
    }

    /// The field `key` of the form `id`.
    pub(super) fn field_of(&mut self, id: Id, key: &str) -> Option<Value> {
        let marker = self.marker;
        let reads = self.reads.as_ref()?;
        let node = *reads.nodes.get(&id)?;
        if !matches!(&self.objects[id].kind, super::Kind::Element { tag, .. } if &**tag == "form") {
            return None;
        }
        self.note_markup(1);
        let nodes = reads.document.as_ref()?.tree.nodes();
        let mut elements = nodes.filter_map(ElementRef::wrap);
        let form = elements.find(|element| address_of(*element) == node)?;
        if key == "elements" {
            return Some(Value::Object(id));
        }
        let mut fields = form.descendants().filter_map(ElementRef::wrap);
        let field = fields.find(|field| {
            let field = field.value();
            let is_field = matches!(field.name(), "input" | "textarea" | "select" | "button");
            is_field && [field.attr("name"), field.attr("id")].contains(&Some(key))
        })?;
        let read = Read::of(field, marker);
        Some(Value::Object(self.element_of(read)))
    }
}

/// What an element shows of the value. Of what does not have it nothing is told: a script
/// may have changed that.
struct Read {
    node: usize,
    tag: String,
    /// What a script or a template holds.
    template: Option<String>,
    props: Vec<(String, String)>,
    /// `dataset`
    data: Vec<(String, String)>,
}

impl Read {
    fn of(element: ElementRef<'_>, marker: &str) -> Self {
        let has_value = |text: &str| find_ascii_ci(text, marker) || hides(text, marker);
        let (mut props, mut data) = (Vec::new(), Vec::new());
        let kind = element.value().attr("type").unwrap_or("text");
        let kind = crate::utils::search::ascii_lowercase(kind.trim());
        // Of the others, `value` is empty or a number, or no property.
        let has_text = match element.value().name() {
            "input" => !matches!(
                &*kind,
                "number"
                    | "range"
                    | "color"
                    | "file"
                    | "date"
                    | "time"
                    | "month"
                    | "week"
                    | "datetime-local"
            ),
            "button" | "option" | "data" | "param" => true,
            _ => false,
        };
        for (name, value) in element.value().attrs().filter(|(_, v)| has_value(v)) {
            props.push((format!("@{name}"), value.to_string()));
            match name.strip_prefix("data-") {
                Some(name) => {
                    // `$(…).data("msg")`
                    props.push((format!("@{name}"), value.to_string()));
                    props.push((format!("@{}", in_camel_case(name)), value.to_string()));
                    data.push((in_camel_case(name), value.to_string()));
                }
                // An address is resolved first, and a form has its own.
                None if matches!(name, "href" | "src" | "action") => {
                    if is_javascript(value) || value.starts_with(marker) {
                        props.push((name.to_string(), value.to_string()));
                    }
                }
                None if name == "value" && !has_text => {}
                None => props.push((name.to_string(), value.to_string())),
            }
        }
        if let Some(allowed) = element.value().attr("sandbox") {
            props.push(("@sandbox".to_string(), allowed.to_string()));
        }
        let text: String = element.text().collect();
        // `<script type="text/x-template">`
        let template = match element.value().name() {
            "script" if text.len() <= MAX_TEMPLATE => Some(text.clone()),
            "template" => Some(element.inner_html()).filter(|html| html.len() <= MAX_TEMPLATE),
            _ => None,
        };
        if has_value(&text) {
            let names: &[&str] = match element.value().name() {
                "textarea" => &["value", "textContent", "innerText", "text"],
                _ => &["textContent", "innerText", "text"],
            };
            props.extend(names.iter().map(|name| (name.to_string(), text.clone())));
        }
        Self {
            node: address_of(element),
            tag: element.value().name().to_string(),
            template,
            props,
            data,
        }
    }
}

/// Whether `text` has `marker` once a script has decoded it.
fn hides(text: &str, marker: &str) -> bool {
    let is_hidden = |text: &str| !text.contains([' ', '<', '-', '.', ':']);
    (32..MAX_TEMPLATE).contains(&text.len())
        && is_hidden(text)
        && crate::encoding::base64_decoded(text)
            .is_some_and(|bytes| find_ascii_ci(&String::from_utf8_lossy(&bytes), marker))
}

/// Whether `element` is in a template, where no script finds it.
fn is_stored(element: ElementRef<'_>) -> bool {
    let mut around = element.ancestors().filter_map(ElementRef::wrap);
    around.any(|element| element.value().name() == "template")
}

/// How many steps `css` takes from an element to one around it. `None` for a selector that
/// may take long to look for: one that asks for the elements next to another.
fn steps_of(css: &str) -> Option<usize> {
    const MAX_LEN: usize = 256;
    const MAX_STEPS: usize = 4;
    let is_slow = css.replace("~=", "").contains(['~', '+', ':']);
    let steps = css
        .split([' ', '>'])
        .filter(|part| !part.is_empty())
        .count();
    let steps = steps.saturating_sub(1);
    (css.len() <= MAX_LEN && !is_slow && steps <= MAX_STEPS).then_some(steps)
}

/// The quote of the attribute that `html` ends in, or a space if that has none.
fn open_attribute(html: &str) -> Option<char> {
    let (mut is_tag, mut quote, mut last) = (false, None, ' ');
    for c in html.chars() {
        match (quote, c) {
            (Some(open), _) => {
                if c == open {
                    quote = None;
                }
            }
            (None, '>') => is_tag = false,
            (None, '"' | '\'') if is_tag && last == '=' => quote = Some(c),
            (None, _) if last == '<' => is_tag |= c.is_ascii_alphabetic(),
            _ => {}
        }
        if !c.is_whitespace() {
            last = c;
        }
    }
    is_tag.then(|| quote.unwrap_or(' '))
}

fn address_of(element: ElementRef<'_>) -> usize {
    std::ptr::from_ref(element.value()) as usize
}

fn is_javascript(address: &str) -> bool {
    crate::scanning::live_code::is_javascript_url(address)
}

/// `userName` for `user-name`.
fn in_camel_case(name: &str) -> String {
    let mut parts = name.split('-');
    let mut out = parts.next().unwrap_or_default().to_string();
    for part in parts {
        let mut chars = part.chars();
        out.extend(chars.next().map(|c| c.to_ascii_uppercase()));
        out.push_str(chars.as_str());
    }
    out
}
