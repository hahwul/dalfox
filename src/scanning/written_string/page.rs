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
/// Scripts that are run at most, in bytes.
const MAX_CODE: usize = 512 << 10;
/// Elements that are read at most for one selector.
const MAX_FOUND: usize = 64;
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
        }
    }

    /// Where a script of `page` runs [`Self::payload`], which stands in it for the value.
    pub(crate) fn runs(self, page: &str, number: u32) -> Option<Use> {
        let payload = self.payload(number);
        let mut uses = uses(page, &payload);
        uses.sort_by_key(|found| found.guarded);
        uses.into_iter().find(|found| match (self, found.kind) {
            (Self::Address, Self::Address) => {
                is_javascript(&found.text) && found.text.contains(&payload)
            }
            (Self::Code(_), Self::Code(_)) => {
                // The sinks that the parser knows call it with 1.
                let plain = payload.replace(&format!("({number})"), "(1)");
                let mut code = found.text.replace(&payload, &plain);
                if found.sink == "Function" {
                    code = format!("(function(){{\n{code}\n}})()");
                }
                code.contains(&plain) && crate::scanning::framework_code::calls(&code, &plain)
            }
            (Self::Markup(_), Self::Markup(_)) => {
                use crate::scanning::check_dom_verification::classify_dom_evidence;
                classify_dom_evidence(&payload, &found.text).is_some()
            }
            _ => false,
        })
    }
}

/// How the scripts of `page` use the value that is `marker`, each kind once.
pub(crate) fn kinds_of_use(page: &str, marker: &str) -> Vec<Kind> {
    let mut kinds = Vec::new();
    let mut uses = uses(page, marker);
    uses.sort_by_key(|found| found.guarded);
    for found in uses {
        if !kinds.contains(&found.kind) {
            kinds.push(found.kind);
        }
    }
    kinds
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

/// What the scripts of `page` do with `value`, which the server escaped for its place.
fn uses(page: &str, value: &str) -> Vec<Use> {
    let marker = match value.contains(markers::class_marker()) {
        true => markers::class_marker(),
        false => value,
    };
    if !may_use(page) || !page.contains(marker) {
        return Vec::new();
    }
    let read = read(page, &[], value, marker, false);
    read.map_or_else(Vec::new, |(_, uses)| uses)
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
    let first_handler = first.len();
    let codes = first.into_iter().chain(late).map(|script| &*script.code);
    let codes = codes.chain(handlers.iter().copied());
    let blocks: Vec<(usize, &str)> = codes.enumerate().collect();
    if blocks.iter().map(|(_, code)| code.len()).sum::<usize>() > MAX_CODE {
        return None;
    }
    let all: Vec<&str> = blocks.iter().map(|(_, code)| *code).collect();
    guarded_parse(&all.join("\n;\n"), |types| {
        let reads = Reads {
            first_handler,
            is_strict,
            ..Reads::default()
        };
        run((page, &blocks), types, value, marker, Some(reads))
    })
}

/// Whether `page` has a word of a place where a value may run. Cheap.
fn may_use(page: &str) -> bool {
    static WORDS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let words = concat!(
            r"\blocation\b|\bopen\s*\(|\beval\s*\(|\bFunction\s*\(|\bset(?:Timeout|Interval)\s*\(",
            r"|\.(?:src|href|action|srcdoc|innerHTML|outerHTML)\s*\+?=",
            r"|insertAdjacentHTML|document\.write|\.(?:html|append|prepend|before|after|attr|prop)\s*\(",
            r"|setAttribute\s*\(",
        );
        regex::Regex::new(words).expect("static regex")
    });
    crate::utils::search::find_ascii_case_insensitive(page.as_bytes(), 0, b"<script").is_some()
        && WORDS.is_match(page)
        || page.contains("on") && WORDS.is_match(page)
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
            kind => kind,
        };
        Some(Use {
            kind,
            sink,
            text: text[code..].to_string(),
            guarded: self.is_guarded() || self.has_chosen,
        })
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
        self.note_read(page.len());
        let Some(read) = self.read_node(node) else {
            return;
        };
        self.element = Value::Object(self.element_of(read));
        if let Some(event) = self.event_of(&self.element.clone()) {
            self.set_global("event", event);
        }
    }

    fn read_node(&self, node: usize) -> Option<Read> {
        let document = self.reads.as_ref()?.document.as_ref()?;
        let mut elements = document.tree.nodes().filter_map(ElementRef::wrap);
        let element = elements.find(|element| address_of(*element) == node)?;
        Some(Read::of(element, self.marker))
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
            "location" | "document.location" => key == "href",
            _ => false,
        };
        if is_place && self.reads.is_some() {
            self.note_use(Kind::Address, "location", value);
            return true;
        }
        false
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
                return;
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
        let found = self.use_of(Kind::Address, sink, value);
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
            self.note_read(self.page.len());
            WRITES.is_match(self.page)
        }
    }

    /// The browser's function `path` gets `first`.
    pub(super) fn note_native_use(&mut self, path: &str, args: &[Value]) {
        let Some(first @ Value::Text(_)) = args.first().filter(|_| self.reads.is_some()) else {
            return;
        };
        let path = path.strip_prefix("document.").unwrap_or(path);
        let (kind, sink) = match path {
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
        self.reads.as_ref()?;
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
        self.note_read(page.len().saturating_mul(1 + 4 * steps));
        let document = self.reads.as_mut()?.document(page);
        let found = document.select(&css).filter(|found| !is_stored(*found));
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
        self.note_read(page.len());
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
        self.note_read(self.page.len());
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
    props: Vec<(String, String)>,
    /// `dataset`
    data: Vec<(String, String)>,
}

impl Read {
    fn of(element: ElementRef<'_>, marker: &str) -> Self {
        let has_value = |text: &str| find_ascii_ci(text, marker);
        let (mut props, mut data) = (Vec::new(), Vec::new());
        let kind = element.value().attr("type").unwrap_or("text");
        let kind = kind.trim().to_ascii_lowercase();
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
            props,
            data,
        }
    }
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
