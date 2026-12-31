//! Follows a value that the server wrote into a string of a script
//! (`var q = "\u003cimg …"`) to the markup that the page makes of it.
//!
//! The value is known, so nothing about it has to be guessed: the scripts are run over
//! values that are known or not, and what a sink gets is looked at like a page. That tells
//! `el.innerHTML = q` from `esc(q)`, `cfg.total` and `"<input value='" + q + "'>"`, which a
//! taint label does not. What the scripts do not define is not known, and nor is what it
//! returns: such a value at a sink proves neither.

mod builtins;
mod page;
mod props;
mod shims;
mod sites;
mod trial;

use super::ast_dom_analysis::{guarded_parse, may_parse_within};
#[cfg(test)]
pub(crate) use page::kinds_of_use;
pub(crate) use page::{Kind as UseKind, Use, do_nothing, trials_of_use};
pub(crate) use trial::Trial;
pub(crate) use trial::is_data;

use super::markers;
use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::Visit;
use oxc_parser::{ParseOptions, Parser};
use oxc_span::{GetSpan, SourceType, Span};
use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

/// Expressions and statements that are run at most. A page chooses how much there is.
const MAX_STEPS: usize = 100_000;
/// Text that is made at most.
const MAX_TEXT: usize = 8 << 20;
/// Stack that a run may take. A short script is run on the thread of a worker.
const MAX_STACK: usize = 448 << 10;
/// Text and objects that are read at most, in bytes.
const MAX_READ: usize = 64 << 20;
/// Texts with the value that a sink gets and does nothing with, and their length.
const MAX_SINKS: usize = 16;
const MAX_SINK_TEXT: usize = 256 << 10;
/// Rounds of one loop.
const MAX_ROUNDS: usize = 256;
/// All that a run may take.
const MAX_COST: Cost = Cost([MAX_STEPS, MAX_TEXT, MAX_READ]);
/// Characters of a path, or of a name in one.
const MAX_PATH: usize = 120;
/// Stands in a text for a part that is not known.
const HOLE: char = '\u{fffc}';

/// Steps, text that was made, and what was read.
#[derive(Clone, Copy)]
struct Cost([usize; 3]);

impl Cost {
    fn is_over(&self, limits: &Self) -> bool {
        self.0
            .iter()
            .zip(limits.0)
            .any(|(cost, limit)| *cost > limit)
    }

    /// How far the next one of `all` may go if `later` come behind it: to half of what is
    /// left, but each of the others keeps its part.
    fn share(&self, later: usize, all: usize) -> Self {
        let mut limits = MAX_COST;
        for (limit, cost) in limits.0.iter_mut().zip(self.0) {
            let left = limit.saturating_sub(cost);
            let part = *limit / (2 * all.max(1));
            let most = left.saturating_sub(part.saturating_mul(later));
            *limit = cost + (left / 2).min(most).max(part.min(left));
        }
        limits
    }
}

/// What becomes of the value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Outcome {
    /// A sink makes elements of it.
    Runs(Hit),
    /// It gets to something that is not known, and from there maybe to a sink, or a sink was
    /// never run.
    Unclear,
    /// Every sink of the scripts was run, and what it got is known and does nothing.
    Harmless,
}

/// Where a sink gets the value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Hit {
    /// Index of the script.
    pub block: usize,
    pub line: u32,
    pub column: u32,
    pub sink: &'static str,
    /// Something decides about it that is not known.
    pub guarded: bool,
}

/// What the `scripts` of `page`, in their order, do with `payload`, which stands in one or
/// more of their strings.
pub(crate) fn follow(page: &str, scripts: &[&str], payload: &str) -> Outcome {
    let mut own = [markers::class_marker(), markers::id_marker()].into_iter();
    let Some(marker) = own.find(|marker| payload.contains(marker)) else {
        return Outcome::Unclear;
    };
    if !scripts.iter().any(|code| find_ascii_ci(code, marker)) {
        return Outcome::Unclear;
    }
    let run_all = |blocks: &[(usize, &str)]| {
        let all: Vec<&str> = blocks.iter().map(|(_, code)| *code).collect();
        guarded_parse(&all.join("\n;\n"), |types| {
            run((page, blocks), types, payload, marker, None).0
        })
    };
    let blocks: Vec<(usize, &str)> = scripts.iter().copied().enumerate().collect();
    run_all(&blocks)
        .or_else(|| {
            let has_value = |(_, code): &(usize, &str)| find_ascii_ci(code, marker);
            let blocks: Vec<_> = blocks.iter().copied().filter(has_value).collect();
            // The others may do something to it.
            run_all(&blocks).map(|outcome| match outcome {
                Outcome::Harmless => Outcome::Unclear,
                outcome => outcome,
            })
        })
        .unwrap_or(Outcome::Unclear)
}

/// Whether the part `path` of the address of a page is never `text`:
/// `new URL("javascript:…").origin` is `"null"`.
fn is_of_no_page(path: &str, text: &str) -> bool {
    let path = path.strip_prefix("document.").unwrap_or(path);
    match path {
        "location.origin" | "location.host" | "location.hostname" => matches!(text, "" | "null"),
        "location.protocol" => !text.starts_with("http") && !text.contains(HOLE),
        _ => false,
    }
}

fn find_ascii_ci(text: &str, word: &str) -> bool {
    crate::utils::search::find_ascii_case_insensitive(text.as_bytes(), 0, word.as_bytes()).is_some()
}

fn run(
    (page, blocks): (&str, &[(usize, &str)]),
    types: &[SourceType],
    payload: &str,
    marker: &str,
    reads: Option<page::Reads>,
) -> (Outcome, Vec<Use>) {
    let allocator = Allocator::default();
    let mut programs = Vec::new();
    let mut is_whole = true;
    for &(block, code) in blocks {
        let parse = |source_type| {
            let options = ParseOptions {
                // The code of a handler has one.
                allow_return_outside_function: true,
                ..Default::default()
            };
            let parsed = Parser::new(&allocator, code, source_type).with_options(options);
            let parsed = parsed.parse();
            (parsed.errors.is_empty() && !parsed.panicked).then_some(parsed.program)
        };
        // As a classic script first, which most of them are.
        let program = may_parse_within(code)
            .then(|| types.iter().rev().copied().find_map(parse))
            .flatten();
        match program {
            Some(program) => programs.push((block, code, program)),
            None => is_whole = false,
        }
    }
    let base = Cell::new(0_u8);
    let mut run = Run::new(page, payload, marker, std::ptr::from_ref(&base) as usize);
    run.reads = reads;
    for (block, _, program) in &programs {
        let mut sites = sites::Sites {
            marker,
            found: Vec::new(),
        };
        sites.visit_program(program);
        let sites = sites.found.into_iter().map(|at| ((*block, at), false));
        run.sites.extend(sites);
    }
    for (at, (block, code, program)) in programs.iter().enumerate() {
        let later = programs.len() - at - 1;
        run.block = *block;
        run.sources.insert(*block, code);
        if run.starts_handlers() {
            run.note_script(None);
            run.run_what_is_ready(later + 1);
        }
        run.with_share(later, programs.len(), |run| {
            run.enter(code);
            run.program(&program.body);
        });
    }
    run.finish(is_whole)
}

type Id = usize;

#[derive(Debug, Clone)]
enum Value {
    Text(Rc<String>),
    Number(f64),
    Bool(bool),
    /// `undefined`.
    Nothing,
    Null,
    Object(Id),
    /// `$(element)`.
    Wrapped(Id),
    /// `window`.
    Global,
    /// What the scripts do not define, by its path: `document.body`.
    Native(Rc<str>),
    /// Whether the value may be in it.
    Unknown(bool),
}

enum Kind<'a> {
    Plain,
    List(Vec<Value>),
    Element {
        tag: String,
        /// In a document of its own, where nothing is loaded.
        is_inert: bool,
    },
    Promise(Value),
    /// The function that settles a promise.
    Settles(Id),
    Pattern(Rc<str>, Rc<str>),
    Function(Code<'a>),
    Bound(Value, Value, Vec<Value>),
    Class(&'a Class<'a>, Id),
    /// A property that this function reads. Only where uses are asked for.
    Getter(Value),
    /// The lists with the keys and the values of a `Map`. Only where uses are asked for.
    Map([Id; 2]),
}

#[derive(Clone, Copy)]
struct Code<'a> {
    params: &'a FormalParameters<'a>,
    body: Option<&'a FunctionBody<'a>>,
    /// An arrow with an expression for a body.
    is_expression: bool,
    is_arrow: bool,
    is_async: bool,
    scope: Id,
    /// The class of a method, for `super`.
    class: Option<Id>,
    block: usize,
}

struct Object<'a> {
    kind: Kind<'a>,
    props: props::Props,
    proto: Option<Id>,
    was_called: bool,
    /// Something unknown may have changed what is in it.
    was_lent: bool,
}

struct Scope<'a> {
    vars: HashMap<&'a str, Value>,
    parent: Option<Id>,
    /// Of a function that has a `this` of its own.
    frame: Option<Frame>,
    is_function: bool,
}

#[derive(Clone)]
struct Frame {
    this: Value,
    args: Rc<Vec<Value>>,
    class: Option<Id>,
}

/// How a statement ends.
#[derive(Clone, Copy, PartialEq)]
enum Next {
    Go,
    Break,
    Continue,
    Return,
    Throw,
}

/// A function that the browser or something unknown calls later.
#[derive(Clone)]
struct Callback {
    function: Value,
    this: Value,
    /// Not more than one time.
    is_once: bool,
    /// Nothing unknown decided whether it is called. Told for a run that only reads.
    is_sure: bool,
}

/// The scopes and objects that were there before a callback, by their number.
#[derive(Clone, Copy)]
struct Floor {
    scopes: Id,
    objects: Id,
    is_once: bool,
}

/// The scopes and objects that there were at some time: those with a lower number.
#[derive(Clone, Copy)]
struct Mark {
    scopes: Id,
    objects: Id,
}

/// Ways to leave some code before its end, for [`Run::left`].
const BY_CONTINUE: usize = 0;
const BY_BREAK: usize = 1;
const BY_RETURN: usize = 2;
const BY_THROW: usize = 3;

struct Run<'a, 'p> {
    page: &'p str,
    /// The tags of the page by their `id`, once they are asked for.
    tags: Option<HashMap<String, String>>,
    payload: &'p str,
    marker: &'p str,
    block: usize,
    sources: HashMap<usize, &'a str>,
    objects: Vec<Object<'a>>,
    scopes: Vec<Scope<'a>>,
    scope: Id,
    globals: HashMap<String, Value>,
    /// Properties that were set on something that the scripts do not define.
    natives: HashMap<String, Value>,
    /// The elements that the page is asked for, by their selector.
    elements: HashMap<String, Id>,
    patterns: HashMap<(Rc<str>, Rc<str>), Option<regex::Regex>>,
    queue: Vec<Callback>,
    /// Of the callback that runs.
    floor: Option<Floor>,
    returned: Option<Value>,
    /// Where a `break` or `continue` goes, and the name of the loop that starts.
    label: Option<&'a str>,
    own_label: Option<&'a str>,
    /// What each function declares with `var`, by the address of its body.
    declared: HashMap<usize, Rc<Vec<&'a str>>>,
    /// The places that may write markup, and whether they did.
    sites: HashMap<(usize, u32), bool>,
    /// How often it was found out what becomes of the value at one.
    judged: usize,
    /// What `document.write` has written.
    document: String,
    steps: usize,
    text: usize,
    read: Cell<usize>,
    sinks: usize,
    stack_base: usize,
    /// Branches around this place of which it is not known whether they are taken, and how
    /// many of them are outside the function that runs.
    unsure: usize,
    unsure_outside: usize,
    /// What there was before the last of these branches.
    unsure_since: Option<Mark>,
    /// The code around this place may have been left before it, in each of these ways. What
    /// there was then may keep the value that it had.
    left: [Option<Mark>; 4],
    /// What there was when the function began that runs.
    began: Mark,
    /// The last object that is a function.
    last_function: Id,
    /// Code that may never run.
    is_dead: bool,
    has_thrown: bool,
    /// How far [`Self::cost`] may go in the script that runs.
    limits: Cost,
    /// One of two values was taken because it has the value of the parameter.
    has_chosen: bool,
    /// Something was left out that may be different: what does nothing proves nothing.
    has_forked: bool,
    /// How many `try` with a `catch` are around this place.
    tries: usize,
    /// How many branches are around it that something unknown decides about by the value,
    /// and whether one of them has left.
    vetting: usize,
    was_vetted: bool,
    /// The function that runs may have been left so. Only for a run that reads.
    has_returned: bool,
    /// The element whose handler runs. Only for a run that reads.
    element: Value,
    /// Something unknown got the value, and may give it back.
    has_leaked: bool,
    /// A script asked something about the value, or gave it to a function of the browser.
    was_asked: Cell<bool>,
    is_unclear: bool,
    is_spent: bool,
    hit: Option<Hit>,
    /// Only what is done with the value is asked for, wherever the page has it.
    reads: Option<page::Reads>,
}

impl<'a, 'p> Run<'a, 'p> {
    fn new(page: &'p str, payload: &'p str, marker: &'p str, stack_base: usize) -> Self {
        let global = Scope {
            vars: HashMap::new(),
            parent: None,
            frame: None,
            is_function: true,
        };
        Self {
            page,
            tags: None,
            payload,
            marker,
            block: 0,
            sources: HashMap::new(),
            objects: Vec::new(),
            scopes: vec![global],
            scope: 0,
            globals: HashMap::new(),
            natives: HashMap::new(),
            elements: HashMap::new(),
            patterns: HashMap::new(),
            queue: Vec::new(),
            floor: None,
            returned: None,
            label: None,
            own_label: None,
            declared: HashMap::new(),
            sites: HashMap::new(),
            judged: 0,
            document: String::new(),
            steps: 0,
            text: 0,
            read: Cell::new(0),
            sinks: 0,
            stack_base,
            unsure: 0,
            unsure_outside: 0,
            unsure_since: None,
            left: [None; 4],
            began: Mark {
                scopes: 0,
                objects: 0,
            },
            last_function: 0,
            is_dead: false,
            has_thrown: false,
            limits: MAX_COST,
            has_chosen: false,
            has_forked: false,
            tries: 0,
            vetting: 0,
            was_vetted: false,
            has_returned: false,
            element: Value::Global,
            has_leaked: false,
            was_asked: Cell::new(false),
            is_unclear: false,
            is_spent: false,
            hit: None,
            reads: None,
        }
    }

    /// The script `code` starts, which is [`Self::block`].
    fn enter(&mut self, code: &'a str) {
        self.note_script(Some(self.block));
        self.scope = 0;
        self.has_thrown = false;
        self.has_returned = false;
        // How the one before it ended is nothing to this one.
        self.was_vetted = false;
        self.left = [None; 4];
        self.label = None;
        self.enter_handler(code);
    }

    fn program(&mut self, body: &'a [Statement<'a>]) {
        self.statements(body);
        self.returned = None;
    }

    /// What waits for the page alone runs before anyone clicks: `$(function(){ window.go = … })`.
    /// It leaves something for `later` handlers.
    fn run_what_is_ready(&mut self, later: usize) {
        let is_ready = |callback: &Callback| callback.is_once && callback.is_sure;
        let (ready, rest) = std::mem::take(&mut self.queue)
            .into_iter()
            .partition(is_ready);
        self.queue = rest;
        let ready: Vec<Callback> = ready;
        let all = ready.len() + later;
        for (at, callback) in ready.into_iter().enumerate() {
            if self.is_done() {
                return;
            }
            self.has_thrown = false;
            let mut args = vec![Value::Unknown(self.has_leaked); 3];
            if let Some(event) = self.event_of(&callback.this) {
                args[0] = event;
            }
            self.with_share(all - at - 1, all, |run| {
                run.call_later(callback, args);
            });
        }
    }

    fn finish(mut self, is_whole: bool) -> (Outcome, Vec<Use>) {
        self.element = Value::Global;
        self.note_script(None);
        // What a callback leaves behind may be for one that was there before it.
        let mut at = 0;
        while at < self.queue.len() && !self.is_done() {
            let callback = self.queue[at].clone();
            at += 1;
            self.has_thrown = false;
            let mut args = vec![Value::Unknown(self.has_leaked); 3];
            if let Some(event) = self.event_of(&callback.this) {
                args[0] = event;
            }
            let later = self.queue.len() - at;
            self.with_share(later, later + 1, |run| {
                match callback.is_sure {
                    true => run.call_later(callback, args),
                    false => run.unsurely(|run| run.call_later(callback, args)),
                };
            });
        }
        // The rest only says whether all is known.
        if self.asks_for_uses() {
            // What was left out is left out for a payload as well.
            let outcome = match self.was_asked.get() {
                true => Outcome::Unclear,
                false => Outcome::Harmless,
            };
            let uses = self.reads.map_or_else(Vec::new, page::Reads::into_uses);
            return (outcome, uses);
        }
        self.is_dead = true;
        let mut at = 0;
        while at < self.objects.len() && !self.is_done() {
            if let Kind::Function(code) = &self.objects[at].kind
                && !self.objects[at].was_called
            {
                let args = vec![Value::Unknown(false); code.params.items.len()];
                self.has_thrown = false;
                let callback = Callback {
                    function: Value::Object(at),
                    this: Value::Unknown(false),
                    is_once: false,
                    is_sure: true,
                };
                self.call_later(callback, args);
            }
            at += 1;
        }
        let was_all_run = self.sites.values().all(|was_run| *was_run);
        // What is only read may be anything, so nobody knows what becomes of it there.
        let has_left = self.reads.is_some() && self.has_leaked || self.is_kept_for_others();
        let is_open = self.is_unclear || self.has_forked || self.is_spent || has_left;
        let outcome = match self.hit {
            Some(hit) => Outcome::Runs(hit),
            None if is_open || !is_whole || !was_all_run => Outcome::Unclear,
            None => Outcome::Harmless,
        };
        (
            outcome,
            self.reads.map_or_else(Vec::new, page::Reads::into_uses),
        )
    }

    fn call_later(&mut self, callback: Callback, args: Vec<Value>) -> Value {
        let floor = Floor {
            scopes: self.scopes.len(),
            objects: self.objects.len(),
            is_once: callback.is_once,
        };
        let outer = self.floor.replace(floor);
        let result = self.call(callback.function, callback.this, args);
        self.floor = outer;
        result
    }

    /// A callback puts `new` in the place of `old`, which was there before it. Another one
    /// may have run first, or the same one once more.
    fn note_change(&mut self, old: Option<&Value>, new: &Value) {
        let Some(floor) = self.floor else { return };
        let has_old = !matches!(old, None | Some(Value::Nothing | Value::Null));
        self.has_forked |= match floor.is_once {
            false => old.is_none_or(|old| self.equals(old, new, true) != Some(true)),
            true => has_old && (old.is_some_and(|old| self.carries(old)) || self.carries(new)),
        };
    }

    /// `args`, if they are looked at there.
    fn values_at(&self, at: Option<u32>, args: &[Value]) -> Vec<Value> {
        let is_site = at.is_some_and(|at| self.sites.contains_key(&(self.block, at)));
        if is_site { args.to_vec() } else { Vec::new() }
    }

    /// Do what is written `at`, which may write markup of `values`.
    fn at_site<T>(
        &mut self,
        at: Option<u32>,
        values: &[Value],
        write: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let place = at.map(|at| (self.block, at));
        let Some(place) = place.filter(|place| self.sites.contains_key(place)) else {
            return write(self);
        };
        let was_thrown = self.has_thrown;
        let judged = self.judged;
        let is_told = values.iter().all(|value| self.is_told(value, 4));
        let is_node = |value: &&Value| matches!(value, Value::Object(id) | Value::Wrapped(id) if matches!(self.objects[*id].kind, Kind::Element { .. }));
        let mut texts = values.iter().filter(|value| !is_node(value));
        let carries = texts.any(|value| self.carries(value));
        let result = write(self);
        if !was_thrown {
            self.sites.insert(place, true);
            self.is_unclear |= match self.reads.is_some() {
                // What is not known but has the value says so.
                true => carries,
                false => !is_told || carries && self.judged == judged,
            };
        }
        result
    }

    /// Whether all of `value` is known that a sink makes markup of.
    fn is_told(&self, value: &Value, depth: usize) -> bool {
        self.note_read(8);
        match value {
            Value::Text(text) => {
                self.note_read(text.len());
                // Something may not have been understood.
                !text.contains(HOLE) && !text.contains("undefined")
            }
            Value::Number(_) | Value::Bool(_) => true,
            Value::Object(id) | Value::Wrapped(id) => match &self.objects[*id].kind {
                // What was written into it was looked at there.
                Kind::Element { .. } => {
                    let mut props = self.objects[*id].props.values();
                    !props.any(|value| matches!(value, Value::Unknown(true)))
                }
                Kind::List(items) => {
                    let few = depth > 0 && items.len() <= MAX_ROUNDS;
                    few && items.iter().all(|item| self.is_told(item, depth - 1))
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn is_done(&self) -> bool {
        self.hit.is_some() || self.is_spent
    }

    fn cost(&self) -> Cost {
        Cost([self.steps, self.text, self.read.get()])
    }

    /// Run `body`, one of `all`, so that `later` others still can. One that is cut off makes
    /// the run unclear.
    fn with_share(&mut self, later: usize, all: usize, body: impl FnOnce(&mut Self)) {
        let limits = self.cost().share(later, all);
        let outer = std::mem::replace(&mut self.limits, limits);
        body(self);
        self.limits = outer;
        if self.is_spent && self.hit.is_none() {
            self.is_spent = self.cost().is_over(&MAX_COST);
            self.is_unclear = true;
        }
    }

    /// Whether there is a step left to take.
    fn step(&mut self) -> bool {
        self.steps += 1;
        let here = Cell::new(0_u8);
        let depth = self.stack_base.abs_diff(std::ptr::from_ref(&here) as usize);
        self.is_spent |= depth > MAX_STACK || self.cost().is_over(&self.limits);
        !self.is_done()
    }

    // Values.

    fn text(&mut self, text: impl Into<String>) -> Value {
        let text = text.into();
        self.text += text.len();
        Value::Text(Rc::new(text))
    }

    fn object(&mut self, kind: Kind<'a>) -> Id {
        if let Kind::Function(_) = kind {
            self.last_function = self.objects.len();
        }
        self.objects.push(Object {
            kind,
            props: props::Props::new(),
            proto: None,
            was_called: false,
            was_lent: false,
        });
        self.objects.len() - 1
    }

    fn list(&mut self, items: Vec<Value>) -> Value {
        self.steps += items.len();
        Value::Object(self.object(Kind::List(items)))
    }

    fn element(&mut self, tag: &str, is_inert: bool) -> Id {
        let tag = tag.to_ascii_lowercase();
        self.object(Kind::Element { tag, is_inert })
    }

    fn note_read(&self, bytes: usize) {
        self.read.set(self.read.get().saturating_add(bytes));
    }

    fn has_marker(&self, text: &str) -> bool {
        self.note_read(text.len());
        find_ascii_ci(text, self.marker)
    }

    /// Where the marker stands in `text`.
    fn marker_in(&self, text: &str) -> Option<std::ops::Range<usize>> {
        self.note_read(text.len());
        let (text, marker) = (text.as_bytes(), self.marker.as_bytes());
        let at = crate::utils::search::find_ascii_case_insensitive(text, 0, marker)?;
        Some(at..at + marker.len())
    }

    fn carries(&self, value: &Value) -> bool {
        const MAX_DEPTH: usize = 4;
        const MAX_VALUES: usize = 256;
        self.carries_within(value, MAX_DEPTH, &mut { MAX_VALUES })
    }

    /// Also `true` if there is too much to look at, but where uses are asked for: those have to
    /// be shown by a payload, and most of what a page keeps has nothing of the value.
    fn carries_within(&self, value: &Value, depth: usize, left: &mut usize) -> bool {
        self.note_read(8);
        let rest = left.checked_sub(1);
        let Some(rest) = rest.filter(|_| self.read.get() <= MAX_READ) else {
            return !self.asks_for_uses();
        };
        *left = rest;
        match value {
            Value::Text(text) => self.has_marker(text),
            Value::Unknown(carries) => *carries,
            Value::Object(_) | Value::Wrapped(_) if depth == 0 && self.asks_for_uses() => false,
            Value::Object(id) | Value::Wrapped(id) if depth == 0 => {
                let object = &self.objects[*id];
                !object.props.is_empty()
                    || matches!(&object.kind, Kind::List(items) if !items.is_empty())
                    || matches!(object.kind, Kind::Promise(_) | Kind::Map(_))
            }
            Value::Object(id) | Value::Wrapped(id) => {
                let object = &self.objects[*id];
                let of_kind = match &object.kind {
                    Kind::List(items) => {
                        let mut items = items.iter();
                        items.any(|item| self.carries_within(item, depth - 1, left))
                    }
                    Kind::Promise(value) => self.carries_within(value, depth - 1, left),
                    Kind::Map(parts) => (parts.iter())
                        .any(|part| self.carries_within(&Value::Object(*part), depth - 1, left)),
                    _ => false,
                };
                let mut props = object.props.values();
                of_kind || props.any(|value| self.carries_within(value, depth - 1, left))
            }
            _ => false,
        }
    }

    fn any_carries(&self, values: &[Value]) -> bool {
        values.iter().any(|value| self.carries(value))
    }

    fn is_true(&self, value: &Value) -> Option<bool> {
        match value {
            Value::Text(text) if text.chars().all(|c| c == HOLE) => {
                text.is_empty().then_some(false)
            }
            Value::Number(number) => Some(*number != 0.0 && !number.is_nan()),
            Value::Bool(is_true) => Some(*is_true),
            Value::Nothing | Value::Null => Some(false),
            Value::Text(_) | Value::Object(_) | Value::Wrapped(_) | Value::Global => Some(true),
            Value::Native(_) | Value::Unknown(_) => None,
        }
    }

    /// The one of two values that may both be there which has the value.
    fn either(&mut self, old: Value, new: Value) -> Value {
        if self.equals(&old, &new, true) == Some(true) {
            return new;
        }
        let is_plain = |value: &Value| !matches!(value, Value::Object(_) | Value::Wrapped(_));
        let is_plain = is_plain(&old) && is_plain(&new);
        match (self.carries(&old), self.carries(&new)) {
            (false, false) if is_plain => Value::Unknown(false),
            (true, false) if is_plain => {
                self.has_chosen |= self.is_shown_by(&old);
                old
            }
            (false, true) if is_plain => new,
            (in_old, in_new) => {
                self.has_forked = true;
                self.has_chosen |= in_old && self.is_shown_by(&old);
                if in_old && !in_new { old } else { new }
            }
        }
    }

    /// `value` as text, and whether the value may be in a part of it that is not known.
    fn write(&mut self, value: &Value, out: &mut String) -> bool {
        if !self.step() {
            return true;
        }
        match value {
            Value::Text(text) => out.push_str(text),
            Value::Number(number) => out.push_str(&builtins::written_number(*number)),
            Value::Bool(is_true) => out.push_str(if *is_true { "true" } else { "false" }),
            Value::Nothing => out.push_str("undefined"),
            Value::Null => out.push_str("null"),
            Value::Object(id) => {
                self.note_look(*id);
                if let Kind::List(items) = &self.objects[*id].kind {
                    let items = items.clone();
                    return self.write_list(&items, ",", out);
                }
                let method = self.find_prop(*id, "toString");
                if let Some(method) = method.filter(|_| !self.is_spent) {
                    let value = self.call(method, value.clone(), Vec::new());
                    if !matches!(value, Value::Object(_)) {
                        return self.write(&value, out);
                    }
                }
                out.push(HOLE);
            }
            Value::Unknown(carries) => {
                out.push(HOLE);
                return *carries;
            }
            Value::Native(_) | Value::Wrapped(_) | Value::Global => out.push(HOLE),
        }
        self.is_spent |= out.len() > MAX_TEXT;
        false
    }

    fn write_list(&mut self, items: &[Value], between: &str, out: &mut String) -> bool {
        let mut carries = false;
        for (at, item) in items.iter().enumerate() {
            if self.is_done() {
                return true;
            }
            if at > 0 {
                out.push_str(between);
            }
            if !matches!(item, Value::Nothing | Value::Null) {
                carries |= self.write(item, out);
            }
        }
        carries
    }

    /// The text that `out` is, unless the value may be in what is not known of it.
    fn written(&mut self, out: String, carries: bool) -> Value {
        match carries && !self.has_marker(&out) {
            true => Value::Unknown(true),
            false => self.text(out),
        }
    }

    fn join(&mut self, items: &[Value], between: &str) -> Value {
        let mut out = String::new();
        let carries = self.write_list(items, between, &mut out);
        self.written(out, carries)
    }

    fn as_text(&mut self, value: &Value) -> Value {
        if let Value::Text(_) = value {
            return value.clone();
        }
        let mut out = String::new();
        let carries = self.write(value, &mut out);
        self.written(out, carries)
    }

    /// A name or text that is known to its end.
    fn known_text(&mut self, value: &Value) -> Option<Rc<String>> {
        match self.as_text(value) {
            Value::Text(text) if !text.contains(HOLE) => Some(text),
            _ => None,
        }
    }

    fn add(&mut self, left: Value, right: &Value) -> Value {
        let is_text = |value: &Value| {
            matches!(
                value,
                Value::Text(_) | Value::Object(_) | Value::Wrapped(_) | Value::Native(_)
            )
        };
        if let (Value::Number(a), Value::Number(b)) = (&left, right) {
            return Value::Number(a + b);
        }
        if !is_text(&left) && !is_text(right) {
            return Value::Unknown(self.carries(&left) || self.carries(right));
        }
        let (mut out, mut carries) = match left {
            // Many are put together one by one.
            Value::Text(text) => match Rc::try_unwrap(text) {
                Ok(text) => (text, false),
                Err(text) => {
                    self.text += text.len();
                    (text.to_string(), false)
                }
            },
            left => {
                let mut out = String::new();
                let carries = self.write(&left, &mut out);
                (out, carries)
            }
        };
        let before = out.len();
        carries |= self.write(right, &mut out);
        self.text += out.len() - before;
        match carries && !self.has_marker(&out) {
            true => Value::Unknown(true),
            false => Value::Text(Rc::new(out)),
        }
    }

    // Sinks.

    /// A `sink` gets `value` as markup.
    fn sink(&mut self, sink: &'static str, value: &Value, span: Span) {
        if self.has_thrown || self.hit.is_some() {
            return;
        }
        if self.reads.is_some() {
            return self.note_use(UseKind::Markup(None), sink, value);
        }
        let text = match self.as_text(value) {
            Value::Text(text) if self.has_marker(&text) => text,
            Value::Unknown(carries) => {
                self.is_unclear |= carries || self.has_leaked;
                return;
            }
            Value::Text(text) => {
                self.is_unclear |= self.has_leaked && text.contains(HOLE);
                return;
            }
            _ => return,
        };
        self.sinks += 1;
        self.judged += 1;
        if self.sinks > MAX_SINKS || text.len() > MAX_SINK_TEXT {
            self.is_unclear = true;
            return;
        }
        // `innerHTML` makes a script, but does not run it.
        let runs_scripts = matches!(sink, "document.write" | "jQuery.html");
        let is_script = find_ascii_ci(self.payload, "<script");
        let text = super::check_reflection::in_sent_case(&text, self.payload);
        let is_live = super::check_dom_verification::classify_dom_evidence(self.payload, &text);
        if is_live.is_none() {
            return;
        }
        // Something unknown may have looked at it.
        let is_vetted = self.vetting > 0 || self.was_vetted;
        if self.is_dead || is_vetted || (is_script && !runs_scripts) {
            self.is_unclear = true;
            return;
        }
        let source = self.sources.get(&self.block).copied().unwrap_or_default();
        let before = &source[..source.floor_char_boundary(span.start as usize)];
        let line_start = before.rfind('\n').map_or(0, |at| at + 1);
        self.hit = Some(Hit {
            block: self.block,
            line: before.matches('\n').count() as u32 + 1,
            column: before[line_start..].chars().count() as u32 + 1,
            sink,
            guarded: self.unsure > 0 || self.has_chosen,
        });
    }

    // Names and properties.

    fn declare(&mut self, name: &'a str, value: Value, is_var: bool) {
        let mut scope = self.scope;
        while is_var && !self.scopes[scope].is_function {
            let Some(parent) = self.scopes[scope].parent else {
                break;
            };
            scope = parent;
        }
        if scope == 0 {
            // A `var location` there is where the page is.
            if !is_var || !self.goes_to("", name, &value) {
                self.set_global(name, value);
            }
            return;
        }
        self.scopes[scope].vars.insert(name, value);
    }

    /// What something of the page has that had `old` and is set to `value` here.
    fn maybe_new(&mut self, old: Value, value: Value) -> Value {
        if self.left.iter().any(Option::is_some) {
            self.has_forked |= self.equals(&old, &value, true) != Some(true);
        }
        let value = self.settled(value);
        match self.unsure > 0 {
            true => self.either(old, value),
            false => value,
        }
    }

    fn set_global(&mut self, name: &str, value: Value) {
        self.globals.insert(name.to_string(), value);
    }

    fn lookup(&mut self, name: &str) -> Value {
        let mut at = Some(self.scope);
        while let Some(scope) = at {
            let scope = &self.scopes[scope];
            if let Some(value) = scope.vars.get(name) {
                return value.clone();
            }
            if name == "arguments"
                && let Some(frame) = &scope.frame
            {
                let args = frame.args.to_vec();
                return self.list(args);
            }
            at = scope.parent;
        }
        self.global(name)
    }

    fn global(&mut self, name: &str) -> Value {
        const WINDOW: &[&str] = &["window", "self", "globalThis", "top", "parent", "frames"];
        /// A longer one is the library.
        const MAX_SHORTHAND: u32 = 400;
        // A page may have its own.
        if WINDOW.contains(&name) && !self.globals.contains_key(name) {
            return Value::Global;
        }
        if matches!(name, "undefined") {
            return Value::Nothing;
        }
        if matches!(name, "NaN" | "Infinity") {
            return Value::Unknown(false);
        }
        let is_jquery = matches!(name, "$" | "jQuery");
        match self.globals.get(name) {
            Some(Value::Object(id)) if is_jquery => match &self.objects[*id].kind {
                Kind::Function(code)
                    if code.body.is_some_and(|b| b.span.size() < MAX_SHORTHAND) =>
                {
                    Value::Object(*id)
                }
                _ => Value::Native("$".into()),
            },
            Some(value) if !is_jquery => value.clone(),
            _ if is_jquery => Value::Native("$".into()),
            _ if name.len() > MAX_PATH => Value::Unknown(false),
            _ => match self.element_named(name) {
                Some(element) => element,
                None => Value::Native(name.into()),
            },
        }
    }

    fn set_name(&mut self, name: &str, value: Value) {
        let mut at = Some(self.scope);
        while let Some(scope) = at {
            if let Some(old) = self.scopes[scope].vars.get(name).cloned() {
                if self.floor.is_some_and(|floor| scope < floor.scopes) {
                    self.note_change(Some(&old), &value);
                }
                self.note_move(&value);
                let has_left = |mark: &Mark| scope < mark.scopes;
                if self.left.iter().flatten().any(has_left) {
                    self.has_forked |= self.equals(&old, &value, true) != Some(true);
                }
                let value = self.settled(value);
                let value = match self.unsure > 0 {
                    true => self.either(old, value),
                    false => value,
                };
                if let Some(slot) = self.scopes[scope].vars.get_mut(name) {
                    *slot = value;
                }
                return;
            }
            at = self.scopes[scope].parent;
        }
        if self.goes_to("", name, &value) {
            return;
        }
        let old = self.globals.get(name).cloned();
        self.note_change(old.as_ref(), &value);
        self.note_move(&value);
        let value = self.maybe_new(old.unwrap_or(Value::Nothing), value);
        self.set_global(name, value);
    }

    /// `value` gets another place. If something throws before that, it does not.
    fn note_move(&mut self, value: &Value) {
        self.has_forked |= self.tries > 0 && self.carries(value);
    }

    fn this(&self) -> Value {
        let mut at = Some(self.scope);
        while let Some(scope) = at {
            if let Some(frame) = &self.scopes[scope].frame {
                return frame.this.clone();
            }
            at = self.scopes[scope].parent;
        }
        self.element.clone()
    }

    fn class(&self) -> Option<Id> {
        let mut at = Some(self.scope);
        while let Some(scope) = at {
            if let Some(frame) = &self.scopes[scope].frame {
                return frame.class;
            }
            at = self.scopes[scope].parent;
        }
        None
    }

    /// A property of `object` or of what it is made from.
    fn find_prop(&self, object: Id, key: &str) -> Option<Value> {
        let mut at = Some(object);
        for _ in 0..16 {
            let object = &self.objects[at?];
            if let Some(value) = object.props.get(key) {
                return Some(value.clone());
            }
            at = object.proto;
        }
        None
    }

    /// The function that is called to read the property that `value` stands for.
    fn getter_of(&self, value: &Value) -> Option<Value> {
        match value {
            Value::Object(id) => match &self.objects[*id].kind {
                Kind::Getter(function) => Some(function.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    fn get(&mut self, object: &Value, key: &str) -> Value {
        if key == "sandbox" {
            self.note_sandbox(object);
        }
        let value = self.value_of(object, key);
        self.about(value, |run| run.is_told_by(object, key))
    }

    fn value_of(&mut self, object: &Value, key: &str) -> Value {
        match object {
            Value::Global => self.global(key),
            Value::Native(path) => {
                let path = format!("{path}.{key}");
                if let Some(form) = self.form_of(&path) {
                    return form;
                }
                match self.natives.get(&path) {
                    Some(value) => value.clone(),
                    None if path == "document.title" && self.reads.is_some() => {
                        self.text_of_title()
                    }
                    None if path == "document.currentScript" => self
                        .running_script()
                        .unwrap_or_else(|| Value::Native(path.into())),
                    None if path.len() > MAX_PATH => Value::Unknown(false),
                    None => Value::Native(path.into()),
                }
            }
            Value::Text(text) => match key.parse::<usize>() {
                Ok(at) => {
                    self.note_asked([object]);
                    self.note_read(text.len());
                    match builtins::sign_at(text, at) {
                        Some(Some(found)) => self.text(found),
                        Some(None) => Value::Nothing,
                        None => Value::Unknown(false),
                    }
                }
                _ if key == "length" => {
                    self.note_asked([object]);
                    self.note_read(text.len());
                    match text.contains(HOLE) {
                        true => Value::Unknown(false),
                        false => Value::Number(builtins::length_of(text) as f64),
                    }
                }
                _ => Value::Unknown(false),
            },
            Value::Unknown(carries) => {
                const NUMBERS: &[&str] = &["length", "size", "count", "total", "index"];
                Value::Unknown(*carries && !NUMBERS.contains(&key))
            }
            Value::Wrapped(id) => match key.parse::<usize>() {
                Ok(_) => Value::Object(*id),
                _ => self.find_prop(*id, key).unwrap_or(Value::Unknown(false)),
            },
            Value::Object(id) => self.get_of(*id, key),
            Value::Number(_) | Value::Bool(_) | Value::Nothing | Value::Null => Value::Nothing,
        }
    }

    /// Something is read from the object `id`.
    fn note_look(&mut self, id: Id) {
        let object = &self.objects[id];
        self.has_forked |= object.was_lent && matches!(object.kind, Kind::Plain | Kind::List(_));
    }

    fn get_of(&mut self, id: Id, key: &str) -> Value {
        let is_open = self.is_open_to_others(id);
        if !is_open {
            self.note_look(id);
        }
        if let Some(value) = self.find_prop(id, key).or_else(|| self.field_of(id, key)) {
            if let Some(getter) = self.getter_of(&value) {
                return self.call(getter, Value::Object(id), Vec::new());
            }
            let is_kept = !is_open || matches!(value, Value::Object(_)) || self.carries(&value);
            return if is_kept {
                value
            } else {
                Value::Unknown(false)
            };
        }
        if is_open {
            return Value::Unknown(self.carries(&Value::Object(id)));
        }
        if key == "size"
            && let Some([(_, keys), _]) = self.parts_of_map(id)
        {
            return Value::Number(keys.len() as f64);
        }
        match &self.objects[id].kind {
            Kind::List(items) => match key.parse::<usize>() {
                Ok(at) => items.get(at).cloned().unwrap_or(Value::Nothing),
                _ if key == "length" => Value::Number(items.len() as f64),
                // `[].slice.call(arguments)`
                _ if matches!(
                    key,
                    "slice" | "forEach" | "map" | "filter" | "push" | "concat"
                ) =>
                {
                    Value::Native(format!("Array.prototype.{key}").into())
                }
                _ => Value::Nothing,
            },
            Kind::Element { tag, is_inert } => {
                let (tag, is_inert) = (tag.clone(), *is_inert);
                if key == "innerHTML"
                    && let Some(Value::Text(text)) = self.find_prop(id, "textContent")
                {
                    // How a page often escapes a value.
                    let text = text.replace('&', "&amp;").replace('<', "&lt;");
                    return self.text(text.replace('>', "&gt;"));
                }
                if matches!(key, "innerHTML" | "outerHTML") {
                    // The markup of a document that nothing runs in, maybe cleaned.
                    let holds = is_inert && self.carries(&Value::Object(id));
                    return Value::Unknown(holds);
                }
                // The name of a tag says what an element does with its markup.
                if matches!(key, "tagName" | "nodeName") {
                    return self.text(tag.to_ascii_uppercase());
                }
                const ELEMENTS: &[&str] = &[
                    "body",
                    "documentElement",
                    "head",
                    "content",
                    "firstChild",
                    "firstElementChild",
                    "lastChild",
                    "lastElementChild",
                    "parentNode",
                    "parentElement",
                    "nextSibling",
                    "nextElementSibling",
                ];
                if is_inert && self.asks_for_uses() {
                    match key {
                        "body" | "documentElement" | "firstChild" | "firstElementChild" => {
                            return Value::Object(id);
                        }
                        // What stands for the markup of all.
                        "childNodes" | "children" => return self.list(vec![Value::Object(id)]),
                        _ => {}
                    }
                }
                if ELEMENTS.contains(&key) {
                    let child = self.element("", is_inert);
                    let child = Value::Object(child);
                    self.objects[id].props.insert(key.into(), child.clone());
                    return child;
                }
                Value::Unknown(false)
            }
            Kind::Function(_) | Kind::Class(..) if key == "prototype" => {
                let proto = Value::Object(self.object(Kind::Plain));
                self.objects[id].props.insert(key.into(), proto.clone());
                proto
            }
            Kind::Plain => Value::Nothing,
            _ => Value::Unknown(false),
        }
    }

    fn set(&mut self, object: &Value, key: &str, value: Value, span: Span) {
        let sink = match key {
            "innerHTML" => Some("innerHTML"),
            "outerHTML" => Some("outerHTML"),
            "srcdoc" => Some("srcdoc"),
            _ => None,
        };
        let is_handler = key.starts_with("on") && matches!(value, Value::Object(_));
        match object {
            Value::Global => {
                if self.goes_to("", key, &value) {
                    return;
                }
                if is_handler {
                    self.later(value.clone(), Value::Global, key == "onload");
                }
                let old = self.globals.get(key).cloned();
                self.note_change(old.as_ref(), &value);
                self.note_move(&value);
                let value = self.maybe_new(old.unwrap_or(Value::Nothing), value);
                self.set_global(key, value);
            }
            Value::Unknown(_) | Value::Native(_) => {
                if let Some(sink) = sink {
                    return self.sink(sink, &value, span);
                }
                if is_handler {
                    self.later(value.clone(), object.clone(), key == "onload");
                }
                match object {
                    Value::Native(path) if self.goes_to(path, key, &value) => {}
                    Value::Native(path) => {
                        let path = format!("{path}.{key}");
                        // It may have had anything before.
                        let is_sure = self.unsure == 0 && self.left.iter().all(Option::is_none);
                        let value = match self.carries(&value) {
                            false if !is_sure => Value::Unknown(false),
                            carries => {
                                self.has_forked |= carries && !is_sure;
                                value
                            }
                        };
                        self.natives.insert(path, value);
                    }
                    _ => self.has_leaked |= self.carries(&value),
                }
            }
            Value::Object(id) | Value::Wrapped(id) => self.set_of(*id, key, value, span),
            _ => {}
        }
    }

    /// `function` runs later.
    fn later(&mut self, function: Value, this: Value, is_once: bool) {
        let is_sure = match self.registers(&this) {
            Some(is_sure) => is_sure,
            None => return,
        };
        self.queue.push(Callback {
            function,
            this,
            is_once,
            is_sure,
        });
    }

    fn is_element(&self, id: Id) -> bool {
        matches!(self.objects[id].kind, Kind::Element { .. })
    }

    fn set_of(&mut self, id: Id, key: &str, mut value: Value, span: Span) {
        let old = self.find_prop(id, key);
        if self.floor.is_some_and(|floor| id < floor.objects) && !self.is_element(id) {
            self.note_change(old.as_ref(), &value);
        }
        self.note_move(&value);
        self.note_address(id, key, &value);
        value = self.settled(value);
        let is_list = matches!(self.objects[id].kind, Kind::List(_));
        let old = old.unwrap_or(Value::Nothing);
        if is_list {
            self.note_change_in(id);
        } else {
            // What an element has was looked at when it was written.
            let counts = !self.is_element(id) || self.carries(&old);
            let has_left = |mark: &Mark| id < mark.objects;
            if counts && self.left.iter().flatten().any(has_left) {
                self.has_forked |= self.equals(&old, &value, true) != Some(true);
            }
            let is_older = self.unsure_since.is_some_and(|mark| id < mark.objects);
            if self.unsure > 0 && is_older {
                // Its name may be there or not.
                let is_new = !self.objects[id].props.contains_key(key);
                self.has_forked |= is_new && matches!(self.objects[id].kind, Kind::Plain);
                value = self.either(old, value);
            }
        }
        match &mut self.objects[id].kind {
            Kind::List(items) => {
                if let Ok(at) = key.parse::<usize>() {
                    // A page may write far beyond the end.
                    if at < items.len() {
                        items[at] = value;
                    } else if at < items.len() + MAX_ROUNDS {
                        // What goes through a list leaves out what was never set.
                        self.has_forked |= at > items.len();
                        items.resize(at, Value::Nothing);
                        items.push(value);
                    } else {
                        self.is_unclear |= self.carries(&value);
                    }
                    return;
                }
                if key == "length" {
                    match value {
                        Value::Number(len) if len <= items.len() as f64 => {
                            items.truncate(len as usize);
                        }
                        _ => self.has_forked = true,
                    }
                    return;
                }
            }
            Kind::Element { .. } => {
                if let "innerHTML" | "outerHTML" | "srcdoc" = key {
                    return self.set_markup(id, key, &value, span);
                }
                // Setting the one changes the others.
                if let "textContent" | "innerText" | "text" = key {
                    for name in ["textContent", "innerText", "text"] {
                        self.objects[id].props.insert(name.into(), value.clone());
                    }
                    return;
                }
                if key.starts_with("on") {
                    match &value {
                        Value::Object(callback) if self.is_callable(*callback) => {
                            self.later(value, Value::Object(id), false);
                        }
                        _ => self.is_unclear |= self.carries(&value),
                    }
                    return;
                }
            }
            _ => {}
        }
        self.objects[id].props.insert(key.into(), value);
    }

    /// An element gets the markup `value`.
    fn set_markup(&mut self, id: Id, key: &str, value: &Value, span: Span) {
        /// Elements that hold text, or markup for later.
        const HOLD: &[&str] = &[
            "textarea", "title", "template", "script", "style", "noscript", "xmp", "noembed",
        ];
        let Kind::Element { tag, is_inert } = &self.objects[id].kind else {
            return;
        };
        // A document of its own, not an element that may be put on the page as it is.
        let is_parsed = *is_inert;
        let holds = is_parsed || HOLD.contains(&tag.as_str()) && key == "innerHTML";
        if key == "srcdoc" && self.is_sandboxed(id) {
            // Nothing runs in it, or it is not known what does.
            self.is_unclear |= self.carries(value);
        } else if holds {
            self.judged += 1;
        } else {
            let sink = match key {
                "outerHTML" => "outerHTML",
                "srcdoc" => "srcdoc",
                _ => "innerHTML",
            };
            self.sink(sink, value, span);
        }
        let carries = self.carries(value);
        let (shown, held) = match carries {
            true => self.read_markup(id, value),
            false => (Value::Nothing, Value::Nothing),
        };
        let props = &mut self.objects[id].props;
        if is_parsed && let Value::Object(_) = held {
            // It runs once its nodes are on the page.
            props.insert("@held".into(), value.clone());
        }
        for name in ["textContent", "innerText", "text", "value", "content"] {
            match carries {
                true if name == "content" => props.insert(name.into(), held.clone()),
                true => props.insert(name.into(), shown.clone()),
                // What was there before is gone.
                false => props.remove(name),
            }
        }
    }

    /// Whether the frame `id` has a sandbox without scripts.
    fn is_sandboxed(&self, id: Id) -> bool {
        let sandbox = ["sandbox", "@sandbox"].map(|name| self.find_prop(id, name));
        sandbox.into_iter().flatten().any(|value| match value {
            Value::Text(allowed) => !allowed.contains("allow-scripts"),
            _ => true,
        })
    }

    // Functions.

    fn function(&mut self, function: &'a Function<'a>, class: Option<Id>) -> Value {
        let code = Code {
            params: &function.params,
            body: function.body.as_deref(),
            is_expression: false,
            is_arrow: false,
            is_async: function.r#async,
            scope: self.scope,
            class,
            block: self.block,
        };
        Value::Object(self.object(Kind::Function(code)))
    }

    /// What a function that is not known does with `args` and the functions in them.
    fn unknown_call(&mut self, this: &Value, args: &[Value]) -> Value {
        let carries = self.carries(this) || self.any_carries(args);
        self.note_asked(args.iter().chain([this]));
        self.note_place(args);
        if self.tries > 0 {
            self.may_leave(Next::Throw);
        }
        for arg in args.iter().chain([this]) {
            let Value::Object(id) = arg else { continue };
            self.objects[*id].was_lent = true;
        }
        self.has_leaked |= carries;
        if self.reads.is_some() && carries {
            // It may call them only for some values.
            return Value::Unknown(true);
        }
        for arg in args {
            let Value::Object(id) = arg else { continue };
            if self.is_callable(*id) {
                self.later(arg.clone(), Value::Unknown(false), false);
            } else if matches!(self.objects[*id].kind, Kind::Plain) {
                self.steps += self.objects[*id].props.len();
                let methods: Vec<Value> = self.objects[*id].props.values().cloned().collect();
                for method in methods {
                    if matches!(&method, Value::Object(id) if self.is_callable(*id)) {
                        self.later(method, arg.clone(), false);
                    }
                }
            }
        }
        Value::Unknown(carries)
    }

    fn is_callable(&self, id: Id) -> bool {
        matches!(
            self.objects[id].kind,
            Kind::Function(_) | Kind::Bound(..) | Kind::Settles(_)
        )
    }

    fn call(&mut self, function: Value, this: Value, args: Vec<Value>) -> Value {
        if !self.step() {
            return Value::Unknown(true);
        }
        let Value::Object(id) = function else {
            return match function {
                Value::Native(path) => self.call_native(&path, &args, Span::default()),
                _ => self.unknown_call(&this, &args),
            };
        };
        match &self.objects[id].kind {
            Kind::Function(code) => {
                let code = *code;
                self.objects[id].was_called = true;
                self.note_call(id, &this, &args);
                self.run_function(code, this, args)
            }
            Kind::Bound(function, this, first) => {
                let (function, this) = (function.clone(), this.clone());
                let args = first.iter().cloned().chain(args).collect();
                self.call(function, this, args)
            }
            Kind::Settles(promise) => {
                let promise = *promise;
                let value = args.into_iter().next().unwrap_or(Value::Nothing);
                let value = self.awaited(value);
                self.objects[promise].kind = Kind::Promise(value);
                Value::Nothing
            }
            _ => match self.runs_code_of(id) {
                true => Value::Unknown(false),
                false => self.unknown_call(&this, &args),
            },
        }
    }

    fn run_function(&mut self, code: Code<'a>, this: Value, args: Vec<Value>) -> Value {
        let frame = Frame {
            this,
            args: Rc::new(args),
            class: code.class,
        };
        let args = Rc::clone(&frame.args);
        let has_returned = self.has_returned;
        let running = self.running();
        let mark = self.mark();
        let (left, began) = (self.left, std::mem::replace(&mut self.began, mark));
        self.scopes.push(Scope {
            vars: HashMap::new(),
            parent: Some(code.scope),
            frame: (!code.is_arrow).then_some(frame),
            is_function: true,
        });
        let outer = (
            std::mem::replace(&mut self.scope, self.scopes.len() - 1),
            std::mem::replace(&mut self.unsure_outside, self.unsure),
            std::mem::replace(&mut self.block, code.block),
            self.returned.take(),
        );
        for (at, param) in code.params.items.iter().enumerate() {
            let value = args.get(at).cloned().unwrap_or(Value::Nothing);
            let value = match (&param.initializer, &value) {
                (Some(default), Value::Nothing) => self.eval(default),
                _ => value,
            };
            self.bind(&param.pattern, value, false);
        }
        if let Some(rest) = &code.params.rest {
            let rest_of = args.iter().skip(code.params.items.len()).cloned().collect();
            let rest_of = self.list(rest_of);
            self.bind(&rest.rest.argument, rest_of, false);
        }
        let mut result = Value::Nothing;
        if let Some(body) = code.body {
            for name in self.declared_in(body).iter() {
                let vars = &mut self.scopes[self.scope].vars;
                vars.entry(name).or_insert(Value::Nothing);
            }
            match body.statements.first() {
                Some(Statement::ExpressionStatement(only)) if code.is_expression => {
                    result = self.eval(&only.expression);
                }
                _ => {
                    self.has_thrown |= self.statements(&body.statements) == Next::Throw;
                    result = self.returned.take().unwrap_or(Value::Nothing);
                }
            }
        }
        (self.scope, self.unsure_outside, self.block, self.returned) = outer;
        self.label = None;
        self.has_returned = has_returned;
        self.began = began;
        self.left[..BY_THROW].copy_from_slice(&left[..BY_THROW]);
        match code.is_async {
            true => {
                self.set_running(running);
                let result = self.awaited(result);
                Value::Object(self.object(Kind::Promise(result)))
            }
            false => result,
        }
    }

    /// The names that `body` declares with `var`.
    fn declared_in(&mut self, body: &'a FunctionBody<'a>) -> Rc<Vec<&'a str>> {
        let known = self.declared.entry(std::ptr::from_ref(body) as usize);
        let names = known.or_insert_with(|| {
            let mut names = sites::Declared::default();
            names.visit_statements(&body.statements);
            Rc::new(names.0)
        });
        let names = Rc::clone(names);
        self.steps += names.len();
        names
    }

    fn awaited(&self, value: Value) -> Value {
        match &value {
            Value::Object(id) => match &self.objects[*id].kind {
                Kind::Promise(value) => value.clone(),
                _ => value,
            },
            _ => value,
        }
    }

    fn construct(&mut self, class: Value, args: Vec<Value>, span: Span) -> Value {
        let id = match &class {
            Value::Object(id) => *id,
            Value::Native(path) => return self.construct_native(path, args, span),
            _ => return self.unknown_call(&class, &args),
        };
        let made = self.object(Kind::Plain);
        if let Value::Object(proto) = self.get_of(id, "prototype") {
            self.objects[made].proto = Some(proto);
        }
        match &self.objects[id].kind {
            Kind::Function(code) => {
                let code = *code;
                self.objects[id].was_called = true;
                self.note_call(id, &Value::Nothing, &args);
                let result = self.run_function(code, Value::Object(made), args);
                if let Value::Object(_) = result {
                    return result;
                }
            }
            Kind::Class(..) => self.construct_class(id, made, args),
            _ => return self.unknown_call(&class, &args),
        }
        Value::Object(made)
    }

    fn construct_class(&mut self, id: Id, made: Id, args: Vec<Value>) {
        let Kind::Class(class, scope) = self.objects[id].kind else {
            return;
        };
        if !self.step() {
            return;
        }
        let constructor = self.objects[id].props.get("constructor").cloned();
        let this = Value::Object(made);
        if constructor.is_none() {
            self.construct_parent(id, made, args.clone());
        }
        let outer = std::mem::replace(&mut self.scope, scope);
        self.scopes.push(Scope {
            vars: HashMap::new(),
            parent: Some(scope),
            frame: Some(Frame {
                this: this.clone(),
                args: Rc::default(),
                class: Some(id),
            }),
            is_function: true,
        });
        self.scope = self.scopes.len() - 1;
        for element in &class.body.body {
            if let ClassElement::PropertyDefinition(field) = element
                && !field.r#static
                && let Some(key) = self.key(&field.key, field.computed)
            {
                let value = field.value.as_ref();
                let value = value.map_or(Value::Nothing, |value| self.eval(value));
                self.objects[made].props.insert(key.as_str().into(), value);
            }
        }
        self.scope = outer;
        if let Some(constructor) = constructor {
            self.call(constructor, this, args);
        }
    }

    fn construct_parent(&mut self, id: Id, made: Id, args: Vec<Value>) {
        match self.objects[id].props.get("super").cloned() {
            Some(Value::Object(parent)) => match self.objects[parent].kind {
                Kind::Class(..) => self.construct_class(parent, made, args),
                _ => {
                    self.call(Value::Object(parent), Value::Object(made), args);
                }
            },
            Some(parent) => {
                self.unknown_call(&parent, &args);
            }
            None => {}
        }
    }

    fn define_class(&mut self, class: &'a Class<'a>) -> Value {
        let id = self.object(Kind::Class(class, self.scope));
        let proto = self.object(Kind::Plain);
        if let Some(parent) = &class.super_class {
            let parent = self.eval(parent);
            if let Value::Object(parent) = parent
                && let Value::Object(parent) = self.get_of(parent, "prototype")
            {
                self.objects[proto].proto = Some(parent);
            }
            self.objects[id].props.insert("super".into(), parent);
        }
        let prototype = Value::Object(proto);
        self.objects[id].props.insert("prototype".into(), prototype);
        for element in &class.body.body {
            match element {
                ClassElement::MethodDefinition(method) => {
                    let Some(key) = self.key(&method.key, method.computed) else {
                        continue;
                    };
                    let function = self.function(&method.value, Some(id));
                    let is_constructor = method.kind == MethodDefinitionKind::Constructor;
                    let function = match method.kind {
                        MethodDefinitionKind::Get => self.getter(function),
                        // What was set may be read from another one.
                        MethodDefinitionKind::Set if self.has_getter(proto, &key) => continue,
                        MethodDefinitionKind::Set => Value::Unknown(true),
                        _ => function,
                    };
                    let owner = match is_constructor || method.r#static {
                        true => id,
                        false => proto,
                    };
                    self.objects[owner]
                        .props
                        .insert(key.as_str().into(), function);
                }
                ClassElement::PropertyDefinition(field) if field.r#static => {
                    if let Some(key) = self.key(&field.key, field.computed) {
                        let value = field.value.as_ref();
                        let value = value.map_or(Value::Nothing, |value| self.eval(value));
                        self.objects[id].props.insert(key.as_str().into(), value);
                    }
                }
                _ => {}
            }
        }
        Value::Object(id)
    }

    // Statements.

    fn statements(&mut self, body: &'a [Statement<'a>]) -> Next {
        for statement in body {
            let function = match statement {
                Statement::FunctionDeclaration(function) => function,
                Statement::ExportNamedDeclaration(export) => match &export.declaration {
                    Some(Declaration::FunctionDeclaration(function)) => function,
                    _ => continue,
                },
                _ => continue,
            };
            if let Some(id) = &function.id {
                let value = self.function(function, None);
                // The function around a block sees it as well.
                self.declare(id.name.as_str(), value.clone(), true);
                self.declare(id.name.as_str(), value, false);
            }
        }
        for statement in body {
            let next = self.statement(statement);
            if next != Next::Go {
                return next;
            }
        }
        Next::Go
    }

    fn block(&mut self, body: &'a [Statement<'a>]) -> Next {
        self.scopes.push(Scope {
            vars: HashMap::new(),
            parent: Some(self.scope),
            frame: None,
            is_function: false,
        });
        let outer = std::mem::replace(&mut self.scope, self.scopes.len() - 1);
        let next = self.statements(body);
        self.scope = outer;
        next
    }

    fn mark(&self) -> Mark {
        Mark {
            scopes: self.scopes.len(),
            objects: self.objects.len(),
        }
    }

    fn unsurely<T>(&mut self, body: impl FnOnce(&mut Self) -> T) -> T {
        let mark = self.mark();
        let outer = self.unsure_since.replace(mark);
        self.unsure += 1;
        let result = body(self);
        self.unsure -= 1;
        self.unsure_since = outer;
        result
    }

    /// The code goes on behind something that may have left it.
    fn may_leave(&mut self, next: Next) {
        let mut mark = self.mark();
        let way = match next {
            Next::Go => return,
            Next::Continue if self.label.is_none() => BY_CONTINUE,
            Next::Break if self.label.is_none() => BY_BREAK,
            Next::Throw => BY_THROW,
            Next::Return => {
                // Nothing but a function that was made in it sees its names then.
                if self.last_function < self.began.objects {
                    mark.scopes = self.began.scopes;
                }
                BY_RETURN
            }
            _ => BY_RETURN,
        };
        let last = self.left[way];
        mark.scopes = last.map_or(mark.scopes, |last| last.scopes.max(mark.scopes));
        self.left[way] = Some(mark);
    }

    /// The object `id` changes. If that may not happen, what it was counts as well.
    fn note_change_in(&mut self, id: Id) {
        let marks = self.left.iter().chain([&self.unsure_since]);
        self.has_forked |= marks.flatten().any(|mark| id < mark.objects);
    }

    /// Run `body` of which it is not known whether it runs.
    fn maybe(&mut self, body: impl FnOnce(&mut Self) -> Next) {
        let next = self.unsurely(body);
        let has_left = self.vetting > 0 && next != Next::Go;
        match self.reads.is_some() && next == Next::Return {
            // Who called the function goes on.
            true => self.has_returned |= has_left,
            false => self.was_vetted |= has_left,
        }
        self.may_leave(next);
        self.has_thrown = false;
        self.label = None;
    }

    /// Do something about which `test` decides, that is not known.
    fn vet<T>(&mut self, test: &Value, body: impl FnOnce(&mut Self) -> T) -> T {
        // Something unknown had the value, and this is what it said.
        let is_vetting = matches!(test, Value::Unknown(true));
        self.vetting += usize::from(is_vetting);
        let result = body(self);
        self.vetting -= usize::from(is_vetting);
        result
    }

    /// Whether a `break` or `continue` is for the loop with the label `own`.
    fn is_for(&mut self, own: Option<&'a str>) -> bool {
        let is_own = self.label.is_none() || self.label == own;
        if is_own {
            self.label = None;
        }
        is_own
    }

    fn statement(&mut self, statement: &'a Statement<'a>) -> Next {
        if !self.step() {
            return Next::Throw;
        }
        let next = self.statement_of_kind(statement);
        match self.has_thrown {
            true => Next::Throw,
            false => next,
        }
    }

    fn statement_of_kind(&mut self, statement: &'a Statement<'a>) -> Next {
        match statement {
            Statement::ExpressionStatement(statement) => {
                self.eval(&statement.expression);
            }
            Statement::VariableDeclaration(declaration) => self.variables(declaration),
            Statement::ClassDeclaration(class) => self.class_declaration(class),
            Statement::ExportNamedDeclaration(export) => match &export.declaration {
                Some(Declaration::VariableDeclaration(variables)) => self.variables(variables),
                Some(Declaration::ClassDeclaration(class)) => self.class_declaration(class),
                _ => {}
            },
            Statement::ExportDefaultDeclaration(export) => {
                if let Some(value) = export.declaration.as_expression() {
                    self.eval(value);
                }
            }
            Statement::BlockStatement(block) => return self.block(&block.body),
            Statement::LabeledStatement(labeled) => {
                let name = labeled.label.name.as_str();
                let is_loop = matches!(
                    labeled.body,
                    Statement::WhileStatement(_)
                        | Statement::DoWhileStatement(_)
                        | Statement::ForStatement(_)
                        | Statement::ForOfStatement(_)
                        | Statement::ForInStatement(_)
                );
                self.own_label = is_loop.then_some(name);
                let next = self.statement(&labeled.body);
                self.own_label = None;
                if next == Next::Break && self.label == Some(name) {
                    self.label = None;
                    return Next::Go;
                }
                return next;
            }
            Statement::ReturnStatement(statement) => {
                let value = statement.argument.as_ref();
                let value = value.map_or(Value::Nothing, |value| self.eval(value));
                let value = self.settled(value);
                let value = match self.returned.take() {
                    Some(old) => self.either(old, value),
                    None => value,
                };
                self.returned = Some(value);
                return Next::Return;
            }
            Statement::BreakStatement(to) => {
                self.label = to.label.as_ref().map(|label| label.name.as_str());
                return Next::Break;
            }
            Statement::ContinueStatement(to) => {
                self.label = to.label.as_ref().map(|label| label.name.as_str());
                return Next::Continue;
            }
            Statement::ThrowStatement(statement) => {
                self.eval(&statement.argument);
                self.has_thrown = true;
            }
            Statement::IfStatement(branch) => {
                let test = self.eval(&branch.test);
                match self.is_true(&test) {
                    Some(true) => return self.statement(&branch.consequent),
                    Some(false) => {
                        if let Some(other) = &branch.alternate {
                            return self.statement(other);
                        }
                    }
                    None => self.vet(&test, |run| {
                        run.maybe(|run| run.statement(&branch.consequent));
                        if let Some(other) = &branch.alternate {
                            run.maybe(|run| run.statement(other));
                        }
                    }),
                }
            }
            Statement::SwitchStatement(switch) => {
                let left = self.left[BY_BREAK];
                let next = self.switch(switch);
                self.left[BY_BREAK] = left;
                return next;
            }
            Statement::TryStatement(attempt) => return self.attempt(attempt),
            Statement::WhileStatement(lap) => {
                return self.in_loop(|run| run.laps(Some(&lap.test), None, &lap.body, false));
            }
            Statement::DoWhileStatement(lap) => {
                return self.in_loop(|run| run.laps(Some(&lap.test), None, &lap.body, true));
            }
            Statement::ForStatement(lap) => {
                match &lap.init {
                    Some(ForStatementInit::VariableDeclaration(variables)) => {
                        self.variables(variables);
                    }
                    Some(init) => {
                        if let Some(init) = init.as_expression() {
                            self.eval(init);
                        }
                    }
                    None => {}
                }
                let (test, update) = (lap.test.as_ref(), lap.update.as_ref());
                return self.in_loop(|run| run.laps(test, update, &lap.body, false));
            }
            Statement::ForOfStatement(lap) => {
                let items = self.eval(&lap.right);
                let items = self.items(&items);
                return self.in_loop(|run| run.each(&lap.left, items, None, &lap.body));
            }
            Statement::ForInStatement(lap) => {
                let object = self.eval(&lap.right);
                let keys = self.keys(&object);
                return self.in_loop(|run| run.each(&lap.left, keys, Some(object), &lap.body));
            }
            // Its names may be properties.
            Statement::WithStatement(_) => self.is_unclear = true,
            _ => {}
        }
        Next::Go
    }

    fn class_declaration(&mut self, class: &'a Class<'a>) {
        let value = self.define_class(class);
        if let Some(id) = &class.id {
            self.declare(id.name.as_str(), value, false);
        }
    }

    fn variables(&mut self, declaration: &'a VariableDeclaration<'a>) {
        let is_var = declaration.kind == VariableDeclarationKind::Var;
        for variable in &declaration.declarations {
            match &variable.init {
                Some(init) => {
                    let value = self.eval(init);
                    self.bind(&variable.id, value, is_var);
                }
                None if is_var => {}
                None => self.bind(&variable.id, Value::Nothing, false),
            }
        }
    }

    fn switch(&mut self, switch: &'a SwitchStatement<'a>) -> Next {
        let value = self.eval(&switch.discriminant);
        self.note_asked([&value]);
        let mut start = None;
        let mut is_known = true;
        for (at, case) in switch.cases.iter().enumerate() {
            let Some(test) = &case.test else { continue };
            let test = self.eval(test);
            match self.equals(&value, &test, true) {
                Some(true) => {
                    start = Some(at);
                    break;
                }
                Some(false) => {}
                None => is_known = false,
            }
        }
        if !is_known {
            // One may go on in the next.
            self.has_forked = true;
            let value = self.about(Value::Unknown(false), |run| run.carries(&value));
            self.vet(&value, |run| {
                for case in &switch.cases {
                    run.maybe(|run| run.statements(&case.consequent));
                }
            });
            return Next::Go;
        }
        let start = start.or_else(|| switch.cases.iter().position(|case| case.test.is_none()));
        for case in switch
            .cases
            .iter()
            .skip(start.unwrap_or(switch.cases.len()))
        {
            match self.statements(&case.consequent) {
                Next::Go => {}
                Next::Break if self.label.is_none() => break,
                next => return next,
            }
        }
        Next::Go
    }

    fn attempt(&mut self, attempt: &'a TryStatement<'a>) -> Next {
        let left = self.left[BY_THROW];
        let has_handler = usize::from(attempt.handler.is_some());
        self.tries += has_handler;
        let mut next = self.block(&attempt.block.body);
        self.tries -= has_handler;
        if let Some(handler) = &attempt.handler {
            let catch = |run: &mut Self| {
                if let Some(param) = &handler.param {
                    run.bind(&param.pattern, Value::Unknown(false), false);
                }
                run.block(&handler.body.body)
            };
            if next == Next::Throw && !self.is_done() {
                self.has_thrown = false;
                next = catch(self);
            } else if !self.is_dead {
                // Nothing is thrown that is known of.
                self.is_dead = true;
                self.maybe(catch);
                self.is_dead = false;
            }
            self.left[BY_THROW] = left;
        }
        if let Some(last) = &attempt.finalizer {
            let has_thrown = std::mem::take(&mut self.has_thrown);
            match self.block(&last.body) {
                Next::Go => self.has_thrown = has_thrown,
                last => next = last,
            }
        }
        next
    }

    /// Run a loop, in which a `break` or `continue` ends.
    fn in_loop(&mut self, laps: impl FnOnce(&mut Self) -> Next) -> Next {
        let left = self.left;
        let next = laps(self);
        self.left[BY_CONTINUE] = left[BY_CONTINUE];
        self.left[BY_BREAK] = left[BY_BREAK];
        next
    }

    fn laps(
        &mut self,
        test: Option<&'a Expression<'a>>,
        update: Option<&'a Expression<'a>>,
        body: &'a Statement<'a>,
        is_first_sure: bool,
    ) -> Next {
        let own = self.own_label.take();
        let left = self.left[BY_CONTINUE];
        for lap in 0.. {
            self.left[BY_CONTINUE] = left;
            if lap >= MAX_ROUNDS {
                self.is_unclear = true;
                break;
            }
            if self.is_done() {
                return Next::Throw;
            }
            if lap > 0 || !is_first_sure {
                let go_on = test.map_or(Value::Bool(true), |test| self.eval(test));
                match self.is_true(&go_on) {
                    Some(true) => {}
                    Some(false) => break,
                    None => {
                        // The next round may do something else.
                        self.has_forked = true;
                        self.vet(&go_on, |run| run.maybe(|run| run.statement(body)));
                        break;
                    }
                }
            }
            match self.statement(body) {
                Next::Go => {}
                Next::Continue if self.is_for(own) => {}
                Next::Break if self.is_for(own) => break,
                next => return next,
            }
            self.left[BY_CONTINUE] = left;
            if let Some(update) = update {
                self.eval(update);
            }
        }
        Next::Go
    }

    /// Run `body` for each of `items`, and of those that are not known, once. They may be the
    /// names of what is in `object`.
    fn each(
        &mut self,
        left: &'a ForStatementLeft<'a>,
        items: Result<Vec<Value>, bool>,
        object: Option<Value>,
        body: &'a Statement<'a>,
    ) -> Next {
        let own = self.own_label.take();
        let bind = |run: &mut Self, item: Value| match left {
            ForStatementLeft::VariableDeclaration(variables) => {
                if let Some(variable) = variables.declarations.first() {
                    let is_var = variables.kind == VariableDeclarationKind::Var;
                    run.bind(&variable.id, item, is_var);
                }
            }
            left => {
                if let Some(target) = left.as_assignment_target() {
                    run.assign(target, item);
                }
            }
        };
        let items = match items {
            Ok(items) => items,
            Err(carries) => {
                self.has_forked = true;
                self.maybe(|run| {
                    bind(run, Value::Unknown(carries));
                    run.statement(body)
                });
                return Next::Go;
            }
        };
        let before = self.left[BY_CONTINUE];
        for item in items {
            self.left[BY_CONTINUE] = before;
            // One that is taken out before its turn does not get one.
            if let (Some(Value::Object(id)), Value::Text(name)) = (&object, &item) {
                let is_there = match &self.objects[*id].kind {
                    Kind::List(items) => {
                        name.parse::<usize>().is_ok_and(|at| at < items.len())
                            || self.objects[*id].props.contains_key(name)
                    }
                    _ => self.objects[*id].props.contains_key(name),
                };
                if !is_there {
                    continue;
                }
            }
            bind(self, item);
            match self.statement(body) {
                Next::Go => {}
                Next::Continue if self.is_for(own) => {}
                Next::Break if self.is_for(own) => break,
                next => return next,
            }
        }
        Next::Go
    }

    /// The items of a list. If they are not known, whether the value may be in one.
    fn items(&mut self, value: &Value) -> Result<Vec<Value>, bool> {
        if let Value::Object(id) = value {
            self.note_look(*id);
        }
        if let Value::Object(id) = value
            && let Some(pairs) = self.pairs_of_map(*id)
        {
            return Ok(pairs);
        }
        match value {
            Value::Object(id) => match &self.objects[*id].kind {
                Kind::List(items) => {
                    self.steps += items.len();
                    Ok(items.clone())
                }
                _ => Err(self.carries(value)),
            },
            Value::Text(text) if text.chars().nth(MAX_ROUNDS).is_none() => {
                let text = Rc::clone(text);
                Ok(text.chars().map(|c| self.text(c)).collect())
            }
            Value::Nothing | Value::Null => Ok(Vec::new()),
            _ => Err(self.carries(value)),
        }
    }

    fn keys(&mut self, value: &Value) -> Result<Vec<Value>, bool> {
        let Value::Object(id) = value else {
            return Err(self.carries(value));
        };
        self.note_look(*id);
        let object = &self.objects[*id];
        let mut keys: Vec<String> = match &object.kind {
            Kind::List(items) => (0..items.len()).map(|at| at.to_string()).collect(),
            _ => Vec::new(),
        };
        keys.extend(
            object
                .props
                .in_order()
                .iter()
                .map(|(key, _)| key.to_string()),
        );
        self.steps += keys.len();
        Ok(keys.into_iter().map(|key| self.text(key)).collect())
    }

    // Patterns.

    fn bind(&mut self, pattern: &'a BindingPattern<'a>, value: Value, is_var: bool) {
        if !self.step() {
            return;
        }
        match pattern {
            BindingPattern::BindingIdentifier(id) => {
                let name = id.name.as_str();
                match is_var && self.unsure > 0 {
                    // `if (x) { var a = … }`: it may have been there before.
                    true if self.is_declared(name) => self.set_name(name, value),
                    _ => self.declare(name, value, is_var),
                }
            }
            BindingPattern::AssignmentPattern(pattern) => {
                let value = match value {
                    Value::Nothing => self.eval(&pattern.right),
                    value => value,
                };
                self.bind(&pattern.left, value, is_var);
            }
            BindingPattern::ObjectPattern(pattern) => {
                let mut taken = Vec::new();
                for property in &pattern.properties {
                    let key = self.key(&property.key, property.computed);
                    let part = match &key {
                        Some(key) => self.get(&value, key),
                        None => Value::Unknown(self.carries(&value)),
                    };
                    taken.extend(key);
                    self.bind(&property.value, part, is_var);
                }
                if let Some(rest) = &pattern.rest {
                    let others = self.others(&value, &taken);
                    self.bind(&rest.argument, others, is_var);
                }
            }
            BindingPattern::ArrayPattern(pattern) => {
                let items = self.items(&value);
                for (at, element) in pattern.elements.iter().enumerate() {
                    if let Some(element) = element {
                        self.bind(element, Self::item(&items, at), is_var);
                    }
                }
                if let Some(rest) = &pattern.rest {
                    let others = self.rest_of(items, pattern.elements.len());
                    self.bind(&rest.argument, others, is_var);
                }
            }
        }
    }

    fn is_declared(&self, name: &str) -> bool {
        let mut at = Some(self.scope);
        while let Some(scope) = at {
            if self.scopes[scope].vars.contains_key(name) {
                return true;
            }
            at = self.scopes[scope].parent;
        }
        self.globals.contains_key(name)
    }

    fn item(items: &Result<Vec<Value>, bool>, at: usize) -> Value {
        match items {
            Ok(items) => items.get(at).cloned().unwrap_or(Value::Nothing),
            Err(carries) => Value::Unknown(*carries),
        }
    }

    fn rest_of(&mut self, items: Result<Vec<Value>, bool>, start: usize) -> Value {
        match items {
            Ok(items) => self.list(items.into_iter().skip(start).collect()),
            Err(carries) => Value::Unknown(carries),
        }
    }

    /// `value` without the properties `taken`.
    fn others(&mut self, value: &Value, taken: &[String]) -> Value {
        let Value::Object(id) = value else {
            return Value::Unknown(self.carries(value));
        };
        self.note_look(*id);
        let mut props = self.objects[*id].props.clone();
        self.steps += props.len();
        props.retain(|key| !taken.iter().any(|taken| **taken == *key));
        let others = self.object(Kind::Plain);
        self.objects[others].props = props;
        Value::Object(others)
    }

    fn assign(&mut self, target: &'a AssignmentTarget<'a>, value: Value) {
        if !self.step() {
            return;
        }
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.set_name(id.name.as_str(), value);
            }
            AssignmentTarget::ObjectAssignmentTarget(pattern) => {
                for property in &pattern.properties {
                    match property {
                        AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(property) => {
                            let name = property.binding.name.as_str();
                            let mut part = self.get(&value, name);
                            if let (Value::Nothing, Some(default)) = (&part, &property.init) {
                                part = self.eval(default);
                            }
                            self.set_name(name, part);
                        }
                        AssignmentTargetProperty::AssignmentTargetPropertyProperty(property) => {
                            let part = match self.key(&property.name, property.computed) {
                                Some(key) => self.get(&value, &key),
                                None => Value::Unknown(self.carries(&value)),
                            };
                            self.assign_or_default(&property.binding, part);
                        }
                    }
                }
            }
            AssignmentTarget::ArrayAssignmentTarget(pattern) => {
                let items = self.items(&value);
                for (at, element) in pattern.elements.iter().enumerate() {
                    if let Some(element) = element {
                        self.assign_or_default(element, Self::item(&items, at));
                    }
                }
            }
            target => {
                if let Some(member) = target.as_member_expression() {
                    self.assign_member(member, value);
                }
            }
        }
    }

    fn assign_or_default(&mut self, target: &'a AssignmentTargetMaybeDefault<'a>, value: Value) {
        if let AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(target) = target {
            let value = match value {
                Value::Nothing => self.eval(&target.init),
                value => value,
            };
            return self.assign(&target.binding, value);
        }
        if let Some(target) = target.as_assignment_target() {
            self.assign(target, value);
        }
    }

    fn assign_member(&mut self, member: &'a MemberExpression<'a>, value: Value) {
        let object = self.eval(member.object());
        let site = sites::name_of(member).map(|(_, at)| at);
        match self.member_key(member) {
            Some(key) => self.at_site(site, std::slice::from_ref(&value), |run| {
                run.set(&object, &key, value.clone(), member.span());
            }),
            // `list[i] = …` with an `i` that is not known.
            None => {
                self.has_forked |= self.carries(&value);
                if let Value::Object(id) = object {
                    let key: Rc<str> = HOLE.to_string().into();
                    self.objects[id].props.insert(key, value);
                    // Any of the others may be gone.
                    self.objects[id].was_lent = true;
                } else {
                    self.has_leaked |= self.carries(&value);
                }
            }
        }
    }

    fn member_key(&mut self, member: &'a MemberExpression<'a>) -> Option<String> {
        match member {
            MemberExpression::StaticMemberExpression(member) => {
                Some(member.property.name.to_string())
            }
            MemberExpression::ComputedMemberExpression(member) => {
                let key = self.eval(&member.expression);
                let key = self.known_text(&key)?;
                self.text += key.len();
                Some(key.to_string())
            }
            MemberExpression::PrivateFieldExpression(member) => {
                Some(format!("#{}", member.field.name))
            }
        }
    }

    fn key(&mut self, key: &'a PropertyKey<'a>, is_computed: bool) -> Option<String> {
        match key {
            PropertyKey::StaticIdentifier(id) => Some(id.name.to_string()),
            PropertyKey::PrivateIdentifier(id) => Some(format!("#{}", id.name)),
            key => {
                let key = key.as_expression()?;
                match key {
                    Expression::Identifier(id) if !is_computed => Some(id.name.to_string()),
                    key => {
                        let key = self.eval(key);
                        self.known_text(&key).map(|key| key.to_string())
                    }
                }
            }
        }
    }

    // Expressions.

    fn eval(&mut self, expression: &'a Expression<'a>) -> Value {
        if !self.step() {
            return Value::Unknown(true);
        }
        match expression {
            Expression::StringLiteral(text) => self.text(text.value.as_str()),
            Expression::NumericLiteral(number) => Value::Number(number.value),
            Expression::BooleanLiteral(literal) => Value::Bool(literal.value),
            Expression::NullLiteral(_) => Value::Null,
            Expression::TemplateLiteral(template) => self.template(template),
            Expression::RegExpLiteral(literal) => {
                let pattern = literal.regex.pattern.text.as_str().into();
                let flags = literal.regex.flags.to_string().as_str().into();
                Value::Object(self.object(Kind::Pattern(pattern, flags)))
            }
            Expression::Identifier(id) => self.lookup(id.name.as_str()),
            Expression::ThisExpression(_) => self.this(),
            Expression::ParenthesizedExpression(inner) => self.eval(&inner.expression),
            Expression::AwaitExpression(inner) => {
                let value = self.eval(&inner.argument);
                // The parser gets on before the code behind it runs.
                self.set_running(None);
                self.awaited(value)
            }
            Expression::SequenceExpression(sequence) => {
                let mut last = Value::Nothing;
                for expression in &sequence.expressions {
                    last = self.eval(expression);
                }
                last
            }
            Expression::FunctionExpression(function) => self.named_function(function),
            Expression::ArrowFunctionExpression(arrow) => {
                let code = Code {
                    params: &arrow.params,
                    body: Some(&arrow.body),
                    is_expression: arrow.expression,
                    is_arrow: true,
                    is_async: arrow.r#async,
                    scope: self.scope,
                    class: None,
                    block: self.block,
                };
                Value::Object(self.object(Kind::Function(code)))
            }
            Expression::ClassExpression(class) => self.define_class(class),
            Expression::ArrayExpression(array) => self.array(array),
            Expression::ObjectExpression(object) => self.object_literal(object),
            Expression::BinaryExpression(binary) => self.binary(binary),
            Expression::LogicalExpression(logical) => self.logical(logical),
            Expression::ConditionalExpression(choice) => {
                let test = self.eval(&choice.test);
                match self.is_true(&test) {
                    Some(true) => self.eval(&choice.consequent),
                    Some(false) => self.eval(&choice.alternate),
                    None => {
                        let both = |run: &mut Self| {
                            let first = run.eval(&choice.consequent);
                            (first, run.eval(&choice.alternate))
                        };
                        let (first, second) = self.unsurely(|run| run.vet(&test, both));
                        self.has_forked |= matches!(test, Value::Unknown(true));
                        self.chosen_by(&test, first, second)
                    }
                }
            }
            Expression::UnaryExpression(unary) => self.unary(unary),
            Expression::UpdateExpression(update) => self.update(update),
            Expression::AssignmentExpression(assignment) => self.assignment(assignment),
            Expression::CallExpression(call) => self.call_expression(call),
            Expression::NewExpression(new) => {
                let class = self.eval(&new.callee);
                let args = self.arguments(&new.arguments);
                self.construct(class, args, new.span)
            }
            Expression::TaggedTemplateExpression(tagged) => {
                let tag = self.eval(&tagged.tag);
                let quasis = tagged.quasi.quasis.iter();
                let texts = quasis.map(|quasi| quasi.value.cooked.as_deref().unwrap_or_default());
                let texts: Vec<Value> = texts.map(|text| self.text(text)).collect();
                let mut args = vec![self.list(texts)];
                for expression in &tagged.quasi.expressions {
                    args.push(self.eval(expression));
                }
                self.call(tag, Value::Nothing, args)
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::CallExpression(call) => self.call_expression(call),
                element => match element.as_member_expression() {
                    Some(member) => self.member(member),
                    None => Value::Unknown(true),
                },
            },
            Expression::YieldExpression(inner) => {
                if let Some(value) = &inner.argument {
                    let value = self.eval(value);
                    self.has_leaked |= self.carries(&value);
                }
                Value::Unknown(false)
            }
            Expression::ImportExpression(inner) => {
                let source = self.eval(&inner.source);
                self.is_unclear |= self.reads.is_none() || self.carries(&source);
                self.note_use(page::Kind::Script, "import", &source);
                Value::Unknown(false)
            }
            Expression::BigIntLiteral(_)
            | Expression::MetaProperty(_)
            | Expression::Super(_)
            | Expression::PrivateInExpression(_) => Value::Unknown(false),
            other => match other.as_member_expression() {
                Some(member) => self.member(member),
                // Markup in the script, or the types of another language.
                None => {
                    self.is_unclear = true;
                    Value::Unknown(true)
                }
            },
        }
    }

    /// A function expression sees its own name.
    fn named_function(&mut self, function: &'a Function<'a>) -> Value {
        let Some(id) = &function.id else {
            return self.function(function, None);
        };
        self.scopes.push(Scope {
            vars: HashMap::new(),
            parent: Some(self.scope),
            frame: None,
            is_function: false,
        });
        let outer = std::mem::replace(&mut self.scope, self.scopes.len() - 1);
        let value = self.function(function, None);
        let scope = self.scope;
        self.scopes[scope]
            .vars
            .insert(id.name.as_str(), value.clone());
        self.scope = outer;
        value
    }

    fn template(&mut self, template: &'a TemplateLiteral<'a>) -> Value {
        let mut out = String::new();
        let mut carries = false;
        for (at, quasi) in template.quasis.iter().enumerate() {
            out.push_str(quasi.value.cooked.as_deref().unwrap_or_default());
            if let Some(expression) = template.expressions.get(at) {
                let value = self.eval(expression);
                carries |= self.write(&value, &mut out);
            }
        }
        self.written(out, carries)
    }

    fn array(&mut self, array: &'a ArrayExpression<'a>) -> Value {
        let mut items = Vec::with_capacity(array.elements.len());
        for element in &array.elements {
            match element {
                ArrayExpressionElement::SpreadElement(spread) => {
                    let value = self.eval(&spread.argument);
                    match self.items(&value) {
                        Ok(more) => items.extend(more),
                        Err(carries) => items.push(Value::Unknown(carries)),
                    }
                }
                ArrayExpressionElement::Elision(_) => items.push(Value::Nothing),
                element => {
                    if let Some(expression) = element.as_expression() {
                        items.push(self.eval(expression));
                    }
                }
            }
        }
        self.list(items)
    }

    fn object_literal(&mut self, object: &'a ObjectExpression<'a>) -> Value {
        let id = self.object(Kind::Plain);
        for property in &object.properties {
            match property {
                ObjectPropertyKind::SpreadProperty(spread) => {
                    let from = self.eval(&spread.argument);
                    self.copy_props(id, &from);
                }
                ObjectPropertyKind::ObjectProperty(property) => {
                    let key = self.key(&property.key, property.computed);
                    let mut value = self.eval(&property.value);
                    match property.kind {
                        PropertyKind::Init => {}
                        PropertyKind::Get => value = self.getter(value),
                        PropertyKind::Set => value = Value::Unknown(true),
                    }
                    let site = Some(property.span.start);
                    self.at_site(site, &[value.clone()], |run| {
                        // React's name for `innerHTML`.
                        if key.as_deref() == Some("__html") {
                            run.sink("dangerouslySetInnerHTML", &value, property.span);
                        }
                    });
                    let key = key.unwrap_or_else(|| HOLE.to_string());
                    self.objects[id].props.insert(key.as_str().into(), value);
                }
            }
        }
        Value::Object(id)
    }

    /// `Object.assign(element, {innerHTML: value})`: each is set as by the script itself.
    fn set_all(&mut self, element: &Value, from: &Value, span: Span) {
        let Value::Object(from) = from else { return };
        self.note_look(*from);
        let props = self.objects[*from].props.in_order();
        self.steps += props.len();
        for (key, value) in props {
            self.set(element, &key, value, span);
        }
    }

    /// `Object.assign(to, from)`.
    fn copy_props(&mut self, to: Id, from: &Value) {
        match from {
            Value::Object(from) => {
                self.note_change_in(to);
                self.note_look(*from);
                let props = self.objects[*from].props.in_order();
                self.steps += props.len();
                if self.is_element(to) {
                    self.is_unclear |= props.iter().any(|(_, value)| self.carries(value));
                }
                for (key, value) in props {
                    self.objects[to].props.insert(key, value);
                }
            }
            from => {
                if self.carries(from) {
                    let key: Rc<str> = HOLE.to_string().into();
                    self.objects[to].props.insert(key, Value::Unknown(true));
                }
            }
        }
    }

    fn binary(&mut self, binary: &'a BinaryExpression<'a>) -> Value {
        if binary.operator != BinaryOperator::Addition {
            let left = self.eval(&binary.left);
            let right = self.eval(&binary.right);
            let answer = self.compare(binary.operator, &left, &right);
            self.note_asked([&left, &right]);
            return self.about(answer, |run| run.carries(&left) || run.carries(&right));
        }
        // A long one is as deep as it has parts.
        let mut rights = vec![&binary.right];
        let mut left = &binary.left;
        while let Expression::BinaryExpression(inner) = left
            && inner.operator == BinaryOperator::Addition
        {
            rights.push(&inner.right);
            left = &inner.left;
        }
        let mut sum = self.eval(left);
        for right in rights.into_iter().rev() {
            let right = self.eval(right);
            sum = self.add(sum, &right);
        }
        sum
    }

    fn compare(&mut self, operator: BinaryOperator, left: &Value, right: &Value) -> Value {
        use BinaryOperator as Op;
        let is_answer = [left, right].map(|side| matches!(side, Value::Unknown(true)));
        let unknown = Value::Unknown(is_answer[0] || is_answer[1]);
        let known = |answer: Option<bool>| answer.map_or(unknown.clone(), Value::Bool);
        let is_strict = matches!(operator, Op::StrictEquality | Op::StrictInequality);
        match operator {
            Op::Equality | Op::StrictEquality => known(self.equals(left, right, is_strict)),
            Op::Inequality | Op::StrictInequality => {
                known(self.equals(left, right, is_strict).map(|is| !is))
            }
            // Two texts are compared as such.
            _ if matches!((left, right), (Value::Text(_), Value::Text(_)))
                && operator.is_compare() =>
            {
                Value::Unknown(false)
            }
            _ => match (self.number_of(left), self.number_of(right)) {
                (Some(a), Some(b)) => match operator {
                    Op::LessThan => Value::Bool(a < b),
                    Op::LessEqualThan => Value::Bool(a <= b),
                    Op::GreaterThan => Value::Bool(a > b),
                    Op::GreaterEqualThan => Value::Bool(a >= b),
                    Op::Subtraction => Value::Number(a - b),
                    Op::Multiplication => Value::Number(a * b),
                    Op::Division => Value::Number(a / b),
                    Op::Remainder => Value::Number(a % b),
                    // `q | 0`
                    Op::BitwiseOR if b == 0.0 && (a.is_nan() || a.abs() < f64::from(i32::MAX)) => {
                        Value::Number(if a.is_nan() { 0.0 } else { a.trunc() })
                    }
                    _ => Value::Unknown(false),
                },
                _ => Value::Unknown(false),
            },
        }
    }

    /// What a script gets that takes `value` for a number.
    fn number_of(&self, value: &Value) -> Option<f64> {
        match value {
            Value::Number(number) => Some(*number),
            Value::Bool(is_true) => Some(f64::from(u8::from(*is_true))),
            Value::Null => Some(0.0),
            Value::Nothing => Some(f64::NAN),
            Value::Text(text) if !text.contains(HOLE) => {
                self.note_read(text.len());
                let text = text.trim();
                let is_plain = |c: char| c.is_ascii_digit() || matches!(c, '.' | '-' | '+' | 'e');
                match text.parse::<f64>() {
                    _ if text.is_empty() => Some(0.0),
                    Ok(number) if text.chars().all(is_plain) => Some(number),
                    // `0x1f`, `Infinity`
                    _ if text.starts_with(['0', 'I', '-', '+']) => None,
                    _ => Some(f64::NAN),
                }
            }
            _ => None,
        }
    }

    fn equals(&self, left: &Value, right: &Value, is_strict: bool) -> Option<bool> {
        let is_nothing = |value: &Value| matches!(value, Value::Nothing | Value::Null);
        self.note_read(8);
        let is_open = |value: &Value| match value {
            Value::Text(text) => text.contains(HOLE),
            Value::Unknown(_) | Value::Native(_) => true,
            _ => false,
        };
        if let (Value::Native(path), Value::Text(text)) | (Value::Text(text), Value::Native(path)) =
            (left, right)
            && is_of_no_page(path, text)
        {
            return Some(false);
        }
        if is_open(left) || is_open(right) {
            return None;
        }
        match (left, right) {
            (Value::Text(a), Value::Text(b)) => {
                self.note_read(a.len());
                Some(a == b)
            }
            (Value::Number(a), Value::Number(b)) => Some(a == b),
            (Value::Bool(a), Value::Bool(b)) => Some(a == b),
            (Value::Nothing, Value::Nothing) | (Value::Null, Value::Null) => Some(true),
            (a, b) if is_nothing(a) && is_nothing(b) => Some(!is_strict),
            (Value::Object(a), Value::Object(b)) => Some(a == b),
            (a, b) if is_nothing(a) || is_nothing(b) => Some(false),
            _ => None,
        }
    }

    fn logical(&mut self, logical: &'a LogicalExpression<'a>) -> Value {
        let left = self.eval(&logical.left);
        let takes_right = match logical.operator {
            LogicalOperator::And => self.is_true(&left),
            LogicalOperator::Or => self.is_true(&left).map(|is_true| !is_true),
            LogicalOperator::Coalesce => match left {
                Value::Nothing | Value::Null => Some(true),
                Value::Native(_) | Value::Unknown(_) => None,
                _ => Some(false),
            },
        };
        match takes_right {
            Some(false) => left,
            Some(true) => self.eval(&logical.right),
            None => {
                let right = |run: &mut Self| run.vet(&left, |run| run.eval(&logical.right));
                let right = self.unsurely(right);
                match logical.operator {
                    // `window.APP = window.APP || {}`
                    LogicalOperator::And => {
                        let test = left.clone();
                        self.chosen_by(&test, left, right)
                    }
                    _ if self.carries(&left) => left,
                    _ => {
                        match &right {
                            // It may be another one, with more in it.
                            Value::Object(id) => {
                                self.objects[*id].was_lent = true;
                                self.note_other(*id);
                            }
                            _ => return self.either(left, right),
                        }
                        right
                    }
                }
            }
        }
    }

    /// `delete object.key`
    fn delete(&mut self, argument: &'a Expression<'a>) -> Value {
        let argument = argument.get_inner_expression();
        if let Some(member) = argument.as_member_expression() {
            let object = self.eval(member.object());
            match (object, self.member_key(member)) {
                (Value::Object(id), Some(key)) if self.unsure == 0 => {
                    if let Kind::List(_) = self.objects[id].kind {
                        self.has_forked = true;
                    }
                    self.note_change_in(id);
                    self.objects[id].props.remove(key.as_str());
                }
                _ => self.has_forked = true,
            }
        }
        Value::Bool(true)
    }

    fn unary(&mut self, unary: &'a UnaryExpression<'a>) -> Value {
        if unary.operator == UnaryOperator::Delete {
            return self.delete(&unary.argument);
        }
        let value = self.eval(&unary.argument);
        let answer = self.unary_of(unary.operator, &value);
        self.about(answer, |run| run.carries(&value))
    }

    fn unary_of(&mut self, operator: UnaryOperator, value: &Value) -> Value {
        match operator {
            UnaryOperator::LogicalNot => match self.is_true(value) {
                Some(is_true) => Value::Bool(!is_true),
                None => Value::Unknown(matches!(value, Value::Unknown(true))),
            },
            UnaryOperator::UnaryNegation | UnaryOperator::UnaryPlus => {
                let is_minus = operator == UnaryOperator::UnaryNegation;
                let number = self.number_of(value);
                let number = number.map(|number| if is_minus { -number } else { number });
                number.map_or(Value::Unknown(false), Value::Number)
            }
            UnaryOperator::Typeof => match value {
                Value::Text(_) => self.text("string"),
                Value::Number(_) => self.text("number"),
                Value::Object(id) if self.is_callable(*id) => self.text("function"),
                Value::Object(_) | Value::Null => self.text("object"),
                Value::Nothing => self.text("undefined"),
                Value::Bool(_) => self.text("boolean"),
                _ => Value::Unknown(false),
            },
            UnaryOperator::Void => Value::Nothing,
            _ => Value::Unknown(false),
        }
    }

    fn update(&mut self, update: &'a UpdateExpression<'a>) -> Value {
        let step = match update.operator {
            UpdateOperator::Increment => 1.0,
            UpdateOperator::Decrement => -1.0,
        };
        let change = |value: &Value| match value {
            Value::Number(number) => Value::Number(number + step),
            _ => Value::Unknown(false),
        };
        match &update.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                let old = self.lookup(id.name.as_str());
                let new = change(&old);
                self.set_name(id.name.as_str(), new.clone());
                if update.prefix { new } else { old }
            }
            target => {
                let Some(member) = target.as_member_expression() else {
                    return Value::Unknown(false);
                };
                let old = self.member(member);
                let new = change(&old);
                self.assign_member(member, new.clone());
                if update.prefix { new } else { old }
            }
        }
    }

    fn assignment(&mut self, assignment: &'a AssignmentExpression<'a>) -> Value {
        use AssignmentOperator as Op;
        let read = |run: &mut Self| match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => run.lookup(id.name.as_str()),
            left => match left.as_member_expression() {
                Some(member) => run.member(member),
                None => Value::Unknown(true),
            },
        };
        let value = match assignment.operator {
            Op::Assign => self.eval(&assignment.right),
            Op::Addition => {
                let member = assignment.left.as_member_expression();
                let old = match member.and_then(sites::name_of) {
                    // What the element has was looked at when it was written.
                    Some((name, _)) if sites::PROPS.contains(&name) => self.text(""),
                    _ => read(self),
                };
                let right = self.eval(&assignment.right);
                // Many are put together one by one.
                if let AssignmentTarget::AssignmentTargetIdentifier(id) = &assignment.left
                    && matches!(old, Value::Text(_))
                    && self.unsure == 0
                {
                    self.set_name(id.name.as_str(), Value::Nothing);
                }
                self.add(old, &right)
            }
            Op::LogicalOr | Op::LogicalAnd | Op::LogicalNullish => {
                let old = read(self);
                let is_kept = match assignment.operator {
                    Op::LogicalOr => self.is_true(&old),
                    Op::LogicalAnd => self.is_true(&old).map(|is_true| !is_true),
                    _ => match old {
                        Value::Nothing | Value::Null => Some(false),
                        Value::Native(_) | Value::Unknown(_) => None,
                        _ => Some(true),
                    },
                };
                if is_kept == Some(true) {
                    return old;
                }
                let new = self.eval(&assignment.right);
                match is_kept {
                    None => self.either(old, new),
                    _ => new,
                }
            }
            _ => {
                self.eval(&assignment.right);
                Value::Unknown(false)
            }
        };
        self.assign(&assignment.left, value.clone());
        value
    }

    fn member(&mut self, member: &'a MemberExpression<'a>) -> Value {
        let object = self.eval(member.object());
        match self.member_key(member) {
            Some(key) => self.get(&object, &key),
            // One of them.
            None => match &object {
                Value::Object(id) => {
                    let object = &self.objects[*id];
                    let mut all: Vec<Value> = object.props.values().cloned().collect();
                    if let Kind::List(items) = &object.kind {
                        all.extend(items.iter().cloned());
                    }
                    self.steps += all.len();
                    let found = all.iter().find(|value| self.carries(value)).cloned();
                    self.has_chosen |= found.iter().any(|value| self.is_shown_by(value));
                    self.has_forked |= found.is_some();
                    let found = found.unwrap_or(Value::Unknown(false));
                    // The name may be the value: `known[name]`.
                    self.about(found, |_| true)
                }
                object => Value::Unknown(self.carries(object)),
            },
        }
    }

    fn arguments(&mut self, arguments: &'a [Argument<'a>]) -> Vec<Value> {
        let mut args = Vec::with_capacity(arguments.len());
        for argument in arguments {
            match argument {
                Argument::SpreadElement(spread) => {
                    let value = self.eval(&spread.argument);
                    match self.items(&value) {
                        Ok(items) => args.extend(items),
                        Err(carries) => args.push(Value::Unknown(carries)),
                    }
                }
                argument => {
                    if let Some(expression) = argument.as_expression() {
                        args.push(self.eval(expression));
                    }
                }
            }
        }
        args
    }

    fn call_expression(&mut self, call: &'a CallExpression<'a>) -> Value {
        if let Expression::Super(_) = &call.callee {
            let args = self.arguments(&call.arguments);
            if let (Some(class), Value::Object(this)) = (self.class(), self.this()) {
                self.construct_parent(class, this, args);
            }
            return Value::Nothing;
        }
        let callee = call.callee.get_inner_expression();
        let Some(member) = callee.as_member_expression() else {
            let function = self.eval(callee);
            let args = self.arguments(&call.arguments);
            // `eval(…)`
            let site = callee.span().start;
            let values = self.values_at(Some(site), &args);
            return self.at_site(Some(site), &values, |run| match function {
                Value::Native(path) => run.call_native(&path, &args, call.span),
                function => run.call(function, Value::Global, args),
            });
        };
        if let Expression::Super(_) = member.object() {
            let args = self.arguments(&call.arguments);
            let parent = self
                .class()
                .and_then(|id| match self.objects[id].props.get("super") {
                    Some(Value::Object(parent)) => Some(*parent),
                    _ => None,
                });
            let method = parent.zip(self.member_key(member)).map(|(parent, key)| {
                let proto = self.get_of(parent, "prototype");
                self.get(&proto, &key)
            });
            let this = self.this();
            return self.call(method.unwrap_or(Value::Unknown(true)), this, args);
        }
        let object = self.eval(member.object());
        let key = self.member_key(member);
        let args = self.arguments(&call.arguments);
        if call.optional && matches!(object, Value::Nothing | Value::Null) {
            return Value::Nothing;
        }
        let site = sites::name_of(member).map(|(_, at)| at);
        match key {
            Some(key) => {
                let values = self.values_at(site, &args);
                self.at_site(site, &values, |run| {
                    run.call_method(object, &key, args, call.span)
                })
            }
            None => self.unknown_call(&object, &args),
        }
    }
}

#[cfg(test)]
mod tests;
