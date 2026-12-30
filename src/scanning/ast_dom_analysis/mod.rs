//! AST-based DOM XSS detection
//!
//! This module provides JavaScript AST parsing and taint analysis to detect
//! potential DOM-based XSS vulnerabilities by tracking data flow from untrusted
//! sources to dangerous sinks.
//!
//! This file holds what the whole analysis shares — the parse guards, the
//! source/sink/sanitizer catalogs, every type definition, and the public
//! [`AstDomAnalyzer`] entry point. `DomXssVisitor`'s ~110 methods are split
//! across the sibling modules below by the question each answers, one
//! `impl DomXssVisitor` block per file:
//!
//! - `sources` — which DOM source is behind this expression
//! - `resolve` — what literal string does this expression denote
//! - `script_element` — is this a `<script>` element the page built
//! - `taint` — is this expression attacker-controlled, and reporting
//! - `trusted_types` — does a Trusted Types policy make a sink inert
//! - `async_flow` — taint through `fetch`, `await`, and promise chains
//! - `bound_calls` — `bind` / `call` / `apply` / `Reflect` argument re-indexing
//! - `summaries` — which parameter of a helper reaches which sink
//! - `bindings` — what a `let`/`const` name now stands for
//! - `encoder_aliases` — variables that stand for `encodeURIComponent`
//! - `walk` — the traversal that reaches all of the above
//! - `events` — handler parameters as entry points
//! - `sinks` — where a tainted value finally lands
//!
//! Their methods are `pub(super)` only so the sibling modules can reach them;
//! nothing here is part of the crate's API beyond [`AstDomAnalyzer`].

use oxc_allocator::Allocator;
use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk as ast_visit_walk};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::rc::Rc;
use std::sync::{Arc, LazyLock};

pub use reflected_markup::PageMarkup;
pub use request_url::{RequestedUrl, UrlReach};
pub(crate) use resolve::{attribute_sink_target, is_markup_element_name, is_navigation_sink};
use scoped_state::{ScopedMap, ScopedSet};
use url_lead::UrlLead;
pub use url_needs::UrlNeed;

mod async_flow;
mod bindings;
mod bound_calls;
mod carried;
mod encoder_aliases;
pub(crate) use carried::CarriedGlobals;
use encoder_aliases::{EncoderAlias, MAX_COLLECT_DEPTH};
mod events;
mod guards;
mod parse_depth;
mod reflected_markup;
mod request_url;
mod resolve;
mod scoped_state;
mod script_element;
mod sinks;
mod sources;
mod summaries;
mod taint;
mod trusted_types;
mod url_lead;
mod url_needs;
mod walk;
mod webpack;

/// Maximum AST recursion depth for the taint-analysis visitor. The JavaScript
/// fed to the analyzer comes from the scanned (attacker-controlled) page, and
/// oxc parses left-leaning member/binary chains *iteratively* — so a chain like
/// `a.b.c.d…`, `a+a+a+…`, a flat method chain `x.a().a().a()…`, or a deeply
/// nested array/object the parser accepted, would overflow the stack inside the
/// recursive visitor (`is_tainted`, `find_source_in_expr`, `walk_expression`,
/// `walk_statement`, `get_member_string`, …) and abort the whole scanner with an
/// uncatchable SIGABRT. Real-world code nests only a few dozen levels, so this
/// cap degrades analysis gracefully far past anything legitimate while keeping
/// the visitor's stack usage bounded. Enforced by a single shared counter
/// ([`DomXssVisitor::enter_recursion`]) checked at the entry of every recursive
/// analysis fn, so the bound holds across helper boundaries (e.g.
/// `call_taint_and_source`) that would reset a per-call depth parameter.
const MAX_AST_VISIT_DEPTH: u32 = 256;

/// `instance_classes` also holds aliases to built-in constructors.
/// The NUL prefix cannot collide with a JavaScript class name or webpack tags.
const BUILTIN_CONSTRUCTOR_ALIAS_PREFIX: &str = "\0builtin-constructor:";

/// Total analysis steps (entries into [`DomXssVisitor::enter_recursion`]) one
/// [`AstDomAnalyzer::analyze`] call may take before the walk stops and returns
/// the findings gathered so far. The depth cap bounds the stack, not the time:
/// the walk re-visits function bodies (once per summarized parameter, once per
/// callback scope), so a hostile script can still multiply work without ever
/// nesting deeply. Of 3,488 real scripts 13 go over this, most of them without
/// end in sight at 170 million steps; the most any other takes is 15 million, a
/// 2.4 MB bundle. A million steps are 30 to 70 ms.
fn max_work_steps(source_len: usize) -> u64 {
    10_000_000 + 8 * source_len as u64
}

/// Largest script analyzed once per response, so many times per target: the
/// blocks of a page that reflects a payload.
pub(crate) const MAX_ANALYZE_SOURCE_BYTES: usize = 512 * 1024;

/// Largest script analyzed once per target: the landing page's own blocks, its
/// external scripts, a file of `dalfox analyze`. Of 119 real scripts over
/// 512 KiB (70 of 135 sites) this covers 110, each in under a second
/// and ~80 MB.
pub(crate) const MAX_BUNDLE_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// What the parser may spend on one script. It has no limits of its own, and
/// the script comes from the scanned page.
///
/// A level is at most ~2.8 KB of parse stack (release build, oxc 0.133), so
/// 1,024 of them stay under 3 MiB; of 3,488 real scripts the deepest has 369.
/// Reading 16 MiB takes under a second and 600 MB; the most a real one needs is
/// 5.4 MiB.
const MAX_PARSE_COST: parse_depth::Cost = parse_depth::Cost {
    levels: 1024,
    bytes_read: 16 * 1024 * 1024,
};

/// Flows reported of one script, in source order. The page writes the script,
/// and `x.innerHTML=location.hash;` fits into 4 MiB 160,000 times; the most
/// found in a real one is 9.
const MAX_FINDINGS_PER_SCRIPT: usize = 1000;

/// Smallest stack for the dedicated thread that runs the parse + walk. The
/// *walk* is bounded to [`MAX_AST_VISIT_DEPTH`] frames by the shared
/// recursion guard; this floor holds those frames on any build.
const ANALYZE_STACK_BYTES: usize = 256 * 1024 * 1024;

/// Parse stack reserved per source byte. [`parse_depth`] already keeps the
/// parse under 3 MiB. This is for what it may misjudge: an overflow is not a
/// panic, it ends the process. oxc's deepest frame per byte of input (release
/// build, oxc 0.133) is ~1,840 bytes, for a bare `((((…`, so 2,048 holds any
/// script whatever its shape. The reservation is virtual: a script touches
/// only what it recurses into.
const STACK_BYTES_PER_SOURCE_BYTE: usize = 2048;

/// The stack [`guarded_parse`] reserves for a `len`-byte script.
fn analyze_stack_bytes(len: usize) -> usize {
    ANALYZE_STACK_BYTES.max(len.saturating_mul(STACK_BYTES_PER_SOURCE_BYTE))
}

/// Below this size [`guarded_parse`] parses inline instead of spawning a
/// big-stack thread: at most this many parser levels at ~1,840 bytes each
/// (~470 KB), well within a worker thread's 2 MiB even on a debug build, and
/// the visitor walk is depth-capped to [`MAX_AST_VISIT_DEPTH`] regardless.
/// Short inline `<script>` blocks skip the thread-spawn cost; larger blocks
/// pay for the stack they might need.
const INLINE_PARSE_BYTES: usize = 256;

/// [`guarded_parse_up_to`] for a script that is parsed once per response.
/// `None` when it was not parsed.
pub(crate) fn guarded_parse<T: Send>(
    source: &str,
    parse: impl FnOnce(&[SourceType]) -> T + Send,
) -> Option<T> {
    guarded_parse_up_to(source, MAX_ANALYZE_SOURCE_BYTES, parse).ok()
}

/// Whether `code`, from a string inside a script that is being parsed, may be
/// parsed as a classic script on the same stack. The scan of the outer script
/// skips strings, and there may be many: what is read more than 16 times is
/// left alone, so that all of them together stay bounded.
pub(crate) fn may_parse_within(code: &str) -> bool {
    let limit = parse_depth::Cost {
        bytes_read: 16 * code.len(),
        ..MAX_PARSE_COST
    };
    parse_depth::read(code, limit).is_ok()
}

/// Run `parse` (an oxc parse + walk of `source`, which comes from the scanned,
/// attacker-controlled page) without letting hostile input overflow the stack
/// or run without end. oxc's recursive-descent parser has no limits, so this
/// is the single entry point every oxc parse site must go through:
///
/// 1. **Length cap** (`max_bytes`): bounds the memory of the parsed tree.
/// 2. **Pre-parse scan** ([`parse_depth`]): reads the tokens as oxc does and
///    refuses a script that would cost it more than [`MAX_PARSE_COST`], or
///    whose cost it cannot tell.
/// 3. **Length-scaled parse stack** ([`analyze_stack_bytes`]): the bound for
///    what the scan may get wrong. Input above [`INLINE_PARSE_BYTES`] runs
///    `parse` on a thread of its own; `scope` keeps it synchronous and lets
///    the closure borrow.
///
/// `parse` may parse `source` as the types it is given and as no other: module
/// first, then classic script, or only the latter where an HTML comment makes
/// the two differ.
pub(crate) fn guarded_parse_up_to<T: Send>(
    source: &str,
    max_bytes: usize,
    parse: impl FnOnce(&[SourceType]) -> T + Send,
) -> Result<T, Unparsed> {
    let reading = parse_cost(source, max_bytes).inspect_err(|unparsed| {
        crate::dbg_log!(
            "[ast] skipping parse of a {}-byte script ({unparsed})",
            source.len(),
        );
    })?;
    let types = [SourceType::default(), SourceType::script()];
    let types = &types[usize::from(!reading.as_module)..];
    // Fast path: the common small inline `<script>` skips the thread spawn.
    if source.len() <= INLINE_PARSE_BYTES {
        return Ok(parse(types));
    }
    let _budget = ParseBudget::acquire(reading.cost.bytes_read);
    let parse = std::sync::Mutex::new(Some(parse));
    let run = || {
        IN_GUARDED_PARSE.set(true);
        let parse = parse.lock().unwrap_or_else(|e| e.into_inner()).take();
        parse.map(|parse| parse(types))
    };
    std::thread::scope(|scope| {
        let spawn = |stack| {
            std::thread::Builder::new()
                .stack_size(stack)
                .spawn_scoped(scope, run)
        };
        // Linux refuses to reserve more than the host's memory and swap. The
        // floor is 80 times what the scan lets through. Never parse inline
        // instead: a worker's stack is 2 MiB.
        spawn(analyze_stack_bytes(source.len()))
            .or_else(|_| spawn(ANALYZE_STACK_BYTES))
            .map_err(|_| Unparsed::Skipped(ParseSkipReason::Memory))?
            // A panic inside the parse (not a stack overflow, which would
            // abort the process) must not take down the scan.
            .join()
            .ok()
            .flatten()
            .ok_or_else(|| Unparsed::Invalid("The parser failed".to_string()))
    })
}

fn parse_cost(source: &str, max_bytes: usize) -> Result<parse_depth::Reading, Unparsed> {
    use parse_depth::Refusal;
    if source.len() > max_bytes {
        return Err(Unparsed::Skipped(ParseSkipReason::Size));
    }
    parse_depth::read(source, MAX_PARSE_COST).map_err(|refusal| match refusal {
        Refusal::TooDeep => Unparsed::Skipped(ParseSkipReason::Nesting),
        Refusal::Unclear(_) => Unparsed::Skipped(ParseSkipReason::Syntax),
        Refusal::Invalid(at) => Unparsed::Invalid(format!("Unexpected syntax at byte {at}")),
    })
}

/// Bytes read (see [`parse_depth::Cost`]) by big-stack parses at once: a tree
/// takes up to ~90 bytes for each, and 20 parameters can reflect the same page.
/// A script that needs more than the budget still runs, alone.
const PARSE_BUDGET_BYTES: usize = 2 * 1024 * 1024;

static PARSE_BUDGET: (std::sync::Mutex<usize>, std::sync::Condvar) =
    (std::sync::Mutex::new(0), std::sync::Condvar::new());

thread_local! {
    /// Set on a [`guarded_parse`] thread, so a parse nested inside one does
    /// not wait for budget its parent holds.
    static IN_GUARDED_PARSE: Cell<bool> = const { Cell::new(false) };
}

/// A share of [`PARSE_BUDGET_BYTES`], held for one big-stack parse.
struct ParseBudget(usize);

impl ParseBudget {
    fn acquire(len: usize) -> Self {
        if IN_GUARDED_PARSE.get() {
            return Self(0);
        }
        let want = len.min(PARSE_BUDGET_BYTES);
        let (lock, freed) = &PARSE_BUDGET;
        let mut in_use = lock.lock().unwrap_or_else(|e| e.into_inner());
        while *in_use + want > PARSE_BUDGET_BYTES {
            in_use = freed.wait(in_use).unwrap_or_else(|e| e.into_inner());
        }
        *in_use += want;
        Self(want)
    }
}

impl Drop for ParseBudget {
    fn drop(&mut self) {
        if self.0 == 0 {
            return;
        }
        let (lock, freed) = &PARSE_BUDGET;
        let mut in_use = lock.lock().unwrap_or_else(|e| e.into_inner());
        *in_use -= self.0;
        freed.notify_all();
    }
}

/// Why [`guarded_parse_up_to`] did not parse a script.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unparsed {
    /// It may well run in a browser, but costs too much here.
    Skipped(ParseSkipReason),
    /// It is no JavaScript, as far as can be told.
    Invalid(String),
}

impl std::fmt::Display for Unparsed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Skipped(reason) => f.write_str(reason.as_str()),
            Self::Invalid(why) => f.write_str(why),
        }
    }
}

/// A script that was not analyzed, or not to its end, must be reported as such:
/// an empty result reads as a clean one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ParseSkipReason {
    /// Over the length cap.
    Size,
    /// Nested past [`MAX_PARSE_COST`].
    Nesting,
    /// Uses syntax whose cost [`parse_depth`] cannot tell.
    Syntax,
    /// The system would not reserve the parse stack.
    Memory,
    /// Parsed, but the walk stopped at [`max_work_steps`], or found more than
    /// [`MAX_FINDINGS_PER_SCRIPT`].
    Work,
}

impl ParseSkipReason {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Size => "size",
            Self::Nesting => "nesting",
            Self::Syntax => "syntax",
            Self::Memory => "memory",
            Self::Work => "work",
        }
    }
}

/// Represents a potential DOM XSS vulnerability found via AST analysis
#[derive(Debug, Clone)]
pub struct DomXssVulnerability {
    /// Line number where the vulnerability was detected
    pub line: u32,
    /// Column number where the vulnerability was detected
    pub column: u32,
    /// The source of tainted data (e.g., "location.search")
    pub source: String,
    /// The sink where tainted data is used (e.g., "innerHTML")
    pub sink: String,
    /// True when the sink was reached from inside a conditional / loop / try
    /// body — the flow exists but is not taken unconditionally. A confidence
    /// signal only; it never suppresses the finding.
    pub guarded: bool,
    /// What the page's URL has to contain for those branches to be taken.
    pub url_needs: Vec<UrlNeed>,
    /// `source` is what this input made the page load (see `request_url`).
    pub request: Option<RequestedUrl>,
}

impl DomXssVulnerability {
    /// The input an attacker writes to.
    pub fn input(&self) -> &str {
        self.request
            .as_ref()
            .map_or(&self.source, |request| &request.source)
    }
}

/// A finding's place and sink: `(line, column, sink)`.
type Report = (u32, u32, String);

/// Sinks of a helper that get the request behind their response named. Every
/// call of it looks at each; the rest are reported without the request.
const MAX_NAMED_REQUESTS: usize = 64;

/// Lightweight summary for a function declaration.
/// Maps parameter index to a sink reached when that parameter is tainted.
#[derive(Default)]
struct FunctionSummary {
    tainted_param_sinks: BTreeMap<usize, String>,
    /// What the branches around that sink ask of the page's URL.
    param_sink_needs: BTreeMap<usize, Vec<UrlNeed>>,
    /// The label at that sink, when it is the response to a request the
    /// parameter picks (see `request_url`).
    param_sink_labels: BTreeMap<usize, String>,
    /// Where the body shows the response to a request the parameter picks.
    param_requests: BTreeMap<usize, Vec<(Report, UrlReach)>>,
    /// A single constructor call chain that passes this parameter to jQuery.
    selector_param: Option<usize>,
    /// For a parameter whose sink above is a navigation: the sink an
    /// argument that cannot start with a script scheme (see `url_lead`)
    /// still reaches — the body cut its head off, or wrote it to
    /// `innerHTML` as well. No entry when there is none.
    pinned_param_sinks: BTreeMap<usize, String>,
    tainted_param_returns: BTreeMap<usize, String>,
    /// Worst return lead with every parameter attacker-controlled.
    return_url_lead: Option<UrlLead>,
    return_lead_ambiguous: bool,
    /// Worst return lead when just this argument cannot start a script scheme.
    pinned_param_return_leads: BTreeMap<usize, UrlLead>,
    /// Parameters whose default value is tainted: a call that leaves the
    /// argument out passes the default's source.
    tainted_param_defaults: BTreeMap<usize, String>,
    /// The summarised function's parameter list, telling a second function
    /// registered under the same name apart from this one.
    params_span: oxc_span::Span,
    /// Outer field paths (`cfg.html`) and globals the body writes a tainted
    /// parameter into, applied at a call site that passes a tainted argument.
    tainted_param_writes: BTreeMap<usize, (Vec<String>, Vec<String>)>,
    /// The sink parameter 0 reaches when it is a `message` event whose
    /// origin the body checks — `Some(None)` when the check covers every
    /// sink. `None` when the body never mentions an origin.
    message_param_sink: Option<Option<String>>,
    /// Outer values that origin check compared against (`e.origin !==
    /// allowed`). The summary pass cannot know whether they are tainted;
    /// the place the handler is registered can.
    origin_guard_deps: Vec<String>,
    return_without_tainted_params: Option<String>,
    /// That is the text of the source without this start (see
    /// `copied_text_cut`), and the same for `tainted_param_returns`.
    return_cut: Option<String>,
    lookup: Lookup,
    param_return_cuts: BTreeMap<usize, String>,
}

/// Where a function looks up the parameter that its first argument names, by the
/// look of its body.
#[derive(Clone, Copy, Default, PartialEq, PartialOrd)]
enum Lookup {
    #[default]
    None,
    /// In the query or a fragment that is written like one, whichever it reads.
    Text,
    /// And finds the query in a whole URL.
    QueryOfUrl,
}

impl FunctionSummary {
    /// The sinks its parameters reach.
    fn param_sinks(&self) -> Vec<ParamSink> {
        self.tainted_param_sinks
            .iter()
            .map(|(idx, sink)| ParamSink {
                param: *idx,
                sink: sink.clone(),
                needs: self.param_sink_needs.get(idx).cloned().unwrap_or_default(),
                label: self.param_sink_labels.get(idx).cloned(),
            })
            .collect()
    }

    /// The sink this function reaches as the handler of an event whose
    /// parameter is tainted; `window_message` for a `window` message event,
    /// the one kind whose `origin` a handler can check.
    fn handler_sink(&self, window_message: bool) -> Option<String> {
        match &self.message_param_sink {
            Some(guarded) if window_message => guarded.clone(),
            _ => self.tainted_param_sinks.get(&0).cloned(),
        }
    }
}

/// A sink that a parameter reaches (see [`FunctionSummary`]).
struct ParamSink {
    param: usize,
    sink: String,
    needs: Vec<UrlNeed>,
    label: Option<String>,
}

#[derive(Clone)]
struct BoundArgInfo {
    tainted: bool,
    source: Option<String>,
}

#[derive(Clone)]
struct BoundCallableAlias {
    target: String,
    bound_args: Vec<BoundArgInfo>,
}

/// What a Promise in a `fetch().then(…).then(…)` chain resolves to, threaded
/// from one `.then` callback's return value to the next callback's parameter.
#[derive(Clone)]
enum PromiseValueKind {
    /// The value is a `fetch()` `Response` object — its `.text()`/`.json()`
    /// reads are tainted network data.
    Response(Option<RequestedUrl>),
    /// The value is tainted, carrying the given source label.
    Tainted(String),
    /// The value is not (known to be) tainted.
    Unknown,
}

/// Strictness of a Trusted Types policy `create*` callback.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TtStrictness {
    /// The callback genuinely neutralizes its input — it returns a recognised
    /// sanitizer's output, or never returns the raw parameter at all. Routing a
    /// tainted value through such a callback (or its auto-applied default
    /// policy) is safe, so the finding is a false positive and is suppressed.
    Strict,
    /// Identity / passthrough (`x => x`), trivial wrapping, or a body we cannot
    /// prove safe. The conservative default: taint is *kept*, so a permissive
    /// `createPolicy('default', {createHTML: x=>x})` is correctly flagged as a
    /// bypassable no-op rather than mistaken for protection.
    Permissive,
}

/// Per-method strictness of a `trustedTypes.createPolicy(name, {...})` policy.
/// Methods absent from the config default to [`TtStrictness::Permissive`] so an
/// unanalyzable policy never suppresses a finding (no false negative).
#[derive(Clone, Copy)]
struct TtPolicyInfo {
    create_html: TtStrictness,
    create_script: TtStrictness,
    create_script_url: TtStrictness,
}

/// The first parameter of a Trusted Types `create*` callback, as far as the
/// classifier can reason about it.
enum TtParam {
    /// No parameter at all (and no rest param) — the callback can't reference
    /// the untrusted input, so its result is input-independent.
    None,
    /// A plain `BindingIdentifier` we can track by name.
    Named(String),
    /// A default (`s = ''`), destructured (`{h}`), or rest (`...args`) param —
    /// the input is reachable but not trackable by a simple name, so the
    /// callback is treated conservatively (permissive).
    Complex,
}

/// AST visitor for DOM XSS analysis
struct DomXssVisitor<'a> {
    /// Set of tainted variable names
    tainted_vars: ScopedSet<String>,
    /// Names in `tainted_vars` only because a field of theirs was assigned a
    /// tainted value (`o.html = location.hash`): `o` flows on whole, but a
    /// read of another of its fields is clean. Cleared by any other taint.
    /// Deliberately not rolled back with nested bodies: a whole reassignment
    /// inside one (`cfg = JSON.parse(…)`) outlives it, and a stale mark on a
    /// name that is not tainted reads nothing. Only summary passes, which
    /// are hypothetical, swap it out.
    field_only_taint: HashSet<String>,
    /// Map of variable aliases (e.g., var x = location.search)
    var_aliases: ScopedMap<String, String>,
    /// List of detected vulnerabilities
    vulnerabilities: Vec<DomXssVulnerability>,
    /// Known DOM sources (untrusted input sources)
    sources: &'static HashSet<&'static str>,
    /// Known DOM sinks (dangerous operations)
    sinks: &'static HashSet<&'static str>,
    /// Known sanitizers
    sanitizers: &'static HashSet<&'static str>,
    /// Function summaries used for lightweight inter-procedural taint tracking
    function_summaries: HashMap<String, FunctionSummary>,
    /// Functions the page defines under a sanitizer's name, by that name:
    /// `true` while every definition seen returns its parameter unchanged
    /// (see `returns_param_unchanged`). Such a name is not believed.
    passthrough_sanitizers: HashMap<String, bool>,
    /// Summaries of declared functions whose name stands for another
    /// function right now, by the span of their parameter list (see
    /// `collect_function_declarations`).
    declaration_summaries: HashMap<oxc_span::Span, FunctionSummary>,
    /// Parameters of the function whose parameter-free summary pass is
    /// running. `function onMessage(event) { sink(event.data) }` reads its
    /// *parameter* there, so that pass must not see the name-based
    /// `event.data` source and take the flow away from parameter 0.
    plain_params: HashSet<String>,
    /// Parameters of the function bodies being walked. A call to one
    /// (`function (t) { t(x) }`) is a call to whatever the caller passed, not
    /// to the function a summary happens to be registered for under the same
    /// name — summaries are keyed by bare name, and minified code reuses
    /// `e`/`t`/`n` in every scope. A body's own declarations take the name back.
    shadow_params: ScopedSet<String>,
    /// Names an enclosing function body binds to a value that is not a
    /// function (see `value_local_names`). A call *through* such a name is
    /// not a call to the function a bare-name summary describes; a member
    /// key (`W.render`, registered for `W.prototype.render = …` in the same
    /// body) is still its own.
    value_locals: ScopedSet<String>,
    /// Parameter lists (by span) of functions whose calls this analysis sees
    /// with their arguments — summarised functions and IIFEs — so their
    /// defaults apply per call, not to every walk of the body.
    arity_known: HashSet<oxc_span::Span>,
    /// Numeric built-ins (see [`NUMERIC_COERCIONS`]) the page overrides by
    /// assignment — `window.parseInt = …`, `Number.parseInt = …`,
    /// `parseInt = …` — so the name no longer coerces to a number.
    overridden_coercions: HashSet<String>,
    /// Track `instanceVar -> ClassName` for class instance method summary resolution.
    instance_classes: ScopedMap<String, String>,
    /// Bindings initialized from object literals; their `innerHTML` and
    /// `outerHTML` fields are ordinary JavaScript properties, not DOM sinks.
    plain_object_vars: ScopedSet<String>,
    /// Webpack module factories found so far (see [`webpack`]), by the span
    /// of their parameter list: the name of each one's `require` parameter.
    webpack_factories: HashMap<oxc_span::Span, String>,
    /// The `require` parameter of the webpack factory being walked.
    webpack_require: Option<String>,
    webpack_scope: Option<oxc_span::Span>,
    webpack_export_pass: bool,
    webpack_disabled: bool,
    webpack_binding_writes: Option<HashSet<String>>,
    /// The variable holding the module map in the scope being walked, which
    /// the runtime's `n.m = t` names its require function by.
    webpack_map_var: Option<String>,
    /// Object literals already looked at, and whether each is a module map.
    webpack_maps_seen: HashMap<oxc_span::Span, bool>,
    /// Module id to the factory that defines it, and the ids more than one
    /// factory defines.
    webpack_module_spans: HashMap<String, oxc_span::Span>,
    webpack_ambiguous_ids: HashSet<String>,
    /// `"Class.field" -> constructor parameter index`, for fields a class
    /// constructor stores straight from one of its parameters
    /// (`constructor(v) { this._value = v; }`). Together with
    /// [`class_getter_fields`] this is what connects `new C(tainted).accessor`
    /// back to the argument, since the accessor read is a function call that
    /// never mentions the constructor argument.
    ///
    /// Only a *bare parameter* right-hand side is recorded: a constructor that
    /// stores `escapeHtml(v)` has no entry, so the accessor reads clean.
    ///
    /// [`class_getter_fields`]: DomXssVisitor::class_getter_fields
    class_ctor_param_fields: HashMap<String, usize>,
    /// `"Class.getter" -> field name` for `get x() { return this.field; }`
    /// accessors — the indirection between the property the sink reads and the
    /// field the constructor wrote.
    class_getter_fields: HashMap<String, String>,
    /// Track aliases produced by `.bind()` calls.
    bound_function_aliases: ScopedMap<String, BoundCallableAlias>,
    /// Internal flag for summary collection of tainted return values
    collecting_tainted_returns: bool,
    /// Internal buffer for tainted return sources while collecting summaries
    /// Each with its `copied_text_cut`.
    tainted_return_sources: Vec<(String, Option<String>)>,
    collecting_return_url_lead: Cell<bool>,
    in_return_lead_pass: bool,
    return_written_roots: HashSet<String>,
    return_shadowed_globals: HashSet<String>,
    return_callable_roots: HashSet<String>,
    url_lead_write_epoch: u64,
    return_url_lead: Option<UrlLead>,
    /// Source code for line/column calculation
    source_code: &'a str,
    /// Built-in method names the script defines itself (see
    /// [`taint::page_defined_methods`]), which #1663's inert-result rule skips.
    page_defined_methods: HashSet<&'static str>,
    /// Names the script calls `.set()` on.
    set_receivers: HashSet<&'a str>,
    /// Variables that only ever hold a URI encoder (see [`encoder_aliases`]).
    uri_encoder_aliases: HashMap<String, EncoderAlias>,
    /// Built-in collection constructors shadowed by script-level bindings.
    /// These names must not make custom `.size` values look numeric. Also
    /// `escape`, which a library may be imported as.
    shadowed_builtin_class_names: HashSet<String>,
    /// Precomputed byte offsets of line starts for O(log n) span → line/column lookup
    line_starts: Vec<usize>,
    /// Field-level taint tracking: "obj.field" -> source
    field_taints: ScopedMap<String, String>,
    /// Top-level global variable taint tracking
    global_taints: ScopedSet<String>,
    /// Track `urlVar -> base source` for `new URL(tainted)` instances.
    url_object_sources: HashMap<String, String>,
    /// Names the function body being walked binds itself (parameters and
    /// top-level declarations), so a local `location` is not mistaken for the
    /// global `Location` object.
    local_names: ScopedSet<String>,
    /// Names the enclosing blocks bind (`{ const window = cfg; … }`). Not in
    /// `local_names`, whose readers would drop `{ const { location } = window;
    /// … }` as a source; only `is_local_name` asks.
    block_names: ScopedSet<String>,
    /// The `this` that `this.*` paths currently resolve against, and how many
    /// have been handed out — see `with_own_this`.
    this_scope: usize,
    this_scopes: usize,
    /// The `this` of each named constructor function, shared by its body and
    /// the methods assigned to its `prototype`.
    named_this: HashMap<String, usize>,
    /// An object literal's methods are being walked once just to learn which
    /// `this.*` fields they taint; nested literals skip their own such pass.
    in_field_prepass: bool,
    /// Variables bound to `new URL(location)` / `new URL(document.URL)` — a
    /// copy of the page's own URL, whose scheme and host the attacker cannot
    /// pick (unlike `new URL(location.hash.slice(1))`). Scoped like
    /// `tainted_vars`, and any rebinding of the name drops it, since the
    /// entry *pins* a sink: a stale one would hide a real flow.
    page_url_objects: ScopedSet<String>,
    /// What each variable's value starts with, for navigation sinks, and
    /// whether the variable was tainted when that was recorded — see
    /// [`url_lead`]. Like `page_url_objects` an entry pins a sink.
    url_leads: ScopedMap<String, (UrlLead, bool)>,
    /// Names whose `url_leads` entry was rewritten since the enclosing
    /// function body began (see `url_leads_exit`).
    url_lead_kills: Vec<String>,
    /// Track `paramsVar -> base source` for `url.searchParams` aliases.
    url_search_params_sources: HashMap<String, String>,
    /// Track variables known to hold URLSearchParams objects.
    url_search_params_objects: HashSet<String>,
    /// Track `paramsVar.key -> upstream source` for URLSearchParams set/get reparses.
    url_search_params_field_sources: HashMap<String, String>,
    /// `--custom-property -> source` for CSS custom properties the page wrote a
    /// tainted value into (`el.style.setProperty('--label', tainted)`). A
    /// custom property round-trips through the CSSOM verbatim, so reading it
    /// back with `getPropertyValue('--label')` returns the attacker's string —
    /// a laundering step that hides the flow from a source/sink pairing.
    ///
    /// Keyed by the property name, and only ever populated from a tainted
    /// write, so reading a custom property the page never fed untrusted data
    /// into stays clean. Standard CSS properties are deliberately excluded:
    /// the CSSOM normalizes those, so what comes back is not the input.
    css_custom_property_sources: ScopedMap<String, String>,
    /// Variables bound to an IndexedDB object store or index
    /// (`tx.objectStore('notes')`). Real code names the store before reading
    /// from it, so without this only the fully-chained
    /// `…objectStore(…).get(k)` spelling would resolve.
    idb_object_store_vars: ScopedSet<String>,
    /// Variables bound to an IndexedDB *value* request — the object an
    /// `objectStore(...).get(...)` / `.getAll()` / `.openCursor()` call
    /// returns. Its `onsuccess` handler receives the stored record, which is
    /// same-origin persisted data in exactly the trust class `localStorage` /
    /// `sessionStorage` already sit in: whatever wrote it (an earlier visit, a
    /// seeded parameter, another page on the origin) is not this page's
    /// literal text. The database handle from `indexedDB.open(...)` is
    /// deliberately *not* in here — its `result` is a connection, not data.
    idb_request_vars: ScopedSet<String>,
    /// Variables that hold a `<script>` element created via
    /// `document.createElement('script')`. Assigning a tainted value to
    /// `.text` / `.textContent` / `.innerText` / `.innerHTML` on these
    /// variables runs the value as JS once the element is appended, which
    /// is otherwise indistinguishable from a harmless text assignment.
    script_element_vars: HashSet<String>,
    /// IDs of `<script>` elements observed in the surrounding HTML.
    /// When `document.getElementById('id')` resolves to one of these,
    /// the returned element is a real `<script>` and text-property
    /// assignments execute as JS, even though the call is inline and
    /// never bound to a variable. Populated by the HTML pre-scan in
    /// `ast_integration::extract_script_element_ids`.
    script_element_ids: Arc<HashSet<String>>,
    /// Page slots that carry this scan's marker (see [`PageMarkup`]).
    reflected_markup: Arc<PageMarkup>,
    /// Variables bound to an element in [`Self::reflected_markup`], by `id`.
    reflected_element_vars: HashMap<String, String>,
    /// Variables bound to a `<form>` element (see `expr_resolves_to_form`).
    form_element_vars: HashSet<String>,
    /// Variables bound to an element of a known tag (`createElement('img')`,
    /// `new Image()`, `querySelector('iframe')`), lowercased. What `src` /
    /// `href` do depends on it: an image's `src` loads a picture, a
    /// `<link>`'s `href` a stylesheet, and neither runs script.
    element_tag_vars: ScopedMap<String, String>,
    /// Callback parameters currently bound to a `fetch()` `Response`
    /// object — the first `.then(resp => …)` of a fetch chain. While such
    /// a parameter is in scope, `resp.text()` / `resp.json()` read the
    /// network response body, which is an untrusted DOM-XSS source. The
    /// set is pushed/popped as the promise-chain driver enters and leaves
    /// each callback so the binding never leaks past its callback.
    response_object_vars: ScopedMap<String, Option<RequestedUrl>>,
    /// Nesting depth of conditional/loop/switch/try branch bodies currently
    /// being walked. The analysis is flow-insensitive, so taint is a *union*
    /// over paths: it is always added, but only *cleared* on an unconditional
    /// reassignment (`branch_depth == 0`). Clearing inside a branch would
    /// wrongly drop taint set on a sibling path — e.g.
    /// `if (c) out = taint; else out = 'x'; sink(out)`.
    branch_depth: u32,
    /// Current recursion depth of the analysis walk, shared across every
    /// mutually-recursive analysis fn (`is_tainted`, `find_source_in_expr`,
    /// `walk_expression`, `walk_statement`, `get_member_string`, …). Incremented
    /// on entry / decremented on exit via [`DomXssVisitor::enter_recursion`];
    /// when it reaches [`MAX_AST_VISIT_DEPTH`] the entered fn bails with a safe
    /// default. A single shared counter (rather than a per-call depth argument)
    /// is what makes the guard impossible to defeat by routing recursion through
    /// a helper that re-enters at depth 0 — the flat-call-chain shape
    /// `x.a().a().a()…` did exactly that. An `Rc<Cell<…>>` (rather than a bare
    /// `Cell`) so the RAII guard can own a handle to the counter without
    /// borrowing `self` — the walkers take `&mut self`, which a `&self`-borrow
    /// held across the call would conflict with.
    recursion_depth: Rc<Cell<u32>>,
    /// The kind of sink the expression being evaluated lands in.
    sink_ctx: Cell<SinkCtx>,
    /// Calls inside the one being evaluated, by address and [`sink_ctx`], and
    /// how many are open (see `call_taint_and_source`).
    ///
    /// [`sink_ctx`]: DomXssVisitor::sink_ctx
    call_results: RefCell<CallResults>,
    call_depth: Cell<u32>,
    /// Steps taken so far by this walk, against [`work_budget`].
    /// Counted in [`DomXssVisitor::enter_recursion`], so once the budget is
    /// spent every recursive analysis fn bails with the same safe default the
    /// depth guard uses and the walk unwinds with what it already found.
    ///
    /// [`work_budget`]: DomXssVisitor::work_budget
    work_steps: Cell<u64>,
    /// Step budget for this walk — [`MAX_AST_WORK_STEPS`] outside tests.
    work_budget: u64,
    /// Variables bound to a global object — `var d = document, w = window,
    /// l = location` — mapped to its canonical name, so `d.write(l.hash)`
    /// reads as `document.write(location.hash)`.
    global_aliases: ScopedMap<String, &'static str>,
    /// Aliases for the parameters of the IIFE about to be walked
    /// (`(function (w, d) { … })(window, document)`).
    pending_param_aliases: Vec<(String, &'static str)>,
    /// Parameters of the IIFE about to be walked that are handed the outer
    /// binding of the same name — `(function (App) { … })(App)` — and so do
    /// not shadow it (see `shadow_params`).
    iife_passthrough: Vec<String>,
    /// What the origin checks of the summary pass under way compared
    /// against (see `FunctionSummary::origin_guard_deps`).
    origin_guard_deps: RefCell<Vec<String>>,
    /// `branch_depth` at the start of the function body being walked: a
    /// statement at this depth runs on every path through the body.
    branch_base: u32,
    /// What the tests around the current statement ask of the page's URL
    /// (see `url_needs`), outermost first.
    url_needs: Vec<UrlNeed>,
    /// Variables holding the result of such a test, or changed URL text.
    url_flags: ScopedMap<String, url_needs::Condition>,
    /// How much of a URL a tainted variable is (see `request_url`).
    url_reaches: ScopedMap<String, UrlReach>,
    /// What tainted variables hold a copy of, for `url_identity`, and a count to
    /// tell those apart that hold something new.
    same_urls: ScopedMap<String, String>,
    urls_seen: usize,
    /// Names given another URL since the outermost function body began (see
    /// `url_leads_exit`).
    rebound_urls: Vec<String>,
    /// Needs that are one of several ways to pass a test.
    need_choices: RefCell<Vec<UrlNeed>>,
    /// The page's own `escape` that writes markup as text.
    html_escape: bool,
    /// `window.escape = …` ran.
    sets_escape: bool,
    /// `XMLHttpRequest` variables opened on a URL the attacker picks.
    xhr_requests: HashMap<String, RequestedUrl>,
    /// The inputs that callers pass to a function which requests them and
    /// shows the response, by the finding inside that function.
    named_requests: HashMap<Report, (RequestedUrl, Vec<UrlNeed>)>,
    /// Sources read on a branch into a variable that outlives it.
    source_needs: ScopedMap<String, Vec<UrlNeed>>,
    /// Globals an early-exit guard vouched for until the body ends (see
    /// `guards::untaint_for_rest_of_body`).
    body_guarded_globals: Vec<String>,
    /// `message` handlers being walked: the path of the event's origin
    /// (`e.origin`, or a destructured `origin`) → the names carrying its data.
    message_origins: ScopedMap<String, Vec<String>>,
    /// Event names whose origin a guard checked, switching the name-based
    /// `event.data` source off for them.
    origin_checked: ScopedSet<String>,
    /// Set only while walking the `if` right after `var i = LIST.indexOf(x)`
    /// (see `guards::adjacent_index_result`).
    adjacent_index: Option<(String, guards::GuardTarget)>,
    /// Name of the class whose body is being walked, so `this.onMessage`
    /// resolves to the `Class.onMessage` method summary.
    current_class: Option<String>,
    /// Whether `require-trusted-types-for 'script'` is enforced for this page
    /// (threaded from the response CSP). Gates the program-wide default-policy
    /// suppression: without enforcement a `'default'` policy is inert, so we
    /// never suppress on its account — preserving today's findings exactly.
    trusted_types_enforced: bool,
    /// `policyVar -> per-method strictness` for `const p = trustedTypes
    /// .createPolicy(name, {...})`. Lets `p.createHTML(taint)` be treated as a
    /// (strict) sanitizer or a (permissive) no-op. Populated as the walk passes
    /// each binding, so a policy defined before a sink is known at the sink; a
    /// policy defined *after* simply isn't applied (the finding is kept — the
    /// safe direction).
    tt_policies: HashMap<String, TtPolicyInfo>,
    /// Strictness of the auto-applied `'default'` policy, when one is defined in
    /// this block. Used — only under [`trusted_types_enforced`] — to suppress
    /// TrustedHTML-sink findings the browser's default `createHTML` would
    /// neutralize.
    ///
    /// [`trusted_types_enforced`]: DomXssVisitor::trusted_types_enforced
    default_tt_policy: Option<TtPolicyInfo>,
}

/// Whether a call's result is tainted, and by which source.
type CallResults = HashMap<(*const (), SinkCtx), (bool, Option<String>)>;

/// What a sink does with its value, which decides the sanitizers that help.
/// HTML escaping leaves `javascript:alert(1)` and `alert(1)` untouched, so
/// `location.href = escapeHtml(u)` and `eval(DOMPurify.sanitize(c))` are as
/// exploitable as the bare forms.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum SinkCtx {
    /// Parsed as markup: every recognised sanitizer applies.
    Html,
    /// Navigated to: only a number, `encodeURIComponent` or `escape` (which
    /// encode the `:` a scheme needs) is safe.
    Url,
    /// Requested, for its answer or as a script. `escape` leaves `//host` and
    /// `../` alone.
    Request,
    /// Run as script: only a number is safe.
    Code,
}

impl SinkCtx {
    fn of(sink: &str) -> Self {
        let target = attribute_sink_target(sink);
        if (target != sink && target.starts_with("on"))
            || matches!(
                target,
                "eval"
                    | "Function"
                    | "setTimeout"
                    | "setInterval"
                    | "execScript"
                    | "$.globalEval"
                    | "jQuery.globalEval"
            )
        {
            SinkCtx::Code
        } else if matches!(
            target,
            "src" | "import" | "$.getScript" | "jQuery.getScript"
        ) {
            SinkCtx::Request
        } else if is_navigation_sink(sink) {
            SinkCtx::Url
        } else {
            SinkCtx::Html
        }
    }
}

/// What the walk holds about one variable name (see `walk_block`).
struct BindingState {
    tainted: bool,
    alias: Option<String>,
    global: bool,
    field_only: bool,
    url_lead: Option<(UrlLead, bool)>,
    page_url: bool,
    flag: Option<url_needs::Condition>,
    url_reach: Option<UrlReach>,
    same_url: Option<String>,
}

/// RAII token returned by [`DomXssVisitor::enter_recursion`]; decrements the
/// shared recursion counter when the analysis fn that holds it returns.
struct RecursionGuard {
    depth: Rc<Cell<u32>>,
}

impl Drop for RecursionGuard {
    fn drop(&mut self) {
        self.depth.set(self.depth.get().saturating_sub(1));
    }
}

// Module-level DOM source/sink/sanitizer constants
//
// Both `self`, `top`, `parent`, and `globalThis` refer to the same
// `Window` object as bare `location` / `name` / `opener`, so a single
// taint source has up to five spellings the AST recogniser must match.
// We keep the bare form as the canonical source and add the `self.*`
// alias for the cases that matter in real-world bundles (xss-game L3
// uses `self.location.hash.substr(1)`). The `find_source_in_expr`
// recurses into `.object`, so adding just the second-level alias
// (`self.location`) is enough for `self.location.hash` to taint —
// recursion strips the leaf property and matches the alias one level
// down. `window.location` was already covered for the same reason.
//
// `location.origin` / `.host` / `.protocol` and `document.domain` are left
// out: they are fixed by the origin the page came from, so no link changes
// them (see `DomXssVisitor::reads_page_origin`).
const DOM_SOURCES: &[&str] = &[
    "location.search",
    "location.hash",
    "location.href",
    "location.pathname",
    "document.URL",
    "document.documentURI",
    "document.URLUnencoded",
    "document.baseURI",
    "document.cookie",
    "document.referrer",
    "window.name",
    "window.location",
    "window.location.hash",
    "window.location.search",
    "window.location.href",
    "window.location.pathname",
    "self.location",
    "self.location.hash",
    "self.location.search",
    "self.location.href",
    "self.location.pathname",
    "top.location",
    "parent.location",
    // `document.location` is the same `Location` object as `window.location`;
    // the second-level alias is enough for `document.location.hash` (see above).
    "document.location",
    "globalThis.location",
    "localStorage",
    "sessionStorage",
    "localStorage.getItem",
    "sessionStorage.getItem",
    // Event properties are sources by name only under the conventional
    // `event` spelling. A bare `e` is whatever a minifier called its first
    // parameter (`success: function (e) { render(e.data) }`), so `e.*` reads
    // count only where the handler's registration is seen
    // (`addEventListener('message', …)`, `onmessage = …`), which taints the
    // parameter itself whatever it is called.
    "event.data",
    "event.newValue",
    "event.oldValue",
    "event.target.value",
    "window.opener",
    "URLSearchParams",
    "import.meta.url",
    "history.state",
    "Response.text",
    "Response.json",
    "XMLHttpRequest.responseText",
    "XMLHttpRequest.response",
    // Clipboard reads on `paste` events expose attacker-controlled bytes from
    // the OS clipboard. The `getData(...)` call is the canonical reach; the
    // bare `clipboardData` object holds metadata (`.types`, `.files`, …) that
    // isn't user-controlled string content, so we don't mark it as a source.
    "event.clipboardData.getData",
    "navigator.clipboard.readText",
    // Drag-and-drop `drop` handlers: `dataTransfer.getData(type)` returns the
    // dragged payload, which the attacker controls end-to-end when the drag
    // originates from a page they control (the classic drag-and-drop XSS: a
    // crafted `text/html` flavour dropped into a widget that innerHTMLs it).
    // Exactly the same trust model as the sibling `clipboardData.getData`
    // reads above. The bare `dataTransfer` object is not listed: `.types` /
    // `.files` / `.effectAllowed` are metadata, not attacker string content.
    "event.dataTransfer.getData",
    // Keyboard / composition events – `key` / `code` carry user input
    // verbatim and are the natural source on autocompletion-style handlers.
    "event.key",
    "event.code",
    // `event.target.innerText` / `textContent` / `innerHTML` is the common
    // contenteditable / paste-into-div shape: the user typed it, so the
    // value is tainted at read time.
    "event.target.innerText",
    "event.target.textContent",
    "event.target.innerHTML",
];

const DOM_SINKS: &[&str] = &[
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "createContextualFragment",
    "document.write",
    "document.writeln",
    "eval",
    "setTimeout",
    "setInterval",
    "Function",
    "execScript",
    "location.href",
    "location.assign",
    "location.replace",
    // `window.open(url, …)` navigates the opened window to `url`; a
    // `javascript:` / `data:text/html` scheme there executes script, exactly
    // like the sibling `location.assign` / `location.replace` navigation
    // sinks. Only the argument-0 URL position is dangerous (see the
    // `first_arg_only` gate), so a tainted window-name / features argument is
    // not treated as a sink. `self` / `globalThis` are the standard global
    // aliases for `window`. Bare `open(...)` is intentionally excluded — it
    // collides with `xhr.open` / `indexedDB.open` / `caches.open`, which are
    // not navigation sinks.
    "window.open",
    "self.open",
    "globalThis.open",
    "src",
    "srcdoc",
    "href",
    "xlink:href",
    "setAttribute",
    "html",
    "append",
    "prepend",
    "after",
    "before",
    // Namespaced sibling of `setAttribute`. Same danger, different arity:
    // `setAttributeNS(ns, name, value)` puts the attribute name at index 1 and
    // the value at index 2, so it gets its own arity-aware branch below.
    "setAttributeNS",
    // `new DOMParser().parseFromString(html, 'text/html')` parses attacker HTML
    // into a document with no browsing context. Nothing executes *there*, but
    // the resulting nodes are routinely moved into the live document with
    // `adoptNode` / `importNode` / `appendChild`, at which point they do — the
    // same "inert until inserted" shape as the `createContextualFragment` sink
    // already modeled. Gated on an HTML-ish MIME type below.
    "parseFromString",
    "execCommand",
    // Modern Sanitizer-API methods. `setHTML` accepts a Sanitizer config and
    // strips known XSS vectors, so on its own it is not an exploitable sink —
    // we leave it out. `setHTMLUnsafe` is explicitly the opt-out path that
    // parses the argument as HTML with no sanitization, which is exactly the
    // shape of an exploitable injection.
    "setHTMLUnsafe",
    // `Document.parseHTMLUnsafe(html)` is the parse-to-live-DOM analog of
    // `setHTMLUnsafe` / `createContextualFragment`: it parses the string into
    // a detached `Document` with no sanitizer, whose nodes are then adopted
    // into the page. Matched as a bare method name so both the static
    // `Document.parseHTMLUnsafe(...)` form and a bare `parseHTMLUnsafe(...)`
    // are caught. The safe sibling `Document.parseHTML(...)` runs the built-in
    // Sanitizer and is deliberately not modeled.
    "parseHTMLUnsafe",
    // jQuery's script runners: `globalEval` evaluates its argument, and
    // `getScript` loads and runs the script at the URL it is given.
    "$.globalEval",
    "jQuery.globalEval",
    "$.getScript",
    "jQuery.getScript",
];

const DOM_SANITIZERS: &[&str] = &[
    "DOMPurify.sanitize",
    // AngularJS ngSanitize.
    "$sanitize",
    "encodeURIComponent",
    "encodeURI",
    "escape",
    "encodeHTML",
    "escapeHTML",
    "document.createTextNode",
    "createTextNode",
    "sanitizeHtml",
    "xss",
    "filterXSS",
    "he.encode",
    "he.escape",
    "_.escape",
    "escapeHtml",
    "htmlEscape",
    "htmlEncode",
    "sanitizeHTML",
    "validator.escape",
    // Numeric coercions (see `NUMERIC_COERCIONS`).
    "parseInt",
    "parseFloat",
    "Number",
    "Number.parseInt",
    "Number.parseFloat",
    "Number.isNaN",
    "Number.isFinite",
    "Number.isInteger",
    "Boolean",
    "isNaN",
    "isFinite",
    "btoa",
];

/// Sanitizer entries that are browser functions encoding URL text.
const URI_ENCODERS: &[&str] = &["encodeURIComponent", "encodeURI"];

/// Globals behind sanitizer entries that `window.` may prefix, as long as the
/// script does not write the name itself (see `page_defined_methods`).
const GLOBAL_SANITIZERS: &[&str] = &["encodeURIComponent", "encodeURI", "escape", "DOMPurify"];

/// Sanitizer entries that are built-ins whose result cannot carry markup: a
/// number (or NaN), a boolean, or — for `btoa` — base64 text, so
/// `innerHTML = 'Page ' + parseInt(p)` is inert. Unlike an `escapeHtml` helper
/// (whose page-local definition is the normal case), a page declaring its own
/// function under one of these names has shadowed the built-in, so the name
/// stops counting as a sanitizer there.
const NUMERIC_COERCIONS: &[&str] = &[
    "parseInt",
    "parseFloat",
    "Number",
    "Number.parseInt",
    "Number.parseFloat",
    "Number.isNaN",
    "Number.isFinite",
    "Number.isInteger",
    "Boolean",
    "isNaN",
    "isFinite",
    "btoa",
];

static STATIC_SOURCES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::with_capacity(DOM_SOURCES.len());
    set.extend(DOM_SOURCES.iter().copied());
    set
});
static STATIC_SINKS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::with_capacity(DOM_SINKS.len());
    set.extend(DOM_SINKS.iter().copied());
    set
});
static STATIC_SANITIZERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    let mut set = HashSet::with_capacity(DOM_SANITIZERS.len());
    set.extend(DOM_SANITIZERS.iter().copied());
    set
});

impl<'a> DomXssVisitor<'a> {
    fn new(source_code: &'a str) -> Self {
        // Precompute line start offsets for fast span→line/column lookup
        let mut line_starts = vec![0usize];
        for (i, b) in source_code.bytes().enumerate() {
            if b == b'\n' {
                line_starts.push(i + 1);
            }
        }
        Self {
            tainted_vars: Default::default(),
            field_only_taint: Default::default(),
            var_aliases: Default::default(),
            vulnerabilities: Vec::new(),
            sources: &*STATIC_SOURCES,
            sinks: &*STATIC_SINKS,
            sanitizers: &*STATIC_SANITIZERS,
            function_summaries: HashMap::new(),
            passthrough_sanitizers: HashMap::new(),
            declaration_summaries: HashMap::new(),
            shadow_params: Default::default(),
            value_locals: Default::default(),
            plain_params: HashSet::new(),
            arity_known: HashSet::new(),
            overridden_coercions: HashSet::new(),
            instance_classes: Default::default(),
            plain_object_vars: Default::default(),
            webpack_factories: HashMap::new(),
            webpack_require: None,
            webpack_scope: None,
            webpack_export_pass: false,
            webpack_disabled: false,
            webpack_binding_writes: None,
            webpack_map_var: None,
            webpack_maps_seen: HashMap::new(),
            webpack_module_spans: HashMap::new(),
            webpack_ambiguous_ids: HashSet::new(),
            class_ctor_param_fields: HashMap::new(),
            class_getter_fields: HashMap::new(),
            bound_function_aliases: Default::default(),
            collecting_tainted_returns: false,
            tainted_return_sources: Vec::new(),
            collecting_return_url_lead: Cell::new(false),
            in_return_lead_pass: false,
            return_written_roots: HashSet::new(),
            return_shadowed_globals: HashSet::new(),
            return_callable_roots: HashSet::new(),
            url_lead_write_epoch: 0,
            return_url_lead: None,
            page_defined_methods: taint::page_defined_methods(source_code),
            set_receivers: taint::set_receivers(source_code),
            uri_encoder_aliases: HashMap::new(),
            shadowed_builtin_class_names: HashSet::new(),
            source_code,
            line_starts,
            field_taints: Default::default(),
            global_taints: Default::default(),
            url_object_sources: HashMap::new(),
            page_url_objects: Default::default(),
            url_leads: Default::default(),
            url_lead_kills: Vec::new(),
            local_names: Default::default(),
            block_names: Default::default(),
            this_scope: 0,
            this_scopes: 0,
            named_this: HashMap::new(),
            in_field_prepass: false,
            url_search_params_sources: HashMap::new(),
            url_search_params_objects: HashSet::new(),
            url_search_params_field_sources: HashMap::new(),
            css_custom_property_sources: Default::default(),
            idb_object_store_vars: Default::default(),
            idb_request_vars: Default::default(),
            script_element_vars: HashSet::new(),
            script_element_ids: Arc::default(),
            reflected_markup: Arc::default(),
            reflected_element_vars: HashMap::new(),
            form_element_vars: HashSet::new(),
            element_tag_vars: Default::default(),
            response_object_vars: Default::default(),
            branch_depth: 0,
            global_aliases: Default::default(),
            pending_param_aliases: Vec::new(),
            iife_passthrough: Vec::new(),
            origin_guard_deps: RefCell::new(Vec::new()),
            branch_base: 0,
            url_needs: Vec::new(),
            url_flags: Default::default(),
            url_reaches: Default::default(),
            same_urls: Default::default(),
            urls_seen: 0,
            rebound_urls: Vec::new(),
            need_choices: RefCell::default(),
            html_escape: taint::defines_html_escape(source_code),
            sets_escape: false,
            xhr_requests: HashMap::new(),
            named_requests: HashMap::new(),
            source_needs: Default::default(),
            body_guarded_globals: Vec::new(),
            message_origins: Default::default(),
            origin_checked: Default::default(),
            adjacent_index: None,
            current_class: None,
            recursion_depth: Rc::new(Cell::new(0)),
            sink_ctx: Cell::new(SinkCtx::Html),
            call_results: Default::default(),
            call_depth: Cell::new(0),
            work_steps: Cell::new(0),
            work_budget: max_work_steps(source_code.len()),
            trusted_types_enforced: false,
            tt_policies: HashMap::new(),
            default_tt_policy: None,
        }
    }
    /// Evaluate `eval` as the value of `sink`.
    fn for_sink<R>(&self, sink: &str, eval: impl FnOnce(&Self) -> R) -> R {
        let outer = self.sink_ctx.replace(SinkCtx::of(sink));
        let result = eval(self);
        self.sink_ctx.set(outer);
        result
    }
    /// `path` names a DOM source (`location.hash`, `event.data`).
    fn is_source(&self, path: &str) -> bool {
        let root = path.split('.').next().unwrap_or(path);
        self.sources.contains(path)
            && !self.plain_params.contains(root)
            && !self.origin_checked.contains(root)
    }
    /// The summary registered under `key` (`render`, `helper.render`), unless
    /// its root name is a parameter of an enclosing function (see
    /// [`shadow_params`](Self::shadow_params)).
    fn summary(&self, key: &str) -> Option<&FunctionSummary> {
        let root = key.split('.').next().unwrap_or(key);
        // `new N(x)` looks up `N.constructor`: still a call through `N`.
        let called = key.strip_suffix(".constructor").unwrap_or(key);
        if self.shadow_params.contains(root) || (called == root && self.value_locals.contains(root))
        {
            return None;
        }
        self.function_summaries.get(key)
    }
    /// Enter one recursive analysis step. Returns `None` — telling the caller to
    /// bail with a safe default (`false` / `None` / stop walking) — once the
    /// shared recursion depth has reached [`MAX_AST_VISIT_DEPTH`] or the walk has
    /// spent its [`max_work_steps`] budget; otherwise increments the counter
    /// and hands back a [`RecursionGuard`] that restores it on scope exit. See
    /// [`recursion_depth`](DomXssVisitor::recursion_depth).
    fn enter_recursion(&self) -> Option<RecursionGuard> {
        let depth = self.recursion_depth.get();
        let steps = self.work_steps.get();
        if depth >= MAX_AST_VISIT_DEPTH || steps >= self.work_budget {
            return None;
        }
        self.work_steps.set(steps + 1);
        self.recursion_depth.set(depth + 1);
        Some(RecursionGuard {
            depth: Rc::clone(&self.recursion_depth),
        })
    }
}
/// AST-based DOM XSS analyzer
#[derive(Default)]
pub struct AstDomAnalyzer {
    /// IDs of `<script>` elements gathered from the surrounding HTML
    /// (see `ast_integration::extract_script_element_ids`). Empty when
    /// the caller has no HTML context.
    ///
    /// Shared (`Arc`): a page with N scripts builds one analyzer per block, and
    /// cloning the page-wide set per block made that O(N²).
    script_element_ids: Arc<HashSet<String>>,
    /// Slots of the analysed response that carry this scan's marker (see
    /// [`PageMarkup`]). Empty when the caller has no HTML context.
    reflected_markup: Arc<PageMarkup>,
    /// Whether the response CSP enforces `require-trusted-types-for 'script'`.
    /// Threaded into the visitor to gate strict-default-policy suppression.
    /// Off by default — preserving pre-Trusted-Types behaviour for callers
    /// without CSP context.
    trusted_types_enforced: bool,
    /// Read scripts up to [`MAX_BUNDLE_SOURCE_BYTES`].
    bundles: bool,
}

/// All resolvable module dependencies in source order. Used by external-JS
/// discovery so one guarded parse finds static imports, re-exports, and
/// literal dynamic imports together.
pub(crate) fn module_dependencies(source_code: &str) -> Vec<String> {
    struct Collector {
        specifiers: Vec<String>,
        depth: usize,
    }
    impl<'a> Visit<'a> for Collector {
        /// oxc builds `a+a+a…` without recursing; this walk would not.
        fn visit_expression(&mut self, expr: &Expression<'a>) {
            if self.depth < MAX_COLLECT_DEPTH {
                self.depth += 1;
                ast_visit_walk::walk_expression(self, expr);
                self.depth -= 1;
            }
        }

        fn visit_import_declaration(&mut self, declaration: &ImportDeclaration<'a>) {
            self.specifiers.push(declaration.source.value.to_string());
            ast_visit_walk::walk_import_declaration(self, declaration);
        }

        fn visit_export_named_declaration(&mut self, declaration: &ExportNamedDeclaration<'a>) {
            if let Some(source) = &declaration.source {
                self.specifiers.push(source.value.to_string());
            }
            ast_visit_walk::walk_export_named_declaration(self, declaration);
        }

        fn visit_export_all_declaration(&mut self, declaration: &ExportAllDeclaration<'a>) {
            self.specifiers.push(declaration.source.value.to_string());
            ast_visit_walk::walk_export_all_declaration(self, declaration);
        }

        fn visit_import_expression(&mut self, expr: &ImportExpression<'a>) {
            match &expr.source {
                Expression::StringLiteral(source) => {
                    self.specifiers.push(source.value.to_string());
                }
                Expression::TemplateLiteral(source)
                    if source.expressions.is_empty() && source.quasis.len() == 1 =>
                {
                    if let Some(value) = &source.quasis[0].value.cooked {
                        self.specifiers.push(value.to_string());
                    }
                }
                _ => {}
            }
            ast_visit_walk::walk_import_expression(self, expr);
        }
    }

    guarded_parse_up_to(source_code, MAX_BUNDLE_SOURCE_BYTES, |types| {
        // Only a module imports.
        if !types.contains(&SourceType::default()) {
            return Vec::new();
        }
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, source_code, SourceType::default()).parse();
        if !parsed.errors.is_empty() {
            return Vec::new();
        }
        let mut collector = Collector {
            specifiers: Vec::new(),
            depth: 0,
        };
        collector.visit_program(&parsed.program);
        collector.specifiers
    })
    .unwrap_or_default()
}

impl AstDomAnalyzer {
    /// Create a new AST DOM analyzer
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach the set of `<script>` element IDs from the surrounding HTML
    /// so `document.getElementById('id').innerText = tainted` can be
    /// recognised as a JS-eval sink even when the lookup is inline.
    pub(crate) fn with_script_element_ids(mut self, ids: impl Into<Arc<HashSet<String>>>) -> Self {
        self.script_element_ids = ids.into();
        self
    }

    /// Attach the marker-carrying slots of the analysed response so reads of
    /// them (`el.dataset.x`, `getAttribute`, `textContent`, CSS custom
    /// properties) count as sources.
    pub(crate) fn with_reflected_markup(mut self, markup: impl Into<Arc<PageMarkup>>) -> Self {
        self.reflected_markup = markup.into();
        self
    }

    /// Mark that the response CSP enforces `require-trusted-types-for 'script'`,
    /// so a strict `'default'` Trusted Types policy in the page neutralizes
    /// TrustedHTML sinks and those (now false-positive) findings are suppressed.
    pub(crate) fn with_trusted_types_enforced(mut self, enforced: bool) -> Self {
        self.trusted_types_enforced = enforced;
        self
    }

    /// Read scripts up to [`MAX_BUNDLE_SOURCE_BYTES`], not just
    /// [`MAX_ANALYZE_SOURCE_BYTES`]: for a script analyzed once per target.
    pub(crate) fn with_bundles(mut self) -> Self {
        self.bundles = true;
        self
    }

    /// Analyze JavaScript source code for DOM XSS vulnerabilities. The input
    /// comes from the scanned page, so the parse runs behind [`guarded_parse`];
    /// a skipped script yields no findings.
    pub fn analyze(&self, source_code: &str) -> Result<Vec<DomXssVulnerability>, String> {
        let analysis = self.analyze_after(source_code, &mut CarriedGlobals::new());
        match analysis.unread {
            Some(Unparsed::Invalid(why)) => Err(format!("Parse errors: {why}")),
            _ => Ok(analysis.flows),
        }
    }

    /// [`Self::analyze`] for one script of a page's sequence: `globals` holds
    /// what the scripts before it left tainted, and comes back as what this
    /// one leaves. A script that is skipped or does not parse never runs, so
    /// it leaves `globals` as it found them.
    pub(crate) fn analyze_after(
        &self,
        source_code: &str,
        globals: &mut CarriedGlobals,
    ) -> Analysis {
        let max_bytes = if self.bundles {
            MAX_BUNDLE_SOURCE_BYTES
        } else {
            MAX_ANALYZE_SOURCE_BYTES
        };
        guarded_parse_up_to(source_code, max_bytes, |types| {
            self.analyze_on_stack(source_code, types, globals)
        })
        .unwrap_or_else(Analysis::unread)
    }

    /// Parse `source_code` and run the DOM-XSS walk. Factored out of [`analyze`] so it can run on a dedicated large-stack
    /// thread.
    fn analyze_on_stack(
        &self,
        source_code: &str,
        types: &[SourceType],
        globals: &mut CarriedGlobals,
    ) -> Analysis {
        let allocator = Allocator::default();
        // A page can hold as many errors as it has bytes: keep a few.
        let parse = |source_type| {
            let mut ret = Parser::new(&allocator, source_code, source_type).parse();
            ret.errors.truncate(5);
            ret.errors.shrink_to_fit();
            ret
        };

        // Module first, so `import`/`export`/top-level `await` bundles keep
        // working. Inline `<script>` bodies are classic scripts though, and
        // sloppy-only syntax (`<!--` comments, `await` as an identifier) is a
        // module parse error that would silently drop the whole block, so
        // retry as a script before giving up.
        let mut ret = parse(types[0]);
        for other in &types[1..] {
            if ret.errors.is_empty() {
                break;
            }
            let other = parse(*other);
            if other.errors.is_empty() {
                ret = other;
            }
        }

        if !ret.errors.is_empty() {
            let errors: Vec<String> = ret.errors.iter().map(ToString::to_string).collect();
            return Analysis::unread(Unparsed::Invalid(errors.join(", ")));
        }

        let mut visitor = DomXssVisitor {
            script_element_ids: Arc::clone(&self.script_element_ids),
            reflected_markup: Arc::clone(&self.reflected_markup),
            trusted_types_enforced: self.trusted_types_enforced,
            uri_encoder_aliases: encoder_aliases::collect(source_code, &ret.program),
            ..DomXssVisitor::new(source_code)
        };
        DomXssVisitor::collect_declared_names(
            &ret.program.body,
            &mut visitor.shadowed_builtin_class_names,
        );
        visitor.shadowed_builtin_class_names.retain(|name| {
            matches!(
                name.as_str(),
                "URLSearchParams" | "Map" | "Set" | "DOMParser" | "JSON" | "escape"
            )
        });
        DomXssVisitor::collect_declared_names(
            &ret.program.body,
            &mut visitor.return_shadowed_globals,
        );
        for stmt in &ret.program.body {
            if let Statement::ImportDeclaration(import) = stmt {
                for specifier in import.specifiers.iter().flatten() {
                    let local = match specifier {
                        ImportDeclarationSpecifier::ImportSpecifier(s) => &s.local,
                        ImportDeclarationSpecifier::ImportDefaultSpecifier(s) => &s.local,
                        ImportDeclarationSpecifier::ImportNamespaceSpecifier(s) => &s.local,
                    };
                    visitor
                        .return_shadowed_globals
                        .insert(local.name.to_string());
                    if matches!(
                        local.name.as_str(),
                        "URLSearchParams" | "Map" | "Set" | "DOMParser" | "JSON" | "escape"
                    ) {
                        visitor
                            .shadowed_builtin_class_names
                            .insert(local.name.to_string());
                    }
                }
            }
        }
        visitor.return_shadowed_globals.retain(|name| {
            matches!(
                name.as_str(),
                "window"
                    | "document"
                    | "location"
                    | "self"
                    | "globalThis"
                    | "top"
                    | "parent"
                    | "$"
                    | "jQuery"
                    | "addEventListener"
            )
        });
        visitor.walk_script_after(&ret.program.body, globals);
        visitor.name_requests();
        visitor.into()
    }
}

/// What [`AstDomAnalyzer::analyze_after`] made of a script.
#[derive(Debug, Default)]
pub(crate) struct Analysis {
    pub flows: Vec<DomXssVulnerability>,
    /// Why the script was not read, or not to its end.
    pub unread: Option<Unparsed>,
}

impl Analysis {
    fn unread(why: Unparsed) -> Self {
        Self {
            unread: Some(why),
            ..Self::default()
        }
    }
}

impl From<DomXssVisitor<'_>> for Analysis {
    fn from(visitor: DomXssVisitor<'_>) -> Self {
        let mut flows = visitor.vulnerabilities;
        let steps = visitor.work_steps.get();
        let cut_short = steps >= visitor.work_budget || flows.len() > MAX_FINDINGS_PER_SCRIPT;
        if cut_short {
            crate::dbg_log!(
                "[ast] {steps} step(s), {} flow(s) in one script: over a limit",
                flows.len(),
            );
        }
        flows.truncate(MAX_FINDINGS_PER_SCRIPT);
        Self {
            flows,
            unread: cut_short.then_some(Unparsed::Skipped(ParseSkipReason::Work)),
        }
    }
}

#[cfg(test)]
mod tests;
