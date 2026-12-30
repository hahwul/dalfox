//! Code that a client-side framework runs from the markup of a page.
//!
//! Alpine, htmx, Knockout, petite-vue, Vue (with in-DOM templates) and AngularJS read
//! attributes such as `x-data="{ q: '…' }"` and text such as `{{ … }}`, and run what they
//! find there. They read them from the DOM, where every character reference is decoded: a
//! server that escapes a value as HTML hands it over as it was sent. So such an attribute is
//! what `onclick` is, and `'+alert(1)+'` gets out of the string in it although no quote came
//! back raw.
//!
//! One request with a harmless marker tells where the value stands ([`places`]), and one with
//! the payload for that place whether it is code there ([`runs`]).

use super::{js_context_verify as js, markers};
use regex::Regex;
use scraper::{ElementRef, Html, Node};
use std::sync::LazyLock;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Framework {
    Alpine,
    Htmx,
    Knockout,
    PetiteVue,
    Vue,
    AngularJs,
}

impl Framework {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Alpine => "Alpine.js",
            Self::Htmx => "htmx",
            Self::Knockout => "Knockout",
            Self::PetiteVue => "petite-vue",
            Self::Vue => "Vue",
            Self::AngularJs => "AngularJS",
        }
    }

    /// A call that an expression can make. Those of Vue and AngularJS do not see the globals.
    fn call(self, number: u32) -> String {
        match self {
            Self::Alpine | Self::Htmx | Self::Knockout | Self::PetiteVue => {
                format!("alert({number})")
            }
            Self::Vue => format!("$emit.constructor('alert({number})')()"),
            Self::AngularJs => format!("constructor.constructor('alert({number})')()"),
        }
    }
}

/// Where a framework runs the value.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Place {
    pub framework: Framework,
    way_in: WayIn,
    /// Whether the page itself tells that the framework reads this place. A bundle that mounts
    /// `#app` does not show here, only that its markup is written for Vue.
    pub is_sure: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum WayIn {
    /// Text of a template: `{{…}}` starts an expression.
    Braces,
    /// In a string of an expression, with this quote.
    Quote(char),
    /// In the code itself.
    Code,
    /// In a string that is written as HTML: `x-html="'…'"`.
    Markup,
    /// At the start of a string that the page goes to: `:href="'…'"`.
    Address,
}

impl Place {
    /// What calls `alert` with `number` there.
    pub(crate) fn payload(self, number: u32) -> String {
        let call = self.framework.call(number);
        match self.way_in {
            WayIn::Braces => format!("{{{{{call}}}}}"),
            WayIn::Quote('`') => format!("${{{call}}}"),
            WayIn::Quote(quote) => format!("{quote}+{call}+{quote}"),
            WayIn::Code => call.to_string(),
            WayIn::Markup => format!("<img src=x onerror=alert({number})>"),
            // What the expression puts behind it is a comment.
            WayIn::Address => format!("javascript:alert({number})//"),
        }
    }

    /// The same for a server that takes the quotes out, but leaves a `&` as it is: they are
    /// decoded before the framework reads them. `None` for a payload without one.
    pub(crate) fn payload_of_references(self, number: u32) -> Option<String> {
        let WayIn::Quote(quote @ ('"' | '\'')) = self.way_in else {
            return None;
        };
        let reference = if quote == '"' { "&quot;" } else { "&#39;" };
        // The call of Vue has quotes of its own.
        let payload = self.payload(number);
        Some(payload.replace(quote, reference).replace('\'', "&#39;"))
    }

    /// What the framework does with a payload that is no code of the expression, but runs as
    /// an inline script does.
    pub(crate) fn sink(self) -> Option<&'static str> {
        match self.way_in {
            WayIn::Markup => Some("writes as HTML"),
            WayIn::Address => Some("makes an address of"),
            _ => None,
        }
    }
}

/// Payloads that are tried at most, one for each kind of place.
const MAX_PLACES: usize = 3;

/// The probe: braces, and the marker as an identifier in them.
pub(crate) fn probe() -> &'static str {
    super::csti::probe()
}

/// Whether `body` has a sign of a framework that runs its markup. Cheap, and may say yes for
/// nothing: [`places`] looks closer.
pub(crate) fn may_run(body: &str) -> bool {
    static SIGNS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)x-data|x-init|v-scope|data-bind=|hx-(?:on|vals|vars|headers)|ng[-:_](?:app|controller)|angular\.bootstrap|v-app|new\s+Vue\b|createApp\s*\(|\bv-(?:if|for|on|bind|model|html|text|show)\b",
        )
        .expect("a valid pattern")
    });
    SIGNS.is_match(body)
}

/// The places of `page` where a framework runs the value that has the class marker, the most
/// direct ones first.
pub(crate) fn places(page: &str) -> Vec<Place> {
    let mut places = Vec::new();
    if page.contains(markers::class_marker()) {
        let word = markers::class_marker();
        visit(
            page,
            word,
            |(framework, is_sure), element, spot, scripts| {
                let mut ways_in = Vec::new();
                match spot {
                    Spot::Text(text) if text.contains(probe()) => ways_in.push(WayIn::Braces),
                    Spot::Text(_) => {}
                    Spot::Code { name, code } => {
                        if let Some(at) = code.find(markers::class_marker()) {
                            let string = open_string(&code[..at]);
                            ways_in
                                .push(string.map_or(WayIn::Code, |(quote, _)| WayIn::Quote(quote)));
                            ways_in.extend(scripts.sink_of(framework, element, name, code, at));
                        }
                    }
                };
                for way_in in ways_in {
                    let place = Place {
                        framework,
                        way_in,
                        is_sure,
                    };
                    if !places.contains(&place) {
                        places.push(place);
                    }
                }
                false
            },
        );
    }
    places.sort_by_key(|place| {
        let is_direct = matches!(place.way_in, WayIn::Quote(_) | WayIn::Code);
        (!place.is_sure, !is_direct)
    });
    places.truncate(MAX_PLACES);
    places
}

/// Whether the framework of `place` runs the call of its payload with `number` in `page`.
pub(crate) fn runs(page: &str, place: Place, number: u32) -> bool {
    let payload = place.payload(number);
    let call = place.framework.call(number);
    visit(page, "alert", |found, element, spot, scripts| {
        found == (place.framework, place.is_sure)
            && match spot {
                Spot::Text(text) => place.way_in == WayIn::Braces && text.contains(&payload),
                Spot::Code { name, code } if place.sink().is_some() => {
                    strings(code).any(|(start, end)| {
                        js::js_string_value(&code[start..end]).is_some_and(|value| {
                            match place.way_in {
                                WayIn::Address => value.trim_start().starts_with(&payload),
                                _ => value.contains(&payload),
                            }
                        }) && scripts.sink_of(place.framework, element, name, code, start)
                            == Some(place.way_in)
                    })
                }
                Spot::Code { code, .. } => {
                    // The sinks that the parser knows have no constructor of one.
                    let plain = payload.replace(&call, "alert(1)");
                    place.way_in != WayIn::Braces
                        && code.contains(&payload)
                        && calls(&code.replace(&payload, &plain), &plain)
                }
            }
    })
}

/// Whether the expression or the statements `code` make the call in `payload`.
pub(super) fn calls(code: &str, payload: &str) -> bool {
    // `{ a: b }` is an object, and in Knockout `a: b` is one as well.
    [
        format!("({code}\n)"),
        code.to_string(),
        format!("({{{code}\n}})"),
    ]
    .iter()
    .any(|code| js::script_payload_hits_sink(code, payload))
}

/// The quote of the string that `code` ends in, and where that starts.
pub(crate) fn open_string(code: &str) -> Option<(char, usize)> {
    let mut open = None;
    let mut chars = code.char_indices();
    while let Some((at, c)) = chars.next() {
        match (open, c) {
            (Some(_), '\\') => {
                chars.next();
            }
            (Some((quote, _)), _) if quote == c => open = None,
            (None, '\'' | '"' | '`') => open = Some((c, at)),
            _ => {}
        }
    }
    open
}

/// What is between the quotes of each string in `code`.
fn strings(code: &str) -> impl Iterator<Item = (usize, usize)> {
    let mut open: Option<(char, usize)> = None;
    let mut chars = code.char_indices();
    std::iter::from_fn(move || {
        while let Some((at, c)) = chars.next() {
            match open {
                Some(_) if c == '\\' => {
                    chars.next();
                }
                Some((quote, start)) if quote == c => {
                    open = None;
                    return Some((start, at));
                }
                None if matches!(c, '\'' | '"' | '`') => open = Some((c, at + 1)),
                _ => {}
            }
        }
        None
    })
}

/// A framework, and whether it is sure that it reads the place.
type Found = (Framework, bool);

enum Spot<'t> {
    /// Text, or an attribute that a template is read from.
    Text(&'t str),
    /// `name` is that of the attribute.
    Code { name: &'t str, code: &'t str },
}

/// Show `see` all with `word` in it that a framework reads from `page` as code or as a
/// template, until it says yes. Whether it did.
fn visit(
    page: &str,
    word: &str,
    mut see: impl FnMut(Found, ElementRef, Spot, &Scripts) -> bool,
) -> bool {
    let document = crate::utils::html::parse_document_bounded(page);
    let scripts = Scripts::of(&document, page);
    if !scripts.any {
        return false;
    }
    document.tree.nodes().any(|node| match node.value() {
        Node::Text(text) if text.contains("{{") && text.contains(word) => {
            let Some(parent) = node.parent().and_then(ElementRef::wrap) else {
                return false;
            };
            template_framework(parent, &scripts)
                .is_some_and(|framework| see(framework, parent, Spot::Text(text), &scripts))
        }
        Node::Element(_) => {
            let Some(element) = ElementRef::wrap(node) else {
                return false;
            };
            // Which framework reads one is asked of all elements around it.
            let mut attrs = element.value().attrs();
            attrs.any(|(name, value)| {
                if !value.contains(word) {
                    return false;
                }
                code_framework(element, name, value, &scripts).is_some_and(|(framework, code)| {
                    see(framework, element, Spot::Code { name, code }, &scripts)
                }) || value.contains("{{")
                    && !super::live_code::is_handler_name(name)
                    && name != "formaction"
                    && angular_directive(name).is_none_or(|own| !is_angular_code(own))
                    && template_framework(element, &scripts).is_some_and(|found| {
                        found.0 == Framework::AngularJs
                            && see(found, element, Spot::Text(value), &scripts)
                    })
            })
        }
        _ => false,
    })
}

/// What the scripts of a page tell of the frameworks on it.
struct Scripts<'d> {
    /// There is one that may be, or bring, a framework.
    any: bool,
    vue: VueMarkup,
    angular: Angular,
    /// The build of Alpine that runs no code from an attribute.
    is_alpine_without_eval: bool,
    /// The elements whose bindings Knockout reads, by their `id`. An empty one is the page.
    knockout: Vec<String>,
    written: Vec<Written<'d>>,
}

/// An attribute with a sink that takes its value from no more than a path.
struct Written<'d> {
    element: ElementRef<'d>,
    /// What the sink does with it.
    way_in: WayIn,
    /// Whether the sink is in the code, and not what the attribute itself is.
    is_in_code: bool,
    /// `name` of `x-html="user.name"`.
    key: String,
    is_inner: bool,
}

struct Angular {
    /// A version with a sandbox, which the call does not get out of.
    has_sandbox: bool,
    /// `{{` stands for something else.
    has_own_braces: bool,
    /// A script that is not read may say so.
    may_have_own_braces: bool,
    /// The elements that a script starts it for, by their `id`. An empty one is the page.
    started: Vec<String>,
    /// Whether a script may do so for an element with a controller.
    may_be_started: bool,
}

/// What Vue makes a template of.
enum VueMarkup {
    /// As a script of the page says.
    Mounted {
        /// Selectors of the elements.
        roots: Vec<String>,
        /// Whether `{{` starts an expression.
        has_braces: bool,
        /// Whether the page shows that the component has no template of its own.
        is_sure: bool,
    },
    /// No script of the page mounts it, but there are attributes that only its templates have.
    Bundled,
    None,
}

impl<'d> Scripts<'d> {
    fn of(document: &'d Html, page: &str) -> Self {
        let (mut sources, mut code) = (String::new(), String::new());
        for script in document.select(super::selectors::script()) {
            if let Some(src) = script.value().attr("src") {
                sources.push_str(&src.to_ascii_lowercase());
                sources.push('\n');
            } else {
                code.push_str(&crate::utils::html::own_text(script));
                code.push('\n');
            }
        }
        let has = |name: &str| sources.contains(name) || code.contains(name);
        let elements = document.tree.nodes().filter_map(ElementRef::wrap);
        let written = elements.flat_map(|element| {
            let attrs = element.value().attrs();
            attrs.flat_map(move |(name, value)| {
                let bound = sink_of_attribute(element.value().name(), name);
                let bound = bound.map(|way_in| (way_in, false, value));
                let in_code = runs_statements(name).then(|| sinks_in(value));
                bound
                    .into_iter()
                    .chain(in_code.into_iter().flatten())
                    .filter_map(move |(way_in, is_in_code, value)| {
                        // `q || 'nothing'`
                        let path = value.split("||").next()?.split("??").next()?.trim();
                        let is_path = |c: char| is_name(c) || matches!(c, '.' | '?');
                        let key = path.rsplit('.').next()?.to_string();
                        let path = path
                            .trim_start_matches("this.")
                            .trim_start_matches("$data.");
                        (!key.is_empty() && path.chars().all(is_path)).then(|| Written {
                            element,
                            way_in,
                            is_in_code,
                            key,
                            is_inner: path.contains('.'),
                        })
                    })
            })
        });
        Self {
            any: !sources.is_empty() || code.contains("import"),
            vue: VueMarkup::of(document, &code, &sources),
            angular: Angular::of(page, &code, &sources),
            is_alpine_without_eval: has("alpinejs/csp"),
            knockout: knockout_roots(&code, has("knockout")),
            written: written.collect(),
        }
    }

    /// Where the string of `code` that has the byte `at` goes to. `name` is the attribute of
    /// `element` that has the code.
    fn sink_of(
        &self,
        framework: Framework,
        element: ElementRef<'_>,
        name: &str,
        code: &str,
        at: usize,
    ) -> Option<WayIn> {
        let way_in = self.sink_of_string(framework, element, name, code, at)?;
        // No scheme runs behind the start of an address.
        let start = open_string(&code[..at])?.1 + 1;
        let before = js::js_string_value(&code[start..at]).unwrap_or_default();
        let is_first = before.trim_matches([' ', '{']).is_empty();
        (way_in != WayIn::Address || is_first).then_some(way_in)
    }

    fn sink_of_string(
        &self,
        framework: Framework,
        element: ElementRef<'_>,
        name: &str,
        code: &str,
        at: usize,
    ) -> Option<WayIn> {
        static KEY: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"([A-Za-z_$][\w$]*)["']?\s*[:=]\s*$"#).expect("a valid pattern")
        });
        // The template of Vue does not see `location`.
        let sees = |way_in: &WayIn, is_in_code: bool| {
            !(is_in_code && *way_in == WayIn::Address && framework == Framework::Vue)
        };
        let (_, start) = open_string(&code[..at])?;
        // A function may change it, and text in front of an address is its start.
        if let Some(way_in) = sink_of_attribute(element.value().name(), name) {
            let is_plain = match way_in {
                WayIn::Address => code[..start].trim().is_empty(),
                _ => !code[..start].contains('('),
            };
            return is_plain.then_some(way_in);
        }
        if runs_statements(name)
            && let Some((way_in, end)) = last_sink(&code[..start])
            && code[end..start].trim().is_empty()
        {
            return Some(way_in).filter(|way_in| sees(way_in, true));
        }
        let key = KEY.captures(&code[..start])?[1].to_string();
        if name == "data-bind" && key == "html" {
            return Some(WayIn::Markup);
        }
        // The one that has the variable, for all in it.
        let is_scope = |e: &ElementRef| has_attr(*e, &["x-data", "v-scope"]);
        let scope = lineage(element).find(is_scope).map(|scope| scope.id());
        // `q` is no key of an object in another: that is `user.q`.
        let is_inner = |own: &Written| {
            let depth = |sign| code[..start].matches(sign).count();
            code[..start].trim_end().ends_with('=') || (depth('{') > depth('}') + 1) == own.is_inner
        };
        let own = self.written.iter().find(|own| {
            own.key == key
                && is_inner(own)
                && sees(&own.way_in, own.is_in_code)
                && lineage(own.element).find(is_scope).map(|scope| scope.id()) == scope
        });
        own.map(|own| own.way_in)
    }

    /// Whether Vue makes a template of `element`, and is sure to do so.
    fn vue_root(&self, element: ElementRef<'_>) -> Option<bool> {
        let VueMarkup::Mounted { roots, is_sure, .. } = &self.vue else {
            return None;
        };
        let is_root = |element: ElementRef<'_>| {
            let element = element.value();
            roots.iter().any(|root| {
                // The most that it says: `#app` of `div#app`.
                match root.rfind(['#', '.', ' ']).map(|at| root.split_at(at)) {
                    Some((_, id)) if id.starts_with('#') => element.attr("id") == Some(&id[1..]),
                    Some((_, class)) if class.starts_with('.') => {
                        element.classes().any(|own| own == &class[1..])
                    }
                    Some((_, name)) => element.name() == name.trim(),
                    None => element.name() == root,
                }
            })
        };
        lineage(element).any(is_root).then_some(*is_sure)
    }
}

impl Angular {
    fn of(page: &str, code: &str, sources: &str) -> Self {
        static VERSION: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"angular(?:\.?js)?(?:[/@-]|\.min-)v?1\.(\d+)").expect("a valid pattern")
        });
        static STARTS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\bangular\s*\.\s*bootstrap\s*\(").expect("a valid pattern")
        });
        static PAGE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^\s*document\s*(?:\.\s*(?:body|documentElement)\s*)?$")
                .expect("a valid pattern")
        });
        let minor = VERSION
            .captures(sources)
            .and_then(|found| found[1].parse::<u32>().ok());
        // What the page has in braces, but for that of a payload.
        let is_ours = |text: &str| {
            let text = text.trim_start();
            text.starts_with("constructor.constructor(")
                || text.starts_with("$emit.")
                || text.starts_with(markers::class_marker())
        };
        let mut braces = page.match_indices("{{").map(|(at, _)| &page[at + 2..]);
        let has_braces = braces.any(|text| !is_ours(text));
        let is_library = |source: &str| {
            let name = source.rsplit('/').next().unwrap_or(source);
            name.starts_with("angular") || name.starts_with("jquery")
        };
        let is_all_known = sources.lines().all(is_library);
        let started = STARTS.find_iter(code).take(8).filter_map(|call| {
            let args = args_of(&code[call.end()..]);
            let node = args.first()?;
            match PAGE.is_match(node) {
                true => Some(String::new()),
                false => id_of(node),
            }
        });
        Self {
            has_sandbox: minor.is_some_and(|minor| minor < 6),
            has_own_braces: code.contains("startSymbol("),
            may_have_own_braces: !has_braces && !is_all_known,
            started: started.collect(),
            may_be_started: !is_all_known || code.contains("bootstrap("),
        }
    }

    fn reads(&self, element: ElementRef<'_>) -> bool {
        let is_root = |element: ElementRef<'_>| {
            let element = element.value();
            let mut names = element
                .attrs()
                .filter_map(|(name, _)| angular_directive(name));
            names.any(|name| name == "app" || name == "controller" && self.may_be_started)
                || element
                    .attr("id")
                    .is_some_and(|id| self.started.iter().any(|own| own == id))
        };
        !self.has_sandbox
            && (self.started.iter().any(String::is_empty) || lineage(element).any(is_root))
    }
}

/// The `id` of the element that `node` gets.
fn id_of(node: &str) -> Option<String> {
    static ID: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"getElementById\(\s*["']([^"']{1,80})["']\s*\)(?:\[0\])?\s*$|^\s*\$\(\s*["']#([\w-]{1,80})["']\s*\)(?:\[0\]|\.get\(0\))\s*$"#)
            .expect("a valid pattern")
    });
    let id = ID.captures(node)?;
    Some(id.get(1).or(id.get(2))?.as_str().to_string())
}

/// See [`Scripts::knockout`].
fn knockout_roots(code: &str, is_there: bool) -> Vec<String> {
    let mut roots = Vec::new();
    for (at, call) in code.match_indices("applyBindings(").take(16) {
        let args = args_of(&code[at + call.len()..]);
        match args.as_slice() {
            [_, node, ..] => roots.extend(id_of(node)),
            _ => roots.push(String::new()),
        }
    }
    // It is called in a script that is not read.
    if roots.is_empty() && is_there && !code.contains("applyBindings(") {
        roots.push(String::new());
    }
    roots
}

/// The arguments of the call that `code` has behind its `(`, as far as they are closed.
pub(super) fn args_of(code: &str) -> Vec<&str> {
    const MAX_LEN: usize = 256 << 10;
    let (mut depth, mut open, mut start) = (0_usize, None, 0);
    let mut args = Vec::new();
    let mut chars = code.char_indices().take(MAX_LEN);
    while let Some((at, c)) = chars.next() {
        match (open, c) {
            (Some(_), '\\') => {
                chars.next();
            }
            (Some(quote), _) if quote == c => open = None,
            (Some(_), _) => {}
            (None, '\'' | '"' | '`') => open = Some(c),
            (None, '(' | '[' | '{') => depth += 1,
            (None, ')' | ']' | '}') if depth == 0 => {
                args.push(&code[start..at]);
                return args;
            }
            (None, ')' | ']' | '}') => depth -= 1,
            (None, ',') if depth == 0 => {
                args.push(&code[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    args
}

impl VueMarkup {
    fn of(document: &Html, code: &str, sources: &str) -> Self {
        static MOUNTS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r#"(?:\bel\s*:|\.\$?mount\s*\()\s*(?:document\s*\.\s*(getElementById|querySelector)\s*\(\s*)?["'`]([^"'`]{1,80})["'`]"#,
            )
            .expect("a valid pattern")
        });
        static APPS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b(?:new\s+Vue|createApp)\s*\(").expect("a valid pattern")
        });
        // This build has no compiler.
        if sources.contains("vue.runtime.") {
            return Self::None;
        }
        let apps: Vec<_> = APPS.find_iter(code).take(8).collect();
        if !apps.is_empty() {
            let apps: Vec<_> = apps
                .iter()
                .map(|app| VueApp::of(code, &code[app.end()..]))
                .collect();
            // The markup of the page is taken only if the component has none of its own.
            if apps.iter().all(|app| app.has_template) {
                return Self::None;
            }
            let found = MOUNTS.captures_iter(code).take(8);
            let roots = found.map(|found| {
                let is_id = found
                    .get(1)
                    .is_some_and(|by| by.as_str() == "getElementById");
                let sign = if is_id { "#" } else { "" };
                format!("{sign}{}", found[2].trim())
            });
            return Self::Mounted {
                roots: roots.collect(),
                has_braces: !apps.iter().any(|app| app.has_own_braces),
                is_sure: apps.iter().all(|app| app.is_known && !app.has_template),
            };
        }
        let is_directive = |name: &str| {
            let name = name.split([':', '.']).next().unwrap_or(name);
            matches!(
                name,
                "v-if" | "v-for" | "v-model" | "v-on" | "v-bind" | "v-show" | "v-html" | "v-text"
            )
        };
        let is_bundled = !sources.is_empty()
            && document
                .tree
                .nodes()
                .filter_map(|node| node.value().as_element())
                .any(|element| {
                    let is_component = element.name().contains('-');
                    element.attrs().any(|(name, _)| {
                        is_directive(name) || is_component && name.starts_with([':', '@'])
                    })
                });
        if is_bundled {
            Self::Bundled
        } else {
            Self::None
        }
    }
}

/// What the options of a Vue app tell.
#[derive(Default)]
struct VueApp {
    is_known: bool,
    has_template: bool,
    has_own_braces: bool,
}

impl VueApp {
    /// `args` starts behind the `(` of the call that makes it, in `code`.
    fn of(code: &str, args: &str) -> Self {
        let args = args_of(args);
        let options = args.first().map_or("", |options| options.trim());
        let is_name = !options.is_empty() && options.chars().all(is_name);
        let options = match is_name {
            // `const App = { … }; createApp(App)`
            true => {
                let own = [" = {", "={", "= {"].iter().find_map(|sign| {
                    let start = format!("{options}{sign}");
                    code.find(&start).map(|at| &code[at + start.len()..])
                });
                match own {
                    Some(own) => args_of(own),
                    None => return Self::default(),
                }
            }
            // One without options has the markup of the page alone.
            false if options.is_empty() => Vec::new(),
            false => match options.strip_prefix('{') {
                Some(options) => args_of(options),
                None => return Self::default(),
            },
        };
        let has = |names: &[&str]| {
            options.iter().any(|option| {
                let option = option.trim_start().trim_start_matches(['"', '\'']);
                names.iter().any(|name| {
                    let rest = option.strip_prefix(name);
                    rest.is_some_and(|rest| !rest.starts_with(self::is_name))
                })
            })
        };
        Self {
            is_known: true,
            has_template: has(&["template", "render"]),
            has_own_braces: has(&["delimiters"]) || code.contains(".delimiters"),
        }
    }
}

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '$')
}

/// `element` and all that it is in.
fn lineage(element: ElementRef<'_>) -> impl Iterator<Item = ElementRef<'_>> {
    std::iter::once(element).chain(element.ancestors().filter_map(ElementRef::wrap))
}

fn has_attr(element: ElementRef<'_>, names: &[&str]) -> bool {
    names
        .iter()
        .any(|name| element.value().attr(name).is_some())
}

/// The name of the directive that `name` is for AngularJS, without its `ng-`.
fn angular_directive(name: &str) -> Option<&str> {
    let name = name
        .strip_prefix("data-")
        .or(name.strip_prefix("x-"))
        .unwrap_or(name);
    let rest = name.strip_prefix("ng")?;
    rest.strip_prefix(['-', ':', '_'])
}

/// Whether nothing makes something of the `<template>` that `element` is in.
fn is_stored(element: ElementRef<'_>) -> bool {
    let mut templates = lineage(element).filter(|e| e.value().name() == "template");
    templates.any(|template| {
        let mut names = template.value().attrs().map(|(name, _)| name);
        !names.any(|name| name.starts_with(['#', ':', '@']) || name.contains('-'))
    })
}

/// The framework that reads the text in `element` as a template.
fn template_framework(element: ElementRef<'_>, scripts: &Scripts) -> Option<Found> {
    let is_in = |names: &[&str]| lineage(element).any(|e| names.contains(&e.value().name()));
    let is_left_out = |e: ElementRef| {
        let mut names = e.value().attrs().map(|(name, _)| name);
        names.any(|name| name == "v-pre" || angular_directive(name) == Some("non-bindable"))
    };
    if is_in(&["script", "style"]) || lineage(element).any(is_left_out) || is_stored(element) {
        return None;
    }
    let is_plain = is_in(&["textarea", "title"]);
    if !is_plain && lineage(element).any(|e| has_attr(e, &["v-scope"])) {
        return Some((Framework::PetiteVue, true));
    }
    let has_braces = !matches!(&scripts.vue, VueMarkup::Mounted { has_braces, .. } if !has_braces);
    if let Some(is_sure) = scripts
        .vue_root(element)
        .filter(|_| !is_plain && has_braces)
    {
        return Some((Framework::Vue, is_sure));
    }
    if !is_plain
        && matches!(scripts.vue, VueMarkup::Bundled)
        && lineage(element).any(|e| e.value().attr("id") == Some("app"))
    {
        return Some((Framework::Vue, false));
    }
    let angular = &scripts.angular;
    (angular.reads(element) && !angular.has_own_braces)
        .then_some((Framework::AngularJs, !angular.may_have_own_braces))
}

/// The framework that runs the attribute `name` of `element`, and the code in its `value`.
fn code_framework<'v>(
    element: ElementRef<'_>,
    name: &str,
    value: &'v str,
    scripts: &Scripts,
) -> Option<(Found, &'v str)> {
    if !name.contains(['-', ':', '@']) || is_stored(element) {
        return None;
    }
    let within = |names: &[&str]| lineage(element).any(|e| has_attr(e, names));
    let bound = name.starts_with([':', '@']);
    let is_alpine_directive = name.strip_prefix("x-").is_some_and(|directive| {
        directive.starts_with("bind:")
            || directive.starts_with("on:")
            || matches!(
                directive,
                "data"
                    | "init"
                    | "show"
                    | "text"
                    | "html"
                    | "model"
                    | "effect"
                    | "if"
                    | "id"
                    | "bind"
                    | "for"
            )
    });
    if is_alpine_directive || bound {
        let is_alpine = within(&["x-data", "x-init"])
            && !within(&["x-ignore"])
            && !scripts.is_alpine_without_eval;
        if is_alpine {
            let code = if name == "x-for" {
                list_of(value)?
            } else {
                value
            };
            return Some(((Framework::Alpine, true), code));
        }
    }
    if name == "data-bind" {
        let is_read = scripts
            .knockout
            .iter()
            .any(|id| id.is_empty() || lineage(element).any(|e| e.value().attr("id") == Some(id)));
        return is_read.then_some(((Framework::Knockout, true), value));
    }
    let hx = name
        .strip_prefix("data-")
        .unwrap_or(name)
        .strip_prefix("hx-");
    if let Some(attribute) = hx {
        if within(&["hx-disable"]) {
            return None;
        }
        let code = match attribute {
            // `hx-on="click: go()"`
            "on" => value.split_once(':').map(|(_, code)| code),
            "vars" => Some(value),
            "vals" | "headers" => {
                let code = value.trim_start();
                code.strip_prefix("js:")
                    .or(code.strip_prefix("javascript:"))
            }
            _ => attribute.starts_with("on").then_some(value),
        };
        return code.map(|code| ((Framework::Htmx, true), code));
    }
    if let Some(directive) = name.strip_prefix("v-").map(Some).or(bound.then_some(None)) {
        if directive.is_some_and(|d| matches!(d, "pre" | "cloak" | "once" | "app"))
            || within(&["v-pre"])
        {
            return None;
        }
        let code = match directive {
            Some("for") => list_of(value)?,
            _ => value,
        };
        if within(&["v-scope"]) {
            return Some(((Framework::PetiteVue, true), code));
        }
        let is_sure = match scripts.vue {
            // Only its templates have such an attribute.
            VueMarkup::Bundled => Some(true),
            _ => scripts.vue_root(element),
        };
        return is_sure.map(|is_sure| ((Framework::Vue, is_sure), code));
    }
    let directive = angular_directive(name)?;
    (is_angular_code(directive)
        && scripts.angular.reads(element)
        && !lineage(element).any(|e| {
            let mut names = e.value().attrs().map(|(name, _)| name);
            names.any(|name| angular_directive(name) == Some("non-bindable"))
        }))
    .then_some(((Framework::AngularJs, true), value))
}

/// The code of `item in items`.
fn list_of(value: &str) -> Option<&str> {
    let list = value.split_once(" in ").or(value.split_once(" of "));
    list.map(|(_, list)| list)
}

/// What a framework does with the value that the attribute `name` of `element` gives.
fn sink_of_attribute(element: &str, name: &str) -> Option<WayIn> {
    let name = name.split('.').next()?;
    if matches!(name, "x-html" | "v-html") {
        return Some(WayIn::Markup);
    }
    let bound = [":", "x-bind:", "v-bind:"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))?;
    // `:innerHTML` is not there: the parser makes `:innerhtml` of it, which is no property.
    match (element, bound) {
        ("iframe", "srcdoc") => Some(WayIn::Markup),
        ("a" | "area", "href")
        | ("form", "action")
        | ("button" | "input", "formaction")
        | ("iframe", "src") => Some(WayIn::Address),
        _ => None,
    }
}

/// Whether the value of the attribute is statements that may write to the page.
fn runs_statements(name: &str) -> bool {
    matches!(name, "x-init" | "x-effect" | "v-effect")
        || ["@", "x-on:", "v-on:"]
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

/// The last thing in `code` that writes HTML or goes to an address, and where it ends.
fn last_sink(code: &str) -> Option<(WayIn, usize)> {
    static SINK: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?P<markup>\.(?:inner|outer)HTML\s*\+?=|\.insertAdjacentHTML\([^,()]+,|\.html\()",
            // `location` and `open` alone may be names of the component.
            r"|\b(?:window|document)\.location\s*=|\bwindow\.open\(",
            r"|(?:^|[^\w$.]|window\.|document\.)location\.(?:href\s*=|(?:assign|replace)\()",
        ))
        .expect("a valid pattern")
    });
    let found = SINK.captures_iter(code).last()?;
    let way_in = match found.name("markup") {
        Some(_) => WayIn::Markup,
        None => WayIn::Address,
    };
    Some((way_in, found.get(0)?.end()))
}

/// What each sink in the statements of `code` gets.
fn sinks_in(code: &str) -> impl Iterator<Item = (WayIn, bool, &str)> {
    let statements = code.split([';', '\n', '{', '}']);
    statements.filter_map(|statement| {
        let (way_in, end) = last_sink(statement)?;
        // Up to the end of the call.
        let value = statement[end..].split([')', ',']).next()?;
        Some((way_in, true, value))
    })
}

/// Whether the value of an `ng-…` attribute is an expression. The others hold a name, a text
/// with braces or a language of their own.
fn is_angular_code(directive: &str) -> bool {
    !matches!(
        directive,
        "app"
            | "controller"
            | "src"
            | "href"
            | "srcset"
            | "repeat"
            | "options"
            | "cloak"
            | "csp"
            | "non-bindable"
            | "bind-template"
            | "pluralize"
            | "jq"
            | "strict-di"
            | "view"
    )
}

#[cfg(test)]
mod tests;
