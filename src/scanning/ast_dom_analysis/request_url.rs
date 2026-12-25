//! Requests whose address the attacker picks (client-side path traversal).
//!
//! `fetch('/api/items/' + id)` goes wherever `id` points: `../` walks it to
//! any other endpoint of the site, and `fetch(url)` to any host. When the page
//! writes the answer as HTML, one endpoint that answers with attacker text is
//! enough to run script. The value itself never reaches the page, so the flow
//! starts at the response and names the input that picked its address.
//!
//! Labels carry both while a value moves through the analysis
//! (`Response.json @path URLSearchParams.get(id)`); a finding splits them into
//! [`DomXssVulnerability::source`] and [`DomXssVulnerability::request`].

use super::url_lead::UrlPart;
use super::*;

/// How much of a requested URL an input writes, least to most.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum UrlReach {
    /// Text after `?` or `#`: the endpoint stays the page's choice.
    Query,
    /// Part of the path.
    Path,
    /// The whole URL, host included.
    Whole,
}

/// The input that picked the address of a request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RequestedUrl {
    pub reach: UrlReach,
    pub source: String,
}

const PATH_MARK: &str = " @path ";
const WHOLE_MARK: &str = " @url ";

/// Client libraries whose `get(url)` and friends resolve to the response.
const REQUEST_LIBRARIES: [&str; 5] = ["$", "jQuery", "axios", "$http", "ky"];

impl RequestedUrl {
    /// The label of `body` (`Response.json`), requested from this URL.
    pub(super) fn label(&self, body: &str) -> String {
        // What picked the address was itself a response: nothing to name.
        if split_label(&self.source).1.is_some() || self.source.starts_with("Response.") {
            return body.to_string();
        }
        match self.reach {
            UrlReach::Query => body.to_string(),
            UrlReach::Path => format!("{body}{PATH_MARK}{}", self.source),
            UrlReach::Whole => format!("{body}{WHOLE_MARK}{}", self.source),
        }
    }

    /// This request, made with an argument that `inner` picks.
    fn through(&self, inner: RequestedUrl) -> RequestedUrl {
        RequestedUrl {
            reach: self.reach.min(inner.reach),
            source: inner.source,
        }
    }
}

/// `Response.json @path x` → (`Response.json`, the path picked by `x`).
pub(super) fn split_label(label: &str) -> (&str, Option<RequestedUrl>) {
    for (mark, reach) in [(PATH_MARK, UrlReach::Path), (WHOLE_MARK, UrlReach::Whole)] {
        if let Some((body, source)) = label.split_once(mark) {
            let source = source.to_string();
            return (body, Some(RequestedUrl { reach, source }));
        }
    }
    (label, None)
}

/// `.json()` on a response known only as text.
pub(super) fn json_label(label: String) -> String {
    match label.strip_prefix("Response.text") {
        Some(rest) => format!("Response.json{rest}"),
        None => label,
    }
}

impl<'a> DomXssVisitor<'a> {
    /// The body label and URL argument of a call that sends a request and
    /// resolves to its response.
    fn request_call<'b>(
        &self,
        call: &'b CallExpression<'a>,
    ) -> Option<(&'static str, &'b Expression<'a>)> {
        let first = call.arguments.first()?.as_expression()?;
        if self.is_fetch_call(call) {
            return Some(("Response.text", first));
        }
        let name = self.get_expr_string(&call.callee)?;
        let name = super::sinks::strip_global_object(&name);
        let name = name.strip_prefix("this.").unwrap_or(name);
        let (library, method) = name.split_once('.').unwrap_or((name, ""));
        let requests = REQUEST_LIBRARIES.contains(&library)
            && match method {
                "" => matches!(library, "axios" | "$http" | "ky"),
                "getJSON" | "ajax" => matches!(library, "$" | "jQuery"),
                "get" | "post" => true,
                "request" | "put" | "patch" | "delete" => !matches!(library, "$" | "jQuery"),
                _ => false,
            };
        if !requests || self.function_summaries.contains_key(name) {
            return None;
        }
        let url = match first.without_parentheses() {
            Expression::ObjectExpression(options) => {
                options.properties.iter().find_map(|property| {
                    let ObjectPropertyKind::ObjectProperty(property) = property else {
                        return None;
                    };
                    property
                        .key
                        .is_specific_static_name("url")
                        .then_some(&property.value)
                })?
            }
            _ => first,
        };
        Some(("Response.data", url))
    }

    /// For a call that sends a request: the label of its response, when
    /// attacker input went into the call. Outer `None`: not such a call.
    pub(super) fn response_label(&self, call: &CallExpression<'a>) -> Option<Option<String>> {
        let (body, url) = self.request_call(call)?;
        let label = self
            .requested_url(url)
            .map(|request| request.label(body))
            .or_else(|| {
                call.arguments
                    .iter()
                    .any(|arg| self.argument_taint_and_source(arg).0)
                    .then(|| body.to_string())
            });
        Some(label)
    }

    /// The label of the response to `call` when the attacker picks where a
    /// library call (`$.get`, `axios.get`) goes.
    pub(super) fn picked_library_response(&self, call: &CallExpression<'a>) -> Option<String> {
        let (body, url) = self.request_call(call)?;
        if body != "Response.data" {
            return None;
        }
        let label = self.requested_url(url)?.label(body);
        split_label(&label).1.is_some().then_some(label)
    }

    /// The input that picks where a request to `expr` goes.
    pub(super) fn requested_url(&self, expr: &Expression<'a>) -> Option<RequestedUrl> {
        let mut request = self.untested_url(expr)?;
        if request.reach == UrlReach::Whole && self.host_is_tested(expr) {
            request.reach = UrlReach::Path;
        }
        Some(request)
    }

    /// The same without regard to the tests around it, for a value that may be
    /// requested after them.
    fn untested_url(&self, expr: &Expression<'a>) -> Option<RequestedUrl> {
        // Tainted here is what is tainted in a URL: an HTML escaper leaves
        // `../` alone, `encodeURIComponent` does not.
        self.for_sink("src", |v| v.requested_url_in_context(expr))
    }

    /// Whether a test around this statement holds only for URLs on a host the
    /// page picks, and what it tested is what `expr` starts with.
    fn host_is_tested(&self, expr: &Expression<'a>) -> bool {
        let is_host = |need: &&UrlNeed| matches!(need, UrlNeed::OwnHost(_));
        let mut tested = self.url_needs.iter().filter(is_host).peekable();
        if tested.peek().is_none() {
            return false;
        }
        let mut parts = Vec::new();
        self.concat_parts(expr, &mut parts);
        let first = (parts.iter()).find(|part| !matches!(part, UrlPart::Text(t) if t.is_empty()));
        let Some(UrlPart::Expr(first)) = first else {
            return false;
        };
        (self.url_identity(first).map(UrlNeed::OwnHost))
            .is_some_and(|url| tested.any(|need| *need == url))
    }

    /// A name for the URL `expr` holds, the same one for another expression that
    /// goes to the same place. The parts of a URL and what is left of one that was
    /// cut are others.
    pub(super) fn url_identity(&self, expr: &Expression<'a>) -> Option<String> {
        let url = self.bare_url(expr)?;
        let source = self
            .url_object_source_for_expr(url)
            .or_else(|| self.find_source_in_expr(url))?;
        // The name may be a parameter's here that hides the variable tested.
        Some(format!("{} {source}", self.same_url(url)?))
    }

    /// `u` for `new URL(u, base).href`, `new Request(u)`, `String(u)` and the like.
    fn bare_url<'b>(&self, expr: &'b Expression<'a>) -> Option<&'b Expression<'a>> {
        let _guard = self.enter_recursion()?;
        let expr = expr.without_parentheses();
        let inner = match expr {
            Expression::NewExpression(new) if matches!(&new.callee, Expression::Identifier(id) if matches!(id.name.as_str(), "URL" | "Request")) =>
            {
                // Another base than the page's URL picks the host of a path.
                let base = new.arguments.get(1).and_then(Argument::as_expression);
                if base.is_some_and(|base| {
                    self.is_tainted(base) && self.url_lead(base) != UrlLead::PageUrl
                }) {
                    return None;
                }
                new.arguments.first()?.as_expression()?
            }
            Expression::CallExpression(call) => {
                match self.get_callee_property_name(&call.callee).as_deref() {
                    Some("trim" | "toString") => self.get_callee_object_expr(&call.callee)?,
                    None if matches!(&call.callee, Expression::Identifier(id) if id.name == "String") => {
                        call.arguments.first()?.as_expression()?
                    }
                    _ => return Some(expr),
                }
            }
            Expression::StaticMemberExpression(member)
                if member.property.name == "href"
                    && self.url_object_source_for_expr(&member.object).is_some() =>
            {
                &member.object
            }
            _ => return Some(expr),
        };
        self.bare_url(inner)
    }

    /// What `url` was copied from if it is a variable, else its text and what the
    /// names in it stand for.
    fn same_url(&self, url: &Expression<'a>) -> Option<String> {
        const MAX_LEN: usize = 256;
        let is_text = matches!(
            url,
            Expression::Identifier(_)
                | Expression::CallExpression(_)
                | Expression::StaticMemberExpression(_)
        );
        let span = is_text.then(|| url.span())?;
        let text = self
            .source_code
            .get(span.start as usize..span.end as usize)?;
        if text.len() > MAX_LEN {
            return None;
        }
        if matches!(url, Expression::Identifier(_)) {
            return Some(self.url_held_by(text).into());
        }
        let mut same = text.to_string();
        for path in paths_in(text) {
            if let Some(known) = self.same_urls.get(path) {
                same.extend([" ", known]);
            }
        }
        (same.len() <= MAX_LEN).then_some(same)
    }

    /// The identity of the URL in the variable `name`.
    pub(super) fn url_held_by<'b>(&'b self, name: &'b str) -> &'b str {
        self.same_urls.get(name).map_or(name, String::as_str)
    }

    /// What a variable that takes `value` holds a copy of, to be asked before it
    /// does.
    pub(super) fn copied_url(&self, value: &Expression<'a>) -> Option<String> {
        self.same_url(self.bare_url(value)?)
    }

    /// The variable or path (see [`paths_in`]) `name` holds another URL from here on.
    pub(super) fn note_new_url(&mut self, name: &str) {
        self.urls_seen += 1;
        let new = format!("{name}#{}", self.urls_seen);
        self.same_urls.insert(name.to_string(), new);
        self.rebound_urls.push(name.to_string());
    }

    /// `item.url = …` or `url.host = …`. Only a test before it makes a difference.
    pub(super) fn note_member_write(&mut self, member: &StaticMemberExpression<'a>) {
        if !(self.url_needs.iter()).any(|need| matches!(need, UrlNeed::OwnHost(_))) {
            return;
        }
        let path_of = |v: &Self, member: &StaticMemberExpression<'a>| {
            let span = member.span();
            let text = v.source_code.get(span.start as usize..span.end as usize);
            match text {
                Some(text) if paths_in(text).last() == Some(&text) => text.to_string(),
                _ => format!(".{}", member.property.name),
            }
        };
        let written = path_of(self, member);
        self.note_new_url(&written);
        if matches!(member.property.name.as_str(), "host" | "hostname" | "href") {
            let url = match member.object.without_parentheses() {
                Expression::Identifier(url) => url.name.to_string(),
                Expression::StaticMemberExpression(url) => path_of(self, url),
                _ => return,
            };
            self.note_new_url(&url);
        }
    }

    fn requested_url_in_context(&self, expr: &Expression<'a>) -> Option<RequestedUrl> {
        let _guard = self.enter_recursion()?;
        // `new Request(url, …)`, `new URL(path, base)`: an absolute first
        // argument replaces the base.
        if let Expression::NewExpression(new) = expr.without_parentheses()
            && matches!(&new.callee, Expression::Identifier(id) if matches!(id.name.as_str(), "URL" | "Request"))
        {
            return self.requested_url_in_context(new.arguments.first()?.as_expression()?);
        }
        let mut parts = Vec::new();
        self.concat_parts(expr, &mut parts);
        let mut leads = true;
        let mut in_query = false;
        for part in parts {
            match part {
                UrlPart::Text(text) => {
                    leads &= text.is_empty();
                    in_query |= text.contains(['?', '#']);
                }
                UrlPart::Expr(part) if self.is_tainted(part) => {
                    let mut reach = self.value_reach(part);
                    if !leads {
                        reach = reach.min(UrlReach::Path);
                    }
                    if in_query {
                        reach = UrlReach::Query;
                    }
                    let source = self.find_source_in_expr(part)?;
                    return Some(RequestedUrl { reach, source });
                }
                UrlPart::Expr(_) => leads = false,
            }
        }
        None
    }

    /// What a tainted value that is not a concatenation can be as a URL.
    /// `Whole` only where the value is plainly the input itself.
    fn value_reach(&self, expr: &Expression<'a>) -> UrlReach {
        let Some(_guard) = self.enter_recursion() else {
            return UrlReach::Path;
        };
        let part_of_location = |source: &str| {
            matches!(
                source.rsplit('.').next(),
                Some("search" | "hash" | "href" | "URL" | "pathname" | "documentURI" | "baseURI")
            )
        };
        match expr {
            Expression::ParenthesizedExpression(p) => self.value_reach(&p.expression),
            Expression::AwaitExpression(a) => self.value_reach(&a.argument),
            Expression::LogicalExpression(l) => {
                self.branch_reach(&l.left).max(self.branch_reach(&l.right))
            }
            Expression::ConditionalExpression(c) => self
                .branch_reach(&c.consequent)
                .max(self.branch_reach(&c.alternate)),
            Expression::Identifier(id) => {
                let name = id.name.as_str();
                match (self.url_reaches.get(name), self.var_aliases.get(name)) {
                    (Some(reach), _) => *reach,
                    // A parameter, as the caller passed it.
                    (None, Some(source)) if source.starts_with("fn_param_") => UrlReach::Whole,
                    _ => UrlReach::Path,
                }
            }
            Expression::NewExpression(_) | Expression::TemplateLiteral(_) => self
                .requested_url_in_context(expr)
                .map_or(UrlReach::Path, |request| request.reach),
            Expression::BinaryExpression(_) => self
                .requested_url_in_context(expr)
                .map_or(UrlReach::Path, |request| request.reach),
            // `location.hash` starts with `#`; `event.data.url` is the
            // sender's to choose.
            Expression::StaticMemberExpression(member) => {
                match self.find_source_in_expr(expr).as_deref() {
                    Some(source) if part_of_location(source) => UrlReach::Query,
                    Some(source) if source.starts_with("location") => UrlReach::Path,
                    Some(_) if self.url_reaches.contains_key(&*object_name(&member.object)) => {
                        self.value_reach(&member.object)
                    }
                    Some(_) => UrlReach::Whole,
                    None => UrlReach::Path,
                }
            }
            // `location.hash.split('=')[1]`.
            Expression::ComputedMemberExpression(member) => match &member.object {
                Expression::CallExpression(call)
                    if self.get_callee_property_name(&call.callee).as_deref() == Some("split") =>
                {
                    UrlReach::Whole
                }
                _ => UrlReach::Path,
            },
            Expression::CallExpression(call) => self.call_reach(call),
            _ => UrlReach::Path,
        }
    }

    /// One side of `a || b`: a clean one adds nothing.
    fn branch_reach(&self, expr: &Expression<'a>) -> UrlReach {
        self.requested_url_in_context(expr)
            .map_or(UrlReach::Query, |request| request.reach)
    }

    fn call_reach(&self, call: &CallExpression<'a>) -> UrlReach {
        if let Expression::Identifier(id) = &call.callee {
            // `encodeURI` leaves `data:,` alone, and the browser decodes the rest.
            let keeps_url = matches!(
                id.name.as_str(),
                "decodeURIComponent" | "decodeURI" | "encodeURI" | "unescape" | "atob" | "String"
            ) && self.summary(id.name.as_str()).is_none();
            return match call.arguments.first().and_then(Argument::as_expression) {
                Some(arg) if keeps_url => self.value_reach(arg),
                _ => UrlReach::Path,
            };
        }
        let (Some(method), Some(receiver)) = (
            self.get_callee_property_name(&call.callee),
            self.get_callee_object_expr(&call.callee),
        ) else {
            return UrlReach::Path;
        };
        match method.as_str() {
            "get" | "getItem"
                if self
                    .find_source_in_expr_call(call)
                    .is_some_and(|source| source.ends_with(')')) =>
            {
                UrlReach::Whole
            }
            // `location.hash.slice(1)`.
            "slice" | "substring" | "substr" | "replace" | "replaceAll" => {
                let of = self.value_reach(receiver);
                let cuts_marker = of == UrlReach::Query
                    && self
                        .find_source_in_expr(receiver)
                        .is_some_and(|source| source.ends_with("location.hash"));
                if cuts_marker { UrlReach::Whole } else { of }
            }
            "trim" | "toString" | "valueOf" | "toLowerCase" => self.value_reach(receiver),
            _ => UrlReach::Path,
        }
    }

    fn find_source_in_expr_call(&self, call: &CallExpression<'a>) -> Option<String> {
        self.call_taint_and_source(call).1
    }

    /// Record how much of a URL `name` is after `name = value`, or with
    /// `appended` after `name += value`. `copied`: the [`Self::copied_url`] that it
    /// holds now for certain.
    pub(super) fn note_url_reach(
        &mut self,
        name: &str,
        value: &Expression<'a>,
        appended: bool,
        copied: Option<String>,
    ) {
        let tainted = self.tainted_vars.contains(name) || self.global_taints.contains(name);
        if tainted {
            self.note_new_url(name);
            if let Some(copied) = copied {
                self.same_urls.insert(name.to_string(), copied);
            }
        }
        let reach = tainted
            .then(|| self.untested_url(value))
            .flatten()
            .map(|request| request.reach);
        match (reach, self.url_reaches.get(name).copied()) {
            // What it held before still leads.
            (Some(reach), old) if appended => {
                let reach = old.unwrap_or(reach.min(UrlReach::Path));
                self.url_reaches.insert(name.to_string(), reach);
            }
            (None, _) if appended => {}
            (Some(reach), _) => {
                self.url_reaches.insert(name.to_string(), reach);
            }
            (None, _) => {
                self.url_reaches.remove(name);
            }
        }
    }

    /// `xhr.open('GET', url)`: where the later `xhr.responseText` comes from.
    pub(super) fn note_xhr_open(&mut self, call: &CallExpression<'a>) {
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return;
        };
        let (true, Expression::Identifier(xhr), Some(url)) = (
            member.property.name == "open",
            &member.object,
            call.arguments.get(1).and_then(Argument::as_expression),
        ) else {
            return;
        };
        let name = xhr.name.as_str();
        if self.instance_classes.get(name).map(String::as_str) != Some("XMLHttpRequest") {
            return;
        }
        match self.requested_url(url) {
            Some(request) => {
                self.xhr_requests.insert(name.to_string(), request);
            }
            None => {
                self.xhr_requests.remove(name);
            }
        }
    }

    /// Label `source` for a script URL (`script.src = '/js/' + id`) whose
    /// path the input picks, but not its start: a `data:` URL cannot go there.
    pub(super) fn script_url_label(
        &self,
        sink: &str,
        url: &Expression<'a>,
        source: Option<String>,
    ) -> Option<String> {
        let loads_script = matches!(sink, "src" | "import" | "$.getScript" | "jQuery.getScript");
        if !loads_script || !self.url_scheme_is_pinned(url) {
            return source;
        }
        match self.requested_url(url) {
            Some(request) if request.reach == UrlReach::Path => Some(request.label("")),
            _ => source,
        }
    }

    /// What a call returns or reaches when the called function's own label is
    /// `known`: the argument's `source`, or the response to a request that the
    /// argument picks.
    pub(super) fn label_through_call(
        &self,
        known: &str,
        argument: Option<&Expression<'a>>,
        source: Option<String>,
    ) -> Option<String> {
        let (body, Some(request)) = split_label(known) else {
            return source.or_else(|| Some(known.to_string()));
        };
        let inner = match argument {
            Some(argument) => self.requested_url(argument),
            None => source.map(|source| RequestedUrl {
                reach: UrlReach::Path,
                source,
            }),
        };
        Some(match inner {
            Some(inner) => request.through(inner).label(body),
            None => body.to_string(),
        })
    }

    /// The response `call` returns when the page function it calls requests a
    /// URL that one of the arguments picks.
    pub(super) fn requested_by_callee(
        &self,
        call: &CallExpression<'a>,
        summary: &FunctionSummary,
    ) -> Option<String> {
        summary
            .tainted_param_returns
            .iter()
            .find_map(|(idx, known)| {
                split_label(known).1.as_ref()?;
                let argument = call.arguments.get(*idx)?.as_expression()?;
                if !self.is_tainted(argument) && self.requested_url(argument).is_none() {
                    return None;
                }
                self.label_through_call(known, Some(argument), None)
            })
    }

    /// `load(id)`, where `load` requests a URL its parameter picks and shows
    /// the response: name the argument on the finding inside `load`.
    pub(super) fn note_requests_of_callee(
        &mut self,
        call: &CallExpression<'a>,
        requests: Vec<(usize, Vec<(Report, UrlReach)>)>,
    ) {
        for (idx, reports) in requests {
            let Some(inner) = call
                .arguments
                .get(idx)
                .and_then(Argument::as_expression)
                .and_then(|argument| self.requested_url(argument))
            else {
                continue;
            };
            for (report, reach) in reports {
                let request = RequestedUrl {
                    reach: reach.min(inner.reach),
                    source: inner.source.clone(),
                };
                if split_label(&request.label("x")).1.is_none() {
                    continue;
                }
                let needs = self.needs_for(&request.source);
                let known = self.named_requests.get(&report);
                if known.is_none_or(|(known, _)| known.reach < request.reach) {
                    self.named_requests.insert(report, (request, needs));
                }
            }
        }
    }

    /// Put the inputs found by [`Self::note_requests_of_callee`] on the
    /// findings they belong to.
    pub(super) fn name_requests(&mut self) {
        for vuln in &mut self.vulnerabilities {
            if vuln.request.is_some() || !is_response(&vuln.source) {
                continue;
            }
            let report = (vuln.line, vuln.column, vuln.sink.clone());
            if let Some((request, needs)) = self.named_requests.remove(&report) {
                vuln.request = Some(request);
                for need in needs {
                    if !vuln.url_needs.contains(&need) {
                        vuln.url_needs.push(need);
                    }
                }
            }
        }
    }
}

/// The names in `code` and the paths they lead: `c`, `c.url` for `f(c.url, 'x')`,
/// `f`, `.url` for `f().url`.
fn paths_in(code: &str) -> Vec<&str> {
    let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let mut paths = Vec::new();
    let mut start = None;
    let mut quote = None;
    let mut chars = code.char_indices().chain([(code.len(), ' ')]);
    while let Some((at, c)) = chars.next() {
        if let Some(open) = quote {
            match c {
                '\\' => drop(chars.next()),
                _ if c == open => quote = None,
                _ => {}
            }
            continue;
        }
        if is_word(c) {
            start.get_or_insert(at);
            continue;
        }
        if let Some(from) = start
            && !code[from..at].ends_with('.')
        {
            paths.push(&code[from..at]);
        }
        match c {
            '.' => drop(start.get_or_insert(at)),
            _ => start = None,
        }
        quote = matches!(c, '"' | '\'').then_some(c);
    }
    paths
}

fn is_response(source: &str) -> bool {
    source.starts_with("Response.") || source.starts_with("XMLHttpRequest.response")
}

/// The variable an object expression is, or an empty name.
fn object_name<'b>(object: &'b Expression) -> std::borrow::Cow<'b, str> {
    match object {
        Expression::Identifier(id) => id.name.as_str().into(),
        _ => "".into(),
    }
}
