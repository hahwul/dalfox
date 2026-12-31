//! Turning an expression back into the literal string it denotes.
//!
//! Member paths (`a.b.c`), computed accesses with a constant key, and
//! concatenations of literals all have to collapse to a name before the source,
//! sink, and sanitizer catalogs can be consulted.

use super::*;

impl<'a> DomXssVisitor<'a> {
    /// Get a string representation of an expression if it's an identifier or member expression
    pub(super) fn get_expr_string(&self, expr: &Expression) -> Option<String> {
        match expr {
            Expression::Identifier(id) => Some(self.root_name(id.name.as_str()).to_string()),
            Expression::StaticMemberExpression(member) => self.get_member_string(member),
            Expression::ComputedMemberExpression(member) => self.get_computed_member_string(member),
            Expression::PrivateFieldExpression(field) => self.private_field_path(field),
            Expression::MetaProperty(meta) => {
                Some(format!("{}.{}", meta.meta.name, meta.property.name))
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::StaticMemberExpression(member) => self.get_member_string(member),
                ChainElement::ComputedMemberExpression(member) => {
                    self.get_computed_member_string(member)
                }
                _ => None,
            },
            _ => None,
        }
    }
    /// Get string representation of static member expression.
    ///
    /// A long `a.b.c.d…` member chain (which oxc parses iteratively, so the
    /// parser never overflows) recurses here once per `.` segment; the shared
    /// recursion guard bails past [`MAX_AST_VISIT_DEPTH`] so a hostile chain
    /// can't overflow the stack and abort the scanner.
    pub(super) fn get_member_string(&self, member: &StaticMemberExpression) -> Option<String> {
        let _guard = self.enter_recursion()?;
        let property = member.property.name.as_str();
        match &member.object {
            Expression::Identifier(id) => {
                Some(format!("{}.{}", self.root_name(id.name.as_str()), property))
            }
            Expression::ThisExpression(_) => Some(self.this_path(property)),
            Expression::PrivateFieldExpression(inner) => self
                .private_field_path(inner)
                .map(|obj| format!("{}.{}", obj, property)),
            Expression::StaticMemberExpression(inner) => self
                .get_member_string(inner)
                .map(|obj| format!("{}.{}", obj, property)),
            Expression::ComputedMemberExpression(inner) => self
                .get_computed_member_string(inner)
                .map(|obj| format!("{}.{}", obj, property)),
            Expression::MetaProperty(meta) => Some(format!(
                "{}.{}.{}",
                meta.meta.name, meta.property.name, property
            )),
            _ => None,
        }
    }
    /// The global a variable stands for (see `global_aliases`), or the name
    /// itself.
    pub(super) fn root_name<'n>(&self, name: &'n str) -> &'n str {
        self.global_aliases.get(name).copied().unwrap_or(name)
    }
    /// The canonical global `expr` denotes — `window`, `document` or
    /// `location` in any of their spellings — for binding an alias to it. A
    /// function's own `self` / `document` is not the global.
    pub(super) fn global_alias_of(&self, expr: &Expression<'a>) -> Option<&'static str> {
        let expr = expr.without_parentheses();
        if let Expression::Identifier(id) = expr {
            if let Some(global) = self.global_aliases.get(id.name.as_str()) {
                return Some(global);
            }
            if self.local_names.contains(id.name.as_str()) {
                return None;
            }
        }
        match self.get_expr_string(expr)?.as_str() {
            "window" | "self" | "globalThis" | "window.window" | "window.self" => Some("window"),
            "document" | "window.document" | "self.document" => Some("document"),
            "location" | "window.location" | "document.location" | "self.location" => {
                Some("location")
            }
            _ => None,
        }
    }
    /// The script binds `name` itself here, so it is not the browser's global
    /// of that name. A local handed the real `window` (`(function (window) {
    /// … })(window)`) still is it.
    pub(super) fn is_local_name(&self, name: &str) -> bool {
        self.return_shadowed_globals.contains(name)
            || self.block_names.contains(name)
            || (self.local_names.contains(name)
                && self
                    .global_aliases
                    .get(name)
                    .is_none_or(|global| *global != name))
    }
    /// `name` without the global object it is spelled through:
    /// `window.encodeURIComponent` is `encodeURIComponent`. Unchanged when
    /// that root is the page's own `window`, or the script writes something
    /// under the sanitizer's name.
    fn global_function_name<'n>(&self, name: &'n str) -> &'n str {
        let bare = super::sinks::strip_global_object(name);
        let root = name.strip_suffix(bare).and_then(|r| r.strip_suffix('.'));
        let global = bare.split('.').next().unwrap_or(bare);
        if root.is_some_and(|root| !self.is_local_name(root))
            && GLOBAL_SANITIZERS.contains(&global)
            && !self.page_defined_methods.contains(global)
        {
            return bare;
        }
        name
    }
    /// [`get_expr_string`](Self::get_expr_string) of a callee, reading
    /// `var enc = window.encodeURIComponent; enc(x)` as the encoder.
    pub(super) fn callee_name(&self, callee: &Expression<'a>) -> Option<String> {
        if let Expression::Identifier(id) = callee
            && let Some(alias) = self.uri_encoder_aliases.get(id.name.as_str())
            && alias.scope.contains_inclusive(id.span)
        {
            return Some(match &alias.root {
                Some(root) => format!("{}.{}", self.root_name(root), alias.encoder),
                None => alias.encoder.to_string(),
            });
        }
        self.get_expr_string(callee)
    }
    /// Bind or unbind `name` as an alias after `name = value`.
    pub(super) fn bind_global_alias(&mut self, name: &str, value: &Expression<'a>) {
        match self.global_alias_of(value) {
            // `var window = window` and friends alias nothing new, except
            // over a local that hid the global.
            Some(global) if global != name || self.local_names.contains(name) => {
                self.global_aliases.insert(name.to_string(), global);
            }
            _ => {
                self.global_aliases.remove(name);
            }
        }
    }
    /// An alias stands for its global (`var l = location` reads as `location`
    /// wherever `l` does), so the name carries no taint of its own to outlive
    /// the alias when a block rebinds it.
    pub(super) fn untaint_global_alias(&mut self, name: &str) {
        if self.global_aliases.contains_key(name) {
            self.tainted_vars.remove(name);
            self.var_aliases.remove(name);
        }
    }
    /// `this.#v` — keyed with its `#` so it never meets a public `this.v`.
    pub(super) fn private_field_path(&self, field: &PrivateFieldExpression) -> Option<String> {
        matches!(field.object, Expression::ThisExpression(_))
            .then(|| self.this_path(&format!("#{}", field.field.name)))
    }
    /// Get string representation of computed member property if statically resolvable.
    pub(super) fn get_computed_property_string(
        &self,
        member: &ComputedMemberExpression<'a>,
    ) -> Option<String> {
        self.eval_static_string_expr(&member.expression)
    }
    /// Get string representation of computed member expression when property is
    /// literal. Mutually recursive with [`get_member_string`]; the shared
    /// recursion guard bounds `a["b"]["c"]…` chains so a hostile computed-member
    /// chain can't overflow the stack.
    pub(super) fn get_computed_member_string(
        &self,
        member: &ComputedMemberExpression<'a>,
    ) -> Option<String> {
        let _guard = self.enter_recursion()?;
        let property = self.get_computed_property_string(member)?;
        match &member.object {
            Expression::Identifier(id) => {
                Some(format!("{}.{}", self.root_name(id.name.as_str()), property))
            }
            Expression::ThisExpression(_) => Some(self.this_path(&property)),
            Expression::StaticMemberExpression(inner) => self
                .get_member_string(inner)
                .map(|obj| format!("{}.{}", obj, property)),
            Expression::ComputedMemberExpression(inner) => self
                .get_computed_member_string(inner)
                .map(|obj| format!("{}.{}", obj, property)),
            _ => None,
        }
    }
    /// Property names that are dangerous when assigned as member properties.
    pub(super) fn is_assignment_sink_property(&self, prop_name: &str) -> bool {
        matches!(
            prop_name,
            "innerHTML" | "outerHTML" | "src" | "srcdoc" | "href" | "xlink:href"
        )
    }
    /// Pattern-based sanitizer name detection for names not in the explicit allowlist.
    /// Matches specific combinations: "sanitize"+"html"/"xss", "escape"+"html"/"xss",
    /// "encode"+"html".
    pub(super) fn is_likely_sanitizer_name(name: &str) -> bool {
        let lower = name.to_lowercase();
        let func = lower.split('.').next_back().unwrap_or(&lower);

        // The inverse operations contain the verb (`unescapeHtml` has
        // "escape"+"html") but re-introduce markup, so they must not clear taint.
        if ["unescape", "unsanitiz", "unencode", "deescape", "desanitiz"]
            .iter()
            .any(|inverse| func.contains(inverse))
        {
            return false;
        }
        // "sanitize" combined with "html" or "xss"
        if func.contains("sanitize") && (func.contains("html") || func.contains("xss")) {
            return true;
        }
        // "escape" combined with "html" or "xss"
        if func.contains("escape") && (func.contains("html") || func.contains("xss")) {
            return true;
        }
        // "encode" combined with "html"
        if func.contains("encode") && func.contains("html") {
            return true;
        }
        // "purify"/"dompurify" as a *whole* segment only. Matching "purify" as a
        // bare substring also fires on unrelated names like `impurifyData`,
        // `purifyConfig`, or `unpurified`, wrongly clearing taint and hiding real
        // DOM-XSS. The canonical `DOMPurify.sanitize` form is already covered by
        // the explicit `DOM_SANITIZERS` allowlist.
        if func == "purify" || func == "dompurify" {
            return true;
        }
        false
    }
    /// Whether a call to `name` is taken as sanitizing on the strength of the
    /// name: it is on the explicit list or looks like a sanitizer
    /// ([`is_likely_sanitizer_name`]) — unless the page itself defines the
    /// function and its body hands the parameter straight back (see
    /// `returns_param_unchanged`). A name is the only evidence there is for a
    /// library function; for a stub the page spells out, the body outranks it.
    ///
    /// `summary_key` is the key the callee's summary is stored under when it
    /// differs from the spelled name (`u.escapeHtml` for an instance of
    /// `Utils` is `Utils.escapeHtml`).
    ///
    /// [`is_likely_sanitizer_name`]: DomXssVisitor::is_likely_sanitizer_name
    pub(super) fn sanitizes_by_name(&self, name: &str, summary_key: Option<&str>) -> bool {
        if !self.sanitizers.contains(self.global_function_name(name))
            && !Self::is_likely_sanitizer_name(name)
        {
            return false;
        }
        let global = super::sinks::strip_global_object(name);
        // The browser's `escape`, or one that is seen to escape: another may do anything.
        if global == "escape"
            && (self.page_defined_methods.contains(global)
                || (!self.html_escape
                    && (self.is_local_name(global) || self.builtin_class_name_is_shadowed(global))))
        {
            return false;
        }
        ![Some(name), Some(global), summary_key]
            .into_iter()
            .flatten()
            .any(|key| self.passthrough_sanitizers.get(key) == Some(&true))
    }
    /// Evaluate an expression to a static string when possible.
    ///
    /// Recurses unguarded by the visitor walk (it's reached from
    /// `get_computed_member_string` for `x[ "a" + "b" + … ]` keys), so it carries
    /// the shared recursion guard itself — a hostile `+`/paren chain here would
    /// otherwise overflow the stack independently of the visitor's other guards.
    pub(super) fn eval_static_string_expr(&self, expr: &Expression<'a>) -> Option<String> {
        let _guard = self.enter_recursion()?;
        match expr {
            Expression::StringLiteral(s) => Some(s.value.to_string()),
            Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
                Some(t.quasis.iter().filter_map(|q| q.value.cooked).fold(
                    String::new(),
                    |mut acc, a| {
                        acc.push_str(a.as_str());
                        acc
                    },
                ))
            }
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let left = self.eval_static_string_expr(&binary.left)?;
                let right = self.eval_static_string_expr(&binary.right)?;
                Some(format!("{left}{right}"))
            }
            Expression::ParenthesizedExpression(paren) => {
                self.eval_static_string_expr(&paren.expression)
            }
            _ => None,
        }
    }
    pub(super) fn eval_static_string_arg(&self, arg: &Argument<'a>) -> Option<String> {
        match arg {
            Argument::SpreadElement(_) => None,
            _ => arg
                .as_expression()
                .and_then(|expr| self.eval_static_string_expr(expr)),
        }
    }
    pub(super) fn get_property_key_name(&self, key: &PropertyKey<'a>) -> Option<String> {
        key.name().map(std::borrow::Cow::into_owned)
    }
    pub(super) fn get_summary_object_prefix(&self, expr: &Expression<'a>) -> Option<String> {
        match expr {
            Expression::Identifier(id) => self
                .instance_classes
                .get(id.name.as_str())
                .cloned()
                .or_else(|| Some(id.name.to_string())),
            Expression::StaticMemberExpression(member) => self.get_member_string(member),
            Expression::ComputedMemberExpression(member) => self.get_computed_member_string(member),
            // `new Renderer(el).render(x)` — a method on a fresh instance.
            Expression::NewExpression(new_expr) => match &new_expr.callee {
                Expression::Identifier(class_id) => Some(class_id.name.to_string()),
                _ => None,
            },
            // `this.render(x)` in a method of `current_class`.
            Expression::ThisExpression(_) => self.current_class.clone(),
            Expression::ParenthesizedExpression(paren) => {
                self.get_summary_object_prefix(&paren.expression)
            }
            _ => None,
        }
    }
    /// Resolve a callable summary key from an expression.
    /// Examples:
    /// - `render` -> `render`
    /// - `helper.render` -> `helper.render`
    /// - `inst.render` where `inst` is `new Renderer()` -> `Renderer.render`
    /// - `(0, render)` / `(0, helper.render)` -> as without the comma: the
    ///   form Babel, TypeScript, esbuild and webpack emit for every call to an
    ///   imported function. Same call, only `this` differs, and summaries
    ///   never bind a receiver's `this@N`.
    pub(super) fn get_summary_key_for_callee_expr(&self, expr: &Expression<'a>) -> Option<String> {
        match unwrap_comma_callee(expr)? {
            Expression::Identifier(id) => Some(id.name.to_string()),
            Expression::StaticMemberExpression(member) => {
                let base = self.get_summary_object_prefix(&member.object)?;
                Some(format!("{}.{}", base, member.property.name.as_str()))
            }
            Expression::ComputedMemberExpression(member) => {
                let base = self.get_summary_object_prefix(&member.object)?;
                let property = self.get_computed_property_string(member)?;
                Some(format!("{}.{}", base, property))
            }
            _ => None,
        }
    }
    pub(super) fn get_callee_property_name(&self, callee: &Expression<'a>) -> Option<String> {
        match callee {
            Expression::StaticMemberExpression(member) => Some(member.property.name.to_string()),
            Expression::ComputedMemberExpression(member) => {
                self.get_computed_property_string(member)
            }
            _ => None,
        }
    }
    pub(super) fn get_callee_object_expr<'b>(
        &self,
        callee: &'b Expression<'a>,
    ) -> Option<&'b Expression<'a>> {
        match callee {
            Expression::StaticMemberExpression(member) => Some(&member.object),
            Expression::ComputedMemberExpression(member) => Some(&member.object),
            _ => None,
        }
    }
    /// Walk the object chain of a member-expression callee and return true
    /// when the chain terminates in a `$(...)` or `jQuery(...)` call.
    ///
    /// Used to gate native-vs-jQuery DOM insertion methods (`append`,
    /// `prepend`, `after`, `before`). On a native `Element` these methods
    /// insert string arguments as text nodes — no HTML parsing, no script
    /// execution — so they are NOT XSS sinks. They only behave as sinks
    /// when called on a jQuery selector chain, where `.append(html)`
    /// invokes `innerHTML` semantics under the hood.
    ///
    /// Handles chains like `$('#x').append(...)` and
    /// `$('#x').find('.y').append(...)` by following the `object` link of
    /// each intermediate `StaticMemberExpression` / `CallExpression`.
    pub(super) fn callee_receiver_is_jquery_chain(callee: &Expression<'a>) -> bool {
        let mut current: &Expression<'a> = match callee {
            Expression::StaticMemberExpression(m) => &m.object,
            Expression::ComputedMemberExpression(m) => &m.object,
            _ => return false,
        };
        loop {
            match current {
                Expression::CallExpression(call) => match &call.callee {
                    Expression::Identifier(id) => {
                        return id.name == "$" || id.name == "jQuery";
                    }
                    Expression::StaticMemberExpression(m) => current = &m.object,
                    Expression::ComputedMemberExpression(m) => current = &m.object,
                    _ => return false,
                },
                Expression::StaticMemberExpression(m) => current = &m.object,
                Expression::ComputedMemberExpression(m) => current = &m.object,
                Expression::ParenthesizedExpression(p) => current = &p.expression,
                _ => return false,
            }
        }
    }
    /// The non-empty constant string that must appear at the *start* of
    /// `expr`'s value, when statically determinable. Used to decide whether a
    /// jQuery `$()` argument is forced into selector mode (a leading
    /// `#`/`.`/tag char) or can be parsed as HTML (no static prefix, or a
    /// leading `<`).
    ///
    /// Returns `None` when no non-empty static leading text can be determined
    /// — including a template literal that opens with `${expr}` (empty first
    /// quasi), where the runtime prefix is dynamic.
    pub(super) fn static_leading_string(&self, expr: &Expression<'a>) -> Option<String> {
        // Recurses down `+` / paren chains outside the main walkers (reached via
        // the jQuery selector heuristic), so it carries the shared recursion
        // guard — `$("a"+"a"+…+location.hash)` would otherwise overflow here.
        let _guard = self.enter_recursion()?;
        match expr {
            Expression::StringLiteral(s) => Some(s.value.to_string()),
            Expression::TemplateLiteral(t) => {
                // A template opening with `${…}` has an empty first quasi, so
                // the runtime prefix is whatever that expression yields — no
                // static leading text we can rely on.
                let first = t.quasis.first()?;
                let raw = first.value.cooked.as_ref().map(Str::as_str).unwrap_or("");
                if raw.is_empty() {
                    None
                } else {
                    Some(raw.to_string())
                }
            }
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                self.static_leading_string(&b.left)
            }
            Expression::ParenthesizedExpression(p) => self.static_leading_string(&p.expression),
            _ => None,
        }
    }
    /// A tainted URL on a navigation sink whose scheme is fixed
    /// (`'/search?q=' + q`) cannot become `javascript:`.
    pub(super) fn url_sink_is_pinned(&self, sink: &str, expr: &Expression<'a>) -> bool {
        is_navigation_sink(sink) && self.url_scheme_is_pinned(expr)
    }
    /// True when a jQuery `$()` / `jQuery()` argument is pinned into *selector*
    /// mode by a constant leading character (`#id`, `.class`, `tag`, `[attr]`,
    /// …). jQuery only builds DOM nodes (the XSS-relevant path) when the first
    /// non-whitespace character of the string is `<`, so a constant non-`<`
    /// prefix means the tainted tail can never start an HTML tag — suppress.
    ///
    /// No static prefix (`$(taint)`, `$(decodeURIComponent(...))`) or a
    /// leading `<` (`$('<div>' + taint)`) does NOT force selector mode, so the
    /// constructor can create elements and we keep the finding.
    pub(super) fn jquery_arg_forces_selector(&self, expr: &Expression<'a>) -> bool {
        match self.static_leading_string(expr) {
            Some(prefix) => {
                let trimmed = prefix.trim_start();
                !trimmed.is_empty() && !trimmed.starts_with('<')
            }
            None => false,
        }
    }
}

/// Sinks where a tainted value is only script when it supplies the URL's
/// *scheme* (`javascript:`): navigation and link targets. `src` is not one — a
/// script `src` is dangerous through its host, which a fixed scheme does not
/// pin. A trusted resource URL is one: it is overwhelmingly a frame `src`
/// (`'https://www.youtube.com/embed/' + id`), which navigates the frame.
pub(crate) fn is_navigation_sink(sink: &str) -> bool {
    let sink = attribute_sink_target(sink);
    matches!(
        sink,
        "href"
            | "xlink:href"
            | "action"
            | "formaction"
            | "form.action"
            | "window.open"
            | "self.open"
            | "globalThis.open"
            | "bypassSecurityTrustResourceUrl"
            | "trustAsResourceUrl"
    ) || ["location.href", "location.assign", "location.replace"]
        .iter()
        .any(|s| sink.ends_with(s))
}

/// Angular `DomSanitizer` / AngularJS `$sce` methods that mark their argument
/// trusted for an HTML or resource-URL binding. `bypassSecurityTrustScript`
/// and `trustAsJs` are left out: neither framework binds a script context,
/// so the value runs only if app code evaluates it, which is its own sink.
pub(super) fn is_trust_bypass_sink(method: &str) -> bool {
    matches!(
        method,
        "bypassSecurityTrustHtml"
            | "bypassSecurityTrustResourceUrl"
            | "trustAsHtml"
            | "trustAsResourceUrl"
    )
}

/// An element whose `innerHTML` is parsed as markup that can run script: a
/// known HTML element or a custom element (`my-card`), other than the ones
/// whose content is text (`style`, `textarea`, `title`). An arbitrary word
/// (`"click"`, `"welcome"`) is an event name or a message key, not a tag.
pub(crate) fn is_markup_element_name(tag: &str) -> bool {
    const ELEMENTS: &[&str] = &[
        "a",
        "abbr",
        "address",
        "article",
        "aside",
        "b",
        "bdi",
        "bdo",
        "blockquote",
        "body",
        "button",
        "caption",
        "center",
        "cite",
        "code",
        "dd",
        "del",
        "details",
        "dfn",
        "dialog",
        "div",
        "dl",
        "dt",
        "em",
        "fieldset",
        "figcaption",
        "figure",
        "font",
        "footer",
        "form",
        "h1",
        "h2",
        "h3",
        "h4",
        "h5",
        "h6",
        "head",
        "header",
        "hgroup",
        "html",
        "i",
        "ins",
        "kbd",
        "label",
        "legend",
        "li",
        "main",
        "mark",
        "menu",
        "nav",
        "ol",
        "output",
        "p",
        "pre",
        "q",
        "s",
        "samp",
        "script",
        "search",
        "section",
        "small",
        "span",
        "strike",
        "strong",
        "sub",
        "summary",
        "sup",
        "svg",
        "table",
        "tbody",
        "td",
        "template",
        "tfoot",
        "th",
        "thead",
        "time",
        "tr",
        "tt",
        "u",
        "ul",
        "var",
    ];
    let custom = tag.contains('-')
        && tag.starts_with(|c: char| c.is_ascii_lowercase())
        && tag
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '-' | '.' | '_'));
    ELEMENTS.iter().any(|known| tag.eq_ignore_ascii_case(known)) || custom
}

/// The attribute an attribute-setting sink names (`setAttribute:href` →
/// `href`, jQuery `attr:onclick` → `onclick`); any other sink unchanged.
pub(crate) fn attribute_sink_target(sink: &str) -> &str {
    ["setAttribute:", "setAttributeNS:", "attr:", "prop:"]
        .iter()
        .find_map(|prefix| sink.strip_prefix(prefix))
        .unwrap_or(sink)
}

/// Strip parentheses and comma operands from a callee: `(0, f)` and `((f))`
/// both call `f`. Only the last operand of a sequence is the callee; the
/// earlier ones are evaluated and discarded.
pub(super) fn unwrap_comma_callee<'b, 'a>(
    mut expr: &'b Expression<'a>,
) -> Option<&'b Expression<'a>> {
    loop {
        match expr {
            Expression::ParenthesizedExpression(p) => expr = &p.expression,
            Expression::SequenceExpression(seq) => expr = seq.expressions.last()?,
            _ => return Some(expr),
        }
    }
}
