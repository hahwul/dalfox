//! The taint decision itself: is this expression attacker-controlled, and if
//! so, which DOM source is behind it.
//!
//! Also holds reporting, because a finding is only ever raised from a positive
//! taint verdict and carries the source name that verdict produced.

use super::request_url::{json_label, split_label};
use super::*;

impl<'a> DomXssVisitor<'a> {
    /// Check taint/source hint for a call argument
    pub(super) fn argument_taint_and_source(&self, arg: &Argument<'a>) -> (bool, Option<String>) {
        match arg {
            Argument::SpreadElement(spread) => {
                let tainted = self.is_tainted(&spread.argument);
                (
                    tainted,
                    if tainted {
                        self.find_source_in_expr(&spread.argument)
                    } else {
                        None
                    },
                )
            }
            _ => {
                if let Some(expr) = arg.as_expression() {
                    let tainted = self.is_tainted(expr);
                    (
                        tainted,
                        if tainted {
                            self.find_source_in_expr(expr)
                        } else {
                            None
                        },
                    )
                } else {
                    (false, None)
                }
            }
        }
    }
    /// Determine whether a call expression yields tainted data and provide source hint.
    ///
    /// The rules below ask for the taint of a receiver or argument and then
    /// for its source, and each answer evaluates the calls in it again: 18
    /// chained `.replace()` took the whole step budget. So a call is evaluated
    /// once per evaluation of the outermost call, which changes no state.
    pub(super) fn call_taint_and_source(
        &self,
        call: &CallExpression<'a>,
    ) -> (bool, Option<String>) {
        let key = (std::ptr::from_ref(call).cast(), self.sink_ctx.get());
        if let Some(known) = self.call_results.borrow().get(&key) {
            return known.clone();
        }
        let depth = self.call_depth.get();
        self.call_depth.set(depth + 1);
        let result = self.evaluate_call(call);
        self.call_depth.set(depth);
        if depth == 0 {
            self.call_results.take();
        } else {
            self.call_results.borrow_mut().insert(key, result.clone());
        }
        result
    }
    fn evaluate_call(&self, call: &CallExpression<'a>) -> (bool, Option<String>) {
        // `f.bind(thisArg, …)` is the function `f`, whatever it is bound to:
        // `setTimeout(location.reload.bind(location), 1000)`.
        if self.get_callee_property_name(&call.callee).as_deref() == Some("bind")
            && let Some(receiver) = self.get_callee_object_expr(&call.callee)
        {
            let tainted = self.is_tainted(receiver);
            return (
                tainted,
                tainted
                    .then(|| self.find_source_in_expr(receiver))
                    .flatten(),
            );
        }
        // `responseVar.text()` / `responseVar.json()` on a `fetch()` Response
        // reads untrusted network data (issue #1024). The receiver is bound by
        // the promise-chain driver; the resolved string is the DOM-XSS source.
        if let Expression::StaticMemberExpression(member) = &call.callee
            && let Expression::Identifier(id) = &member.object
            && let Some(request) = self.response_object_vars.get(id.name.as_str())
        {
            let body = match member.property.name.as_str() {
                "text" => Some("Response.text"),
                "json" => Some("Response.json"),
                _ => None,
            };
            if let Some(body) = body {
                let label = request
                    .as_ref()
                    .map_or_else(|| body.to_string(), |request| request.label(body));
                return (true, Some(label));
            }
        }
        // The answer to a request, not the value that went into its URL.
        if let Some(label) = self.response_label(call) {
            return (label.is_some(), label);
        }

        // Trusted Types policy wrapper: `policy.createHTML(x)` / `.createScript`
        // / `.createScriptURL`. A *strict* callback neutralizes its input like a
        // sanitizer (taint cleared); a *permissive* one (`x => x`) does not, so
        // we fall through and the argument's taint propagates — correctly
        // flagging a `createPolicy('default', {createHTML: x=>x})` no-op.
        if self.tt_wrapper_call_strictness(call) == Some(TtStrictness::Strict) {
            return (false, None);
        }

        // Sanitizers produce de-tainted values
        if let Some(func_name) = self.callee_name(&call.callee) {
            // `window.parseInt(x)` is `parseInt(x)`.
            let builtin = super::sinks::strip_global_object(&func_name);
            let coercion = NUMERIC_COERCIONS.contains(&builtin);
            let shadowed = coercion
                && (self.function_summaries.contains_key(builtin)
                    || self.overridden_coercions.contains(builtin));
            let helps_here = match self.sink_ctx.get() {
                SinkCtx::Html => true,
                SinkCtx::Url => {
                    coercion
                        || builtin == "encodeURIComponent"
                        || (builtin == "escape" && !self.html_escape)
                }
                SinkCtx::Request => coercion || builtin == "encodeURIComponent",
                SinkCtx::Code => coercion,
            };
            let summary_key = self.get_summary_key_for_callee_expr(&call.callee);
            if (self.sanitizes_by_name(&func_name, summary_key.as_deref()) || coercion)
                && !shadowed
                && helps_here
            {
                return (false, None);
            }
            // `Math.max(1, n)` and the rest of `Math` return numbers.
            if builtin.starts_with("Math.") {
                return (false, None);
            }
        }

        // Angular's `DomSanitizer.sanitize(SecurityContext.HTML, v)`; the
        // enum member is `1` once compiled.
        if self.sink_ctx.get() == SinkCtx::Html
            && call.arguments.len() == 2
            && self.get_callee_property_name(&call.callee).as_deref() == Some("sanitize")
            && call.arguments[0].as_expression().is_some_and(|ctx| {
                match ctx.without_parentheses() {
                    Expression::NumericLiteral(n) => n.value == 1.0,
                    Expression::StaticMemberExpression(m) => m.property.name == "HTML",
                    _ => false,
                }
            })
        {
            return (false, None);
        }

        // Reflect.apply(targetFn, thisArg, argsArray) return propagation
        if let Some(callee_name) = self.get_expr_string(&call.callee)
            && callee_name == "Reflect.apply"
            && call.arguments.len() >= 3
        {
            let target_alias = call
                .arguments
                .first()
                .and_then(|arg0| self.get_callable_target_alias_from_argument(arg0));
            let target_key = call
                .arguments
                .first()
                .and_then(|arg0| self.get_callable_target_key_from_argument(arg0));

            if let Some(target_name) = target_key.as_ref()
                && self.sanitizes_by_name(target_name, None)
            {
                return (false, None);
            }

            if let Some(summary_key) = target_key.clone()
                && let Some(summary) = self.summary(&summary_key)
            {
                if let Some(source) = &summary.return_without_tainted_params {
                    return (true, Some(source.clone()));
                }
                for (idx, fallback_source) in &summary.tainted_param_returns {
                    let (tainted, source_hint) =
                        self.resolve_reflect_apply_param_argument_taint(call, target_alias, *idx);
                    if tainted {
                        return (
                            true,
                            self.label_through_call(fallback_source, None, source_hint),
                        );
                    }
                }
            }

            if let Some(target_name) = target_key
                && self.is_source(target_name.as_str())
            {
                return (true, Some(target_name));
            }
        }

        // Wrapper return propagation (fn.call / fn.apply)
        if let Some(wrapper_name) = self.get_callee_property_name(&call.callee)
            && (wrapper_name == "call" || wrapper_name == "apply")
            && let Some(target_expr) = self.get_callee_object_expr(&call.callee)
        {
            let target_alias = self.get_alias_for_expr(target_expr);
            let mut target_summary_key = self.get_summary_key_for_callee_expr(target_expr);
            if target_summary_key
                .as_ref()
                .and_then(|k| self.summary(k))
                .is_none()
                && let Some(alias) = target_alias
            {
                target_summary_key = Some(alias.target.clone());
            }

            if let Some(summary_key) = target_summary_key
                && let Some(summary) = self.summary(&summary_key)
            {
                if let Some(source) = &summary.return_without_tainted_params {
                    return (true, Some(source.clone()));
                }
                for (idx, fallback_source) in &summary.tainted_param_returns {
                    let (tainted, source_hint) = self.resolve_wrapper_param_argument_taint(
                        call,
                        &wrapper_name,
                        target_alias,
                        *idx,
                    );
                    if tainted {
                        return (
                            true,
                            self.label_through_call(fallback_source, None, source_hint),
                        );
                    }
                }
            }

            let mut target_name = self.get_expr_string(target_expr);
            if target_name
                .as_ref()
                .is_none_or(|name| !self.is_source(name.as_str()))
                && let Some(alias) = target_alias
            {
                target_name = Some(alias.target.clone());
            }
            if let Some(target_name) = target_name
                && self.is_source(target_name.as_str())
            {
                return (true, Some(target_name));
            }
        }

        // Function summary-based return taint
        let mut summary_key = self.get_summary_key_for_callee_expr(&call.callee);
        if let Expression::Identifier(id) = &call.callee
            && (summary_key.is_none()
                || summary_key.as_ref().and_then(|k| self.summary(k)).is_none())
        {
            summary_key = self
                .bound_function_aliases
                .get(id.name.as_str())
                .map(|alias| alias.target.clone())
                .or(summary_key);
        }
        let alias = self.get_alias_for_callee_identifier(call);
        if let Some(fn_key) = summary_key
            && let Some(summary) = self.summary(&fn_key)
        {
            if alias.is_none()
                && let Some(label) = self.requested_by_callee(call, summary)
            {
                return (true, Some(label));
            }
            if let Some(source) = &summary.return_without_tainted_params {
                return (true, Some(self.named_by_key(call, summary, source.clone())));
            }

            for (idx, fallback_source) in &summary.tainted_param_returns {
                let (tainted, source_hint) = self.resolve_param_argument_taint(call, alias, *idx);
                if tainted {
                    let source = self.label_through_call(fallback_source, None, source_hint);
                    return (
                        true,
                        source.map(|source| self.named_by_key(call, summary, source)),
                    );
                }
            }
        }
        if let Expression::Identifier(id) = &call.callee
            && let Some(bound_target) = self
                .bound_function_aliases
                .get(id.name.as_str())
                .map(|alias| alias.target.clone())
            && self.is_source(bound_target.as_str())
        {
            return (true, Some(bound_target));
        }

        // `location.search.indexOf('x')`, `/re/.test(location.hash)`: the
        // result is a number or a boolean, which cannot carry markup (#1663).
        if self.returns_inert_builtin_result(call) {
            return (false, None);
        }

        // Direct source calls (e.g., localStorage.getItem(...))
        if let Expression::StaticMemberExpression(member) = &call.callee {
            if member.property.name.as_str() == "get"
                && let Some(source) = self.url_search_params_get_source(call, &member.object)
            {
                return (true, Some(source));
            }

            if let Some(callee_str) = self.get_member_string(member) {
                if let Some(storage_source) = self.storage_get_source(call, &callee_str) {
                    return (true, Some(storage_source));
                }
                if self.is_source(callee_str.as_str()) {
                    return (true, Some(callee_str));
                }
                // `<any event>.dataTransfer.getData(…)` / `.clipboardData
                // .getData(…)`: the property chain exists only on drag and
                // clipboard events, whatever the handler named its parameter.
                for api in ["dataTransfer.getData", "clipboardData.getData"] {
                    if callee_str
                        .strip_suffix(api)
                        .is_some_and(|head| head.ends_with('.'))
                    {
                        return (true, Some(format!("event.{api}")));
                    }
                }
            }

            // Method call on tainted object (e.g., tainted.slice()) — not on
            // one whose only taint is a field (`cfg.load()`).
            if self.is_tainted(&member.object) && !self.is_field_only_tainted(&member.object) {
                let source = self.find_source_in_expr(&member.object);
                let source = match member.property.name.as_str() {
                    "json" => source.map(json_label),
                    _ => source,
                };
                return (true, source);
            }
        }
        if let Expression::ComputedMemberExpression(member) = &call.callee {
            if self.get_computed_property_string(member).as_deref() == Some("get")
                && let Some(source) = self.url_search_params_get_source(call, &member.object)
            {
                return (true, Some(source));
            }
            if let Some(callee_str) = self.get_computed_member_string(member)
                && let Some(source) = self.storage_get_source(call, &callee_str)
            {
                return (true, Some(source));
            }
            if let Some(callee_str) = self.get_computed_member_string(member)
                && self.is_source(callee_str.as_str())
            {
                return (true, Some(callee_str));
            }

            if self.is_tainted(&member.object) && !self.is_field_only_tainted(&member.object) {
                return (true, self.find_source_in_expr(&member.object));
            }
        }

        // `getComputedStyle(el).getPropertyValue('--x')` reads back a custom
        // property this script wrote a tainted value into.
        if let Some(source) = self.css_custom_property_read_source(call) {
            return (true, Some(source));
        }
        // …or reads back markup the server filled from the parameter.
        if let Some(source) = self.reflected_markup_source_for_call(call) {
            return (true, Some(source));
        }
        if let Some(source) = self.decoded_reflected_literal_source(call) {
            return (true, Some(source));
        }

        // The tainted value can also arrive as the *return value* of a callback
        // the call runs over its receiver — `tpl.replace('SLOT', () => tainted)`
        // never receives the tainted value as an argument at all.
        if let Some(source) = self.callback_result_source(call) {
            return (true, Some(source));
        }

        // `map.get(tainted)` returns one of the map's values, not the key. A
        // tainted map was already caught by the receiver check above.
        if self.is_builtin_map_get(call) {
            return (false, None);
        }

        // A tainted value called as a function is a template compiled from
        // attacker text: `_.template(t)(data)`, `var render = compile(t); render()`.
        match call.callee.without_parentheses() {
            Expression::Identifier(id)
                if (self.tainted_vars.contains(id.name.as_str())
                    || self.global_taints.contains(id.name.as_str()))
                    && !self.function_summaries.contains_key(id.name.as_str()) =>
            {
                return (true, self.var_aliases.get(id.name.as_str()).cloned());
            }
            callee @ Expression::CallExpression(_) if self.is_tainted(callee) => {
                return (true, self.find_source_in_expr(callee));
            }
            _ => {}
        }

        // Conservative fallback: tainted argument taints call result.
        for arg in &call.arguments {
            let (tainted, source_hint) = self.argument_taint_and_source(arg);
            if tainted {
                return (true, source_hint);
            }
        }

        (false, None)
    }
    /// Source label when `member` reads an `XMLHttpRequest` response body
    /// (`xhr.responseText` / `xhr.response`) on a variable known to hold a
    /// `new XMLHttpRequest()` instance (issue #1024). The Ajax response is
    /// server/network-controlled and routinely echoes a reflected/stored
    /// param, so reading it is an untrusted DOM-XSS source.
    pub(super) fn xhr_response_source_for_member(
        &self,
        member: &StaticMemberExpression<'a>,
    ) -> Option<String> {
        let Expression::Identifier(id) = &member.object else {
            return None;
        };
        if self
            .instance_classes
            .get(id.name.as_str())
            .map(String::as_str)
            != Some("XMLHttpRequest")
        {
            return None;
        }
        let body = match member.property.name.as_str() {
            "responseText" => "XMLHttpRequest.responseText",
            "response" => "XMLHttpRequest.response",
            _ => return None,
        };
        Some(match self.xhr_requests.get(id.name.as_str()) {
            Some(request) => request.label(body),
            None => body.to_string(),
        })
    }
    /// Source label when `member` reads the decoded bytes of a file the user
    /// supplied (`reader.result`) on a variable known to hold a
    /// `new FileReader()` instance. The file arrives by drag-and-drop or an
    /// `<input type=file>` picker, so its contents are attacker-influenced in
    /// exactly the same way as the `dataTransfer.getData` / `clipboardData`
    /// reads above — the canonical shape is a "preview the dropped file"
    /// widget that pushes `reader.result` straight into `innerHTML`.
    ///
    /// Only `result` is a source: `error` / `readyState` are status metadata.
    pub(super) fn file_reader_source_for_member(
        &self,
        member: &StaticMemberExpression<'a>,
    ) -> Option<String> {
        let Expression::Identifier(id) = &member.object else {
            return None;
        };
        if self
            .instance_classes
            .get(id.name.as_str())
            .map(String::as_str)
            != Some("FileReader")
        {
            return None;
        }
        (member.property.name.as_str() == "result").then(|| "FileReader.result".to_string())
    }
    /// Source label when a *callback* handed to a value-producing method
    /// returns tainted data, so the call's own result is tainted even though
    /// nothing tainted was ever passed as an argument.
    ///
    /// The motivating shape is the templating idiom
    /// `template.replace('SLOT', function () { return userInput; })` — the
    /// replacer's return value is spliced into the result string, and
    /// `replace()` itself only ever sees a constant pattern and a function.
    /// The array transforms (`map` / `flatMap` / `reduce`) build their result
    /// out of callback return values the same way.
    ///
    /// Two deliberate restrictions keep this precise:
    ///
    /// * only the callback position of the listed methods is inspected, so an
    ///   arbitrary function argument (an `addEventListener` handler, a
    ///   comparator, …) whose return value is discarded never taints anything;
    /// * a callback whose parameter list is anything but plain identifiers, or
    ///   whose parameter *shadows* a name we currently consider tainted, is
    ///   skipped entirely — otherwise `tpl.replace(re, function (q) { return q; })`
    ///   would read the shadowed parameter as the outer tainted `q`.
    pub(super) fn callback_result_source(&self, call: &CallExpression<'a>) -> Option<String> {
        let method = self.get_callee_property_name(&call.callee)?;
        let cb_index = match method.as_str() {
            // `str.replace(pattern, replacerFn)` / `replaceAll`.
            "replace" | "replaceAll" => 1,
            // Array transforms whose result is built from the callback's
            // return values.
            "map" | "flatMap" | "reduce" | "reduceRight" => 0,
            _ => return None,
        };
        let cb = call.arguments.get(cb_index)?.as_expression()?;
        self.callback_return_source(cb)
    }
    /// Source of the first tainted `return` in a function/arrow expression,
    /// or `None` when the callback is unanalysable (see
    /// [`callback_result_source`](Self::callback_result_source) for why
    /// shadowing parameters bail out).
    pub(super) fn callback_return_source(&self, cb: &Expression<'a>) -> Option<String> {
        let _guard = self.enter_recursion()?;
        let (params, statements, concise) = match cb {
            Expression::FunctionExpression(func) => {
                (&func.params, &func.body.as_ref()?.statements, false)
            }
            Expression::ArrowFunctionExpression(arrow) => {
                (&arrow.params, &arrow.body.statements, arrow.expression)
            }
            Expression::ParenthesizedExpression(paren) => {
                return self.callback_return_source(&paren.expression);
            }
            _ => return None,
        };

        // Only plain-identifier parameters are analysable from outside the
        // callback; a destructured / defaulted / rest parameter can bind names
        // we cannot enumerate, so it might shadow a tainted one.
        for param in &params.items {
            let BindingPattern::BindingIdentifier(id) = &param.pattern else {
                return None;
            };
            let name = id.name.as_str();
            if self.tainted_vars.contains(name) || self.global_taints.contains(name) {
                return None;
            }
        }
        if params.rest.is_some() {
            return None;
        }

        // `x => tainted` has no `return` statement: the concise body *is* the
        // returned expression.
        if concise {
            let Some(Statement::ExpressionStatement(stmt)) = statements.first() else {
                return None;
            };
            return self
                .is_tainted(&stmt.expression)
                .then(|| self.find_source_in_expr(&stmt.expression))
                .flatten();
        }
        self.first_tainted_return_source(statements)
    }
    /// First tainted `return <expr>` reachable in `stmts`, descending through
    /// the block-shaped statements a callback body commonly wraps its returns
    /// in. Nested function bodies are *not* descended: their returns belong to
    /// that inner function, not to this callback.
    pub(super) fn first_tainted_return_source(&self, stmts: &[Statement<'a>]) -> Option<String> {
        let _guard = self.enter_recursion()?;
        for stmt in stmts {
            let found = match stmt {
                Statement::ReturnStatement(ret) => ret
                    .argument
                    .as_ref()
                    .filter(|arg| self.is_tainted(arg))
                    .and_then(|arg| self.find_source_in_expr(arg)),
                Statement::BlockStatement(block) => self.first_tainted_return_source(&block.body),
                Statement::IfStatement(if_stmt) => self
                    .first_tainted_return_source(std::slice::from_ref(&if_stmt.consequent))
                    .or_else(|| {
                        if_stmt.alternate.as_ref().and_then(|alt| {
                            self.first_tainted_return_source(std::slice::from_ref(alt))
                        })
                    }),
                Statement::TryStatement(try_stmt) => self
                    .first_tainted_return_source(&try_stmt.block.body)
                    .or_else(|| {
                        try_stmt
                            .handler
                            .as_ref()
                            .and_then(|h| self.first_tainted_return_source(&h.body.body))
                    }),
                Statement::SwitchStatement(switch_stmt) => switch_stmt
                    .cases
                    .iter()
                    .find_map(|case| self.first_tainted_return_source(&case.consequent)),
                _ => None,
            };
            if found.is_some() {
                return found;
            }
        }
        None
    }
    /// Source label when a tagged template `tag`…${x}…`` produces tainted data.
    ///
    /// The interpolated value never appears in the template literal's cooked
    /// strings — the tag function receives it as a positional argument
    /// (`tag(strings, v0, v1, …)`) and decides what to do with it. So the
    /// verdict is the *tag's* verdict, read off its function summary: only a
    /// tag we can see the body of, and whose body returns one of the
    /// interpolated values, taints its result.
    ///
    /// That restriction is what keeps the modern component-library idiom
    /// (`html`<div>${x}</div>`` from lit-html and friends) quiet: those tags
    /// are imported, have no summary here, and insert their values as text
    /// rather than markup. A tag whose body we cannot read is treated as
    /// opaque, exactly like any other unknown call.
    ///
    /// Parameter 0 is the cooked-strings array — page-authored literal text,
    /// never attacker-controlled — so a tag that merely returns
    /// `strings.join('')` does not taint; only parameters 1.. (the `${}`
    /// slots) are consulted.
    pub(super) fn tagged_template_source(
        &self,
        tagged: &TaggedTemplateExpression<'a>,
    ) -> Option<String> {
        let _guard = self.enter_recursion()?;

        // A tag with a sanitizer's name neutralizes its inputs, like any other
        // sanitizing call.
        if let Some(tag_name) = self.get_expr_string(&tagged.tag)
            && self.sanitizes_by_name(
                &tag_name,
                self.get_summary_key_for_callee_expr(&tagged.tag).as_deref(),
            )
        {
            return None;
        }

        let summary_key = self.get_summary_key_for_callee_expr(&tagged.tag)?;
        let summary = self.summary(&summary_key)?;

        // The tag returns a tainted value regardless of its arguments
        // (e.g. it reads `location.hash` itself).
        if let Some(source) = &summary.return_without_tainted_params {
            return Some(source.clone());
        }

        for (idx, fallback_source) in &summary.tainted_param_returns {
            // Slot i is argument i + 1; argument 0 is the strings array.
            let Some(slot) = idx.checked_sub(1) else {
                continue;
            };
            let Some(expr) = tagged.quasi.expressions.get(slot) else {
                continue;
            };
            if self.is_tainted(expr) {
                return self.label_through_call(
                    fallback_source,
                    Some(expr),
                    self.find_source_in_expr(expr),
                );
            }
        }
        None
    }
    /// The argument a taint-forwarding constructor hands straight back out
    /// through the object it builds.
    ///
    /// `new Proxy(target, handler)` is the motivating one: every property read
    /// off the proxy is served by the handler from `target`, so a proxy wrapped
    /// around tainted data reads back tainted — but the read is a trap call, not
    /// a property access on the object the taint was stored in, so nothing in
    /// the member/alias tracking connects the two. The collection constructors
    /// are here for the same reason: `new Map(tainted)` stores exactly the
    /// argument's values, and a later `.get(k)` hands one back.
    ///
    /// Deliberately a short allowlist rather than "any `new` with a tainted
    /// argument": most constructors transform their input into something whose
    /// taint has to be argued separately (`new Date(x)` yields a timestamp,
    /// `new Function(x)` is a *sink*, `new URL(x)` / `new URLSearchParams(x)`
    /// already have their own richer source tracking that this must not
    /// shadow).
    pub(super) fn taint_forwarding_new_argument<'b>(
        &self,
        new_expr: &'b NewExpression<'a>,
    ) -> Option<&'b Expression<'a>> {
        const TAINT_FORWARDING_CONSTRUCTORS: &[&str] = &[
            "Proxy", "Map", "Set", "WeakMap", "WeakSet", "String", "Object",
        ];
        let Expression::Identifier(id) = &new_expr.callee else {
            return None;
        };
        if !TAINT_FORWARDING_CONSTRUCTORS.contains(&id.name.as_str()) {
            return None;
        }
        new_expr.arguments.first().and_then(|arg| match arg {
            Argument::SpreadElement(spread) => Some(&spread.argument),
            _ => arg.as_expression(),
        })
    }
    /// Source label for a read off a freshly constructed instance —
    /// `new Message(tainted).body` — resolved through the class's accessor
    /// bookkeeping.
    ///
    /// The accessor is a function call, so no member/alias tracking connects
    /// the property the sink reads to the constructor argument the value came
    /// from; the two halves recorded by
    /// [`register_class_accessor_fields`](Self::register_class_accessor_fields)
    /// are what bridge it.
    pub(super) fn class_accessor_taint_source(
        &self,
        member: &StaticMemberExpression<'a>,
    ) -> Option<String> {
        let Expression::NewExpression(new_expr) = &member.object else {
            return None;
        };
        let Expression::Identifier(class_id) = &new_expr.callee else {
            return None;
        };
        self.class_property_ctor_arg_source(
            class_id.name.as_str(),
            member.property.name.as_str(),
            &new_expr.arguments,
        )
    }
    /// Source label when reading `property` off an instance of `class_name`
    /// constructed with `args` yields the value of a tainted constructor
    /// argument — either because the property *is* a stored field, or because
    /// it is a getter that returns one.
    pub(super) fn class_property_ctor_arg_source(
        &self,
        class_name: &str,
        property: &str,
        args: &[Argument<'a>],
    ) -> Option<String> {
        let field = self
            .class_getter_fields
            .get(&format!("{class_name}.{property}"))
            .cloned()
            .unwrap_or_else(|| property.to_string());
        let idx = *self
            .class_ctor_param_fields
            .get(&format!("{class_name}.{field}"))?;
        let arg = args.get(idx)?;
        let (tainted, source) = self.argument_taint_and_source(arg);
        tainted.then(|| source.unwrap_or_else(|| "unknown source".to_string()))
    }
    pub(super) fn static_member_is_tainted(&self, member: &StaticMemberExpression<'a>) -> bool {
        if self.reads_page_origin(&member.object, member.property.name.as_str()) {
            return false;
        }
        // `Location`'s methods are functions, not the URL: `setTimeout(location.reload, 1000)`.
        if matches!(
            member.property.name.as_str(),
            "reload" | "assign" | "replace"
        ) && self.expr_is_location_object(&member.object)
        {
            return false;
        }
        if self.url_search_params_source_for_member(member).is_some() {
            return true;
        }
        if self.url_object_part_source(member).is_some() {
            return true;
        }
        if self.storage_property_source(member).is_some() {
            return true;
        }
        if self.class_accessor_taint_source(member).is_some() {
            return true;
        }
        if self.xhr_response_source_for_member(member).is_some() {
            return true;
        }
        if self.file_reader_source_for_member(member).is_some() {
            return true;
        }
        if self.reflected_markup_source_for_member(member).is_some() {
            return true;
        }
        if let Some(full_path) = self.get_member_string(member) {
            // Check field-level taint first for precise tracking
            if self.field_taints.contains_key(&full_path) {
                return true;
            }
            // jQuery wraps the native event: `e.originalEvent.data` is the
            // message payload.
            if full_path.ends_with(".originalEvent.data") {
                return true;
            }
            // Check if the full path is a known source
            if self.is_source(full_path.as_str()) {
                return true;
            }
            if self.reads_untainted_field(member, &full_path) {
                return false;
            }
        }
        // `location.hash.length` is a number, which cannot carry markup. Gated
        // on the receiver being a known *string* source: an object-typed taint
        // (`JSON.parse(location.hash)`, `event.data`) can have an attacker
        // string in its `length` field, so those stay tainted.
        if member.property.name == "length"
            && let Expression::StaticMemberExpression(inner) = &member.object
            && self.is_string_dom_source(inner)
        {
            return false;
        }
        // DOM selector APIs return NodeList/HTMLCollection objects. Their
        // length is a count, even when the selector came from a URL source.
        if member.property.name == "length"
            && self.expression_returns_dom_collection(&member.object)
        {
            return false;
        }
        // `.length` of what a built-in string/array method returns is a number
        // whatever the receiver was — JSON data cannot carry methods, so these
        // calls always reach the built-ins.
        if member.property.name == "length"
            && let Expression::CallExpression(call) = &member.object
            && self
                .get_callee_property_name(&call.callee)
                .is_some_and(|method| BUILTIN_STRING_ARRAY_METHODS.contains(&method.as_str()))
        {
            return false;
        }
        // `URLSearchParams`, `Map`, and `Set` expose a numeric `size`; the
        // collection may contain attacker-controlled values, but its count
        // cannot carry them into an HTML sink.
        if member.property.name == "size"
            && self.expression_is_builtin_class(&member.object, &["URLSearchParams", "Map", "Set"])
        {
            return false;
        }
        // Also check if the base object is a tainted variable
        // e.g., if 'data' is tainted, then 'data.field' is also tainted
        self.is_tainted(&member.object)
    }
    pub(super) fn computed_member_is_tainted(&self, member: &ComputedMemberExpression<'a>) -> bool {
        if self.computed_storage_property_source(member).is_some() {
            return true;
        }
        if let Some(property) = self.get_computed_property_string(member) {
            if self.reads_page_origin(&member.object, &property) {
                return false;
            }
            if property == "length" && self.expression_returns_dom_collection(&member.object) {
                return false;
            }
            if property == "size"
                && self
                    .expression_is_builtin_class(&member.object, &["URLSearchParams", "Map", "Set"])
            {
                return false;
            }
        }
        if let Some(path) = self.get_computed_member_string(member)
            && (self.is_source(path.as_str()) || self.field_taints.contains_key(&path))
        {
            return true;
        }
        self.is_tainted(&member.object)
    }
    /// Optional chaining changes whether an expression runs, not the value
    /// it returns when it does. Reuse the ordinary call/member rules.
    pub(super) fn chain_is_tainted(&self, chain: &ChainExpression<'a>) -> bool {
        match &chain.expression {
            ChainElement::CallExpression(call) => self.call_taint_and_source(call).0,
            ChainElement::StaticMemberExpression(member) => self.static_member_is_tainted(member),
            ChainElement::ComputedMemberExpression(member) => {
                self.computed_member_is_tainted(member)
            }
            _ => false,
        }
    }
    /// Check if expression is tainted.
    ///
    /// Hostile JavaScript can nest expressions arbitrarily deep (`a.b.c.d…`,
    /// `a+a+a+…`, a flat call chain `x.a().a()…`, deeply nested arrays/objects),
    /// and oxc parses left-leaning member/binary chains iteratively, so the
    /// recursion here — not the parser — is what would overflow the stack and
    /// abort the whole scanner (an uncatchable SIGABRT). The shared recursion
    /// guard bails out as "not tainted" once depth reaches [`MAX_AST_VISIT_DEPTH`],
    /// far beyond any real-world code, and (unlike a per-call depth argument)
    /// keeps counting across the `call_taint_and_source` helper this delegates to
    /// for call expressions.
    /// Taint `name` as a whole value (see `field_only_taint`).
    pub(super) fn taint_var(&mut self, name: String) -> bool {
        self.field_only_taint.remove(name.as_str());
        self.note_new_url(&name);
        self.tainted_vars.insert(name)
    }
    /// `o.x` where `o` is tainted only through another field: clean, unless
    /// `o.x` or a path above it (`o.a` for `o.a.b`) was itself written tainted.
    fn reads_untainted_field(&self, member: &StaticMemberExpression<'a>, full_path: &str) -> bool {
        let Some(root) = Self::member_root_identifier(member) else {
            return false;
        };
        self.is_marked_field_only(root)
            && !full_path
                .match_indices('.')
                .any(|(at, _)| self.field_taints.contains_key(&full_path[..at]))
    }
    fn is_field_only_tainted(&self, expr: &Expression<'a>) -> bool {
        matches!(expr.without_parentheses(), Expression::Identifier(id) if self.is_marked_field_only(id.name.as_str()))
    }
    /// A name that escaped a body or a summary whole (`global_taints`) is
    /// tainted whole whatever its mark says.
    fn is_marked_field_only(&self, name: &str) -> bool {
        self.field_only_taint.contains(name) && !self.global_taints.contains(name)
    }
    /// The identifier a `a.b.c` chain starts from.
    fn member_root_identifier<'b>(member: &'b StaticMemberExpression<'a>) -> Option<&'b str> {
        let mut object = &member.object;
        loop {
            match object {
                Expression::Identifier(id) => return Some(id.name.as_str()),
                Expression::StaticMemberExpression(inner) => object = &inner.object,
                _ => return None,
            }
        }
    }
    pub(super) fn is_tainted(&self, expr: &Expression) -> bool {
        let Some(_guard) = self.enter_recursion() else {
            return false;
        };
        match expr {
            Expression::Identifier(id) => {
                self.tainted_vars.contains(id.name.as_str())
                    || self.global_taints.contains(id.name.as_str())
                    || self.is_location_value(id.name.as_str())
            }
            Expression::StaticMemberExpression(member) => self.static_member_is_tainted(member),
            Expression::TemplateLiteral(template) => {
                template.expressions.iter().any(|e| self.is_tainted(e))
            }
            Expression::BinaryExpression(binary) => {
                // Only + can preserve attacker-controlled string content.
                // Comparisons and arithmetic produce booleans/numbers.
                binary.operator == BinaryOperator::Addition
                    && (self.is_tainted(&binary.left) || self.is_tainted(&binary.right))
            }
            Expression::LogicalExpression(logical) => {
                self.is_tainted(&logical.left) || self.is_tainted(&logical.right)
            }
            Expression::ConditionalExpression(cond) => {
                self.is_tainted(&cond.consequent) || self.is_tainted(&cond.alternate)
            }
            Expression::CallExpression(call) => self.call_taint_and_source(call).0,
            Expression::ArrayExpression(array) => {
                // Array is tainted if any element is tainted
                array.elements.iter().any(|elem| {
                    match elem {
                        oxc_ast::ast::ArrayExpressionElement::Elision(_) => false,
                        oxc_ast::ast::ArrayExpressionElement::SpreadElement(spread) => {
                            self.is_tainted(&spread.argument)
                        }
                        // All other variants are Expression variants (inherited)
                        _ => {
                            // Cast to Expression to check if tainted
                            if let Some(expr) = elem.as_expression() {
                                self.is_tainted(expr)
                            } else {
                                false
                            }
                        }
                    }
                })
            }
            Expression::ObjectExpression(obj) => {
                // Object is tainted if any property value is tainted
                obj.properties.iter().any(|prop| match prop {
                    oxc_ast::ast::ObjectPropertyKind::ObjectProperty(p) => {
                        self.is_tainted(&p.value)
                    }
                    oxc_ast::ast::ObjectPropertyKind::SpreadProperty(spread) => {
                        self.is_tainted(&spread.argument)
                    }
                })
            }
            Expression::ComputedMemberExpression(member) => self.computed_member_is_tainted(member),
            Expression::PrivateFieldExpression(field) => self
                .private_field_path(field)
                .is_some_and(|path| self.field_taints.contains_key(&path)),
            Expression::ChainExpression(chain) => self.chain_is_tainted(chain),
            Expression::ParenthesizedExpression(paren) => {
                // Parentheses don't affect taint
                self.is_tainted(&paren.expression)
            }
            Expression::SequenceExpression(seq) => {
                // Sequence expression returns the last expression's value
                if let Some(last) = seq.expressions.last() {
                    self.is_tainted(last)
                } else {
                    false
                }
            }
            // `await taintedPromise` yields the resolved tainted value — e.g.
            // `await r.text()` on a fetch Response (issue #1024).
            Expression::AwaitExpression(await_expr) => self.is_tainted(&await_expr.argument),
            // ``tag`…${x}…` `` — the verdict belongs to the tag function.
            Expression::TaggedTemplateExpression(tagged) => {
                self.tagged_template_source(tagged).is_some()
            }
            // `new Proxy(taintedTarget, handler)` and the collection
            // constructors hand their argument's values back out on read.
            Expression::NewExpression(new_expr) => {
                self.taint_forwarding_new_argument(new_expr)
                    .is_some_and(|arg| self.is_tainted(arg))
                    || self.url_search_params_source_for_expr(expr).is_some()
                    || self
                        .url_object_source_from_new_expression(new_expr)
                        .is_some()
            }
            _ => false,
        }
    }
    /// The bare `Location` object (or an alias of it) used as a value:
    /// `'' + location`, `String(location)`, `document.write(location)` all
    /// stringify it to the page URL, like the `window.location` spelling.
    pub(super) fn is_location_value(&self, name: &str) -> bool {
        match self.global_aliases.get(name) {
            Some(global) => *global == "location",
            None => name == "location" && !self.local_names.contains(name),
        }
    }
    /// Report a vulnerability with an optional explicit source
    pub(super) fn report_vulnerability_with_source(
        &mut self,
        span: oxc_span::Span,
        sink: &str,
        explicit_source: Option<String>,
    ) {
        // An enforced, strict `'default'` Trusted Types policy auto-sanitizes
        // every TrustedHTML sink, so such a finding is a false positive.
        if self.default_policy_suppresses_sink(sink) {
            return;
        }

        let offset = span.start as usize;
        // Binary search for the line containing this byte offset
        let line_idx = match self.line_starts.binary_search(&offset) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        let line = (line_idx + 1) as u32;
        let column = (offset - self.line_starts[line_idx] + 1) as u32;

        let label = explicit_source.unwrap_or_else(|| "unknown source".to_string());
        let (body, mut request) = split_label(&label);
        let mut source = body.to_string();
        if let Some(requested) = &request {
            if body.is_empty() {
                source = requested.source.clone();
            } else if !self.collecting_tainted_returns && requested.source.starts_with("fn_param_")
            {
                request = None;
            }
        }
        // A flow is reported with the source it starts at. `fn_param_N` is a
        // summary pass's assumption about a parameter, which in the real walk
        // can only have leaked; and a value tainted by nothing that can be
        // named is what name collisions in minified code leave behind — there
        // is no input to put a payload in either way. (Summary passes keep
        // both: they record which sink a parameter reaches, not the label.)
        if !self.collecting_tainted_returns
            && (source.starts_with("fn_param_") || source.starts_with("unknown"))
        {
            return;
        }

        let input = request
            .as_ref()
            .map_or(&source, |requested| &requested.source);
        let url_needs = self.needs_for(input);
        self.vulnerabilities.push(DomXssVulnerability {
            line,
            column,
            source,
            sink: sink.to_string(),
            // Reported from inside a conditional / loop / try body, so the flow
            // is only taken on some paths. Consumed as a confidence signal by
            // `ast_integration::grade_ast_finding`; the analysis itself stays
            // flow-insensitive and still reports the finding.
            guarded: self.branch_depth > 0,
            url_needs,
            request,
        });
    }
}

impl<'a> DomXssVisitor<'a> {
    /// The call reaches a built-in method that returns a number or a boolean:
    /// data from `location`, JSON or a structured clone cannot carry its own
    /// methods. A name the script defines itself is followed instead.
    fn returns_inert_builtin_result(&self, call: &CallExpression<'a>) -> bool {
        let Some(method) = self.get_callee_property_name(&call.callee) else {
            return false;
        };
        if self.page_defined_methods.contains(method.as_str()) {
            return false;
        }
        match method.as_str() {
            // Common names on library objects too, so the receiver must be
            // known to be the built-in.
            "test" => self.builtin_receiver_class(call, &["RegExp"]),
            "has" => self.builtin_receiver_class(
                call,
                &[
                    "Set",
                    "Map",
                    "WeakSet",
                    "WeakMap",
                    "URLSearchParams",
                    "Headers",
                    "FormData",
                ],
            ),
            "search" => self
                .get_callee_object_expr(&call.callee)
                .is_some_and(|recv| self.is_builtin_string(recv)),
            m => INERT_RESULT_METHODS.contains(&m),
        }
    }

    /// `map.get(tainted)` on a known `Map`/`WeakMap`: the result is one of the
    /// map's values, not the key. A map the script `.set()`s anywhere is
    /// left to the old rule: a hoisted reader is walked before the write that
    /// taints the map, so "the map is clean" is not known yet.
    fn is_builtin_map_get(&self, call: &CallExpression<'a>) -> bool {
        if self.get_callee_property_name(&call.callee).as_deref() != Some("get")
            || self.page_defined_methods.contains("get")
            || !self.builtin_receiver_class(call, &["Map", "WeakMap"])
        {
            return false;
        }
        match self
            .get_callee_object_expr(&call.callee)
            .map(Expression::without_parentheses)
        {
            Some(Expression::Identifier(id)) => !self.set_receivers.contains(id.name.as_str()),
            _ => true,
        }
    }

    /// The call's receiver is one of the built-in `classes`: a `new C(…)`
    /// expression, a variable bound to one, or (for `RegExp`) a regex literal.
    fn builtin_receiver_class(&self, call: &CallExpression<'a>, classes: &[&str]) -> bool {
        self.get_callee_object_expr(&call.callee)
            .is_some_and(|receiver| self.expression_is_builtin_class(receiver, classes))
    }

    /// Whether `expr` denotes a built-in instance, either directly at its
    /// constructor or through a variable whose class was recorded at binding.
    pub(super) fn expression_is_builtin_class(
        &self,
        expr: &Expression<'a>,
        classes: &[&str],
    ) -> bool {
        match expr.without_parentheses() {
            Expression::RegExpLiteral(_) => classes.contains(&"RegExp"),
            Expression::NewExpression(new_expr) => {
                if classes.contains(&"DOMParser")
                    && self.expression_is_dom_parser_constructor(&new_expr.callee)
                {
                    return true;
                }
                let Expression::Identifier(id) = &new_expr.callee else {
                    return false;
                };
                self.builtin_constructor_class_name(id.name.as_str())
                    .is_some_and(|class| classes.contains(&class.as_str()))
                    || (classes.contains(&id.name.as_str())
                        && !self.builtin_class_name_is_shadowed(id.name.as_str()))
            }
            Expression::Identifier(id) => {
                self.instance_classes
                    .get(id.name.as_str())
                    .is_some_and(|class| {
                        classes.contains(&class.as_str())
                            && !self.builtin_class_name_is_shadowed(class.as_str())
                    })
            }
            _ => false,
        }
    }

    /// Whether an expression names the page's built-in `DOMParser`
    /// constructor, including its explicit global-object spellings.
    pub(super) fn expression_is_dom_parser_constructor(&self, expr: &Expression<'a>) -> bool {
        match expr.without_parentheses() {
            Expression::Identifier(id) => {
                id.name == "DOMParser" && !self.builtin_class_name_is_shadowed("DOMParser")
            }
            Expression::StaticMemberExpression(member) => {
                member.property.name == "DOMParser"
                    && self.global_alias_of(&member.object) == Some("window")
            }
            Expression::ComputedMemberExpression(member) => {
                self.get_computed_property_string(member).as_deref() == Some("DOMParser")
                    && self.global_alias_of(&member.object) == Some("window")
            }
            _ => false,
        }
    }

    /// Class name for a browser constructor reached through a global object,
    /// such as `window.XMLHttpRequest` or `globalThis.FileReader`.
    pub(super) fn global_builtin_constructor_name(&self, expr: &Expression<'a>) -> Option<String> {
        let (object, name) = match expr.without_parentheses() {
            Expression::StaticMemberExpression(member) => {
                (&member.object, member.property.name.as_str().to_string())
            }
            Expression::ComputedMemberExpression(member) => {
                (&member.object, self.get_computed_property_string(member)?)
            }
            _ => return None,
        };
        if self.global_alias_of(object) != Some("window")
            || !matches!(
                name.as_str(),
                "URL"
                    | "URLSearchParams"
                    | "XMLHttpRequest"
                    | "FileReader"
                    | "BroadcastChannel"
                    | "EventSource"
                    | "MessageChannel"
                    | "SharedWorker"
                    | "WebSocket"
                    | "Worker"
            )
        {
            return None;
        }
        Some(name)
    }

    /// Built-in collection constructor represented by a direct global name or
    /// a stable alias such as `const M = Map`.
    pub(super) fn builtin_constructor_class_name(&self, name: &str) -> Option<String> {
        let is_supported_builtin = |class: &str| {
            matches!(
                class,
                "URL"
                    | "URLSearchParams"
                    | "Map"
                    | "Set"
                    | "DOMParser"
                    | "XMLHttpRequest"
                    | "FileReader"
                    | "BroadcastChannel"
                    | "EventSource"
                    | "MessageChannel"
                    | "SharedWorker"
                    | "WebSocket"
                    | "Worker"
            ) && !self.builtin_class_name_is_shadowed(class)
        };
        if is_supported_builtin(name) {
            return Some(name.to_string());
        }
        self.instance_classes
            .get(name)
            .and_then(|class| class.strip_prefix(BUILTIN_CONSTRUCTOR_ALIAS_PREFIX))
            .filter(|class| is_supported_builtin(class))
            .map(str::to_string)
    }

    pub(super) fn builtin_class_name_is_shadowed(&self, name: &str) -> bool {
        self.shadowed_builtin_class_names.contains(name)
            || self.local_names.contains(name)
            || self.shadow_params.contains(name)
            || self.value_locals.contains(name)
    }

    fn expression_returns_dom_collection(&self, expr: &Expression<'a>) -> bool {
        match expr.without_parentheses() {
            Expression::CallExpression(call) => {
                let Some(method) = self.get_callee_property_name(&call.callee) else {
                    return false;
                };
                let Some(receiver) = self.get_callee_object_expr(&call.callee) else {
                    return false;
                };
                matches!(
                    method.as_str(),
                    "querySelectorAll"
                        | "getElementsByClassName"
                        | "getElementsByName"
                        | "getElementsByTagName"
                        | "getElementsByTagNameNS"
                ) && self.expression_is_dom_query_owner(receiver)
            }
            Expression::StaticMemberExpression(member) => {
                matches!(
                    member.property.name.as_str(),
                    "children"
                        | "childNodes"
                        | "forms"
                        | "images"
                        | "links"
                        | "scripts"
                        | "options"
                        | "rows"
                        | "cells"
                        | "selectedOptions"
                ) && self.expression_is_dom_query_owner(&member.object)
            }
            _ => false,
        }
    }

    fn expression_is_dom_query_owner(&self, expr: &Expression<'a>) -> bool {
        if self.global_alias_of(expr) == Some("document")
            && !self.return_shadowed_globals.contains("document")
        {
            return true;
        }
        match expr.without_parentheses() {
            Expression::Identifier(id) => {
                self.element_tag_vars.contains_key(id.name.as_str())
                    || self.script_element_vars.contains(id.name.as_str())
                    || self.form_element_vars.contains(id.name.as_str())
            }
            Expression::StaticMemberExpression(member) => {
                self.global_alias_of(&member.object) == Some("document")
                    && matches!(
                        member.property.name.as_str(),
                        "body" | "head" | "documentElement"
                    )
            }
            Expression::CallExpression(call) => {
                let Some(method) = self.get_callee_property_name(&call.callee) else {
                    return false;
                };
                let Some(receiver) = self.get_callee_object_expr(&call.callee) else {
                    return false;
                };
                (matches!(
                    method.as_str(),
                    "getElementById" | "querySelector" | "createElement" | "createDocumentFragment"
                ) && self.global_alias_of(receiver) == Some("document"))
                    || (matches!(
                        method.as_str(),
                        "getElementsByClassName"
                            | "getElementsByName"
                            | "getElementsByTagName"
                            | "getElementsByTagNameNS"
                    ) && self.expression_is_dom_query_owner(receiver))
            }
            _ => false,
        }
    }

    /// `expr` is a string: a URL/cookie string source, or what a built-in
    /// string method returned from one.
    fn is_builtin_string(&self, expr: &Expression<'a>) -> bool {
        match expr.without_parentheses() {
            Expression::StaticMemberExpression(member) => self.is_string_dom_source(member),
            Expression::CallExpression(call) => {
                self.get_callee_property_name(&call.callee)
                    .is_some_and(|m| {
                        BUILTIN_STRING_ARRAY_METHODS.contains(&m.as_str()) && m != "split"
                    })
                    && self
                        .get_callee_object_expr(&call.callee)
                        .is_some_and(|recv| self.is_builtin_string(recv))
            }
            _ => false,
        }
    }

    /// `location.hash` and friends, which are always strings.
    pub(super) fn is_string_dom_source(&self, member: &StaticMemberExpression<'a>) -> bool {
        self.get_member_string(member).is_some_and(|path| {
            matches!(
                path.trim_start_matches("window.")
                    .trim_start_matches("self."),
                "location.hash"
                    | "location.search"
                    | "location.href"
                    | "location.pathname"
                    | "document.URL"
                    | "document.referrer"
                    | "document.cookie"
            )
        })
    }
}

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_' || c == '$'
}

/// `new URLSearchParams('q=' + escape(x))`, or for a variable that was given such
/// text: its values are decoded.
fn parses_escaped_params(src: &str) -> bool {
    const MAX_CALLS: usize = 8;
    /// Read for each value; a script may have one long line of them.
    const MAX_VALUE: usize = 256;
    let is_escaped = |code: &str| {
        let code = &code[..code.floor_char_boundary(MAX_VALUE)];
        let end = code.find([';', '\n']).unwrap_or(code.len());
        code[..end].contains("escape(")
    };
    src.contains("escape(")
        && (src.split("URLSearchParams(").skip(1).take(MAX_CALLS)).any(|argument| {
            let argument = argument.trim_start();
            let name = &argument[..argument.find(|c| !is_ident(c)).unwrap_or(argument.len())];
            let is_given = |(at, _): (usize, &str)| {
                let value = src[at + name.len()..].trim_start();
                let value = value.strip_prefix('+').unwrap_or(value).strip_prefix('=');
                !src[..at].ends_with(is_ident)
                    && value.is_some_and(|value| !value.starts_with('=') && is_escaped(value))
            };
            is_escaped(argument) || (!name.is_empty() && src.match_indices(name).any(is_given))
        })
}

/// Whether the page's own `escape`, defined at `at`, turns markup into text.
fn escapes_markup(src: &str, at: usize) -> bool {
    const MAX_LEN: usize = 800;
    const HOW: &[&str] = &[
        "&lt;",
        "&#60;",
        "&#x3",
        "createTextNode",
        "textContent",
        "innerText",
    ];
    let code = &src[at..src.floor_char_boundary(at + MAX_LEN)];
    let mut depth = 0;
    // Up to the brace that closes the body. Without one, up to the `;` after the
    // expression, not the one of `&lt;`.
    let end = code.char_indices().find(|&(at, c)| {
        depth += i32::from(c == '{') - i32::from(c == '}');
        let is_entity = || {
            code[..at]
                .trim_end_matches(char::is_alphanumeric)
                .ends_with(['&', '#'])
        };
        depth <= 0 && (c == '}' || (c == ';' && !is_entity()))
    });
    let body = &code[..end.map_or(code.len(), |(at, _)| at)];
    HOW.iter().any(|how| body.contains(how))
}

/// See [`DomXssVisitor::html_escape`].
pub(super) fn defines_html_escape(src: &str) -> bool {
    (src.match_indices("escape"))
        .any(|(at, _)| is_defined_at(src, at, "escape") && escapes_markup(src, at))
}

/// The `m` of every `m.set(` in the script: collected once, because each
/// `m.get()` asks.
pub(super) fn set_receivers(src: &str) -> HashSet<&str> {
    src.match_indices(".set(")
        .map(|(end, _)| &src[src[..end].trim_end_matches(is_ident).len()..end])
        .collect()
}

/// Names of [`INERT_RESULT_METHODS`] (plus `test`/`has`/`search`/`get`/`concat`
/// and [`GLOBAL_SANITIZERS`]) that the script itself defines, so a call to one
/// is not assumed built-in.
/// Text-based, so it does not depend on walk order or on how the method was
/// attached: `name:` / `.name = ` / class field `name = ` / `name(…) {` /
/// `['name']`. Per script: a definition in another `<script>` is not seen.
/// A false text match can also disable the rule for that name.
pub(super) fn page_defined_methods(src: &str) -> HashSet<&'static str> {
    INERT_RESULT_METHODS
        .iter()
        .chain(&["test", "has", "search", "get", "concat"])
        .chain(GLOBAL_SANITIZERS)
        .copied()
        .filter(|name| {
            // These give the text back, maybe by way of a variable. So does the
            // browser for a `javascript:` URL.
            const DECODES: &[&str] = &["unescape", "decodeURI", "fromCharCode", "javascript:"];
            let is_escape = *name == "escape";
            if is_escape
                && (DECODES.iter().any(|word| src.contains(word)) || parses_escaped_params(src))
            {
                return true;
            }
            src.match_indices(name).any(|(at, _)| {
                is_defined_at(src, at, name) && !(is_escape && escapes_markup(src, at))
            })
        })
        .collect()
}

/// Whether the script defines `name` where it is written at `i`.
fn is_defined_at(src: &str, i: usize, name: &str) -> bool {
    // A global is also replaced by `var DOMPurify = …` and by
    // `defineProperty(window, 'DOMPurify', …)`.
    let global = GLOBAL_SANITIZERS.contains(&name);
    let before = src[..i].chars().next_back();
    let rest = &src[i + name.len()..];
    if before.is_some_and(is_ident) || rest.starts_with(is_ident) {
        return false;
    }
    // `['name']`: a computed key or member assignment.
    if matches!(before, Some('\'' | '"' | '`')) {
        return global || src[..i - 1].ends_with('[');
    }
    let head = src[..i].trim_end();
    // `DOMPurify.sanitize = …` replaces the function itself.
    let rest = rest.strip_prefix(".sanitize").unwrap_or(rest);
    let rest = rest.trim_start();
    (rest.starts_with(':') && !rest.starts_with("::"))
        // `.name = fn`, a class field; not `const name = …`.
        || (rest.starts_with('=')
            && !rest.starts_with("==")
            && (global || !["const", "let", "var"].iter().any(|k| head.ends_with(k))))
        // `window.DOMPurify ||= …`
        || (global && (rest.starts_with("||=") || rest.starts_with("??=")))
        || paren_group_then_brace(rest)
}

/// `rest` opens a balanced `(…)` followed by `{` — a method or function
/// definition rather than a call. Parameter lists are short; the scan stops
/// after 256 bytes so nested calls cannot make it quadratic.
fn paren_group_then_brace(rest: &str) -> bool {
    if !rest.starts_with('(') {
        return false;
    }
    let mut depth = 0usize;
    for (i, c) in rest.char_indices().take_while(|(i, _)| *i < 256) {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return rest[i + 1..].trim_start().starts_with('{');
                }
            }
            _ => {}
        }
    }
    false
}

/// Built-in methods whose result is always a number or a boolean (#1663).
/// `test`, `has` and `search` are receiver-gated in
/// `returns_inert_builtin_result` instead.
const INERT_RESULT_METHODS: &[&str] = &[
    "indexOf",
    "lastIndexOf",
    "includes",
    "startsWith",
    "endsWith",
    // not `charCodeAt`/`codePointAt`: `String.fromCharCode` rebuilds the
    // string from those numbers.
    "localeCompare",
    "findIndex",
    "findLastIndex",
    "some",
    "every",
];

/// Built-in string/array methods whose result's `.length` is a plain number.
const BUILTIN_STRING_ARRAY_METHODS: &[&str] = &[
    "split",
    "slice",
    "substring",
    "substr",
    "trim",
    "trimStart",
    "trimEnd",
    "toLowerCase",
    "toUpperCase",
    "replace",
    "replaceAll",
    "match",
    "concat",
    "padStart",
    "padEnd",
    "filter",
    "map",
    "flatMap",
    "flat",
    "getAll",
];
