//! Function summaries.
//!
//! A sink reached inside a helper is only a finding when a tainted value can
//! reach that helper's parameter, so declarations are collected ahead of the
//! walk and recorded as which parameter flows to which sink.

use super::*;

const MAX_URL_LEAD_PARAMS: usize = 32;
pub(super) const MAX_DECLARATION_SUMMARIES: usize = 4096;

/// Sanitizer-named definitions remembered per script. A page has a handful.
const MAX_NOTED_SANITIZERS: usize = 1024;

impl<'a> DomXssVisitor<'a> {
    /// Suppression facts require a stable bare callable and unshifted arguments.
    pub(super) fn stable_call_summary(
        &self,
        call: &CallExpression<'a>,
    ) -> Option<&FunctionSummary> {
        if self.get_alias_for_callee_identifier(call).is_some()
            || call
                .arguments
                .iter()
                .any(|arg| matches!(arg, Argument::SpreadElement(_)))
            || self.return_written_roots.contains("")
            || self.get_expr_string(&call.callee).is_some_and(|key| {
                self.return_written_roots
                    .contains(key.split('.').next().unwrap_or(&key))
            })
        {
            return None;
        }
        let key = self.get_summary_key_for_callee_expr(&call.callee)?;
        if key.contains('.') || self.return_written_roots.contains(&key) {
            return None;
        }
        self.summary(&key)
            .filter(|summary| !summary.return_lead_ambiguous)
    }

    /// The callee and arguments run before the helper's jQuery call.
    /// Unknown calls and writes there cannot certify the captured constructor.
    pub(super) fn selector_input_is_read_only(&self, expr: &Expression<'a>) -> bool {
        let Some(_guard) = self.enter_recursion() else {
            return false;
        };
        match expr.without_parentheses() {
            Expression::Identifier(_) => true,
            Expression::StaticMemberExpression(m) => self.selector_input_is_read_only(&m.object),
            Expression::ComputedMemberExpression(m) => {
                self.selector_input_is_read_only(&m.object)
                    && self.selector_input_is_read_only(&m.expression)
            }
            Expression::BinaryExpression(b) => {
                self.selector_input_is_read_only(&b.left)
                    && self.selector_input_is_read_only(&b.right)
            }
            Expression::LogicalExpression(l) => {
                self.selector_input_is_read_only(&l.left)
                    && self.selector_input_is_read_only(&l.right)
            }
            Expression::ConditionalExpression(c) => {
                self.selector_input_is_read_only(&c.test)
                    && self.selector_input_is_read_only(&c.consequent)
                    && self.selector_input_is_read_only(&c.alternate)
            }
            Expression::TemplateLiteral(t) => t
                .expressions
                .iter()
                .all(|expr| self.selector_input_is_read_only(expr)),
            Expression::SequenceExpression(s) => s
                .expressions
                .iter()
                .all(|expr| self.selector_input_is_read_only(expr)),
            Expression::CallExpression(call) => {
                !self.return_written_roots.contains("String")
                    && matches!(call.callee.without_parentheses(), Expression::StaticMemberExpression(m)
                    if matches!(m.property.name.as_str(), "slice" | "substring" | "substr")
                        && self.get_expr_string(&m.object).is_some_and(|name| self.is_source(&name)))
                    && call.arguments.iter().all(|arg| {
                        arg.as_expression().is_some_and(|expr| {
                            expr.is_literal() || self.eval_static_string_expr(expr).is_some()
                        })
                    })
            }
            _ => expr.is_literal(),
        }
    }

    // shortcut: certify one call chain with static method arguments; larger helpers need scoped selector facts.
    fn direct_selector_param(
        &self,
        formal_params: &FormalParameters<'a>,
        body: &[Statement<'a>],
        params: &[String],
    ) -> Option<usize> {
        if formal_params.rest.is_some()
            || formal_params.items.iter().any(|param| {
                param.initializer.is_some()
                    || !matches!(param.pattern, BindingPattern::BindingIdentifier(_))
            })
        {
            return None;
        }
        let mut expr = match body {
            [Statement::ExpressionStatement(stmt)] => &stmt.expression,
            [Statement::ReturnStatement(stmt)] => stmt.argument.as_ref()?,
            _ => return None,
        };
        loop {
            let _guard = self.enter_recursion()?;
            let Expression::CallExpression(call) = expr.without_parentheses() else {
                return None;
            };
            match call.callee.without_parentheses() {
                Expression::Identifier(id) if matches!(id.name.as_str(), "$" | "jQuery") => {
                    if params.iter().any(|param| param == id.name.as_str())
                        || self.local_names.contains(id.name.as_str())
                        || self.return_shadowed_globals.contains(id.name.as_str())
                        || call.arguments.len() != 1
                    {
                        return None;
                    }
                    let Expression::Identifier(arg) =
                        call.arguments[0].as_expression()?.without_parentheses()
                    else {
                        return None;
                    };
                    return params.iter().position(|param| param == arg.name.as_str());
                }
                Expression::StaticMemberExpression(member)
                    if call.arguments.iter().all(|arg| {
                        arg.as_expression()
                            .and_then(|arg| self.eval_static_string_expr(arg))
                            .is_some()
                    }) =>
                {
                    expr = &member.object
                }
                _ => return None,
            }
        }
    }

    /// Walk through statements
    pub(super) fn walk_statements(&mut self, stmts: &[Statement<'a>]) {
        let displaced = self.collect_function_declarations(stmts);
        for (idx, stmt) in stmts.iter().enumerate() {
            // Read after `stmts[idx - 1]` was walked, against the live state.
            self.adjacent_index = idx
                .checked_sub(1)
                .and_then(|prev| self.adjacent_index_result(&stmts[prev], stmt));
            self.walk_statement(stmt);
            self.adjacent_index = None;
        }
        // The names these statements declared stand for the other functions
        // again; their own summaries are kept for the next walk of them.
        for (name, other) in displaced.into_iter().rev() {
            if let Some(own) = self.function_summaries.insert(name, other) {
                if self.declaration_summaries.len() >= MAX_DECLARATION_SUMMARIES {
                    self.declaration_summaries.clear();
                }
                self.declaration_summaries.insert(own.params_span, own);
            }
        }
    }
    /// Collect function declarations before statement traversal so hoisted
    /// calls are recognized. Returns the summaries of *other* functions of
    /// the same names, set aside while these statements are walked: a
    /// minifier calls a helper `o` in every scope, and inside a scope `o` is
    /// the one declared there.
    pub(super) fn collect_function_declarations(
        &mut self,
        stmts: &[Statement<'a>],
    ) -> Vec<(String, FunctionSummary)> {
        // Before any body below is analyzed: a declaration further down may
        // be the "sanitizer" an earlier one calls.
        for stmt in stmts {
            let func = match stmt {
                Statement::FunctionDeclaration(func) => func,
                Statement::ExportNamedDeclaration(export) => match &export.declaration {
                    Some(Declaration::FunctionDeclaration(func)) => func,
                    _ => continue,
                },
                Statement::ExpressionStatement(stmt) => {
                    if let Expression::AssignmentExpression(assign) = &stmt.expression {
                        self.note_assigned_sanitizer(assign);
                    }
                    continue;
                }
                _ => continue,
            };
            if let (Some(id), Some(body)) = (&func.id, &func.body) {
                self.note_sanitizer_definition(
                    id.name.as_str(),
                    &func.params,
                    &body.statements,
                    false,
                );
            }
        }
        let mut displaced = Vec::new();
        let declarations_here: HashSet<_> = if self.webpack_scope.is_some() {
            stmts
                .iter()
                .filter_map(|stmt| match stmt {
                    Statement::FunctionDeclaration(f) => Some(f.params.span),
                    _ => None,
                })
                .collect()
        } else {
            HashSet::new()
        };
        for stmt in stmts {
            let func_decl = match stmt {
                Statement::FunctionDeclaration(func_decl) => func_decl,
                Statement::ExportNamedDeclaration(export) => match &export.declaration {
                    Some(Declaration::FunctionDeclaration(func_decl)) => func_decl,
                    _ => continue,
                },
                Statement::ExportDefaultDeclaration(export) => match &export.declaration {
                    ExportDefaultDeclarationKind::FunctionDeclaration(func_decl) => func_decl,
                    _ => continue,
                },
                // `W.prototype.render = function () { … }` is as much a
                // declaration: `function W() { on('message', this.render) }`
                // above it must find the method.
                Statement::ExpressionStatement(stmt) => {
                    if let Expression::AssignmentExpression(assign) = &stmt.expression
                        && let Some((ctor, method, func)) = Self::prototype_method(assign)
                        && let Some(body) = &func.body
                    {
                        self.register_function_summary(
                            format!("{ctor}.{method}"),
                            &func.params,
                            &body.statements,
                            false,
                        );
                    }
                    continue;
                }
                _ => continue,
            };
            // Resolve module exports privately; foreign bare names remain unknown in ordinary walks.
            if let Some(scope) = self.webpack_scope
                && let Some(id) = &func_decl.id
                && self
                    .function_summaries
                    .get(id.name.as_str())
                    .is_some_and(|known| {
                        known.params_span != func_decl.params.span
                            && (known.params_span.start < scope.start
                                || known.params_span.end > scope.end
                                || declarations_here.contains(&known.params_span))
                    })
                && let Some(other) = self.function_summaries.remove(id.name.as_str())
            {
                displaced.push((id.name.to_string(), other));
                if !self.webpack_export_pass {
                    self.function_summaries.insert(
                        id.name.to_string(),
                        FunctionSummary {
                            params_span: func_decl.params.span,
                            ..Default::default()
                        },
                    );
                    continue;
                }
            }
            // shortcut: absent names retain legacy IIFE exports and Annex B lookup; remove after explicit export/scope resolution.
            if self.webpack_scope.is_none()
                && let Some(id) = &func_decl.id
                && self
                    .function_summaries
                    .get(id.name.as_str())
                    .is_some_and(|known| known.params_span != func_decl.params.span)
                && self.scoped_declaration_is_supported(func_decl)
                && let Some(other) = self.function_summaries.remove(id.name.as_str())
            {
                displaced.push((id.name.to_string(), other));
                if let Some(own) = self.declaration_summaries.remove(&func_decl.params.span) {
                    self.value_locals.remove(id.name.as_str());
                    self.function_summaries.insert(id.name.to_string(), own);
                    continue;
                }
            }
            self.register_function_declaration(func_decl);
        }
        displaced
    }
    /// Resolve direct local transfers; complex collisions retain legacy conservative flows.
    fn scoped_declaration_is_supported(&self, func: &Function<'a>) -> bool {
        if func.params.rest.is_some()
            || func.params.items.iter().any(|p| {
                p.initializer.is_some()
                    || !matches!(p.pattern, BindingPattern::BindingIdentifier(_))
            })
        {
            return false;
        }
        let Some(body) = &func.body else {
            return false;
        };
        let local_value = |expr: &Expression<'a>| {
            expr.is_literal()
                || matches!(expr.without_parentheses(), Expression::Identifier(id)
                if func.params.items.iter().any(|p| matches!(&p.pattern,
                    BindingPattern::BindingIdentifier(param) if param.name == id.name)))
        };
        match body.statements.as_slice() {
            [Statement::ReturnStatement(ret)] => ret.argument.as_ref().is_none_or(|expr| {
                local_value(expr)
                    || (func.params.items.is_empty()
                        && self.selector_input_is_read_only(expr)
                        && match expr.without_parentheses() {
                            Expression::CallExpression(call) => self
                                .get_callee_object_expr(&call.callee)
                                .and_then(|obj| self.get_expr_string(obj))
                                .is_some_and(|name| self.is_source(&name)),
                            _ => self
                                .get_expr_string(expr)
                                .is_some_and(|name| self.is_source(&name)),
                        })
            }),
            [Statement::ExpressionStatement(stmt)] => {
                matches!(stmt.expression.without_parentheses(), Expression::AssignmentExpression(a)
                    if a.operator.is_assign() && local_value(&a.right)
                        && matches!(&a.left, AssignmentTarget::StaticMemberExpression(m)
                            if matches!(m.object.without_parentheses(), Expression::Identifier(id)
                                if !func.params.items.iter().any(|p| matches!(&p.pattern,
                                    BindingPattern::BindingIdentifier(param) if param.name == id.name)))))
            }
            _ => false,
        }
    }

    /// `(W, render, fn)` of `W.prototype.render = function () { … }`.
    pub(super) fn prototype_method<'b>(
        assign: &'b AssignmentExpression<'a>,
    ) -> Option<(&'b str, &'b str, &'b Function<'a>)> {
        if let AssignmentTarget::StaticMemberExpression(target) = &assign.left
            && let Expression::StaticMemberExpression(proto) = &target.object
            && proto.property.name == "prototype"
            && let Expression::Identifier(ctor) = &proto.object
            && let Expression::FunctionExpression(func) = &assign.right
        {
            return Some((ctor.name.as_str(), target.property.name.as_str(), func));
        }
        None
    }
    /// The first sink reported since `before` that the parameter-free pass
    /// (`free`) did not report too.
    fn first_param_sink(&self, before: usize, free: &HashSet<Report>) -> Option<String> {
        self.vulnerabilities[before..]
            .iter()
            .filter(|vuln| vuln.sink != "__return__")
            .map(|vuln| (vuln.line, vuln.column, vuln.sink.clone()))
            .find(|report| !free.contains(report))
            .map(|(_, _, sink)| sink)
    }
    /// Parameter names by position. A destructured parameter keeps its slot
    /// under an unbindable `#<index>` placeholder so the indices still line up
    /// with call-site arguments; the summary loop skips placeholders.
    pub(super) fn extract_param_names(&self, params: &FormalParameters<'a>) -> Vec<String> {
        params
            .items
            .iter()
            .enumerate()
            .map(|(idx, param)| match &param.pattern {
                BindingPattern::BindingIdentifier(id) => id.name.to_string(),
                _ => format!("#{idx}"),
            })
            .collect()
    }
    /// Whether `expr` is one of the function's parameters, or a view of one
    /// that leaves markup in it as it was: `s`, `(s)`, `s.trim()`,
    /// `String(s)`, `s + ''`, `s || ''`, `c ? s : ''`.
    fn is_param_unchanged(expr: &Expression<'a>, params: &[&str]) -> bool {
        const TRANSPARENT_METHODS: &[&str] = &[
            "trim",
            "trimStart",
            "trimEnd",
            "trimLeft",
            "trimRight",
            "toString",
            "valueOf",
            "toLowerCase",
            "toUpperCase",
            "normalize",
        ];
        let is_text = |e: &Expression<'a>| {
            matches!(e, Expression::StringLiteral(_))
                || matches!(e, Expression::TemplateLiteral(t) if t.expressions.is_empty())
        };
        match expr {
            Expression::Identifier(id) => params.contains(&id.name.as_str()),
            Expression::ParenthesizedExpression(p) => {
                Self::is_param_unchanged(&p.expression, params)
            }
            Expression::CallExpression(call) => match &call.callee {
                Expression::StaticMemberExpression(member) => {
                    TRANSPARENT_METHODS.contains(&member.property.name.as_str())
                        && Self::is_param_unchanged(&member.object, params)
                }
                Expression::Identifier(id) => {
                    id.name == "String"
                        && call.arguments.len() == 1
                        && call.arguments[0]
                            .as_expression()
                            .is_some_and(|arg| Self::is_param_unchanged(arg, params))
                }
                _ => false,
            },
            Expression::BinaryExpression(b) if b.operator == BinaryOperator::Addition => {
                (Self::is_param_unchanged(&b.left, params) && is_text(&b.right))
                    || (is_text(&b.left) && Self::is_param_unchanged(&b.right, params))
            }
            Expression::LogicalExpression(l) => {
                Self::is_param_unchanged(&l.left, params) && is_text(&l.right)
            }
            Expression::ConditionalExpression(c) => {
                let side = |e: &Expression<'a>| Self::is_param_unchanged(e, params) || is_text(e);
                side(&c.consequent)
                    && side(&c.alternate)
                    && (Self::is_param_unchanged(&c.consequent, params)
                        || Self::is_param_unchanged(&c.alternate, params))
            }
            _ => false,
        }
    }

    /// Collect the argument of every `return` in `stmts` that belongs to this
    /// function (nested functions are expressions, so they are never entered).
    /// `false` when a `return` has no argument.
    fn collect_returns<'b>(
        stmts: &'b [Statement<'a>],
        returns: &mut Vec<&'b Expression<'a>>,
    ) -> bool {
        stmts
            .iter()
            .all(|stmt| Self::collect_returns_in(stmt, returns))
    }

    fn collect_returns_in<'b>(
        stmt: &'b Statement<'a>,
        returns: &mut Vec<&'b Expression<'a>>,
    ) -> bool {
        match stmt {
            Statement::ReturnStatement(ret) => match &ret.argument {
                Some(arg) => {
                    returns.push(arg);
                    true
                }
                None => false,
            },
            Statement::BlockStatement(block) => Self::collect_returns(&block.body, returns),
            Statement::IfStatement(branch) => {
                Self::collect_returns_in(&branch.consequent, returns)
                    && branch
                        .alternate
                        .as_ref()
                        .is_none_or(|alt| Self::collect_returns_in(alt, returns))
            }
            Statement::TryStatement(attempt) => {
                Self::collect_returns(&attempt.block.body, returns)
                    && attempt
                        .handler
                        .as_ref()
                        .is_none_or(|h| Self::collect_returns(&h.body.body, returns))
                    && attempt
                        .finalizer
                        .as_ref()
                        .is_none_or(|f| Self::collect_returns(&f.body, returns))
            }
            Statement::SwitchStatement(switch) => switch
                .cases
                .iter()
                .all(|case| Self::collect_returns(&case.consequent, returns)),
            Statement::ForStatement(l) => Self::collect_returns_in(&l.body, returns),
            Statement::ForInStatement(l) => Self::collect_returns_in(&l.body, returns),
            Statement::ForOfStatement(l) => Self::collect_returns_in(&l.body, returns),
            Statement::WhileStatement(l) => Self::collect_returns_in(&l.body, returns),
            Statement::DoWhileStatement(l) => Self::collect_returns_in(&l.body, returns),
            Statement::LabeledStatement(l) => Self::collect_returns_in(&l.body, returns),
            _ => true,
        }
    }

    /// Whether `body` assigns to `name` anywhere: `s = …`, `s += …`, `s++`,
    /// `var s = …`. Textual, like `identifier_referenced`, and only ever errs
    /// toward "assigned".
    fn assigns_to(body: &str, name: &str) -> bool {
        let bytes = body.as_bytes();
        let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'$';
        let mut from = 0;
        while let Some(rel) = body[from..].find(name) {
            let start = from + rel;
            let end = start + name.len();
            from = end;
            if (start > 0 && is_ident(bytes[start - 1]))
                || bytes.get(end).is_some_and(|&b| is_ident(b))
            {
                continue;
            }
            let before = body[..start].trim_end();
            if before.ends_with("++") || before.ends_with("--") {
                return true;
            }
            let after = body[end..].trim_start();
            // `=` alone (not `==`, `=>`), `++`, `--`, or a compound operator.
            let plain =
                after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>");
            let compound = [
                "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=", "**=",
                "&&=", "||=", "??=",
            ]
            .iter()
            .any(|op| after.starts_with(op));
            if plain || compound {
                return true;
            }
        }
        false
    }

    /// Positive evidence that a function hands its parameter back unchanged:
    /// every `return` yields a parameter, or a view of one that leaves markup
    /// as it was ([`is_param_unchanged`]), and the body never assigns to that
    /// parameter. This is what a stub looks like — `function escapeHtml(s) {
    /// return s }` — and nothing a real escaping helper does.
    ///
    /// Anything else is "unknown", not "passes through": a body that returns
    /// a constant, a number, another call's result or a DOM read may well be
    /// safe, and guessing otherwise reports real sanitizers.
    ///
    /// [`is_param_unchanged`]: DomXssVisitor::is_param_unchanged
    fn returns_param_unchanged(
        &self,
        formal_params: &FormalParameters<'a>,
        body_stmts: &[Statement<'a>],
        concise: bool,
    ) -> bool {
        let params: Vec<&str> = formal_params
            .items
            .iter()
            .filter_map(|p| match &p.pattern {
                BindingPattern::BindingIdentifier(id) if p.initializer.is_none() => {
                    Some(id.name.as_str())
                }
                _ => None,
            })
            .collect();
        if params.is_empty() {
            return false;
        }
        let mut returns = Vec::new();
        if concise {
            match body_stmts.first() {
                Some(Statement::ExpressionStatement(stmt)) => returns.push(&stmt.expression),
                _ => return false,
            }
        } else if !Self::collect_returns(body_stmts, &mut returns) {
            return false;
        }
        if returns.is_empty()
            || !returns
                .iter()
                .all(|ret| Self::is_param_unchanged(ret, &params))
        {
            return false;
        }
        let body = self.stmts_source(body_stmts);
        !params.iter().any(|p| Self::assigns_to(body, p))
    }

    /// Record what the body of a function defined under a sanitizer's name
    /// does. Called for hoisted declarations before any body is analyzed, and
    /// again wherever a summary is registered.
    ///
    /// Where several functions share the name (the analyzer does not tell
    /// their scopes apart), the name stays believed unless all of them hand
    /// their parameter back: an unused inner stub must not discredit the
    /// escaping helper around it.
    pub(super) fn note_sanitizer_definition(
        &mut self,
        name: &str,
        formal_params: &FormalParameters<'a>,
        body_stmts: &[Statement<'a>],
        concise: bool,
    ) {
        if !self.sanitizers.contains(name) && !Self::is_likely_sanitizer_name(name) {
            return;
        }
        let passes = self.returns_param_unchanged(formal_params, body_stmts, concise);
        let room = self.passthrough_sanitizers.len() < MAX_NOTED_SANITIZERS;
        match self.passthrough_sanitizers.get_mut(name) {
            Some(all_pass) => *all_pass &= passes,
            None if room => {
                self.passthrough_sanitizers.insert(name.to_string(), passes);
            }
            None => {}
        }
    }

    /// [`note_sanitizer_definition`](Self::note_sanitizer_definition) for a
    /// global set by assignment: `window.escapeHtml = s => s`,
    /// `window.DOMPurify = { sanitize: s => s }`. Noted under the bare name,
    /// which lookups of either spelling try.
    pub(super) fn note_assigned_sanitizer(&mut self, assign: &AssignmentExpression<'a>) {
        let value = assign.right.without_parentheses();
        if !matches!(
            value,
            Expression::FunctionExpression(_)
                | Expression::ArrowFunctionExpression(_)
                | Expression::ObjectExpression(_)
        ) {
            return;
        }
        let path = match &assign.left {
            AssignmentTarget::AssignmentTargetIdentifier(id) => Some(id.name.to_string()),
            AssignmentTarget::StaticMemberExpression(member) => self.get_member_string(member),
            _ => None,
        };
        let Some(path) = path else {
            return;
        };
        let name = super::sinks::strip_global_object(&path);
        // `t.escapeHtml = …`: another `t` elsewhere may hold a real one.
        if name.contains('.') && !self.sanitizers.contains(name) {
            return;
        }
        let mut note = |name: &str, value: &Expression<'a>| match value {
            Expression::FunctionExpression(func) => {
                if let Some(body) = &func.body {
                    self.note_sanitizer_definition(name, &func.params, &body.statements, false);
                }
            }
            Expression::ArrowFunctionExpression(arrow) => self.note_sanitizer_definition(
                name,
                &arrow.params,
                &arrow.body.statements,
                arrow.expression,
            ),
            _ => {}
        };
        let Expression::ObjectExpression(object) = value else {
            return note(name, value);
        };
        for property in &object.properties {
            if let ObjectPropertyKind::ObjectProperty(property) = property
                && let Some(key) = property.key.static_name()
            {
                note(&format!("{name}.{key}"), &property.value);
            }
        }
    }

    pub(super) fn register_function_summary(
        &mut self,
        function_name: String,
        formal_params: &FormalParameters<'a>,
        body_stmts: &[Statement<'a>],
        concise: bool,
    ) {
        let Some(_guard) = self.enter_recursion() else {
            return;
        };
        if self.return_callable_roots.len() >= 1024 {
            self.note_return_write(String::new());
        } else {
            self.return_callable_roots.insert(
                function_name
                    .split('.')
                    .next()
                    .unwrap_or(&function_name)
                    .to_string(),
            );
        }
        self.arity_known.insert(formal_params.span);
        // The scope being walked binds this name to a function after all
        // (`var t = 0; if (x) { const t = function (h) { … } }`).
        self.value_locals.remove(function_name.as_str());
        self.note_sanitizer_definition(&function_name, formal_params, body_stmts, concise);
        if let Some(existing) = self.function_summaries.get_mut(&function_name) {
            // Another function under the same name (minified bundles reuse
            // `e`/`t`): a call that leaves an argument out may be either.
            if existing.params_span != formal_params.span {
                existing.tainted_param_defaults.clear();
                existing.return_lead_ambiguous = true;
                existing.return_url_lead = None;
                existing.pinned_param_return_leads.clear();
            }
            return;
        }

        // Insert placeholder summary first to avoid recursive self-analysis loops.
        self.function_summaries.insert(
            function_name.clone(),
            FunctionSummary {
                params_span: formal_params.span,
                ..Default::default()
            },
        );
        let params = self.extract_param_names(formal_params);
        // Read against the live state, before the passes below clear it. A
        // default fed by an enclosing summary pass's *assumed* parameter
        // (`fn_param_N`) is not a source.
        let tainted_param_defaults = formal_params
            .items
            .iter()
            .enumerate()
            .filter_map(|(idx, param)| {
                let default = param.initializer.as_deref()?;
                if !self.is_tainted(default) {
                    return None;
                }
                let source = self
                    .find_source_in_expr(default)
                    .unwrap_or_else(|| "unknown source".to_string());
                (!source.starts_with("fn_param_")).then_some((idx, source))
            })
            .collect();

        // The summary walk starts from empty taint/alias state (each pass
        // clears it below), so the live maps are moved out and moved back
        // rather than cloned; the state the walk only reads is journaled and
        // rolled back. Cloning it all made every hoisted declaration cost
        // O(live state) — O(N²) across a bundle of them.
        let webpack_writes = self.enter_webpack_write_scope();
        let saved_webpack_require = self.webpack_require.clone();
        let saved_webpack_scope = self.webpack_scope;
        let saved_webpack_map = self.webpack_map_var.clone();
        let saved_tainted = std::mem::take(&mut self.tainted_vars);
        let saved_field_only = std::mem::take(&mut self.field_only_taint);
        let saved_aliases = std::mem::take(&mut self.var_aliases);
        let instance_classes_checkpoint = self.instance_classes.checkpoint();
        let plain_objects_checkpoint = self.plain_object_vars.checkpoint();
        let bound_aliases_checkpoint = self.bound_function_aliases.checkpoint();
        let response_vars_checkpoint = self.response_object_vars.checkpoint();
        // The summary walk is *hypothetical* — it assumes each parameter in
        // turn is tainted — so any state it records must not leak into the real
        // walk. The CSS custom-property map is keyed by a global property name
        // rather than by a variable, so a helper that writes a parameter into
        // `--label` would otherwise leave every later `getPropertyValue('--label')`
        // reading tainted no matter what the helper was actually called with.
        let css_custom_properties_checkpoint = self.css_custom_property_sources.checkpoint();
        let idb_requests_checkpoint = self.idb_request_vars.checkpoint();
        let idb_stores_checkpoint = self.idb_object_store_vars.checkpoint();
        let image_vars_checkpoint = self.element_tag_vars.checkpoint();
        let saved_vuln_len = self.vulnerabilities.len();
        // The branches around the declaration are not those around a call.
        let saved_url_needs = std::mem::take(&mut self.url_needs);
        let saved_collecting_return_url_lead = self.collecting_return_url_lead.get();
        let saved_return_url_lead = self.return_url_lead.take();
        self.collecting_return_url_lead.set(false);
        let saved_collecting_tainted_returns = self.collecting_tainted_returns;
        let saved_tainted_return_sources = std::mem::take(&mut self.tainted_return_sources);

        let mut summary = FunctionSummary {
            tainted_param_defaults,
            params_span: formal_params.span,
            ..Default::default()
        };

        // A per-parameter pass assumes its parameter is tainted, so the field
        // and global writes it makes are rolled back with it and recorded as
        // `tainted_param_writes` instead — applied only where a call actually
        // passes a tainted argument. Writes rooted at a local or a parameter
        // die with the call.
        // Every name each parameter slot binds: `{ q }`, `[a, b]` and a rest
        // parameter (one slot past the last) included, so `f({ q: tainted })`
        // reaches a sink on `q`.
        let mut param_bindings: Vec<Vec<String>> = formal_params
            .items
            .iter()
            .map(|param| {
                let mut names = Vec::new();
                Self::collect_binding_pattern_names(&param.pattern, &mut names);
                names
            })
            .collect();
        if let Some(rest) = &formal_params.rest {
            let mut names = Vec::new();
            Self::collect_binding_pattern_names(&rest.rest.argument, &mut names);
            param_bindings.push(names);
        }
        let mut declared = HashSet::new();
        Self::collect_declared_names(body_stmts, &mut declared);
        let mut locals: HashSet<String> = param_bindings.iter().flatten().cloned().collect();
        locals.extend(declared.iter().cloned());
        if let Some(require) = self.webpack_factories.get(&formal_params.span) {
            self.webpack_require = Some(require.clone());
            self.webpack_scope = Some(oxc_span::Span::new(
                formal_params.span.start,
                body_stmts
                    .last()
                    .map_or(formal_params.span.end, |stmt| stmt.span().end),
            ));
        } else if self
            .webpack_require
            .as_ref()
            .is_some_and(|name| locals.contains(name))
        {
            self.webpack_require = None;
        }
        if self
            .webpack_map_var
            .as_ref()
            .is_some_and(|name| locals.contains(name))
        {
            self.webpack_map_var = None;
        }
        let local_names_checkpoint = self.local_names.checkpoint();
        let page_url_checkpoint = self.page_url_objects.checkpoint();
        let shadow_params_checkpoint = self.shadow_params.checkpoint();
        let url_lead_scope = self.url_leads_enter(&locals);
        let global_aliases_checkpoint = self.global_aliases.checkpoint();
        for name in &locals {
            self.global_aliases.remove(name.as_str());
            self.local_names.insert(name.clone());
            self.page_url_objects.remove(name.as_str());
        }
        // A local constructor `t` is not the outer `t` (see `named_this`).
        let shadowed_this: Vec<(String, usize)> = locals
            .iter()
            .filter_map(|name| Some((name.clone(), self.named_this.remove(name)?)))
            .collect();
        // A body-level declaration wins over a parameter of the same name.
        for name in param_bindings.iter().flatten() {
            self.shadow_params.insert(name.clone());
        }
        for name in &declared {
            self.shadow_params.remove(name.as_str());
        }
        let value_locals_checkpoint = self.value_locals.checkpoint();
        for name in &declared {
            self.value_locals.remove(name.as_str());
        }
        for name in Self::value_local_names(body_stmts) {
            self.value_locals.insert(name);
        }
        let is_outer = |path: &String| {
            let root = path.split(['.', '[']).next().unwrap_or(path);
            !root.starts_with("this@") && !locals.contains(root)
        };
        // What each per-parameter pass reported, as `(line, column, sink)`.
        // A sink the body reaches with *no* parameter tainted (a free
        // `location.hash`, a tainted global) is not that parameter's flow, so
        // those are subtracted once the parameter-free pass below has run.
        if self.webpack_binding_writes.is_some() {
            for param in &formal_params.items {
                self.probe_webpack_pattern_defaults(&param.pattern);
                if let Some(default) = &param.initializer {
                    self.walk_expression(default);
                }
            }
        }
        let mut param_reports: Vec<(usize, Vec<Report>)> = Vec::new();
        let mut report_needs: HashMap<(usize, Report), Vec<UrlNeed>> = HashMap::new();
        let mut report_labels: HashMap<(usize, Report), String> = HashMap::new();
        let outer_named_requests = std::mem::take(&mut self.named_requests);
        for (idx, names) in param_bindings.iter().enumerate() {
            if names.is_empty() {
                continue;
            }
            let field_taints_checkpoint = self.field_taints.checkpoint();
            let global_taints_checkpoint = self.global_taints.checkpoint();
            self.tainted_vars.clear();
            self.var_aliases.clear();
            for name in names {
                self.taint_var(name.clone());
                self.var_aliases
                    .insert(name.clone(), format!("fn_param_{}", idx));
            }
            self.collecting_tainted_returns = true;
            self.tainted_return_sources.clear();

            let before = self.vulnerabilities.len();
            self.summary_body_walk(formal_params, body_stmts, concise);
            let assumed = format!("fn_param_{idx}");
            let mut requests: Vec<(Report, UrlReach)> = self
                .named_requests
                .drain()
                .filter(|(_, (request, _))| request.source == assumed)
                .map(|(report, (request, _))| (report, request.reach))
                .collect();
            for vuln in &self.vulnerabilities[before..] {
                if let Some(request) = &vuln.request
                    && request.source == assumed
                {
                    let report = (vuln.line, vuln.column, vuln.sink.clone());
                    let body = if vuln.source == assumed {
                        ""
                    } else {
                        requests.push((report.clone(), request.reach));
                        &vuln.source
                    };
                    report_labels
                        .entry((idx, report))
                        .or_insert_with(|| request.label(body));
                }
                if !vuln.url_needs.is_empty() {
                    let report = (vuln.line, vuln.column, vuln.sink.clone());
                    report_needs
                        .entry((idx, report))
                        .or_insert_with(|| vuln.url_needs.clone());
                }
            }
            if !requests.is_empty() {
                // The widest first.
                requests.sort_by(|a, b| (b.1, &a.0).cmp(&(a.1, &b.0)));
                requests.truncate(MAX_NAMED_REQUESTS);
                summary.param_requests.insert(idx, requests);
            }
            param_reports.push((
                idx,
                self.vulnerabilities[before..]
                    .iter()
                    .filter(|vuln| vuln.sink != "__return__")
                    .map(|vuln| (vuln.line, vuln.column, vuln.sink.clone()))
                    .collect(),
            ));
            if let Some((source, cut)) = self.tainted_return_sources.first() {
                summary.tainted_param_returns.insert(idx, source.clone());
                if let Some(cut) = cut
                    && (self.tainted_return_sources.iter())
                        .all(|(_, other)| other.as_ref() == Some(cut))
                {
                    summary.param_return_cuts.insert(idx, cut.clone());
                }
            }
            self.vulnerabilities.truncate(before);
            self.tainted_return_sources.clear();
            let fields: Vec<String> = self
                .field_taints
                .keys_added_since(&field_taints_checkpoint)
                .into_iter()
                .filter(is_outer)
                .collect();
            let globals: Vec<String> = self
                .global_taints
                .keys_added_since(&global_taints_checkpoint)
                .into_iter()
                .filter(is_outer)
                .collect();
            self.global_taints.rollback(global_taints_checkpoint);
            self.field_taints.rollback(field_taints_checkpoint);
            if !fields.is_empty() || !globals.is_empty() {
                summary.tainted_param_writes.insert(idx, (fields, globals));
            }
        }

        // Also capture return taint that does not depend on tainted parameters
        // (e.g., function directly returning location.hash)
        self.tainted_vars.clear();
        self.var_aliases.clear();
        self.collecting_tainted_returns = true;
        self.tainted_return_sources.clear();
        let before = self.vulnerabilities.len();
        // Not a parameter named for the global it is handed: `function
        // readCookie(document) { return document.cookie }`.
        let is_global = |name: &&String| {
            matches!(
                name.as_str(),
                "window" | "document" | "location" | "self" | "globalThis" | "top" | "parent"
            )
        };
        let outer_plain_params = std::mem::replace(
            &mut self.plain_params,
            params
                .iter()
                .filter(|name| !is_global(name))
                .cloned()
                .collect(),
        );
        // A global this pass taints stays tainted (`function () { g =
        // location.hash; }`), but its source label lives in `var_aliases`,
        // which is put back wholesale below — so carry the labels across.
        let global_taints_checkpoint = self.global_taints.checkpoint();
        self.summary_body_walk(formal_params, body_stmts, concise);
        let tainted_globals: Vec<(String, String)> = self
            .global_taints
            .keys_added_since(&global_taints_checkpoint)
            .into_iter()
            .filter_map(|name| {
                let source = self.var_aliases.get(&name).cloned()?;
                // An enclosing pass's assumed parameter is not a source.
                (!source.starts_with("fn_param_")).then_some((name, source))
            })
            .collect();
        self.global_taints.rollback(global_taints_checkpoint);
        for (name, _) in &tainted_globals {
            self.global_taints.insert(name.clone());
        }
        self.plain_params = outer_plain_params;
        // An enclosing summary pass's *assumed* parameter (`fn_param_N`,
        // reaching this body through a global it wrote) is not a source.
        let mut returned = (self.tainted_return_sources.iter())
            .filter(|(source, _)| !source.starts_with("fn_param_"));
        if let Some((source, cut)) = returned.next() {
            summary.return_without_tainted_params = Some(source.clone());
            if returned.all(|(_, other)| other == cut) {
                summary.return_cut = cut.clone();
            }
        }
        let free: HashSet<Report> = self.vulnerabilities[before..]
            .iter()
            .map(|vuln| (vuln.line, vuln.column, vuln.sink.clone()))
            .collect();
        for (idx, reports) in &param_reports {
            if let Some(report) = reports.iter().find(|report| !free.contains(report)) {
                summary.tainted_param_sinks.insert(*idx, report.2.clone());
                let key = (*idx, report.clone());
                if let Some(needs) = report_needs.remove(&key) {
                    summary.param_sink_needs.insert(*idx, needs);
                }
                if let Some(label) = report_labels.remove(&key) {
                    summary.param_sink_labels.insert(*idx, label);
                }
            }
        }
        self.vulnerabilities.truncate(before);
        self.named_requests = outer_named_requests;

        // A navigation sink is harmless to an argument whose first characters
        // the attacker does not write (see `url_lead`) — as long as the body
        // hands the argument on as it came. One more pass with the parameter
        // assumed to be such a value: what that still reports is what a
        // pinned argument reaches (`location.href = u.slice(1)`, a second
        // write to `innerHTML`).
        for (idx, names) in param_bindings.iter().enumerate() {
            if !summary
                .tainted_param_sinks
                .get(&idx)
                .is_some_and(|sink| is_navigation_sink(sink))
            {
                continue;
            }
            let field_taints_checkpoint = self.field_taints.checkpoint();
            let global_taints_checkpoint = self.global_taints.checkpoint();
            self.tainted_vars.clear();
            self.var_aliases.clear();
            for name in names {
                self.taint_var(name.clone());
                self.var_aliases
                    .insert(name.clone(), format!("fn_param_{idx}"));
                self.url_leads
                    .insert(name.clone(), (UrlLead::Passive, true));
            }
            self.summary_body_walk(formal_params, body_stmts, concise);
            if let Some(sink) = self.first_param_sink(before, &free) {
                summary.pinned_param_sinks.insert(idx, sink);
            }
            self.vulnerabilities.truncate(before);
            for name in names {
                self.url_leads.remove(name.as_str());
            }
            self.global_taints.rollback(global_taints_checkpoint);
            self.field_taints.rollback(field_taints_checkpoint);
        }

        // As a `message` handler, parameter 0 is an event whose `origin` the
        // body may check (see `guards`): one more pass with that known, only
        // for a body that mentions an origin at all.
        if let Some(event) = params.first().filter(|name| !name.starts_with('#'))
            && summary.tainted_param_sinks.contains_key(&0)
            && let (Some(first), Some(last)) = (body_stmts.first(), body_stmts.last())
            && self
                .source_code
                .get(first.span().start as usize..last.span().end as usize)
                .is_some_and(|body| body.contains("origin"))
        {
            let field_taints_checkpoint = self.field_taints.checkpoint();
            let global_taints_checkpoint = self.global_taints.checkpoint();
            let origins_checkpoint = self.message_origins.checkpoint();
            self.tainted_vars.clear();
            self.var_aliases.clear();
            self.taint_var(event.clone());
            self.var_aliases
                .insert(event.clone(), "fn_param_0".to_string());
            self.message_origins
                .insert(format!("{event}.origin"), vec![event.clone()]);
            let outer_deps = self.origin_guard_deps.take();
            self.summary_body_walk(formal_params, body_stmts, concise);
            summary.origin_guard_deps = self.origin_guard_deps.replace(outer_deps);
            summary.message_param_sink = Some(self.first_param_sink(before, &free));
            self.vulnerabilities.truncate(before);
            self.message_origins.rollback(origins_checkpoint);
            self.global_taints.rollback(global_taints_checkpoint);
            self.field_taints.rollback(field_taints_checkpoint);
        }

        summary.lookup = self.lookup_in(formal_params, body_stmts);

        // A string lead says nothing about fields extracted from an object
        // or a rest array. Only simple parameter slots preserve a URL lead.
        summary.return_lead_ambiguous = self
            .function_summaries
            .get(&function_name)
            .is_some_and(|existing| existing.return_lead_ambiguous);
        if !summary.return_lead_ambiguous
            && params.len() <= MAX_URL_LEAD_PARAMS
            && formal_params.rest.is_none()
            && formal_params.items.iter().all(|param| {
                param.initializer.is_none()
                    && matches!(param.pattern, BindingPattern::BindingIdentifier(_))
            })
            && (!summary.tainted_param_returns.is_empty()
                || summary.return_without_tainted_params.is_some()
                // `function base() { return location.origin + '/app' }`:
                // clean, but what a caller appends does not start the URL.
                || [".origin", ".protocol"]
                    .iter()
                    .any(|part| self.stmts_source(body_stmts).contains(part)))
        {
            summary.return_url_lead = Some(self.summary_return_url_lead(
                formal_params,
                body_stmts,
                concise,
                &params,
                None,
            ));
            if summary.return_url_lead == Some(UrlLead::Open) {
                for idx in summary.tainted_param_returns.keys() {
                    let lead = self.summary_return_url_lead(
                        formal_params,
                        body_stmts,
                        concise,
                        &params,
                        Some(*idx),
                    );
                    if lead != UrlLead::Open {
                        summary.pinned_param_return_leads.insert(*idx, lead);
                    }
                }
            }
        }

        if webpack_writes.is_some() {
            let mut webpack_owned = param_bindings
                .iter()
                .flatten()
                .cloned()
                .collect::<HashSet<_>>();
            for stmt in body_stmts {
                match stmt {
                    Statement::VariableDeclaration(d) => {
                        for d in &d.declarations {
                            let mut names = Vec::new();
                            Self::collect_binding_pattern_names(&d.id, &mut names);
                            webpack_owned.extend(names);
                        }
                    }
                    Statement::FunctionDeclaration(f) => {
                        webpack_owned.extend(f.id.iter().map(|id| id.name.to_string()))
                    }
                    _ => {}
                }
            }
            self.leave_webpack_write_scope(webpack_writes, &webpack_owned);
        } else {
            self.webpack_binding_writes = None;
        }
        self.webpack_require = saved_webpack_require;
        self.webpack_scope = saved_webpack_scope;
        self.webpack_map_var = saved_webpack_map;
        if let Some(idx) = self.direct_selector_param(formal_params, body_stmts, &params)
            && summary
                .tainted_param_sinks
                .get(&idx)
                .is_some_and(|sink| sink == "jQuery$")
            && param_reports
                .iter()
                .find(|(param, _)| *param == idx)
                .is_some_and(|(_, reports)| {
                    reports
                        .iter()
                        .filter(|report| !free.contains(*report))
                        .all(|(_, _, sink)| sink == "jQuery$")
                })
        {
            summary.selector_param = Some(idx);
        }

        self.tainted_vars = saved_tainted;
        self.field_only_taint = saved_field_only;
        self.var_aliases = saved_aliases;
        for (name, source) in tainted_globals {
            self.var_aliases.insert(name, source);
        }
        self.url_leads_exit(url_lead_scope, &locals);
        for name in &locals {
            self.named_this.remove(name);
        }
        self.named_this.extend(shadowed_this);
        self.instance_classes.rollback(instance_classes_checkpoint);
        self.plain_object_vars.rollback(plain_objects_checkpoint);
        self.bound_function_aliases
            .rollback(bound_aliases_checkpoint);
        self.response_object_vars.rollback(response_vars_checkpoint);
        self.css_custom_property_sources
            .rollback(css_custom_properties_checkpoint);
        self.idb_request_vars.rollback(idb_requests_checkpoint);
        self.idb_object_store_vars.rollback(idb_stores_checkpoint);
        self.element_tag_vars.rollback(image_vars_checkpoint);
        self.local_names.rollback(local_names_checkpoint);
        self.page_url_objects.rollback(page_url_checkpoint);
        self.shadow_params.rollback(shadow_params_checkpoint);
        self.value_locals.rollback(value_locals_checkpoint);
        self.global_aliases.rollback(global_aliases_checkpoint);
        self.vulnerabilities.truncate(saved_vuln_len);
        self.url_needs = saved_url_needs;
        self.collecting_return_url_lead
            .set(saved_collecting_return_url_lead);
        self.return_url_lead = saved_return_url_lead;
        self.collecting_tainted_returns = saved_collecting_tainted_returns;
        self.tainted_return_sources = saved_tainted_return_sources;

        self.function_summaries.insert(function_name, summary);
    }
    fn lookup_in(&self, params: &FormalParameters<'a>, body: &[Statement<'a>]) -> Lookup {
        const FROM_URL: &[&str] = &["searchParams", "?&", "?|&", "&?", "'?'", "\"?\""];
        const MAX_LEN: usize = 4096;
        let body = self.stmts_source(body);
        let key = params.items.first().map(|key| &key.pattern);
        match key {
            Some(BindingPattern::BindingIdentifier(key))
                if body.len() <= MAX_LEN && looks_up(body, key.name.as_str()) =>
            {
                match FROM_URL.iter().any(|text| body.contains(text)) {
                    true => Lookup::QueryOfUrl,
                    false => Lookup::Text,
                }
            }
            _ => Lookup::None,
        }
    }

    /// Prove a return lead against all parameters at once, so pinning one
    /// argument cannot hide a different argument that supplies the start.
    fn summary_return_url_lead(
        &mut self,
        formal_params: &FormalParameters<'a>,
        body_stmts: &[Statement<'a>],
        concise: bool,
        params: &[String],
        pinned: Option<usize>,
    ) -> UrlLead {
        if self.work_steps.get() >= self.work_budget {
            return UrlLead::Open;
        }
        let tainted = std::mem::take(&mut self.tainted_vars);
        let aliases = std::mem::take(&mut self.var_aliases);
        let field_only = std::mem::take(&mut self.field_only_taint);
        let url_objects = std::mem::take(&mut self.url_object_sources);
        let global_aliases = std::mem::take(&mut self.global_aliases);
        // A captured variable may be rebound after the function is defined.
        let leads = std::mem::take(&mut self.url_leads);
        let kills = std::mem::take(&mut self.url_lead_kills);
        let fields = self.field_taints.checkpoint();
        let globals = self.global_taints.checkpoint();
        let pages = std::mem::take(&mut self.page_url_objects);
        let classes = self.instance_classes.checkpoint();
        let plain_objects = self.plain_object_vars.checkpoint();
        let bound = self.bound_function_aliases.checkpoint();
        let responses = self.response_object_vars.checkpoint();
        let css = self.css_custom_property_sources.checkpoint();
        let requests = self.idb_request_vars.checkpoint();
        let stores = self.idb_object_store_vars.checkpoint();
        let elements = self.element_tag_vars.checkpoint();
        for (idx, name) in params.iter().enumerate() {
            self.taint_var(name.clone());
            self.var_aliases
                .insert(name.clone(), format!("fn_param_{idx}"));
            if pinned == Some(idx) {
                self.url_leads.insert(name.clone(), (UrlLead::Pinned, true));
            }
        }
        let before = self.vulnerabilities.len();
        let outer_collecting = self.collecting_return_url_lead.get();
        let outer_lead = self.return_url_lead.take();
        self.collecting_return_url_lead.set(true);
        let outer_pass = self.in_return_lead_pass;
        self.in_return_lead_pass = true;
        let epoch = self.url_lead_write_epoch;
        self.summary_body_walk(formal_params, body_stmts, concise);
        let lead = if concise && epoch != self.url_lead_write_epoch {
            UrlLead::Open
        } else {
            match self.return_url_lead {
                Some(UrlLead::PageUrl) => UrlLead::PageUrl,
                Some(UrlLead::Pinned) => UrlLead::Pinned,
                // A passive return can be partial scheme text (`java`).
                // Its caller may append the remaining `script:`.
                _ => UrlLead::Open,
            }
        };
        self.in_return_lead_pass = outer_pass;
        self.collecting_return_url_lead.set(outer_collecting);
        self.return_url_lead = outer_lead;
        self.vulnerabilities.truncate(before);
        self.global_aliases = global_aliases;
        self.url_object_sources = url_objects;
        self.field_only_taint = field_only;
        self.element_tag_vars.rollback(elements);
        self.idb_object_store_vars.rollback(stores);
        self.idb_request_vars.rollback(requests);
        self.css_custom_property_sources.rollback(css);
        self.response_object_vars.rollback(responses);
        self.bound_function_aliases.rollback(bound);
        self.instance_classes.rollback(classes);
        self.plain_object_vars.rollback(plain_objects);
        self.page_url_objects = pages;
        self.global_taints.rollback(globals);
        self.field_taints.rollback(fields);
        self.url_leads = leads;
        self.url_lead_kills = kills;
        self.tainted_vars = tainted;
        self.var_aliases = aliases;
        lead
    }

    /// One hypothetical walk of a summarised function's body.
    fn summary_body_walk(
        &mut self,
        formal_params: &FormalParameters<'a>,
        body_stmts: &[Statement<'a>],
        concise: bool,
    ) {
        let outer_require = self.webpack_require.clone();
        let outer_map = self.webpack_map_var.clone();
        let body_frame = self.enter_body();
        self.with_function_this(formal_params, |v| v.walk_statements(body_stmts));
        if concise {
            self.collect_concise_return(body_stmts);
        }
        self.leave_body(body_frame);
        self.webpack_require = outer_require;
        self.webpack_map_var = outer_map;
    }
    /// A concise arrow (`n => expr`) has no `return` statement — its body
    /// *is* the returned expression — so record it the way the `return` walk
    /// in `walk_statement` would.
    fn collect_concise_return(&mut self, body_stmts: &[Statement<'a>]) {
        let Some(Statement::ExpressionStatement(stmt)) = body_stmts.first() else {
            return;
        };
        self.collect_return_url_lead(Some(&stmt.expression));
        self.collect_tainted_return(&stmt.expression);
    }
    pub(super) fn collect_tainted_return(&mut self, value: &Expression<'a>) {
        if self.is_tainted(value) {
            let source = self
                .find_source_in_expr(value)
                .unwrap_or_else(|| "unknown source".to_string());
            let cut = self.copied_text_cut(value);
            self.tainted_return_sources.push((source, cut));
        }
    }
    pub(super) fn register_function_declaration(&mut self, func_decl: &Function<'a>) {
        let Some(id) = &func_decl.id else {
            return;
        };
        let Some(body) = &func_decl.body else {
            return;
        };
        self.register_function_summary(
            id.name.to_string(),
            &func_decl.params,
            &body.statements,
            false,
        );
    }
    pub(super) fn register_object_literal_method_summaries(
        &mut self,
        object_name: &str,
        obj: &ObjectExpression<'a>,
    ) {
        for prop in &obj.properties {
            let ObjectPropertyKind::ObjectProperty(p) = prop else {
                continue;
            };
            let Some(method_name) = self.get_property_key_name(&p.key) else {
                continue;
            };
            let summary_name = format!("{}.{}", object_name, method_name);

            match &p.value {
                Expression::FunctionExpression(func_expr) => {
                    if let Some(body) = &func_expr.body {
                        self.register_function_summary(
                            summary_name.clone(),
                            &func_expr.params,
                            &body.statements,
                            false,
                        );
                    }
                    // `{ get v() { return location.hash } }` — reading `o.v`
                    // runs the getter.
                    if p.kind == PropertyKind::Get
                        && let Some(source) = self
                            .summary(&summary_name)
                            .and_then(|summary| summary.return_without_tainted_params.clone())
                    {
                        self.field_taints.insert(summary_name, source);
                    }
                }
                Expression::ArrowFunctionExpression(arrow_expr) => {
                    self.register_function_summary(
                        summary_name,
                        &arrow_expr.params,
                        &arrow_expr.body.statements,
                        arrow_expr.expression,
                    );
                }
                _ => {}
            }
        }
    }
    pub(super) fn register_class_method_summaries_for_name(
        &mut self,
        class_name: &str,
        class_decl: &Class<'a>,
    ) {
        self.register_class_accessor_fields(class_name, class_decl);
        for elem in &class_decl.body.body {
            // `onMessage = (e) => { … }` is a method in all but spelling.
            if let ClassElement::PropertyDefinition(property) = elem
                && let Some(name) = self.get_property_key_name(&property.key)
            {
                let key = format!("{class_name}.{name}");
                match &property.value {
                    Some(Expression::ArrowFunctionExpression(arrow)) => self
                        .register_function_summary(
                            key,
                            &arrow.params,
                            &arrow.body.statements,
                            arrow.expression,
                        ),
                    Some(Expression::FunctionExpression(func)) => {
                        if let Some(body) = &func.body {
                            self.register_function_summary(
                                key,
                                &func.params,
                                &body.statements,
                                false,
                            );
                        }
                    }
                    _ => {}
                }
                continue;
            }
            let ClassElement::MethodDefinition(method_def) = elem else {
                continue;
            };
            if !matches!(
                method_def.kind,
                MethodDefinitionKind::Method | MethodDefinitionKind::Constructor
            ) {
                continue;
            }
            let Some(method_name) = self.get_property_key_name(&method_def.key) else {
                continue;
            };
            let Some(body) = &method_def.value.body else {
                continue;
            };
            self.register_function_summary(
                format!("{}.{}", class_name, method_name),
                &method_def.value.params,
                &body.statements,
                false,
            );
        }
    }

    /// Record the two halves of the accessor indirection for `class_name`:
    /// which fields the constructor stores straight from a parameter, and which
    /// getters just hand a field back.
    ///
    /// Together they let `new C(tainted).accessor` resolve — a read the member
    /// walk cannot follow on its own, because the accessor is a function call
    /// whose body never mentions the constructor argument.
    ///
    /// Both halves are deliberately literal-minded. Only a bare
    /// `this.field = param` is a stored parameter, so a constructor that
    /// sanitizes (`this.field = escapeHtml(param)`) records nothing and the
    /// accessor reads clean; and only a getter whose body is `return this.field`
    /// is an alias, so a getter that formats or escapes its field records
    /// nothing either.
    pub(super) fn register_class_accessor_fields(
        &mut self,
        class_name: &str,
        class_decl: &Class<'a>,
    ) {
        for elem in &class_decl.body.body {
            let ClassElement::MethodDefinition(method_def) = elem else {
                continue;
            };
            let Some(body) = &method_def.value.body else {
                continue;
            };
            match method_def.kind {
                MethodDefinitionKind::Constructor => {
                    let params = self.extract_param_names(&method_def.value.params);
                    for stmt in &body.statements {
                        let Statement::ExpressionStatement(expr_stmt) = stmt else {
                            continue;
                        };
                        let Expression::AssignmentExpression(assign) = &expr_stmt.expression else {
                            continue;
                        };
                        if assign.operator != AssignmentOperator::Assign {
                            continue;
                        }
                        let AssignmentTarget::StaticMemberExpression(target) = &assign.left else {
                            continue;
                        };
                        if !matches!(target.object, Expression::ThisExpression(_)) {
                            continue;
                        }
                        let Expression::Identifier(rhs) = &assign.right else {
                            continue;
                        };
                        let Some(idx) = params.iter().position(|p| p == rhs.name.as_str()) else {
                            continue;
                        };
                        self.class_ctor_param_fields.insert(
                            format!("{class_name}.{}", target.property.name.as_str()),
                            idx,
                        );
                    }
                }
                MethodDefinitionKind::Get => {
                    let Some(getter_name) = self.get_property_key_name(&method_def.key) else {
                        continue;
                    };
                    for stmt in &body.statements {
                        let Statement::ReturnStatement(ret) = stmt else {
                            continue;
                        };
                        let Some(Expression::StaticMemberExpression(member)) = &ret.argument else {
                            continue;
                        };
                        if !matches!(member.object, Expression::ThisExpression(_)) {
                            continue;
                        }
                        self.class_getter_fields.insert(
                            format!("{class_name}.{getter_name}"),
                            member.property.name.to_string(),
                        );
                        break;
                    }
                }
                _ => {}
            }
        }
    }
}

/// Whether `code` looks something up under the name in the variable `key`:
/// `.get(key)`, `new RegExp('[?&]' + key + …)`, `pair[0] == key`, `vars[key]`.
fn looks_up(code: &str, key: &str) -> bool {
    const MAX_USES: usize = 64;
    let is_word = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    let is_in_regex = |before: &str| {
        let pattern = before
            .rsplit(';')
            .next()
            .and_then(|s| s.rsplit_once("RegExp("));
        let mut depth = 0;
        pattern.is_some_and(|(_, pattern)| {
            pattern.chars().all(|c| {
                depth += i32::from(c == '(') - i32::from(c == ')');
                depth >= 0
            })
        })
    };
    let is_literal = |text: &str| {
        text.starts_with(['\'', '"', '`'])
            || text.starts_with(|c: char| c.is_ascii_digit())
            || (["null", "undefined", "void", "true", "false"].iter())
                .any(|word| text.starts_with(word))
    };
    code.match_indices(key).take(MAX_USES).any(|(at, _)| {
        let (before, after) = (&code[..at], &code[at + key.len()..]);
        if before.ends_with(is_word) || after.starts_with(is_word) {
            return false;
        }
        let (before, after) = (before.trim_end(), after.trim_start());
        // `if (key == null)` asks for a default.
        let is_compared = before.ends_with("==")
            || (after.strip_prefix("=="))
                .is_some_and(|with| !is_literal(with.trim_start_matches('=').trim_start()));
        let is_index = (before.strip_suffix('[')).is_some_and(|of| of.ends_with(is_word));
        is_compared
            || is_index
            || [".get(", ".getAll(", ".has("]
                .iter()
                .any(|call| before.ends_with(call))
            || is_in_regex(before)
    })
}
