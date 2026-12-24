//! The traversal itself: statements, declarators, and expressions.
//!
//! Every other module in here is reached from this walk, which is also where the
//! recursion guard is taken — hostile deeply-nested input would otherwise
//! overflow the stack before any analysis happens.

use super::*;

impl<'a> DomXssVisitor<'a> {
    /// Walk through a single statement.
    ///
    /// Nested statements (`if(a)if(b)…`, `for(;;)for(;;)…`, nested blocks)
    /// recurse here, so the shared recursion guard bounds statement nesting the
    /// same way it bounds expression nesting — stopping past
    /// [`MAX_AST_VISIT_DEPTH`] so a hostile chain that parsed (on the large
    /// analysis stack) can't overflow the walk.
    pub(super) fn walk_statement(&mut self, stmt: &Statement<'a>) {
        let Some(_guard) = self.enter_recursion() else {
            if self.collecting_return_url_lead.get() {
                self.return_url_lead = Some(UrlLead::Open);
            }
            return;
        };
        match stmt {
            Statement::VariableDeclaration(var_decl) => {
                for decl in &var_decl.declarations {
                    self.walk_variable_declarator(decl);
                }
            }
            Statement::ExpressionStatement(expr_stmt) => {
                self.walk_expression(&expr_stmt.expression);
            }
            Statement::BlockStatement(block) => self.walk_block(&block.body),
            Statement::IfStatement(if_stmt) => {
                self.walk_expression(&if_stmt.test);
                // What the test vouches for on each branch (see `guards`).
                // The index is only trusted as the whole test: in
                // `reset() || i === -1` the left side may rebind `i` first.
                if !is_bare_comparison(&if_stmt.test) {
                    self.adjacent_index = None;
                }
                let (when_true, when_false) = self.condition_guards(&if_stmt.test);
                let condition = self.condition(&if_stmt.test);
                // Only this test: an `if` nested in the branches is not adjacent.
                self.adjacent_index = None;
                // Branch bodies are conditional: suppress detaint inside them.
                self.branch_depth += 1;
                self.under_condition(&condition, true, |v| {
                    v.walk_guarded_branch(&when_true, &if_stmt.consequent);
                });
                if let Some(alt) = &if_stmt.alternate {
                    self.under_condition(&condition, false, |v| {
                        v.walk_guarded_branch(&when_false, alt);
                    });
                }
                self.branch_depth -= 1;
                // `if (!ok(x)) return;` — past it, the test held: for the rest
                // of the body, or of the branch that this is in.
                let in_body = self.branch_depth == self.branch_base;
                if Self::always_exits(&if_stmt.consequent) {
                    if in_body {
                        self.untaint_for_rest_of_body(&when_false);
                    }
                    self.assume(&condition, false);
                }
                if if_stmt.alternate.as_ref().is_some_and(Self::always_exits) {
                    if in_body {
                        self.untaint_for_rest_of_body(&when_true);
                    }
                    self.assume(&condition, true);
                }
            }
            Statement::WhileStatement(while_stmt) => {
                self.walk_expression(&while_stmt.test);
                self.branch_depth += 1;
                self.walk_statement(&while_stmt.body);
                self.branch_depth -= 1;
            }
            Statement::ForStatement(for_stmt) => {
                // `init` runs unconditionally; `update`/`body` are conditional.
                match &for_stmt.init {
                    Some(ForStatementInit::VariableDeclaration(var_decl)) => {
                        for decl in &var_decl.declarations {
                            self.walk_variable_declarator(decl);
                        }
                    }
                    // Expression-form init (`for (x = location.hash; …)`): the
                    // assignment runs unconditionally, so walk it so its taint is
                    // tracked into the body (otherwise a downstream sink is missed).
                    Some(init) => {
                        if let Some(expr) = init.as_expression() {
                            self.walk_expression(expr);
                        }
                    }
                    None => {}
                }
                if let Some(test) = &for_stmt.test {
                    self.walk_expression(test);
                }
                self.branch_depth += 1;
                if let Some(update) = &for_stmt.update {
                    self.walk_expression(update);
                }
                self.walk_statement(&for_stmt.body);
                self.branch_depth -= 1;
            }
            // `for (x of iterable)`: iterating a tainted iterable yields tainted
            // elements, so taint the loop binding when the right-hand expression
            // is tainted. Without this arm the old catch-all `_ => {}` dropped the
            // body entirely — a false negative for source->sink flows inside this
            // common (especially minified) loop form.
            Statement::ForOfStatement(for_of) => {
                self.walk_expression(&for_of.right);
                let lexical_names = match &for_of.left {
                    ForStatementLeft::VariableDeclaration(decl)
                        if decl.kind != VariableDeclarationKind::Var =>
                    {
                        let mut names = HashSet::new();
                        for declarator in &decl.declarations {
                            Self::collect_binding_pattern_strs(&declarator.id, &mut names);
                        }
                        names
                    }
                    _ => HashSet::new(),
                };
                let outer_bindings = lexical_names
                    .iter()
                    .map(|name| (name.clone(), self.take_binding_state(name)))
                    .collect::<Vec<_>>();
                // `for (const [k, v] of params)` binds through a pattern.
                if self.is_tainted(&for_of.right) {
                    let source = self
                        .find_source_in_expr(&for_of.right)
                        .unwrap_or_else(|| "unknown source".to_string());
                    match &for_of.left {
                        ForStatementLeft::VariableDeclaration(var_decl) => {
                            for decl in &var_decl.declarations {
                                self.taint_binding_pattern(&decl.id, &source);
                            }
                        }
                        target => {
                            let mut names = HashSet::new();
                            Self::collect_for_loop_left(target, &mut names);
                            for name in names {
                                self.page_url_objects.remove(name.as_str());
                                self.forget_url_lead(&name);
                                self.taint_var(name.clone());
                                self.var_aliases.insert(name, source.clone());
                            }
                        }
                    }
                }
                let mut bound = HashSet::new();
                Self::collect_for_loop_left(&for_of.left, &mut bound);
                if let ForStatementLeft::AssignmentTargetIdentifier(id) = &for_of.left {
                    bound.insert(id.name.to_string());
                }
                self.branch_depth += 1;
                self.with_block_bindings(&bound, |v| v.walk_statement(&for_of.body));
                self.branch_depth -= 1;
                for (name, state) in outer_bindings {
                    self.restore_binding_state(name, state);
                }
            }
            // `for (k in obj)` binds property keys, not values. A parsed
            // attacker-controlled JSON object can have attacker-controlled keys;
            // strings and arrays still yield only numeric indices.
            Statement::ForInStatement(for_in) => {
                self.walk_expression(&for_in.right);
                let mut bound = HashSet::new();
                Self::collect_for_loop_left(&for_in.left, &mut bound);
                let lexical_names = match &for_in.left {
                    ForStatementLeft::VariableDeclaration(decl)
                        if decl.kind != VariableDeclarationKind::Var =>
                    {
                        let mut names = HashSet::new();
                        for declarator in &decl.declarations {
                            Self::collect_binding_pattern_strs(&declarator.id, &mut names);
                        }
                        names
                    }
                    _ => HashSet::new(),
                };
                let outer_bindings = lexical_names
                    .iter()
                    .map(|name| (name.clone(), self.take_binding_state(name)))
                    .collect::<Vec<_>>();
                if let Some(source) = self.tainted_json_parse_source(&for_in.right) {
                    for name in &bound {
                        self.page_url_objects.remove(name.as_str());
                        self.forget_url_lead(name);
                        self.taint_var(name.clone());
                        self.var_aliases.insert(name.clone(), source.clone());
                    }
                }
                self.branch_depth += 1;
                self.with_block_bindings(&bound, |v| v.walk_statement(&for_in.body));
                self.branch_depth -= 1;
                for (name, state) in outer_bindings {
                    self.restore_binding_state(name, state);
                }
            }
            Statement::DoWhileStatement(do_while) => {
                self.branch_depth += 1;
                self.walk_statement(&do_while.body);
                self.branch_depth -= 1;
                self.walk_expression(&do_while.test);
            }
            // A labeled statement (`loop: for (…) …`) just wraps its body; walk
            // through so the labeled loop/block isn't skipped.
            Statement::LabeledStatement(labeled) => {
                self.walk_statement(&labeled.body);
            }
            Statement::WithStatement(with_stmt) => {
                self.walk_expression(&with_stmt.object);
                self.walk_statement(&with_stmt.body);
            }
            Statement::FunctionDeclaration(func_decl) => self.walk_function_declaration(func_decl),
            Statement::ClassDeclaration(class_decl) => self.walk_class_declaration(class_decl),
            // `export function f(){…}` / `export const q = …` / `export class
            // C {…}` wrap an ordinary declaration; without these arms a module
            // script's exported code was never walked at all.
            Statement::ExportNamedDeclaration(export) => match &export.declaration {
                Some(Declaration::VariableDeclaration(var_decl)) => {
                    for decl in &var_decl.declarations {
                        self.walk_variable_declarator(decl);
                    }
                }
                Some(Declaration::FunctionDeclaration(func_decl)) => {
                    self.walk_function_declaration(func_decl);
                }
                Some(Declaration::ClassDeclaration(class_decl)) => {
                    self.walk_class_declaration(class_decl);
                }
                _ => {}
            },
            Statement::ExportDefaultDeclaration(export) => match &export.declaration {
                ExportDefaultDeclarationKind::FunctionDeclaration(func_decl) => {
                    self.walk_function_declaration(func_decl);
                }
                ExportDefaultDeclarationKind::ClassDeclaration(class_decl) => {
                    self.walk_class_declaration(class_decl);
                }
                kind => {
                    if let Some(expr) = kind.as_expression() {
                        self.walk_expression(expr);
                    }
                }
            },
            Statement::ReturnStatement(return_stmt) => {
                let epoch = self.url_lead_write_epoch;
                if let Some(argument) = &return_stmt.argument {
                    if self.collecting_tainted_returns && self.is_tainted(argument) {
                        let source = self
                            .find_source_in_expr(argument)
                            .unwrap_or_else(|| "unknown source".to_string());
                        self.tainted_return_sources.push(source);
                    }
                    self.walk_expression(argument);
                }
                if self.collecting_return_url_lead.get() && epoch != self.url_lead_write_epoch {
                    self.return_url_lead = Some(UrlLead::Open);
                } else {
                    self.collect_return_url_lead(return_stmt.argument.as_ref());
                }
            }
            Statement::ThrowStatement(throw_stmt) => {
                self.walk_expression(&throw_stmt.argument);
            }
            Statement::SwitchStatement(switch_stmt) => {
                self.walk_expression(&switch_stmt.discriminant);
                // `switch (x) { case 'a': … }` — in a literal case `x` is that
                // literal. A `default` that is not last can fall through into
                // one, so only the default-last (or default-less) shape counts.
                let cases = &switch_stmt.cases;
                let literal_cases = cases
                    .iter()
                    .position(|case| case.test.is_none())
                    .is_none_or(|default| default + 1 == cases.len())
                    && cases
                        .iter()
                        .filter_map(|case| case.test.as_ref())
                        .all(Self::is_plain_literal);
                let subject: Vec<guards::GuardTarget> =
                    match self.guard_subject(&switch_stmt.discriminant) {
                        Some(target @ guards::GuardTarget::Var(_)) if literal_cases => vec![target],
                        _ => Vec::new(),
                    };
                self.branch_depth += 1;
                for case in cases {
                    if let Some(test) = &case.test {
                        self.walk_expression(test);
                    }
                    let taken = case.test.is_some().then(|| self.untaint(&subject));
                    let condition = case
                        .test
                        .as_ref()
                        .map(|test| self.case_condition(&switch_stmt.discriminant, test))
                        .unwrap_or_default();
                    self.under_condition(&condition, true, |v| {
                        v.walk_statements(&case.consequent);
                    });
                    if let Some(taken) = taken {
                        self.retaint(taken);
                    }
                }
                self.branch_depth -= 1;
            }
            Statement::TryStatement(try_stmt) => {
                // `catch`/`finally` are conditional; the `try` block may also
                // abort partway, so treat the whole construct as a branch.
                self.branch_depth += 1;
                let needs = self.url_needs.len();
                self.walk_block(&try_stmt.block.body);
                // A test that threw is what `catch` runs for.
                self.url_needs.truncate(needs);
                if let Some(handler) = &try_stmt.handler {
                    let mut bound = HashSet::new();
                    if let Some(param) = &handler.param {
                        Self::collect_binding_pattern_strs(&param.pattern, &mut bound);
                    }
                    self.with_block_bindings(&bound, |v| v.walk_block(&handler.body.body));
                }
                if let Some(finalizer) = &try_stmt.finalizer {
                    self.walk_block(&finalizer.body);
                }
                self.branch_depth -= 1;
            }
            _ => {}
        }
    }
    /// Walk with `names` bound by a block — a `catch` parameter, a loop
    /// variable — which hides what the outer binding of that name stood for:
    /// `var e = window; try { … } catch (e) { el.innerHTML = e.name }`.
    fn with_block_bindings(&mut self, names: &HashSet<String>, walk: impl FnOnce(&mut Self)) {
        let outer_require = self.webpack_require.clone();
        let outer_map = self.webpack_map_var.clone();
        let hidden_plain_objects: Vec<String> = names
            .iter()
            .filter(|name| self.plain_object_vars.remove(name.as_str()))
            .cloned()
            .collect();
        let mut hidden_builtin_constructor_aliases = Vec::new();
        for name in names {
            self.forget_webpack_binding(name);
            if let Some(class) = self
                .instance_classes
                .get(name)
                .filter(|class| class.starts_with(BUILTIN_CONSTRUCTOR_ALIAS_PREFIX))
            {
                hidden_builtin_constructor_aliases.push((name.clone(), class.clone()));
                self.instance_classes.remove(name.as_str());
            }
        }
        let hidden: Vec<(String, &'static str)> = names
            .iter()
            .filter_map(|name| Some((name.clone(), self.global_aliases.remove(name.as_str())?)))
            .collect();
        for name in names {
            self.forget_url_lead(name);
        }
        walk(self);
        if outer_require.as_ref().is_some_and(|n| names.contains(n))
            || self
                .webpack_require
                .as_ref()
                .is_some_and(|n| names.contains(n))
        {
            self.webpack_require = outer_require;
        }
        if outer_map.as_ref().is_some_and(|n| names.contains(n))
            || self
                .webpack_map_var
                .as_ref()
                .is_some_and(|n| names.contains(n))
        {
            self.webpack_map_var = outer_map;
        }
        // What the block's own binding stood for ends with the block.
        for name in names {
            self.global_aliases.remove(name.as_str());
            if self
                .instance_classes
                .get(name)
                .is_some_and(|class| class.starts_with(BUILTIN_CONSTRUCTOR_ALIAS_PREFIX))
            {
                self.instance_classes.remove(name.as_str());
            }
        }
        for (name, global) in hidden {
            self.global_aliases.insert(name, global);
        }
        for (name, class) in hidden_builtin_constructor_aliases {
            self.instance_classes.insert(name, class);
        }
        for name in names {
            self.plain_object_vars.remove(name.as_str());
        }
        for name in hidden_plain_objects {
            self.plain_object_vars.insert(name);
        }
    }
    /// Parameter *flows* belong to the summary registered for this
    /// declaration and are reported at each call site. What the summary cannot
    /// represent is a free variable the body reads on its own (`function
    /// render(el) { el.innerHTML = location.hash; }`), so the body is walked
    /// here too — with its parameters shadowed, which is what keeps the two
    /// from reporting the same flow twice.
    fn walk_function_declaration(&mut self, func_decl: &Function<'a>) {
        self.walk_named_function(func_decl.id.as_ref().map(|id| id.name.as_str()), func_decl);
    }

    /// Walk a function that has a name to be constructed under: `function
    /// W() { this.q = … }` and `W.prototype.render = function () { … this.q }`
    /// run against the same object, so they share one `this`.
    pub(super) fn walk_named_function(&mut self, name: Option<&str>, func: &Function<'a>) {
        let Some(body) = &func.body else {
            return;
        };
        match name {
            Some(name) => {
                let this = self.named_this_id(name);
                // `this.render` in `function W() { … }` is `W.prototype.render`.
                let outer = self.current_class.replace(name.to_string());
                self.walk_method_body(this, &func.params, &body.statements);
                self.current_class = outer;
            }
            None => self.walk_function_literal_body(&func.params, &body.statements),
        }
    }

    pub(super) fn named_this_id(&mut self, name: &str) -> usize {
        if let Some(id) = self.named_this.get(name) {
            return *id;
        }
        self.this_scopes += 1;
        self.named_this.insert(name.to_string(), self.this_scopes);
        self.this_scopes
    }

    /// Walk a non-arrow function body whose `this` is the object `this`
    /// identifies.
    fn walk_method_body(
        &mut self,
        this: usize,
        params: &FormalParameters<'a>,
        statements: &[Statement<'a>],
    ) {
        let apply_defaults = !self.arity_known.contains(&params.span);
        let outer = std::mem::replace(&mut self.this_scope, this);
        self.walk_function_scope(params, statements, &[], apply_defaults);
        self.this_scope = outer;
    }

    /// Walk an object literal whose methods run with `this` bound to it:
    /// `{ init() { this.q = location.hash }, render() { el.innerHTML = this.q } }`.
    /// The methods can be called in any order, so when they use `this` at
    /// all they are walked once beforehand just for the fields they taint.
    pub(super) fn walk_object_literal(&mut self, object: &ObjectExpression<'a>, this: usize) {
        self.register_webpack_modules(object);
        let is_method = |property: &ObjectPropertyKind<'a>| {
            matches!(property, ObjectPropertyKind::ObjectProperty(p)
                if matches!(p.value, Expression::FunctionExpression(_)))
        };
        if !self.in_field_prepass
            && object.properties.iter().filter(|p| is_method(p)).count() >= 2
            && self
                .source_code
                .get(object.span.start as usize..object.span.end as usize)
                .is_some_and(|text| text.contains("this."))
        {
            let before = self.vulnerabilities.len();
            self.in_field_prepass = true;
            self.walk_object_properties(object, this);
            self.in_field_prepass = false;
            self.vulnerabilities.truncate(before);
        }
        self.walk_object_properties(object, this);
    }

    fn walk_object_properties(&mut self, object: &ObjectExpression<'a>, this: usize) {
        for property in &object.properties {
            match property {
                ObjectPropertyKind::ObjectProperty(property) => {
                    if property.computed
                        && let Some(key) = property.key.as_expression()
                    {
                        self.walk_expression(key);
                    }
                    self.report_dangerously_set_inner_html(property);
                    match &property.value {
                        Expression::FunctionExpression(func) => {
                            if let Some(body) = &func.body {
                                self.walk_method_body(this, &func.params, &body.statements);
                            }
                        }
                        value => self.walk_expression(value),
                    }
                }
                ObjectPropertyKind::SpreadProperty(spread) => {
                    self.walk_expression(&spread.argument)
                }
            }
        }
    }

    /// `W.prototype.render = function () { … }` and `W.prototype = { … }`:
    /// methods of `W`, summarised as `W.render` and walked with `W`'s `this`.
    /// False when `assign` is neither.
    pub(super) fn walk_prototype_assignment(&mut self, assign: &AssignmentExpression<'a>) -> bool {
        let AssignmentTarget::StaticMemberExpression(target) = &assign.left else {
            return false;
        };
        if let Some((ctor, method, func)) = Self::prototype_method(assign)
            && let Some(body) = &func.body
        {
            self.register_function_summary(
                format!("{ctor}.{method}"),
                &func.params,
                &body.statements,
                false,
            );
            let this = self.named_this_id(ctor);
            let outer = self.current_class.replace(ctor.to_string());
            self.walk_method_body(this, &func.params, &body.statements);
            self.current_class = outer;
            return true;
        }
        if target.property.name == "prototype"
            && let Expression::Identifier(ctor) = &target.object
            && let Expression::ObjectExpression(object) = &assign.right
        {
            self.register_object_literal_method_summaries(ctor.name.as_str(), object);
            let this = self.named_this_id(ctor.name.as_str());
            self.walk_object_literal(object, this);
            return true;
        }
        false
    }

    /// `var Mod = (function () { function get() { … } return { get: get }; })()`
    /// — the revealing-module pattern. The returned object's members are the
    /// module's API, so they are summarised as `Mod.get`.
    fn register_module_exports(&mut self, name: &str, init: &Expression<'a>) {
        let Expression::CallExpression(call) = init.without_parentheses() else {
            return;
        };
        let statements = match call.callee.without_parentheses() {
            Expression::FunctionExpression(func) => match &func.body {
                Some(body) => &body.statements,
                None => return,
            },
            Expression::ArrowFunctionExpression(arrow) if !arrow.expression => {
                &arrow.body.statements
            }
            _ => return,
        };
        let Some(Statement::ReturnStatement(ret)) = statements.last() else {
            return;
        };
        let Some(Expression::ObjectExpression(object)) =
            ret.argument.as_ref().map(|arg| arg.without_parentheses())
        else {
            return;
        };
        self.register_object_literal_method_summaries(name, object);
        for property in &object.properties {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                continue;
            };
            let (Some(key), Expression::Identifier(target)) =
                (self.get_property_key_name(&property.key), &property.value)
            else {
                continue;
            };
            // The function the member names, declared in the module body.
            for stmt in statements {
                let (params, body, concise) = match stmt {
                    Statement::FunctionDeclaration(func)
                        if func.id.as_ref().is_some_and(|id| id.name == target.name) =>
                    {
                        match &func.body {
                            Some(body) => (&func.params, &body.statements, false),
                            None => continue,
                        }
                    }
                    Statement::VariableDeclaration(decl) => {
                        let bound = decl
                            .declarations
                            .iter()
                            .find_map(|d| match (&d.id, &d.init) {
                                (BindingPattern::BindingIdentifier(id), Some(init))
                                    if id.name == target.name =>
                                {
                                    Some(init)
                                }
                                _ => None,
                            });
                        match bound {
                            Some(Expression::FunctionExpression(func)) => match &func.body {
                                Some(body) => (&func.params, &body.statements, false),
                                None => continue,
                            },
                            Some(Expression::ArrowFunctionExpression(arrow)) => {
                                (&arrow.params, &arrow.body.statements, arrow.expression)
                            }
                            _ => continue,
                        }
                    }
                    _ => continue,
                };
                self.register_function_summary(format!("{name}.{key}"), params, body, concise);
                break;
            }
        }
    }

    fn walk_class_declaration(&mut self, class_decl: &Class<'a>) {
        let outer = std::mem::replace(
            &mut self.current_class,
            class_decl.id.as_ref().map(|id| id.name.to_string()),
        );
        if let Some(class_id) = &class_decl.id {
            self.register_class_method_summaries_for_name(class_id.name.as_str(), class_decl);
        }
        self.walk_class_body(class_decl);
        self.current_class = outer;
    }

    /// A props-object entry a framework writes to `innerHTML` unescaped:
    /// React's `dangerouslySetInnerHTML: { __html: x }` (JSX compiles to
    /// this) and a Vue 2 render function's `domProps: { innerHTML: x }`
    /// (what `v-html` compiles to). Both key names survive minification and
    /// mean nothing else.
    pub(super) fn report_dangerously_set_inner_html(&mut self, property: &ObjectProperty<'a>) {
        if property.computed {
            return;
        }
        let (html_key, sink) = match property.key.static_name().as_deref() {
            Some("dangerouslySetInnerHTML") => ("__html", "dangerouslySetInnerHTML"),
            Some("domProps") => ("innerHTML", "innerHTML"),
            _ => return,
        };
        let Expression::ObjectExpression(inner) = property.value.without_parentheses() else {
            return;
        };
        self.report_tainted_html_key(inner, &[html_key], sink);
    }

    /// Report `props`' own entry under one of `keys` as `sink` when its value
    /// is tainted.
    pub(super) fn report_tainted_html_key(
        &mut self,
        props: &ObjectExpression<'a>,
        keys: &[&str],
        sink: &str,
    ) {
        for prop in &props.properties {
            if let ObjectPropertyKind::ObjectProperty(html) = prop
                && !html.computed
                && html
                    .key
                    .static_name()
                    .is_some_and(|name| keys.contains(&name.as_ref()))
                && self.for_sink(sink, |v| v.is_tainted(&html.value))
            {
                let source = self.find_source_in_expr(&html.value);
                self.report_vulnerability_with_source(html.span, sink, source);
                return;
            }
        }
    }

    /// Walk through a variable declarator, dispatching on the binding form:
    /// a plain identifier, object destructuring, or array destructuring.
    pub(super) fn walk_variable_declarator(&mut self, decl: &VariableDeclarator<'a>) {
        if let Some(init) = &decl.init {
            if let BindingPattern::BindingIdentifier(id) = &decl.id {
                // `var q = 'static'` rebinds an earlier `var q` exactly like
                // `q = 'static'` does (see the assignment path). Not `let` /
                // `const`: in a nested block those shadow the outer binding
                // only until the block ends.
                if decl.kind == VariableDeclarationKind::Var
                    && self.branch_depth == 0
                    && !self.is_tainted(init)
                {
                    self.tainted_vars.remove(id.name.as_str());
                    // A global keeps its taint (a function body wrote it),
                    // and so the label that says where from.
                    if !self.global_taints.contains(id.name.as_str()) {
                        self.var_aliases.remove(id.name.as_str());
                    }
                }
                self.bind_declarator_identifier(id, init);
                self.note_flag(id.name.as_str(), init);
            }
            self.note_picked_source(init);

            // Object destructuring: `const { a, b } = tainted` taints every
            // binding, and `const { hash } = location` taints the properties
            // that are sources even though the object itself is not. A
            // property's own source wins the label, so the PoC lands in the
            // right part of the URL.
            if let BindingPattern::ObjectPattern(obj_pat) = &decl.id {
                // Off `location` only the properties that are sources count
                // (`origin` is the page's own), not everything on the object.
                let whole =
                    (self.is_tainted(init) && !self.expr_is_location_object(init)).then(|| {
                        self.find_source_in_expr(init)
                            .unwrap_or_else(|| "unknown source".to_string())
                    });
                // Defaults or nested patterns need their own value semantics;
                // retain the conservative whole-object path for those shapes.
                let literal_fields = obj_pat
                    .properties
                    .iter()
                    .all(|prop| matches!(&prop.value, BindingPattern::BindingIdentifier(_)))
                    .then(|| Self::literal_object_fields(init))
                    .flatten();
                for prop in &obj_pat.properties {
                    let own = self.get_property_key_name(&prop.key).and_then(|key| {
                        self.destructured_property_source(init, &key, literal_fields.as_ref())
                    });
                    if let Some(source) = own.unwrap_or_else(|| whole.clone()) {
                        self.taint_binding_pattern(&prop.value, &source);
                    }
                }
                if let Some(rest) = &obj_pat.rest
                    && let Some(source) = &whole
                {
                    self.taint_binding_pattern(&rest.argument, source);
                }
            }

            // A plain array literal has fixed positions. Keep whole-array
            // taint when the value or binding shape is dynamic.
            if let BindingPattern::ArrayPattern(arr_pat) = &decl.id {
                let whole = self.is_tainted(init).then(|| {
                    self.find_source_in_expr(init)
                        .unwrap_or_else(|| "unknown source".to_string())
                });
                let literal = arr_pat
                    .elements
                    .iter()
                    .all(|elem| {
                        elem.as_ref()
                            .is_none_or(|elem| matches!(elem, BindingPattern::BindingIdentifier(_)))
                    })
                    .then(|| Self::literal_array_elements(init))
                    .flatten();
                for (index, elem) in arr_pat.elements.iter().enumerate() {
                    if let Some(BindingPattern::BindingIdentifier(id)) = elem {
                        let source = literal
                            .and_then(|array| self.literal_array_element_source(array, index))
                            .unwrap_or_else(|| whole.clone());
                        let Some(source) = source else {
                            continue;
                        };
                        let name = id.name.to_string();
                        self.forget_url_lead(&name);
                        self.taint_var(name.clone());
                        self.var_aliases.insert(name, source);
                    }
                }
            }

            // Walk the init expression to detect any sinks used in the initializer
            match (&decl.id, init) {
                // `var W = function () { this.q = … }` is a constructor too.
                (BindingPattern::BindingIdentifier(id), Expression::FunctionExpression(func)) => {
                    self.walk_named_function(Some(id.name.as_str()), func);
                }
                // `var App = { init() { on('message', this.recv) }, recv(e) { … } }`.
                (BindingPattern::BindingIdentifier(id), Expression::ObjectExpression(_)) => {
                    let outer = self.current_class.replace(id.name.to_string());
                    self.walk_expression(init);
                    self.current_class = outer;
                }
                _ => self.walk_expression(init),
            }
            if let BindingPattern::BindingIdentifier(id) = &decl.id {
                self.register_module_exports(id.name.as_str(), init);
            }
        }
    }
    /// Walk through an expression.
    ///
    /// Guards the same way as [`is_tainted`]: member / binary / logical /
    /// conditional chains (and, via `walk_call_expression`, flat call chains)
    /// recurse here, so a hostile deeply nested expression would overflow the
    /// stack and SIGABRT the scanner. The shared recursion guard stops
    /// descending past [`MAX_AST_VISIT_DEPTH`].
    pub(super) fn walk_expression(&mut self, expr: &Expression<'a>) {
        let Some(_guard) = self.enter_recursion() else {
            if self.collecting_return_url_lead.get() {
                self.return_url_lead = Some(UrlLead::Open);
            }
            return;
        };
        self.note_return_callable_capability(match expr {
            Expression::NewExpression(new_expr) => &new_expr.callee,
            _ => expr,
        });
        match expr {
            Expression::AssignmentExpression(assign) => {
                self.url_lead_write_epoch = self.url_lead_write_epoch.wrapping_add(1);
                let root = match &assign.left {
                    AssignmentTarget::AssignmentTargetIdentifier(id) => Some(id.name.to_string()),
                    AssignmentTarget::StaticMemberExpression(member) => {
                        if self.global_alias_of(&member.object) == Some("window") {
                            Some(member.property.name.to_string())
                        } else {
                            self.get_expr_string(&member.object)
                        }
                    }
                    AssignmentTarget::ComputedMemberExpression(member) => {
                        if self.global_alias_of(&member.object) == Some("window") {
                            self.eval_static_string_expr(&member.expression)
                        } else {
                            self.get_expr_string(&member.object)
                        }
                    }
                    _ => None,
                };
                // Sloppy-mode arguments slots can rebind a parameter.
                if self.collecting_return_url_lead.get() && root.as_deref() == Some("arguments") {
                    self.return_url_lead = Some(UrlLead::Open);
                }
                // An untracked destructuring write may replace any callable.
                self.note_return_write(
                    root.map(|root| root.split('.').next().unwrap_or(&root).to_string())
                        .unwrap_or_default(),
                );
                self.walk_assignment_expression(assign);
            }
            Expression::Identifier(id)
                if self.collecting_return_url_lead.get() && id.name == "arguments" =>
            {
                // Aliases and reflective mutations of arguments are not modeled.
                self.return_url_lead = Some(UrlLead::Open);
            }
            Expression::CallExpression(call) => {
                self.walk_call_expression(call);
            }
            Expression::ChainExpression(chain) => {
                self.branch_depth += 1;
                match &chain.expression {
                    ChainElement::CallExpression(call) => self.walk_call_expression(call),
                    ChainElement::StaticMemberExpression(member) => {
                        self.walk_expression(&member.object)
                    }
                    ChainElement::ComputedMemberExpression(member) => {
                        self.walk_expression(&member.object);
                        self.walk_expression(&member.expression);
                    }
                    _ => {}
                }
                self.branch_depth -= 1;
            }
            Expression::UnaryExpression(unary) => self.walk_expression(&unary.argument),
            Expression::ArrayExpression(array) => {
                for element in &array.elements {
                    if let ArrayExpressionElement::SpreadElement(spread) = element {
                        self.walk_expression(&spread.argument);
                    } else if let Some(expr) = element.as_expression() {
                        self.walk_expression(expr);
                    }
                }
            }
            Expression::ObjectExpression(object) => {
                self.this_scopes += 1;
                self.walk_object_literal(object, self.this_scopes);
            }
            Expression::TemplateLiteral(template) => {
                for e in &template.expressions {
                    self.walk_expression(e);
                }
            }
            // ``tag`…${x}…` `` — walk the interpolated slots so a sink nested
            // inside one (`` html`${eval(location.hash)}` ``) is still seen.
            Expression::TaggedTemplateExpression(tagged) => {
                for e in &tagged.quasi.expressions {
                    self.walk_expression(e);
                }
            }
            Expression::BinaryExpression(binary) => {
                self.walk_expression(&binary.left);
                self.walk_expression(&binary.right);
            }
            // `c && (x = v)` and `c ? (x = v) : 0` are `if (c) x = v`.
            Expression::LogicalExpression(logical) => {
                self.walk_expression(&logical.left);
                let condition = self.condition(&logical.left);
                self.branch_depth += 1;
                self.under_condition(&condition, logical.operator == LogicalOperator::And, |v| {
                    v.walk_expression(&logical.right);
                });
                self.branch_depth -= 1;
            }
            Expression::ConditionalExpression(cond) => {
                self.walk_expression(&cond.test);
                let condition = self.condition(&cond.test);
                self.branch_depth += 1;
                self.under_condition(&condition, true, |v| v.walk_expression(&cond.consequent));
                self.under_condition(&condition, false, |v| v.walk_expression(&cond.alternate));
                self.branch_depth -= 1;
            }
            Expression::NewExpression(new_expr) => {
                self.walk_expression(&new_expr.callee);
                for arg in &new_expr.arguments {
                    if let Argument::SpreadElement(spread) = arg {
                        self.walk_expression(&spread.argument);
                    } else if let Some(expr) = arg.as_expression() {
                        self.walk_expression(expr);
                    }
                }
                // Handle new Function(tainted) - constructor calls with tainted arguments
                if let Expression::Identifier(id) = &new_expr.callee {
                    let callee_name = id.name.as_str();
                    // `new W(x)` runs W's body, or the class's constructor.
                    let param_sinks = self
                        .summary(&format!("{callee_name}.constructor"))
                        .or_else(|| self.summary(callee_name))
                        .map(FunctionSummary::param_sinks)
                        .unwrap_or_default();
                    for reached in param_sinks {
                        if let Some(arg) = new_expr.arguments.get(reached.param)
                            && let (true, source) = self.argument_taint_and_source(arg)
                        {
                            let argument = arg.as_expression();
                            self.report_summary_sink(new_expr.span(), &reached, argument, source);
                            break;
                        }
                    }
                    // Check if this is a sink constructor (e.g., Function)
                    if self.sinks.contains(callee_name) {
                        for arg in &new_expr.arguments {
                            let arg_expr = match arg {
                                Argument::SpreadElement(spread) => Some(&spread.argument),
                                _ => arg.as_expression(),
                            };
                            let is_arg_tainted = arg_expr
                                .is_some_and(|e| self.for_sink(callee_name, |v| v.is_tainted(e)));
                            if is_arg_tainted {
                                // Propagate the originating source (e.g.
                                // `URLSearchParams.get('q')`) instead of
                                // letting the finding fall back to
                                // "unknown source". CallExpression sinks
                                // already do this — mirror it here so
                                // `new Function(...)` carries the same
                                // provenance string into the report.
                                let source = arg_expr.and_then(|e| self.find_source_in_expr(e));
                                self.report_vulnerability_with_source(
                                    new_expr.span(),
                                    callee_name,
                                    source,
                                );
                                break;
                            }
                        }
                    }
                }
            }
            // Anonymous function expressions assigned to globals
            // (`window.onload = function () { … }`,
            // `addEventListener("load", function () { … })`, IIFE
            // wrappers) used to short-circuit here, so any taint flow
            // inside their body was invisible to the analyzer — the
            // xss-game level 3 shape (hash → `chooseTab(…)` inside a
            // `window.onload = function () {}` body) slipped through.
            // Walk the function body so call expressions inside reach
            // `walk_call_expression`, where the function-summary
            // lookup fires the sink finding.
            Expression::FunctionExpression(func) => {
                if let Some(body) = &func.body {
                    self.walk_function_literal_body(&func.params, &body.statements);
                }
            }
            Expression::ArrowFunctionExpression(arrow) => {
                self.walk_function_literal_body(&arrow.params, &arrow.body.statements);
            }
            Expression::ClassExpression(class) => self.walk_class_body(class),
            // Dynamic `import(tainted)` runs an attacker-controlled module
            // (issue #1022). Detect it here; reached both as a bare statement
            // (`import(t);`) and as the object of a chain (`import(t).then(…)`)
            // via the member-object recursion below.
            Expression::ImportExpression(import_expr) => {
                self.walk_import_expression(import_expr);
            }
            Expression::AwaitExpression(await_expr) => {
                self.walk_expression(&await_expr.argument);
            }
            Expression::ParenthesizedExpression(paren) => {
                self.walk_expression(&paren.expression);
            }
            Expression::SequenceExpression(seq) => {
                for e in &seq.expressions {
                    self.walk_expression(e);
                }
            }
            // Reach call / import expressions that sit as the *object* of a
            // member access — e.g. `$(tainted).appendTo(...)`,
            // `import(tainted).then(...)`, `eval(tainted).x`. A member-callee
            // chain otherwise never visits its leftmost operand.
            Expression::StaticMemberExpression(member) => {
                self.walk_expression(&member.object);
            }
            Expression::ComputedMemberExpression(member) => {
                self.walk_expression(&member.object);
                self.walk_expression(&member.expression);
            }

            _ => {}
        }
    }
    /// Walk a function literal's body the way [`Statement::FunctionDeclaration`]
    /// does — locals must not leak back out — with one addition: the parameter
    /// names shadow whatever the enclosing scope bound to them.
    ///
    /// Without the shadowing step `const f = function (x) { sink(x); }` reports
    /// the *outer* `x`'s source even though the body can only ever see the
    /// argument, and the summary registered for `f` already covers the real
    /// parameter flow at each call site. Free variables read inside the body
    /// (`function () { sink(location.hash); }`) are genuine flows and stay
    /// reported, which is the whole reason the body is walked here at all —
    /// as are writes the body makes to bindings it does not own, which escape
    /// the rollback as globals.
    pub(super) fn walk_function_literal_body(
        &mut self,
        params: &FormalParameters<'a>,
        statements: &[Statement<'a>],
    ) {
        self.walk_function_literal_body_seeded(params, statements, &[]);
    }
    /// [`walk_function_literal_body`](Self::walk_function_literal_body) for a
    /// function whose arguments are known at the call: `seeds` taints the
    /// parameter at each index (an IIFE's arguments, the element an iteration
    /// method hands its callback).
    pub(super) fn walk_function_literal_body_seeded(
        &mut self,
        params: &FormalParameters<'a>,
        statements: &[Statement<'a>],
        seeds: &[(usize, String)],
    ) {
        let apply_defaults = !self.arity_known.contains(&params.span);
        self.with_function_this(params, |v| {
            v.walk_function_scope(params, statements, seeds, apply_defaults)
        });
    }

    pub(super) fn walk_function_scope(
        &mut self,
        params: &FormalParameters<'a>,
        statements: &[Statement<'a>],
        seeds: &[(usize, String)],
        apply_defaults: bool,
    ) {
        // Journal checkpoints rather than clones: a clone per body made `N`
        // tainted bindings followed by `N` callbacks O(N²). The rollback below
        // restores exactly what a clone would have held.
        let webpack_writes = self.enter_webpack_write_scope();
        let tainted_checkpoint = self.tainted_vars.checkpoint();
        let aliases_checkpoint = self.var_aliases.checkpoint();
        let response_vars_checkpoint = self.response_object_vars.checkpoint();
        let image_vars_checkpoint = self.element_tag_vars.checkpoint();
        let param_names = self.function_param_bindings(params);
        // `global_taints` is deliberately *not* saved wholesale — see the
        // escape handling below. Only the shadowed parameter names are lifted
        // out for the walk and put back afterwards.
        let mut shadowed_globals = Vec::new();
        // A body-level `var q`/`let q` owns `q` for the whole body (hoisting),
        // so the outer `q`'s taint must not read through `var q = 'static'`.
        // Only the body's own top level: a `let` in a nested block would
        // wrongly hide the outer binding from code outside that block.
        let mut own_names: HashSet<String> = param_names.iter().cloned().collect();
        for stmt in statements {
            match stmt {
                Statement::VariableDeclaration(decl) => {
                    for declarator in &decl.declarations {
                        Self::collect_binding_pattern_strs(&declarator.id, &mut own_names);
                    }
                }
                Statement::FunctionDeclaration(func) => {
                    own_names.extend(func.id.iter().map(|id| id.name.to_string()));
                }
                _ => {}
            }
        }
        let shadowed_plain_objects: Vec<String> = own_names
            .iter()
            .filter(|name| self.plain_object_vars.remove(name.as_str()))
            .cloned()
            .collect();
        // Inside a webpack factory its third parameter is `require`; a
        // nested function that binds the same name hides it.
        let outer_require = self.webpack_require.clone();
        let outer_scope = self.webpack_scope;
        let outer_map_var = self.webpack_map_var.clone();
        if let Some(require) = self.webpack_factories.get(&params.span) {
            self.webpack_require = Some(require.clone());
            self.webpack_scope = Some(oxc_span::Span::new(
                params.span.start,
                statements
                    .last()
                    .map_or(params.span.end, |stmt| stmt.span().end),
            ));
        } else if outer_require
            .as_ref()
            .is_some_and(|name| own_names.contains(name))
        {
            self.webpack_require = None;
        }
        if outer_map_var
            .as_ref()
            .is_some_and(|name| own_names.contains(name))
        {
            self.webpack_map_var = None;
        }
        let local_names_checkpoint = self.local_names.checkpoint();
        let page_url_checkpoint = self.page_url_objects.checkpoint();
        let shadow_params_checkpoint = self.shadow_params.checkpoint();
        let value_locals_checkpoint = self.value_locals.checkpoint();
        let url_lead_scope = self.url_leads_enter(&own_names);
        let global_aliases_checkpoint = self.global_aliases.checkpoint();
        for name in &own_names {
            self.global_aliases.remove(name.as_str());
        }
        for (name, global) in std::mem::take(&mut self.pending_param_aliases) {
            self.global_aliases.insert(name, global);
        }
        // A body-level declaration wins over a parameter of the same name.
        let mut declared = HashSet::new();
        Self::collect_declared_names(statements, &mut declared);
        for name in &param_names {
            self.shadow_params.insert(name.clone());
        }
        for name in &declared {
            self.shadow_params.remove(name.as_str());
            // Its own declaration of an outer value local's name is whatever
            // it binds here (`var N = window.N`), not that value.
            self.value_locals.remove(name.as_str());
        }
        for name in Self::value_local_names(statements) {
            self.value_locals.insert(name);
        }
        for name in std::mem::take(&mut self.iife_passthrough) {
            self.shadow_params.remove(name.as_str());
        }
        // A local constructor `t` is not the outer `t` (see `named_this`).
        let shadowed_this: Vec<(String, usize)> = own_names
            .iter()
            .filter_map(|name| Some((name.clone(), self.named_this.remove(name)?)))
            .collect();
        // A parameter or local `m` is not the outer `const m = new Map()`.
        let shadowed_instances: Vec<(String, String)> = own_names
            .iter()
            .filter_map(|n| Some((n.clone(), self.instance_classes.remove(n.as_str())?)))
            .collect();
        for name in &own_names {
            self.local_names.insert(name.clone());
            self.element_tag_vars.remove(name.as_str());
            self.tainted_vars.remove(name.as_str());
            self.var_aliases.remove(name.as_str());
            if self.global_taints.remove(name.as_str()) {
                shadowed_globals.push(name.clone());
            }
        }
        // A default nested in a parameter's pattern applies whatever the
        // argument. The parameter's own default applies when the call leaves
        // the argument out: decided per call where the calls are seen
        // (`tainted_param_defaults`, IIFE seeds), assumed for a callback or
        // handler the runtime calls with however many arguments it likes.
        // Named functions called only outside this script get no default taint.
        for param in &params.items {
            if self.webpack_binding_writes.is_some() {
                self.probe_webpack_pattern_defaults(&param.pattern);
                if let Some(default) = &param.initializer {
                    self.walk_expression(default);
                }
            }
            let default = param.initializer.as_deref().filter(|_| apply_defaults);
            self.taint_tainted_defaults(&param.pattern, default);
        }
        for (idx, source) in seeds {
            if let Some(param) = params.items.get(*idx) {
                self.taint_binding_pattern(&param.pattern, source);
            }
        }

        let collecting_return_url_lead = self.collecting_return_url_lead.get();
        self.collecting_return_url_lead.set(false);
        let body_frame = self.enter_body();
        self.walk_statements(statements);
        self.leave_body(body_frame);
        self.collecting_return_url_lead
            .set(collecting_return_url_lead);

        // A name the body tainted that it neither declared nor took as a
        // parameter is an *outer* binding: `function () { g = location.hash; }`
        // leaves `g` tainted for every later read. Those escape into
        // `global_taints`, which is scope-free by design; everything else is
        // rolled back so a body-local (`const r = await fetch()`) cannot taint
        // an unrelated outer name of the same spelling.
        let mut locals: HashSet<String> = param_names.into_iter().collect();
        Self::collect_declared_names(statements, &mut locals);
        // Names tainted now but not at entry, read off the journal so the scan
        // costs what the body wrote, not the size of the whole tainted set.
        let escaped: Vec<(String, Option<String>)> = self
            .tainted_vars
            .keys_added_since(&tainted_checkpoint)
            .into_iter()
            .filter(|name| !locals.contains(name))
            .map(|name| {
                let source = self.var_aliases.get(&name).cloned();
                (name, source)
            })
            .collect();

        self.leave_webpack_write_scope(webpack_writes, &own_names);
        self.webpack_require = outer_require;
        self.webpack_scope = outer_scope;
        self.webpack_map_var = outer_map_var;
        self.url_leads_exit(url_lead_scope, &locals);
        self.tainted_vars.rollback(tainted_checkpoint);
        self.var_aliases.rollback(aliases_checkpoint);
        self.response_object_vars.rollback(response_vars_checkpoint);
        self.element_tag_vars.rollback(image_vars_checkpoint);
        self.local_names.rollback(local_names_checkpoint);
        self.page_url_objects.rollback(page_url_checkpoint);
        self.shadow_params.rollback(shadow_params_checkpoint);
        self.value_locals.rollback(value_locals_checkpoint);
        self.global_aliases.rollback(global_aliases_checkpoint);
        for name in &own_names {
            self.instance_classes.remove(name.as_str());
            self.plain_object_vars.remove(name.as_str());
            self.named_this.remove(name);
        }
        for name in shadowed_plain_objects {
            self.plain_object_vars.insert(name);
        }
        self.named_this.extend(shadowed_this);
        for (name, class) in shadowed_instances {
            self.instance_classes.insert(name, class);
        }
        for name in shadowed_globals {
            self.global_taints.insert(name);
        }
        for (name, source) in escaped {
            if let Some(source) = source {
                self.var_aliases.insert(name.clone(), source);
            }
            self.global_taints.insert(name);
        }
    }

    /// Track taint and URL facts separately for shadowing `let`, `const`,
    /// and `class` bindings. Instance class and element tag facts are still
    /// shared by name across the block boundary.
    fn walk_block(&mut self, statements: &[Statement<'a>]) {
        let mut names = HashSet::new();
        for statement in statements {
            match statement {
                Statement::VariableDeclaration(declaration)
                    if declaration.kind != VariableDeclarationKind::Var =>
                {
                    for declarator in &declaration.declarations {
                        Self::collect_binding_pattern_strs(&declarator.id, &mut names);
                    }
                }
                Statement::ClassDeclaration(class) => {
                    names.extend(class.id.iter().map(|id| id.name.to_string()));
                }
                _ => {}
            }
        }
        if names.is_empty() {
            return self.walk_statements(statements);
        }
        let outer: Vec<_> = names
            .iter()
            .map(|name| (name.clone(), self.take_binding_state(name)))
            .collect();
        // A value local the block rebinds to a function is one again after it.
        let value_locals: Vec<String> = names
            .iter()
            .filter(|name| self.value_locals.contains(name.as_str()))
            .cloned()
            .collect();
        let block_names_checkpoint = self.block_names.checkpoint();
        for name in &names {
            self.block_names.insert(name.clone());
        }
        // …and the global object an outer `var d = document` stood for.
        self.with_block_bindings(&names, |v| v.walk_statements(statements));
        self.block_names.rollback(block_names_checkpoint);
        for name in value_locals {
            self.value_locals.insert(name);
        }
        for (name, state) in outer {
            self.take_binding_state(&name);
            if state.tainted {
                self.tainted_vars.insert(name.clone());
            }
            if let Some(alias) = state.alias {
                self.var_aliases.insert(name.clone(), alias);
            }
            if state.global {
                self.global_taints.insert(name.clone());
            }
            if state.field_only {
                self.field_only_taint.insert(name.clone());
            }
            if let Some(lead) = state.url_lead {
                self.url_leads.insert(name.clone(), lead);
            }
            if state.page_url {
                self.page_url_objects.insert(name);
            }
        }
    }

    /// Remove and return what the walk holds about the variable `name`.
    fn take_binding_state(&mut self, name: &str) -> BindingState {
        BindingState {
            tainted: self.tainted_vars.remove(name),
            alias: self.var_aliases.remove(name),
            global: self.global_taints.remove(name),
            field_only: self.field_only_taint.remove(name),
            url_lead: self.url_leads.remove(name),
            page_url: self.page_url_objects.remove(name),
        }
    }

    fn restore_binding_state(&mut self, name: String, state: BindingState) {
        self.take_binding_state(&name);
        if state.tainted {
            self.tainted_vars.insert(name.clone());
        }
        if let Some(alias) = state.alias {
            self.var_aliases.insert(name.clone(), alias);
        }
        if state.global {
            self.global_taints.insert(name.clone());
        }
        if state.field_only {
            self.field_only_taint.insert(name.clone());
        }
        if let Some(lead) = state.url_lead {
            self.url_leads.insert(name.clone(), lead);
        }
        if state.page_url {
            self.page_url_objects.insert(name);
        }
    }

    /// Names a body's own top level binds to a value that is not a function
    /// it defines there: a destructuring target (or its ES5 form, an element
    /// read by index), a call's result, a literal
    /// (`let [open, setOpen] = useState(false)`, `var i = lookup(a, b)`).
    /// Summaries are keyed by bare name, and a minified bundle has some
    /// other `i` that is a function; a call through this binding is not a
    /// call to that one (see [`DomXssVisitor::value_locals`]). A name bound
    /// to a function, object or class literal, to what an IIFE returns (a
    /// module object, a compiled class), to another name, or to nothing yet
    /// is left alone: it may be the summarised function, or an alias of one.
    pub(super) fn value_local_names(statements: &[Statement<'a>]) -> Vec<String> {
        let mut names = Vec::new();
        for statement in statements {
            let Statement::VariableDeclaration(declaration) = statement else {
                continue;
            };
            for declarator in &declaration.declarations {
                let is_value = match (&declarator.id, &declarator.init) {
                    (BindingPattern::BindingIdentifier(_), None) => false,
                    (BindingPattern::BindingIdentifier(_), Some(init)) => {
                        match init.without_parentheses() {
                            Expression::CallExpression(call) => {
                                !matches!(
                                    call.callee.without_parentheses(),
                                    Expression::FunctionExpression(_)
                                        | Expression::ArrowFunctionExpression(_)
                                ) && !matches!(
                                    &call.callee,
                                    Expression::StaticMemberExpression(member)
                                        if member.property.name == "bind"
                                )
                            }
                            // `O = P[1]`: what ES5 output makes of
                            // `[L, O] = useState()`.
                            Expression::ComputedMemberExpression(member) => {
                                matches!(member.expression, Expression::NumericLiteral(_))
                            }
                            init => {
                                init.is_literal()
                                    || matches!(
                                        init,
                                        Expression::NewExpression(_)
                                            | Expression::ArrayExpression(_)
                                            | Expression::TemplateLiteral(_)
                                    )
                            }
                        }
                    }
                    _ => true,
                };
                if is_value {
                    Self::collect_binding_pattern_names(&declarator.id, &mut names);
                }
            }
        }
        names
    }

    /// Names bound by declarations anywhere in a function body, so the escape
    /// check above can tell a local apart from a write to an outer binding.
    ///
    /// Nested function bodies are skipped: their own locals are theirs, and a
    /// write *they* make to an outer name has already escaped through this
    /// same path. A statement form missed here just means a local escapes as
    /// if it were a global — the behaviour function literals had before this
    /// scoping existed at all.
    pub(super) fn collect_declared_names(statements: &[Statement<'a>], out: &mut HashSet<String>) {
        for stmt in statements {
            match stmt {
                Statement::VariableDeclaration(decl) => {
                    for declarator in &decl.declarations {
                        Self::collect_binding_pattern_strs(&declarator.id, out);
                    }
                }
                Statement::FunctionDeclaration(func) => {
                    if let Some(id) = &func.id {
                        out.insert(id.name.to_string());
                    }
                }
                Statement::ClassDeclaration(class) => {
                    if let Some(id) = &class.id {
                        out.insert(id.name.to_string());
                    }
                }
                Statement::BlockStatement(block) => Self::collect_declared_names(&block.body, out),
                Statement::IfStatement(if_stmt) => {
                    Self::collect_declared_names(std::slice::from_ref(&if_stmt.consequent), out);
                    if let Some(alt) = &if_stmt.alternate {
                        Self::collect_declared_names(std::slice::from_ref(alt), out);
                    }
                }
                Statement::ForStatement(for_stmt) => {
                    if let Some(ForStatementInit::VariableDeclaration(decl)) = &for_stmt.init {
                        for declarator in &decl.declarations {
                            Self::collect_binding_pattern_strs(&declarator.id, out);
                        }
                    }
                    Self::collect_declared_names(std::slice::from_ref(&for_stmt.body), out);
                }
                Statement::ForInStatement(for_in) => {
                    Self::collect_for_loop_left(&for_in.left, out);
                    Self::collect_declared_names(std::slice::from_ref(&for_in.body), out);
                }
                Statement::ForOfStatement(for_of) => {
                    Self::collect_for_loop_left(&for_of.left, out);
                    Self::collect_declared_names(std::slice::from_ref(&for_of.body), out);
                }
                Statement::WhileStatement(while_stmt) => {
                    Self::collect_declared_names(std::slice::from_ref(&while_stmt.body), out);
                }
                Statement::DoWhileStatement(do_while) => {
                    Self::collect_declared_names(std::slice::from_ref(&do_while.body), out);
                }
                Statement::LabeledStatement(labeled) => {
                    Self::collect_declared_names(std::slice::from_ref(&labeled.body), out);
                }
                Statement::WithStatement(with_stmt) => {
                    Self::collect_declared_names(std::slice::from_ref(&with_stmt.body), out);
                }
                Statement::SwitchStatement(switch_stmt) => {
                    for case in &switch_stmt.cases {
                        Self::collect_declared_names(&case.consequent, out);
                    }
                }
                Statement::TryStatement(try_stmt) => {
                    Self::collect_declared_names(&try_stmt.block.body, out);
                    if let Some(handler) = &try_stmt.handler {
                        if let Some(param) = &handler.param {
                            Self::collect_binding_pattern_strs(&param.pattern, out);
                        }
                        Self::collect_declared_names(&handler.body.body, out);
                    }
                    if let Some(finalizer) = &try_stmt.finalizer {
                        Self::collect_declared_names(&finalizer.body, out);
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_for_loop_left(left: &ForStatementLeft<'a>, out: &mut HashSet<String>) {
        match left {
            ForStatementLeft::VariableDeclaration(decl) => {
                for declarator in &decl.declarations {
                    Self::collect_binding_pattern_strs(&declarator.id, out);
                }
            }
            ForStatementLeft::AssignmentTargetIdentifier(id) => {
                out.insert(id.name.to_string());
            }
            ForStatementLeft::ArrayAssignmentTarget(array) => {
                Self::collect_assignment_target_array_names(array, out);
            }
            ForStatementLeft::ObjectAssignmentTarget(object) => {
                Self::collect_assignment_target_object_names(object, out);
            }
            _ => {}
        }
    }

    fn tainted_json_parse_source(&self, expr: &Expression<'a>) -> Option<String> {
        let Expression::CallExpression(call) = expr.without_parentheses() else {
            return None;
        };
        let Expression::StaticMemberExpression(member) = &call.callee else {
            return None;
        };
        if self.get_member_string(member).as_deref() != Some("JSON.parse")
            || self.builtin_class_name_is_shadowed("JSON")
        {
            return None;
        }
        let source = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .filter(|argument| self.is_tainted(argument))
            .and_then(|argument| self.find_source_in_expr(argument))?;
        Some(source)
    }

    fn collect_assignment_target_names(target: &AssignmentTarget<'a>, out: &mut HashSet<String>) {
        match target {
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                out.insert(id.name.to_string());
            }
            AssignmentTarget::ArrayAssignmentTarget(array) => {
                Self::collect_assignment_target_array_names(array, out);
            }
            AssignmentTarget::ObjectAssignmentTarget(object) => {
                Self::collect_assignment_target_object_names(object, out);
            }
            _ => {}
        }
    }

    fn collect_assignment_target_default_names(
        target: &AssignmentTargetMaybeDefault<'a>,
        out: &mut HashSet<String>,
    ) {
        match target {
            AssignmentTargetMaybeDefault::AssignmentTargetWithDefault(default) => {
                Self::collect_assignment_target_names(&default.binding, out);
            }
            AssignmentTargetMaybeDefault::AssignmentTargetIdentifier(id) => {
                out.insert(id.name.to_string());
            }
            AssignmentTargetMaybeDefault::ArrayAssignmentTarget(array) => {
                Self::collect_assignment_target_array_names(array, out);
            }
            AssignmentTargetMaybeDefault::ObjectAssignmentTarget(object) => {
                Self::collect_assignment_target_object_names(object, out);
            }
            _ => {}
        }
    }

    fn collect_assignment_target_array_names(
        array: &ArrayAssignmentTarget<'a>,
        out: &mut HashSet<String>,
    ) {
        for element in array.elements.iter().flatten() {
            Self::collect_assignment_target_default_names(element, out);
        }
        if let Some(rest) = &array.rest {
            Self::collect_assignment_target_names(&rest.target, out);
        }
    }

    fn collect_assignment_target_object_names(
        object: &ObjectAssignmentTarget<'a>,
        out: &mut HashSet<String>,
    ) {
        for property in &object.properties {
            match property {
                AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(property) => {
                    out.insert(property.binding.name.to_string());
                }
                AssignmentTargetProperty::AssignmentTargetPropertyProperty(property) => {
                    Self::collect_assignment_target_default_names(&property.binding, out);
                }
            }
        }
        if let Some(rest) = &object.rest {
            Self::collect_assignment_target_names(&rest.target, out);
        }
    }

    fn collect_binding_pattern_strs(pattern: &BindingPattern<'a>, out: &mut HashSet<String>) {
        let mut names = Vec::new();
        Self::collect_binding_pattern_names(pattern, &mut names);
        out.extend(names);
    }

    /// Every name a parameter list binds, destructuring and rest included.
    ///
    /// Unlike [`extract_param_names`](Self::extract_param_names) — which is
    /// positional, because summaries key sinks by parameter index — this is a
    /// flat set used only to decide which outer bindings a body cannot see.
    fn function_param_bindings(&self, params: &FormalParameters<'a>) -> Vec<String> {
        let mut names = Vec::new();
        for param in &params.items {
            Self::collect_binding_pattern_names(&param.pattern, &mut names);
        }
        if let Some(rest) = &params.rest {
            Self::collect_binding_pattern_names(&rest.rest.argument, &mut names);
        }
        names
    }

    /// Taint every name `pattern` binds, labelled with `source`.
    pub(super) fn taint_binding_pattern(&mut self, pattern: &BindingPattern<'a>, source: &str) {
        let mut names = Vec::new();
        Self::collect_binding_pattern_names(pattern, &mut names);
        for name in names {
            self.page_url_objects.remove(name.as_str());
            self.forget_url_lead(&name);
            self.taint_var(name.clone());
            self.var_aliases.insert(name, source.to_string());
        }
    }

    /// A default applies whenever the argument is missing, so a tainted one
    /// (`(v = location.hash) => …`, `({q = location.hash} = {})`) taints what
    /// it binds.
    fn taint_tainted_defaults(
        &mut self,
        pattern: &BindingPattern<'a>,
        default: Option<&Expression<'a>>,
    ) {
        if let Some(default) = default
            && self.is_tainted(default)
        {
            let source = self
                .find_source_in_expr(default)
                .unwrap_or_else(|| "unknown source".to_string());
            self.taint_binding_pattern(pattern, &source);
        }
        match pattern {
            BindingPattern::AssignmentPattern(assign) => {
                self.taint_tainted_defaults(&assign.left, Some(&assign.right));
            }
            BindingPattern::ObjectPattern(obj) => {
                for property in &obj.properties {
                    self.taint_tainted_defaults(&property.value, None);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                for element in array.elements.iter().flatten() {
                    self.taint_tainted_defaults(element, None);
                }
            }
            BindingPattern::BindingIdentifier(_) => {}
        }
    }

    /// Walk a class's members the way function literals are walked: free
    /// variables a method reads (`render() { el.innerHTML = location.hash }`)
    /// are real flows, while parameter flows stay with the method summaries.
    ///
    /// Instance members share one `this` and static members (the class
    /// itself) another. Instance fields with plain values and then the
    /// constructor go first, the order they run in, so the `this.*` fields
    /// they taint reach the methods and the function-valued fields.
    fn walk_class_body(&mut self, class: &Class<'a>) {
        let (statics, mut instance): (Vec<_>, Vec<_>) =
            class.body.body.iter().partition(|elem| match elem {
                ClassElement::MethodDefinition(m) => m.r#static,
                ClassElement::PropertyDefinition(p) => p.r#static,
                ClassElement::AccessorProperty(p) => p.r#static,
                ClassElement::StaticBlock(_) => true,
                ClassElement::TSIndexSignature(_) => false,
            });
        instance.sort_by_key(|elem| match elem {
            ClassElement::PropertyDefinition(p) => match &p.value {
                Some(
                    Expression::ArrowFunctionExpression(_) | Expression::FunctionExpression(_),
                ) => 2,
                _ => 0,
            },
            ClassElement::MethodDefinition(m) if m.kind == MethodDefinitionKind::Constructor => 1,
            _ => 2,
        });
        self.with_own_this(|v| v.walk_class_members(&statics));
        self.with_own_this(|v| v.walk_class_members(&instance));
    }

    fn walk_class_members(&mut self, members: &[&ClassElement<'a>]) {
        for elem in members {
            match elem {
                ClassElement::MethodDefinition(method) => {
                    if let Some(body) = &method.value.body {
                        // Methods are called by code this analysis may not
                        // see (frameworks, other scripts), so defaults apply.
                        self.walk_function_scope(&method.value.params, &body.statements, &[], true);
                    }
                }
                ClassElement::PropertyDefinition(property) => {
                    if let Some(value) = &property.value {
                        let key = match &property.key {
                            PropertyKey::PrivateIdentifier(id) => Some(format!("#{}", id.name)),
                            key => self.get_property_key_name(key),
                        };
                        if self.is_tainted(value)
                            && let Some(key) = key
                        {
                            let source = self
                                .find_source_in_expr(value)
                                .unwrap_or_else(|| "unknown source".to_string());
                            self.field_taints.insert(self.this_path(&key), source);
                        }
                        self.walk_expression(value);
                    }
                }
                ClassElement::StaticBlock(block) => {
                    let body_frame = self.enter_body();
                    self.walk_statements(&block.body);
                    self.leave_body(body_frame);
                }
                _ => {}
            }
        }
    }

    /// Run `walk` with a `this` of its own (a class, a non-arrow function), so
    /// the `this.*` fields written and read inside never meet another
    /// object's: each `this` gets its own `this@N` path root.
    pub(super) fn with_own_this<R>(&mut self, walk: impl FnOnce(&mut Self) -> R) -> R {
        self.this_scopes += 1;
        let outer = std::mem::replace(&mut self.this_scope, self.this_scopes);
        let result = walk(self);
        self.this_scope = outer;
        result
    }

    /// Run `walk` in the `this` a function with `params` sees: its own, unless
    /// it is an arrow.
    pub(super) fn with_function_this<R>(
        &mut self,
        params: &FormalParameters<'a>,
        walk: impl FnOnce(&mut Self) -> R,
    ) -> R {
        if params.kind == FormalParameterKind::ArrowFormalParameters {
            walk(self)
        } else {
            self.with_own_this(walk)
        }
    }

    /// The member path for `this.<property>` in the current `this`.
    pub(super) fn this_path(&self, property: &str) -> String {
        format!("this@{}.{property}", self.this_scope)
    }

    /// Roll `field_taints` back to `checkpoint`, except the fields the walk
    /// added to the current `this`: an arrow callback's `this.v = …` writes
    /// the enclosing object, which outlives the callback.
    pub(super) fn rollback_fields_keeping_this(&mut self, checkpoint: scoped_state::Checkpoint) {
        let own = self.this_path("");
        let added = self.field_taints.keys_added_since(&checkpoint);
        // A field written here on an object tainted only through another
        // field: dropping the write must not leave the object reading clean
        // (an unmarked object escapes whole instead, see `walk_function_scope`).
        for key in &added {
            let root = key.split('.').next().unwrap_or_default();
            if !key.starts_with(&own) && self.field_only_taint.remove(root) {
                self.global_taints.insert(root.to_string());
            }
        }
        let kept: Vec<(String, String)> = added
            .into_iter()
            .filter(|key| key.starts_with(&own))
            .filter_map(|key| {
                self.field_taints
                    .get(&key)
                    .cloned()
                    .map(|source| (key, source))
            })
            .collect();
        self.field_taints.rollback(checkpoint);
        for (key, source) in kept {
            self.field_taints.insert(key, source);
        }
    }

    /// Source label for property `key` read off `object` when `object` is
    /// not itself tainted but the property is a source (`location` → `hash`).
    pub(super) fn object_property_source(
        &self,
        object: &Expression<'a>,
        key: &str,
    ) -> Option<String> {
        let base = if self.expr_is_location_object(object) {
            // Only the parts the attacker writes; `origin` / `host` are the
            // page's own and lead same-origin redirects.
            if !matches!(key, "hash" | "search" | "href" | "pathname") {
                return None;
            }
            "location".to_string()
        } else {
            self.get_expr_string(object)?
        };
        let path = format!("{base}.{key}");
        self.is_source(path.as_str()).then_some(path)
    }

    /// A literal with only ordinary, statically named data properties has a
    /// known final value for each key. Spreads, accessors, dynamic keys, and
    /// `__proto__` can change a read at runtime, so keep whole-object taint.
    pub(super) fn literal_object_fields<'b>(
        object: &'b Expression<'a>,
    ) -> Option<HashMap<String, &'b Expression<'a>>> {
        let Expression::ObjectExpression(object) = object.without_parentheses() else {
            return None;
        };
        let mut fields = HashMap::with_capacity(object.properties.len());
        for property in &object.properties {
            let ObjectPropertyKind::ObjectProperty(property) = property else {
                return None;
            };
            if property.kind != PropertyKind::Init || property.method {
                return None;
            }
            let key = property.key.static_name()?;
            if key == "__proto__" {
                return None;
            }
            // The last property with a name wins in an object literal.
            fields.insert(key.into_owned(), &property.value);
        }
        Some(fields)
    }

    /// The positions of an array literal are stable only without spreads or
    /// holes. A hole may read an inherited numeric property at runtime.
    pub(super) fn literal_array_elements<'b>(
        array: &'b Expression<'a>,
    ) -> Option<&'b ArrayExpression<'a>> {
        let Expression::ArrayExpression(array) = array.without_parentheses() else {
            return None;
        };
        array
            .elements
            .iter()
            .all(|element| element.as_expression().is_some())
            .then_some(array)
    }

    /// `None` means the position cannot be resolved; `Some(None)` is a known
    /// clean element and `Some(Some(source))` a tainted one.
    pub(super) fn literal_array_element_source(
        &self,
        array: &ArrayExpression<'a>,
        index: usize,
    ) -> Option<Option<String>> {
        let value = array.elements.get(index)?.as_expression()?;
        Some(self.is_tainted(value).then(|| {
            self.find_source_in_expr(value)
                .unwrap_or_else(|| "unknown source".to_string())
        }))
    }

    /// `None` means the property is unresolved. `Some(None)` proves a clean
    /// read from a fully known literal; `Some(Some(source))` is a tainted read.
    pub(super) fn destructured_property_source(
        &self,
        object: &Expression<'a>,
        key: &str,
        literal_fields: Option<&HashMap<String, &Expression<'a>>>,
    ) -> Option<Option<String>> {
        if self.reads_page_origin(object, key) {
            return Some(None);
        }
        if let Some(source) = self.object_property_source(object, key) {
            return Some(Some(source));
        }
        if let Some(path) = self.get_expr_string(object)
            && let Some(source) = self.field_taints.get(&format!("{path}.{key}"))
        {
            return Some(Some(source.clone()));
        }
        let fields = literal_fields?;
        Some(fields.get(key).and_then(|value| {
            self.is_tainted(value).then(|| {
                self.find_source_in_expr(value)
                    .unwrap_or_else(|| "unknown source".to_string())
            })
        }))
    }

    pub(super) fn collect_binding_pattern_names(
        pattern: &BindingPattern<'a>,
        names: &mut Vec<String>,
    ) {
        match pattern {
            BindingPattern::BindingIdentifier(id) => names.push(id.name.to_string()),
            BindingPattern::ObjectPattern(obj) => {
                for property in &obj.properties {
                    Self::collect_binding_pattern_names(&property.value, names);
                }
                if let Some(rest) = &obj.rest {
                    Self::collect_binding_pattern_names(&rest.argument, names);
                }
            }
            BindingPattern::ArrayPattern(array) => {
                for element in array.elements.iter().flatten() {
                    Self::collect_binding_pattern_names(element, names);
                }
                if let Some(rest) = &array.rest {
                    Self::collect_binding_pattern_names(&rest.argument, names);
                }
            }
            BindingPattern::AssignmentPattern(assign) => {
                Self::collect_binding_pattern_names(&assign.left, names);
            }
        }
    }

    /// Report `import(tainted)` as a code-execution sink and walk the
    /// specifier for any nested sinks. A tainted module specifier (a
    /// `data:text/javascript,…` URL or a remote/`//host` URL derived from
    /// `location.*`, `URLSearchParams`, `name`, `document.referrer`, …) loads
    /// and runs an attacker-controlled ES module — a real DOM XSS.
    pub(super) fn walk_import_expression(&mut self, import_expr: &ImportExpression<'a>) {
        if self.for_sink("import", |v| v.is_tainted(&import_expr.source)) {
            let source = self.find_source_in_expr(&import_expr.source);
            let source = self.script_url_label("import", &import_expr.source, source);
            self.report_vulnerability_with_source(import_expr.span, "import", source);
        }
        self.walk_expression(&import_expr.source);
    }
}

/// `a === b`, possibly under `!` and parentheses.
fn is_bare_comparison(test: &Expression) -> bool {
    match test {
        Expression::ParenthesizedExpression(p) => is_bare_comparison(&p.expression),
        Expression::UnaryExpression(u) if u.operator == UnaryOperator::LogicalNot => {
            is_bare_comparison(&u.argument)
        }
        Expression::BinaryExpression(_) => true,
        _ => false,
    }
}
