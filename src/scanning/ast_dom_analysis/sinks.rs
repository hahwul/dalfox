//! Where a tainted value lands: assignment sinks (`innerHTML =`), method
//! sinks (`el.insertAdjacentHTML(…)`), and the call forms that reach one
//! indirectly through a summary, a wrapper, or `Reflect`.

use super::*;

impl<'a> DomXssVisitor<'a> {
    /// Walk through an assignment expression
    pub(super) fn walk_assignment_expression(&mut self, assign: &AssignmentExpression<'a>) {
        if matches!(assign.left, AssignmentTarget::AssignmentTargetIdentifier(_)) {
            self.note_webpack_alias_escape(&assign.right);
        }
        self.note_webpack_assignment(&assign.left);
        self.note_webpack_runtime(assign);
        self.note_assigned_sanitizer(assign);
        // The property written decides which sanitizers count (see `SinkCtx`).
        let sink = match &assign.left {
            AssignmentTarget::StaticMemberExpression(member) => {
                match self.get_member_string(member) {
                    Some(path) if is_location_object_path(&path) => "location.href".to_string(),
                    _ => member.property.name.to_string(),
                }
            }
            AssignmentTarget::ComputedMemberExpression(member) => self
                .get_computed_property_string(member)
                .unwrap_or_default(),
            AssignmentTarget::AssignmentTargetIdentifier(id) if id.name == "location" => {
                "location.href".to_string()
            }
            _ => String::new(),
        };
        // JavaScript evaluates the right-hand side before assigning a
        // destructured binding. Walk it while the previous bindings are still
        // available, including sinks in comma expressions and call arguments.
        let destructuring = matches!(
            &assign.left,
            AssignmentTarget::ObjectAssignmentTarget(_)
                | AssignmentTarget::ArrayAssignmentTarget(_)
        );
        if destructuring {
            self.walk_expression(&assign.right);
        }
        let (right_tainted, right_source) = self.for_sink(&sink, |v| {
            let tainted = v.is_tainted(&assign.right);
            (
                tainted,
                tainted
                    .then(|| v.find_source_in_expr(&assign.right))
                    .flatten(),
            )
        });

        // An assignment over a numeric built-in shadows it like a
        // `function parseInt(){}` declaration does.
        let assigned_name = match &assign.left {
            AssignmentTarget::StaticMemberExpression(member) => self.get_member_string(member),
            AssignmentTarget::AssignmentTargetIdentifier(id) => Some(id.name.to_string()),
            _ => None,
        };
        // A polyfill that assigns a built-in back (`Number.parseInt =
        // window.parseInt`, `window.parseInt = window.parseInt || …`) keeps it.
        if let Some(name) = assigned_name {
            let name = strip_global_object(&name);
            if NUMERIC_COERCIONS.contains(&name) && !self.is_builtin_coercion(&assign.right) {
                self.overridden_coercions.insert(name.to_string());
            }
        }

        if right_tainted {
            self.note_picked_source(&assign.right);
        }

        // Assigning the `Location` object itself (`location = url`,
        // `window.location = url`) navigates exactly like `location.href = url`.
        let assigns_location = match &assign.left {
            AssignmentTarget::StaticMemberExpression(member) => self
                .get_member_string(member)
                .is_some_and(|path| is_location_object_path(&path)),
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                id.name == "location" && !self.local_names.contains("location")
            }
            _ => false,
        };
        if assigns_location && right_tainted && !self.url_scheme_is_pinned(&assign.right) {
            self.report_vulnerability_with_source(
                assign.span(),
                "location.href",
                right_source.clone(),
            );
        }

        // Check if we're assigning to a sink property
        match &assign.left {
            AssignmentTarget::StaticMemberExpression(member) => {
                let prop_name = member.property.name.as_str();
                self.note_member_write(member);
                self.sets_escape |= prop_name == "escape"
                    && matches!(&member.object, Expression::Identifier(id)
                        if matches!(id.name.as_str(), "window" | "self" | "globalThis" | "top"));
                // `u.href = x` / `u.host = x` — no longer the page's own URL.
                if !matches!(prop_name, "search" | "hash" | "searchParams")
                    && let Expression::Identifier(obj_id) = &member.object
                {
                    self.page_url_objects.remove(obj_id.name.as_str());
                }
                self.analyze_onmessage_assignment(
                    assign.span(),
                    Some(&member.object),
                    prop_name,
                    &assign.right,
                );
                self.analyze_idb_success_assignment(&member.object, prop_name, &assign.right);
                // Script-element body assignments (e.g. `s.text = tainted`
                // where `s` came from `document.createElement('script')`).
                // The browser parses the value as JS source once the
                // element is inserted, so this is a real eval-equivalent
                // sink that the generic `is_assignment_sink_property`
                // check below would miss.
                let script_text_sink = right_tainted
                    && Self::is_script_element_text_sink_prop(prop_name)
                    && self.expr_resolves_to_script_element(&member.object);
                // `form.action = tainted` on a real `<form>`: a `javascript:`
                // action runs when the form is submitted. Gated on the
                // receiver resolving to a form, never on the property name —
                // `action` is an ordinary field on countless other objects.
                if right_tainted
                    && prop_name == "action"
                    && self.expr_resolves_to_form(&member.object)
                    && !self.url_scheme_is_pinned(&assign.right)
                {
                    self.report_vulnerability_with_source(
                        assign.span(),
                        "form.action",
                        right_source.clone(),
                    );
                }
                if script_text_sink {
                    self.report_vulnerability_with_source(
                        assign.span(),
                        &format!("script.{prop_name}"),
                        right_source.clone(),
                    );
                }
                // Suppress the generic assignment-sink path when the more
                // specific script-element sink already fired — otherwise
                // `s.innerHTML = tainted` (where `s` is a script element)
                // would surface twice, once as `script.innerHTML` and once
                // as the generic `innerHTML`. The script-element form is
                // the correct one for PoC payload selection.
                let receiver_tag = self.expr_element_tag(&member.object);
                let plain_object_html_sink = self.expr_is_plain_object(&member.object)
                    && matches!(prop_name, "innerHTML" | "outerHTML");
                let is_sink = !script_text_sink
                    && self.is_assignment_sink_property(prop_name)
                    && !plain_object_html_sink
                    && !Self::attr_is_inert_on(prop_name, receiver_tag.as_deref());

                // Also check if the full member path is a sink (e.g., location.href)
                let full_path_is_sink = if let Some(full_path) = self.get_member_string(member) {
                    self.sinks.contains(full_path.as_str())
                } else {
                    false
                };

                if (is_sink || full_path_is_sink) && right_tainted {
                    let sink_name = if full_path_is_sink {
                        self.get_member_string(member)
                            .unwrap_or_else(|| prop_name.to_string())
                    } else {
                        prop_name.to_string()
                    };

                    if !self.url_sink_is_pinned(&sink_name, &assign.right)
                        && !self.frame_src_is_pinned(
                            prop_name,
                            receiver_tag.as_deref(),
                            &assign.right,
                        )
                    {
                        let source =
                            self.script_url_label(&sink_name, &assign.right, right_source.clone());
                        self.report_vulnerability_with_source(assign.span(), &sink_name, source);
                    }
                }

                // Track field-level taint for property assignments like:
                // obj.payload = location.hash; sink(obj.payload)
                if right_tainted {
                    if let Some(full_path) = self.get_member_string(member) {
                        if let Some(source) = right_source.clone() {
                            self.field_taints.insert(full_path.clone(), source.clone());
                        } else {
                            self.field_taints
                                .insert(full_path.clone(), "unknown".to_string());
                        }
                    }
                    // Also propagate to object level — except onto a global:
                    // `window.cfg = tainted` does not make `window.anything`
                    // tainted. Nor does a value only this sink's context
                    // leaves tainted (`item.href = escapeHtml(x)`, see
                    // `SinkCtx`) taint its neighbours.
                    if let Expression::Identifier(obj_id) = &member.object
                        && self.global_alias_of(&member.object).is_none()
                        && self.is_tainted(&assign.right)
                    {
                        // Only the written field is known tainted: the object
                        // itself flows on (`render(o)`), its other fields do
                        // not (`o.title`, see `field_only_taint`).
                        let name = obj_id.name.to_string();
                        if !self.tainted_vars.contains(name.as_str())
                            && !self.global_taints.contains(name.as_str())
                        {
                            self.field_only_taint.insert(name.clone());
                        }
                        self.tainted_vars.insert(name);
                        if let Some(source) = right_source.clone() {
                            self.var_aliases.insert(obj_id.name.to_string(), source);
                        }
                    }
                }
                // A `URL` object keeps its scheme through every part but
                // `href` / `protocol` (see `url_lead`).
                if let Expression::Identifier(obj_id) = &member.object
                    && let Some((lead, _)) = self.url_leads.get(obj_id.name.as_str()).copied()
                {
                    let name = obj_id.name.as_str();
                    if matches!(prop_name, "href" | "protocol") {
                        self.forget_url_lead(name);
                    } else {
                        let tainted =
                            self.tainted_vars.contains(name) || self.global_taints.contains(name);
                        self.url_leads.insert(name.to_string(), (lead, tainted));
                    }
                }
            }
            AssignmentTarget::PrivateFieldExpression(field) => {
                if right_tainted && let Some(path) = self.private_field_path(field) {
                    let source = right_source
                        .clone()
                        .unwrap_or_else(|| "unknown".to_string());
                    self.field_taints.insert(path, source);
                }
            }
            AssignmentTarget::ComputedMemberExpression(member) => {
                let prop_name = self.get_computed_property_string(member);
                if let Some(property_name) = prop_name.as_deref() {
                    self.analyze_onmessage_assignment(
                        assign.span(),
                        Some(&member.object),
                        property_name,
                        &assign.right,
                    );
                }
                let is_sink = prop_name
                    .as_deref()
                    .is_some_and(|name| self.is_assignment_sink_property(name));
                let full_path_is_sink = self
                    .get_computed_member_string(member)
                    .is_some_and(|full_path| self.sinks.contains(full_path.as_str()));

                if (is_sink || full_path_is_sink) && right_tainted {
                    let sink_name = if full_path_is_sink {
                        self.get_computed_member_string(member)
                            .or(prop_name.clone())
                            .unwrap_or_else(|| "computed_member".to_string())
                    } else {
                        prop_name.unwrap_or_else(|| "computed_member".to_string())
                    };

                    self.report_vulnerability_with_source(
                        assign.span(),
                        &sink_name,
                        right_source.clone(),
                    );
                }

                // Propagate taint to base object for computed assignments:
                // arr[0] = location.hash; sink(arr[0])
                if right_tainted
                    && let Expression::Identifier(obj_id) = &member.object
                    && self.global_alias_of(&member.object).is_none()
                {
                    self.taint_var(obj_id.name.to_string());
                    if let Some(source) = right_source.clone() {
                        self.var_aliases.insert(obj_id.name.to_string(), source);
                    }
                }
            }
            AssignmentTarget::AssignmentTargetIdentifier(id) => {
                let target_name = id.name.as_str();
                if !self.local_names.contains(target_name) {
                    self.analyze_onmessage_assignment(
                        assign.span(),
                        None,
                        target_name,
                        &assign.right,
                    );
                }
                let old_url_lead = self.identifier_url_lead(target_name);
                // After a branch, it may still hold what it did before.
                let is_certain = self.branch_depth == self.branch_base;
                let copied_url = (assign.operator == AssignmentOperator::Assign && right_tainted)
                    .then(|| self.copied_url(&assign.right))
                    .flatten()
                    .filter(|url| is_certain || self.url_held_by(target_name) == url);
                if self.branch_depth == 0 && !Self::assignment_keeps_old_value(assign) {
                    self.note_flag(target_name, &assign.right);
                }
                self.bind_global_alias(target_name, &assign.right);
                let url_lead = match assign.operator {
                    AssignmentOperator::Assign => self.url_lead(&assign.right),
                    AssignmentOperator::Addition => {
                        Self::appended_url_lead(old_url_lead, self.url_lead(&assign.right))
                    }
                    _ if Self::assignment_keeps_old_value(assign) => {
                        old_url_lead.max(self.url_lead(&assign.right))
                    }
                    // Arithmetic: a number, which the taint rules handle.
                    _ => UrlLead::Open,
                };
                if self.expr_is_page_url_object(&assign.right) {
                    self.page_url_objects.insert(target_name.to_string());
                } else {
                    self.page_url_objects.remove(target_name);
                }
                match self.expr_element_tag(&assign.right) {
                    Some(tag) => {
                        self.element_tag_vars.insert(target_name.to_string(), tag);
                    }
                    None => {
                        self.element_tag_vars.remove(target_name);
                    }
                }
                if matches!(&assign.right, Expression::ObjectExpression(_))
                    || matches!(&assign.right, Expression::Identifier(id) if self.plain_object_vars.contains(id.name.as_str()))
                {
                    self.plain_object_vars.insert(target_name.to_string());
                } else {
                    self.plain_object_vars.remove(target_name);
                }
                let mut assigned_instance_class = false;
                self.clear_instance_field_taints(target_name);
                if let Expression::RegExpLiteral(_) = &assign.right {
                    self.instance_classes
                        .insert(target_name.to_string(), "RegExp".to_string());
                    assigned_instance_class = true;
                } else if let Expression::NewExpression(new_expr) = &assign.right {
                    let class = match &new_expr.callee {
                        Expression::Identifier(class_id) => Some(class_id.name.to_string()),
                        callee if self.expression_is_dom_parser_constructor(callee) => {
                            Some("DOMParser".to_string())
                        }
                        _ => None,
                    };
                    if let Some(class) = class {
                        self.instance_classes
                            .insert(target_name.to_string(), class.clone());
                        // Same accessor bookkeeping the declarator form does, so
                        // `m = new Message(tainted); el.innerHTML = m.body` is not
                        // a blind spot the `const` spelling avoids.
                        self.seed_instance_field_taints(target_name, &class, &new_expr.arguments);
                        assigned_instance_class = true;
                    }
                }
                if !assigned_instance_class {
                    self.instance_classes.remove(target_name);
                }

                let mut assigned_bind_alias = false;
                if let Expression::CallExpression(bind_call) = &assign.right
                    && let Some(alias) = self.build_bound_alias_from_bind_call(bind_call)
                {
                    self.bound_function_aliases
                        .insert(target_name.to_string(), alias);
                    assigned_bind_alias = true;
                }
                if !assigned_bind_alias {
                    self.bound_function_aliases.remove(target_name);
                }

                // `p = trustedTypes.createPolicy(name, {...})` assignment form.
                self.record_tt_policy_binding(target_name, &assign.right);

                // Propagate taint through direct assignments like `a = taintedValue;`
                if right_tainted {
                    self.taint_var(target_name.to_string());
                    if let Some(source) = right_source.clone() {
                        self.var_aliases.insert(target_name.to_string(), source);
                    }
                } else if self.branch_depth == 0 && !Self::assignment_keeps_old_value(assign) {
                    // Reassigning a previously-tainted variable to a clean or
                    // sanitized value clears its taint — e.g.
                    // `x = location.hash; x = DOMPurify.sanitize(x)` or
                    // `x = "static"`. Without this the flow-insensitive walker
                    // keeps the stale taint and reports a false positive at any
                    // later sink that reads `x`. This mirrors the
                    // `instance_classes` / `bound_function_aliases` clears just
                    // above. Because the walker runs top-to-bottom, a sink that
                    // consumed the tainted value *before* this reassignment was
                    // already reported, so confirmed flows are not lost.
                    //
                    // Only clear at `branch_depth == 0` (unconditional
                    // reassignment). Taint is a union over paths, so a clean
                    // assignment inside one conditional branch must not drop
                    // taint set on a sibling branch
                    // (`if (c) out = taint; else out = 'x'; sink(out)`).
                    self.tainted_vars.remove(target_name);
                    if !self.global_taints.contains(target_name) {
                        self.var_aliases.remove(target_name);
                    }
                }
                self.set_url_lead(target_name, old_url_lead, url_lead);
                self.note_url_reach(
                    target_name,
                    &assign.right,
                    assign.operator != AssignmentOperator::Assign,
                    copied_url,
                );

                // No sink check here: a bare `href = tainted` assigns a plain
                // (implicit-global) variable, not the `href` property of any
                // element. The taint is recorded above, so a later real sink
                // (`a.href = href`) still reports.
            }
            // Object destructuring reads individual properties. In particular,
            // `location` itself is not a useful source label: `hash` and
            // `search` need distinct labels so their PoCs use the right URL part.
            AssignmentTarget::ObjectAssignmentTarget(object) => {
                let whole =
                    (right_tainted && !self.expr_is_location_object(&assign.right)).then(|| {
                        right_source
                            .clone()
                            .unwrap_or_else(|| "unknown source".to_string())
                    });
                let literal_fields = object
                    .properties
                    .iter()
                    .all(|property| match property {
                        AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(p) => {
                            p.init.is_none()
                        }
                        AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => matches!(
                            &p.binding,
                            AssignmentTargetMaybeDefault::AssignmentTargetIdentifier(_)
                        ),
                    })
                    .then(|| Self::literal_object_fields(&assign.right))
                    .flatten();
                for property in &object.properties {
                    let (name, key) = match property {
                        AssignmentTargetProperty::AssignmentTargetPropertyIdentifier(p) => (
                            Some(p.binding.name.to_string()),
                            Some(p.binding.name.to_string()),
                        ),
                        AssignmentTargetProperty::AssignmentTargetPropertyProperty(p) => {
                            let name = match &p.binding {
                                AssignmentTargetMaybeDefault::AssignmentTargetIdentifier(id) => {
                                    Some(id.name.to_string())
                                }
                                _ => None,
                            };
                            (name, self.get_property_key_name(&p.name))
                        }
                    };
                    if let Some(name) = name {
                        // A dynamic key might select a source property. Keep
                        // the old binding when the receiver gives no answer.
                        if key.is_none() && whole.is_none() {
                            continue;
                        }
                        let source = key
                            .as_deref()
                            .and_then(|key| {
                                self.destructured_property_source(
                                    &assign.right,
                                    key,
                                    literal_fields.as_ref(),
                                )
                            })
                            .unwrap_or_else(|| whole.clone());
                        self.rebind_destructured_name(name, source);
                    }
                }
            }
            AssignmentTarget::ArrayAssignmentTarget(array) => {
                let whole =
                    (right_tainted && !self.expr_is_location_object(&assign.right)).then(|| {
                        right_source
                            .clone()
                            .unwrap_or_else(|| "unknown source".to_string())
                    });
                let literal = array
                    .elements
                    .iter()
                    .all(|elem| {
                        elem.as_ref().is_none_or(|elem| {
                            matches!(
                                elem,
                                AssignmentTargetMaybeDefault::AssignmentTargetIdentifier(_)
                            )
                        })
                    })
                    .then(|| Self::literal_array_elements(&assign.right))
                    .flatten();
                for (index, elem) in array.elements.iter().enumerate() {
                    if let Some(AssignmentTargetMaybeDefault::AssignmentTargetIdentifier(id)) = elem
                    {
                        let source = literal
                            .and_then(|array| self.literal_array_element_source(array, index))
                            .unwrap_or_else(|| whole.clone());
                        self.rebind_destructured_name(id.name.to_string(), source);
                    }
                }
            }
            _ => {}
        }
        // Walk the right side
        if !destructuring && !self.walk_prototype_assignment(assign) {
            self.walk_expression(&assign.right);
        }
    }
    fn rebind_destructured_name(&mut self, name: String, source: Option<String>) {
        self.forget_url_lead(&name);
        if let Some(source) = source {
            self.taint_var(name.clone());
            self.var_aliases.insert(name, source);
        } else if self.branch_depth == 0 {
            self.tainted_vars.remove(&name);
            if !self.global_taints.contains(&name) {
                self.var_aliases.remove(&name);
            }
        }
    }
    /// `x += …` appends to what `x` held, and `x ||= …` / `x &&= …` / `x ??= …`
    /// may leave it untouched, so a clean right-hand side does not make `x`
    /// clean. The arithmetic forms (`-=`, `*=`, …) always produce a number.
    fn assignment_keeps_old_value(assign: &AssignmentExpression<'a>) -> bool {
        matches!(
            assign.operator,
            AssignmentOperator::Addition
                | AssignmentOperator::LogicalOr
                | AssignmentOperator::LogicalAnd
                | AssignmentOperator::LogicalNullish
        )
    }
    /// Attributes whose value is script or a script-bearing URL when set via
    /// `setAttribute`/`setAttributeNS`/`Reflect.apply` (`name` is lowercased).
    /// Mirrors the property sinks in `is_assignment_sink_property`; `action`
    /// is deliberately absent (needs a form receiver) and so is `data`.
    fn is_dangerous_attr_name(name: &str) -> bool {
        name.starts_with("on")
            || matches!(
                name,
                "href" | "xlink:href" | "srcdoc" | "src" | "formaction"
            )
    }
    /// `attr` set on an element of `tag` cannot run script: `src` on media
    /// elements loads a picture, a clip or a caption track, and a `<link>`'s
    /// `href` a stylesheet or a preload.
    fn attr_is_inert_on(attr: &str, tag: Option<&str>) -> bool {
        match (attr, tag) {
            ("src", Some(tag)) => matches!(tag, "img" | "video" | "audio" | "source" | "track"),
            ("href", Some("link")) => true,
            _ => false,
        }
    }
    /// A frame's `src` navigates the frame, so — unlike a script's, which is
    /// dangerous through its host — a fixed scheme makes it harmless.
    fn frame_src_is_pinned(&self, attr: &str, tag: Option<&str>, value: &Expression<'a>) -> bool {
        attr == "src" && matches!(tag, Some("iframe" | "frame")) && self.url_scheme_is_pinned(value)
    }
    /// jQuery methods with no same-named native sink: `.wrap*` /
    /// `.replaceWith` parse an HTML string (native `replaceWith` inserts text),
    /// and `.attr` / `.prop` set the attribute named by their first argument.
    /// Gated on a `$(…)` / `jQuery(…)` receiver chain, like `append`.
    fn handle_jquery_only_method_sink(&mut self, call: &CallExpression<'a>) -> bool {
        let Some(method) = self.get_callee_property_name(&call.callee) else {
            return false;
        };
        let value = match method.as_str() {
            "wrap" | "wrapAll" | "wrapInner" | "replaceWith" => call.arguments.first(),
            "load" => {
                self.report_jquery_load(call);
                // Its callbacks have flows of their own.
                return false;
            }
            "attr" | "prop" if call.arguments.len() >= 2 => {
                let receiver_tag = self
                    .get_callee_object_expr(&call.callee)
                    .and_then(|receiver| self.expr_element_tag(receiver));
                let executable_src =
                    matches!(receiver_tag.as_deref(), Some("script" | "iframe" | "frame"));
                let dangerous = call
                    .arguments
                    .first()
                    .and_then(|arg0| self.eval_static_string_arg(arg0))
                    .is_some_and(|name| {
                        if method == "prop" {
                            // A *property* write: `on*` properties ignore a
                            // string, while `innerHTML` & co. parse it.
                            matches!(name.as_str(), "href" | "srcdoc" | "innerHTML" | "outerHTML")
                                || (name == "src" && executable_src)
                        } else {
                            let name = name.to_ascii_lowercase();
                            (name != "src" && Self::is_dangerous_attr_name(&name))
                                || (name == "src" && executable_src)
                        }
                    });
                if !dangerous {
                    return false;
                }
                call.arguments.get(1)
            }
            _ => return false,
        };
        let Some(value) = value else {
            return false;
        };
        if !Self::callee_receiver_is_jquery_chain(&call.callee) {
            return false;
        }
        let (tainted, source_hint) = self.argument_taint_and_source(value);
        let sink = match call
            .arguments
            .first()
            .and_then(|a| self.eval_static_string_arg(a))
        {
            Some(name) if method == "attr" => format!("attr:{}", name.to_ascii_lowercase()),
            Some(name) if method == "prop" => format!("prop:{name}"),
            _ => method,
        };
        let pinned = value
            .as_expression()
            .is_some_and(|e| self.url_sink_is_pinned(&sink, e));
        if !tainted || pinned {
            return false;
        }
        self.report_vulnerability_with_source(call.span(), &sink, source_hint);
        true
    }
    /// `$('#panel').load(url)` writes the page it loads as HTML.
    fn report_jquery_load(&mut self, call: &CallExpression<'a>) {
        let request = call
            .arguments
            .first()
            .and_then(Argument::as_expression)
            .filter(|_| Self::callee_receiver_is_jquery_chain(&call.callee))
            .and_then(|url| self.requested_url(url));
        if let Some(request) = request.filter(|request| request.reach != UrlReach::Query) {
            let source = request.label("Response.text");
            self.report_vulnerability_with_source(call.span(), "jQuery.load", Some(source));
        }
    }
    /// `write` / `writeln` on a document other than the page's own: a popup
    /// (`w.document.write`) or a frame (`frame.contentDocument.write`). The
    /// bare `document.write` is a direct sink already.
    fn handle_foreign_document_write(&mut self, call: &CallExpression<'a>) -> bool {
        let Some(method) = self.get_callee_property_name(&call.callee) else {
            return false;
        };
        if method != "write" && method != "writeln" {
            return false;
        }
        let foreign_document = match self.get_callee_object_expr(&call.callee) {
            Some(Expression::StaticMemberExpression(recv)) => {
                matches!(recv.property.name.as_str(), "document" | "contentDocument")
            }
            _ => false,
        };
        if !foreign_document {
            return false;
        }
        let Some((_, source_hint)) = call
            .arguments
            .iter()
            .map(|arg| self.argument_taint_and_source(arg))
            .find(|(tainted, _)| *tainted)
        else {
            return false;
        };
        self.report_vulnerability_with_source(
            call.span(),
            &format!("document.{method}"),
            source_hint,
        );
        true
    }
    /// A call whose *member method* names a sink (`el.insertAdjacentHTML(...)`, `document['write'](...)`), including the computed-property spelling.
    pub(super) fn handle_member_method_sink(&mut self, call: &CallExpression<'a>) -> bool {
        if self.handle_jquery_only_method_sink(call) || self.handle_foreign_document_write(call) {
            return true;
        }
        // Also treat member method name itself as sink
        // (e.g., el.insertAdjacentHTML, document['write'](...))
        let member_method_name = self.get_callee_property_name(&call.callee);
        if let Some(method_name) = member_method_name
            && self.sinks.contains(method_name.as_str())
        {
            // Special-case setAttribute to only dangerous attributes
            if method_name == "setAttribute" && call.arguments.len() >= 2 {
                let attr_name_lc = call
                    .arguments
                    .first()
                    .and_then(|arg0| self.eval_static_string_arg(arg0))
                    .map(|name| name.to_ascii_lowercase());
                if let Some(name) = attr_name_lc {
                    // `action` only counts on a real `<form>` receiver, never by
                    // name alone (see `form.action` in the assignment path).
                    let receiver = self.get_callee_object_expr(&call.callee);
                    let receiver_tag = receiver.and_then(|recv| self.expr_element_tag(recv));
                    let dangerous = (Self::is_dangerous_attr_name(&name)
                        && !Self::attr_is_inert_on(&name, receiver_tag.as_deref()))
                        || (name == "action"
                            && receiver.is_some_and(|recv| self.expr_resolves_to_form(recv)));
                    if dangerous && let Some(arg1) = call.arguments.get(1) {
                        let (tainted, source_hint) = self
                            .for_sink(&format!("setAttribute:{name}"), |v| {
                                v.argument_taint_and_source(arg1)
                            });
                        let pinned = arg1.as_expression().is_some_and(|e| {
                            self.url_sink_is_pinned(&name, e)
                                || self.frame_src_is_pinned(&name, receiver_tag.as_deref(), e)
                        });
                        if tainted && !pinned {
                            self.report_vulnerability_with_source(
                                call.span(),
                                &format!("setAttribute:{}", name),
                                source_hint,
                            );
                            return true;
                        }
                    }
                }
            // `setAttributeNS(ns, name, value)` — same dangerous-attribute
            // filter as `setAttribute`, shifted one index for the namespace.
            } else if method_name == "setAttributeNS" && call.arguments.len() >= 3 {
                let attr_name_lc = call
                    .arguments
                    .get(1)
                    .and_then(|arg1| self.eval_static_string_arg(arg1))
                    .map(|name| name.to_ascii_lowercase());
                if let Some(name) = attr_name_lc {
                    // Namespaced attribute names arrive as `xlink:href` or a
                    // bare local name depending on the call, so match both.
                    let local = name.rsplit(':').next().unwrap_or(&name);
                    let dangerous = Self::is_dangerous_attr_name(local);
                    if dangerous && let Some(arg2) = call.arguments.get(2) {
                        let (tainted, source_hint) = self.argument_taint_and_source(arg2);
                        if tainted {
                            self.report_vulnerability_with_source(
                                call.span(),
                                &format!("setAttributeNS:{}", name),
                                source_hint,
                            );
                            return true;
                        }
                    }
                }
            // `parseFromString(str, mime)` only builds a DOM that can carry
            // script for HTML/XHTML/SVG MIME types. A `text/xml` /
            // `application/json`-style parse cannot produce executable nodes,
            // so restrict to the HTML-ish types; an unknown (non-literal) MIME
            // still fires, to fail toward reporting.
            } else if method_name == "parseFromString" {
                let dom_parser =
                    self.get_callee_object_expr(&call.callee)
                        .is_some_and(|receiver| {
                            self.expression_is_builtin_class(receiver, &["DOMParser"])
                        });
                let mime = call
                    .arguments
                    .get(1)
                    .and_then(|arg1| self.eval_static_string_arg(arg1))
                    .map(|m| m.trim().to_ascii_lowercase());
                let html_ish = match mime.as_deref() {
                    None => true,
                    Some(m) => matches!(m, "text/html" | "application/xhtml+xml" | "image/svg+xml"),
                };
                if dom_parser
                    && html_ish
                    && let Some(arg0) = call.arguments.first()
                {
                    let (tainted, source_hint) = self.argument_taint_and_source(arg0);
                    if tainted {
                        self.report_vulnerability_with_source(
                            call.span(),
                            "parseFromString",
                            source_hint,
                        );
                        return true;
                    }
                }
            // Special-case execCommand - only insertHTML is dangerous, and the third arg is the value
            } else if method_name == "execCommand" && call.arguments.len() >= 3 {
                let cmd_name_lc = call
                    .arguments
                    .first()
                    .and_then(|arg0| self.eval_static_string_arg(arg0))
                    .map(|name| name.to_ascii_lowercase());
                if let Some(cmd) = cmd_name_lc
                    && cmd == "inserthtml"
                    && let Some(arg2) = call.arguments.get(2)
                {
                    let (tainted, source_hint) = self.argument_taint_and_source(arg2);
                    if tainted {
                        self.report_vulnerability_with_source(
                            call.span(),
                            "execCommand:insertHTML",
                            source_hint,
                        );
                        return true;
                    }
                }
            } else if matches!(
                method_name.as_str(),
                "append" | "prepend" | "after" | "before"
            ) && !Self::callee_receiver_is_jquery_chain(&call.callee)
            {
                // FP suppression: native `Element.append / .prepend / .after
                // / .before` insert string arguments as text nodes — they do
                // NOT parse HTML and cannot trigger script execution. Only
                // jQuery's same-named methods are real HTML sinks (they call
                // `innerHTML` internally). Without a `$(...)` / `jQuery(...)`
                // receiver chain, treat these method calls as inert.
                //
                // Falls through to walk the callee so taint tracking through
                // arguments and sub-expressions still proceeds.
            } else {
                // Generic method sink: if any argument is tainted
                let mut tainted_source: Option<String> = None;
                for (idx, arg) in call.arguments.iter().enumerate() {
                    // For insertAdjacentHTML, the second argument is HTML
                    let consider = if method_name == "insertAdjacentHTML" {
                        idx == 1
                    } else {
                        true
                    };
                    if !consider {
                        continue;
                    }
                    let (tainted, source_hint) = self.argument_taint_and_source(arg);
                    if tainted {
                        tainted_source = source_hint;
                        break;
                    }
                }
                if tainted_source.is_some() {
                    self.report_vulnerability_with_source(
                        call.span(),
                        &method_name,
                        tainted_source,
                    );
                    return true;
                }
            }
        }
        false
    }
    /// Inter-procedural flow via the function summary, then the direct-sink case (`document.write(...)`). Kept together because the sink branch reads the callee alias the summary branch resolved.
    pub(super) fn handle_summary_and_sink_call(&mut self, call: &CallExpression<'a>) -> bool {
        // Lightweight inter-procedural flow via function summary:
        // If summary says parameter[i] reaches sink S and argument[i] is tainted,
        // report vulnerability at call site.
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
        let alias_owned = self.get_alias_for_callee_identifier(call).cloned();
        if let Some(callee_key) = summary_key.as_ref()
            && let Some((param_sinks, pinned_sinks, requests)) =
                self.summary(callee_key).map(|summary| {
                    (
                        summary.param_sinks(),
                        summary.pinned_param_sinks.clone(),
                        summary.param_requests.clone(),
                    )
                })
        {
            if alias_owned.is_none() {
                self.note_requests_of_callee(call, requests.into_iter().collect());
            }
            for reached in param_sinks {
                let (idx, sink_name) = (reached.param, reached.sink.clone());
                let (tainted, source_hint) =
                    self.resolve_param_argument_taint(call, alias_owned.as_ref(), idx);
                if !tainted {
                    continue;
                }
                if sink_name == "jQuery$"
                    && self.selector_input_is_read_only(&call.callee)
                    && call.arguments.iter().all(|arg| {
                        arg.as_expression()
                            .is_some_and(|expr| self.selector_input_is_read_only(expr))
                    })
                    && !self.return_written_roots.contains("$")
                    && !self.return_written_roots.contains("jQuery")
                    && self
                        .stable_call_summary(call)
                        .is_some_and(|summary| summary.selector_param == Some(idx))
                    && call
                        .arguments
                        .get(idx)
                        .and_then(Argument::as_expression)
                        .is_some_and(|arg| self.jquery_arg_forces_selector(arg))
                {
                    continue;
                }
                // The helper navigates to its argument (`a.href = url`, the
                // anchor-as-URL-parser idiom included): `parse(location.href)`
                // is as pinned there as the direct write would be, and only
                // reaches what the helper does with it besides.
                let pinned = alias_owned.is_none()
                    && call
                        .arguments
                        .get(idx)
                        .and_then(|arg| arg.as_expression())
                        .is_some_and(|arg| self.url_sink_is_pinned(&sink_name, arg));
                let sink_name = match (pinned, pinned_sinks.get(&idx)) {
                    (false, _) => sink_name,
                    (true, Some(sink)) => sink.clone(),
                    (true, None) => continue,
                };
                let argument = call
                    .arguments
                    .get(idx)
                    .and_then(Argument::as_expression)
                    .filter(|_| alias_owned.is_none());
                let reached = ParamSink {
                    sink: sink_name,
                    ..reached
                };
                self.report_summary_sink(call.span(), &reached, argument, source_hint);
                break;
            }
        }
        if let Some(writes) = summary_key
            .as_ref()
            .and_then(|key| self.summary(key))
            .map(|summary| summary.tainted_param_writes.clone())
        {
            for (idx, (fields, globals)) in writes {
                let (tainted, source) =
                    self.resolve_param_argument_taint(call, alias_owned.as_ref(), idx);
                if !tainted {
                    continue;
                }
                let source = source.unwrap_or_else(|| "unknown".to_string());
                for path in fields {
                    self.field_taints.insert(path, source.clone());
                }
                for name in globals {
                    self.forget_url_lead(&name);
                    self.var_aliases.insert(name.clone(), source.clone());
                    self.global_taints.insert(name);
                }
            }
        }

        // Check if calling a sink function (full name like document.write)
        let user_defined_sink_name = match &call.callee {
            Expression::Identifier(id) => self.function_summaries.contains_key(id.name.as_str()),
            _ => false,
        };
        let direct_sink_name = self
            .get_expr_string(&call.callee)
            .filter(|name| self.sinks.contains(name.as_str()))
            .filter(|_| !user_defined_sink_name);
        let bound_sink_name = if direct_sink_name.is_none() {
            if let Expression::Identifier(id) = &call.callee {
                self.bound_function_aliases
                    .get(id.name.as_str())
                    .and_then(|alias| {
                        if self.sinks.contains(alias.target.as_str()) {
                            Some(alias.target.clone())
                        } else {
                            None
                        }
                    })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(func_name) = direct_sink_name
            .or(bound_sink_name)
            .or_else(|| self.indirect_call_sink_name(call))
        {
            if let Some(bound_alias) = alias_owned.as_ref()
                && self.sinks.contains(bound_alias.target.as_str())
            {
                for bound_arg in &bound_alias.bound_args {
                    if bound_arg.tainted {
                        self.report_vulnerability_with_source(
                            call.span(),
                            &func_name,
                            bound_arg.source.clone(),
                        );
                        return true;
                    }
                }
            }

            // Check if any argument is tainted. For the timer / code sinks
            // (setTimeout / setInterval / execScript) only the FIRST argument is
            // the executed code — a tainted 2nd `delay` argument
            // (`setTimeout(fn, location.hash)`) is not exploitable, so consider
            // index 0 only (mirroring the setAttribute / execCommand
            // positional special-cases below). The `*.open` navigation sinks are
            // the same shape: only argument-0 (the URL) is exploitable; a
            // tainted window-name (`window.open('/x', location.hash)`) or
            // features string is not.
            let first_arg_only = matches!(
                func_name.as_str(),
                "setTimeout"
                    | "setInterval"
                    | "execScript"
                    | "window.open"
                    | "self.open"
                    | "globalThis.open"
            );
            for (idx, arg) in call.arguments.iter().enumerate() {
                if first_arg_only && idx != 0 {
                    continue;
                }
                let (is_arg_tainted, source_hint) =
                    self.for_sink(&func_name, |v| v.argument_taint_and_source(arg));
                let pinned = arg
                    .as_expression()
                    .is_some_and(|e| self.url_sink_is_pinned(&func_name, e));

                if is_arg_tainted && !pinned {
                    let source_hint = match arg.as_expression() {
                        Some(url) => self.script_url_label(&func_name, url, source_hint),
                        None => source_hint,
                    };
                    self.report_vulnerability_with_source(call.span(), &func_name, source_hint);
                    break;
                }
            }
        }
        false
    }
    /// Taint propagation through mutating methods: a tainted argument makes the
    /// receiver tainted. Covers `push` / `unshift` / `splice`, plus `set` on a
    /// tracked `URLSearchParams` object.
    pub(super) fn propagate_mutation_taint(&mut self, call: &CallExpression<'a>) {
        // Propagate taint through common mutation methods.
        // e.g. arr.push(location.hash); document.write(arr[0]);
        // e.g. params.set('html', tainted); replay = new URLSearchParams(params.toString());
        if let Some(method) = self.get_callee_property_name(&call.callee)
            && let Some(target_obj) = self.get_callee_object_expr(&call.callee)
            && let Expression::Identifier(id) = target_obj
        {
            let target = id.name.as_str();
            let mut tainted_source: Option<String> = None;

            match method.as_str() {
                // `add` too: a `Set` of origins filled from the query string
                // is no allowlist (see `guards::membership_target`).
                "push" | "unshift" | "add" => {
                    for arg in &call.arguments {
                        let (is_arg_tainted, source_hint) = self.argument_taint_and_source(arg);
                        if is_arg_tainted {
                            tainted_source = source_hint;
                            break;
                        }
                    }
                }
                "splice" => {
                    // splice(start, deleteCount, ...items): only items can introduce taint
                    for arg in call.arguments.iter().skip(2) {
                        let (is_arg_tainted, source_hint) = self.argument_taint_and_source(arg);
                        if is_arg_tainted {
                            tainted_source = source_hint;
                            break;
                        }
                    }
                }
                "set" if self.url_search_params_objects.contains(target) => {
                    if let Some(arg) = call.arguments.get(1) {
                        let (is_arg_tainted, source_hint) = self.argument_taint_and_source(arg);
                        if is_arg_tainted {
                            tainted_source = source_hint;
                            if let Some(param_name) = Self::extract_static_string_argument(call, 0)
                                && let Some(source) = tainted_source.clone()
                            {
                                self.url_search_params_field_sources.insert(
                                    Self::url_search_params_field_key(target, &param_name),
                                    source,
                                );
                            }
                        }
                    }
                }
                _ => {}
            }

            if let Some(source) = tainted_source {
                self.taint_var(target.to_string());
                self.var_aliases.insert(target.to_string(), source.clone());
                if method == "set" && self.url_search_params_objects.contains(target) {
                    self.url_search_params_sources
                        .insert(target.to_string(), source);
                }
            }
        }
    }
    /// `sink.call(thisArg, tainted)` / `sink.apply(thisArg, [tainted])`, and the
    /// same two forms on a helper that carries a function summary.
    ///
    /// Only these two spellings — the callee's *property* must literally be
    /// `call` or `apply`. A callee that is an alias of a sink
    /// (`const f = eval; f(x)`) is resolved later, by the
    /// `bound_function_aliases` / `indirect_call_sink_name` lookup inside
    /// [`Self::handle_summary_and_sink_call`]; moving this helper past that
    /// stage would not pick those up, it would just reorder two unrelated
    /// checks.
    pub(super) fn handle_wrapper_invocation(&mut self, call: &CallExpression<'a>) -> bool {
        // Handle wrapper invocations:
        // - sink.call(thisArg, tainted)
        // - sink.apply(thisArg, [tainted])
        // - helper.call(thisArg, tainted) where helper has function summary
        if let Some(wrapper_name) = self.get_callee_property_name(&call.callee)
            && (wrapper_name == "call" || wrapper_name == "apply")
            && let Some(target_expr) = self.get_callee_object_expr(&call.callee)
        {
            let target_alias_owned = self.get_alias_for_expr(target_expr).cloned();
            let mut target_summary_key = self.get_summary_key_for_callee_expr(target_expr);
            if target_summary_key
                .as_ref()
                .and_then(|k| self.summary(k))
                .is_none()
                && let Some(alias) = target_alias_owned.as_ref()
            {
                target_summary_key = Some(alias.target.clone());
            }
            if let Some(summary_key) = target_summary_key
                && let Some(param_sinks) =
                    self.summary(&summary_key).map(FunctionSummary::param_sinks)
            {
                for reached in param_sinks {
                    let (tainted, source_hint) = self.resolve_wrapper_param_argument_taint(
                        call,
                        &wrapper_name,
                        target_alias_owned.as_ref(),
                        reached.param,
                    );
                    if tainted {
                        self.report_summary_sink(call.span(), &reached, None, source_hint);
                        return true;
                    }
                }
            }

            let mut target_func_name = self.get_expr_string(target_expr);
            if target_func_name
                .as_ref()
                .is_none_or(|name| !self.sinks.contains(name.as_str()))
                && let Some(alias) = target_alias_owned.as_ref()
                && self.sinks.contains(alias.target.as_str())
            {
                target_func_name = Some(alias.target.clone());
            }

            if let Some(target_func_name) =
                target_func_name.filter(|name| self.sinks.contains(name.as_str()))
            {
                if let Some(target_alias) = target_alias_owned.as_ref()
                    && self.sinks.contains(target_alias.target.as_str())
                {
                    for bound_arg in &target_alias.bound_args {
                        if bound_arg.tainted {
                            self.report_vulnerability_with_source(
                                call.span(),
                                &target_func_name,
                                bound_arg.source.clone(),
                            );
                            return true;
                        }
                    }
                }

                if wrapper_name == "call" {
                    for arg in call.arguments.iter().skip(1) {
                        let (tainted, source_hint) = self.argument_taint_and_source(arg);
                        if tainted {
                            self.report_vulnerability_with_source(
                                call.span(),
                                &target_func_name,
                                source_hint,
                            );
                            return true;
                        }
                    }
                } else if let Some(arg_array) = call.arguments.get(1) {
                    let (tainted, source_hint) = self.argument_taint_and_source(arg_array);
                    if tainted {
                        self.report_vulnerability_with_source(
                            call.span(),
                            &target_func_name,
                            source_hint,
                        );
                        return true;
                    }
                }
            }
        }
        false
    }
    /// `Reflect.construct(Function, [taintedCode])` — the constructor form of dynamic code evaluation.
    pub(super) fn handle_reflect_construct(&mut self, call: &CallExpression<'a>) -> bool {
        // Handle Reflect.construct(Function, [taintedCode])
        if let Some(callee_name) = self.get_expr_string(&call.callee)
            && callee_name == "Reflect.construct"
            && call.arguments.len() >= 2
        {
            let target_key = call
                .arguments
                .first()
                .and_then(|arg0| self.get_callable_target_key_from_argument(arg0));
            if target_key.as_deref() == Some("Function")
                && let Some(arg_array) = call.arguments.get(1)
            {
                let (tainted, source_hint) = self.resolve_apply_argument_taint_at(arg_array, 0);
                if tainted {
                    self.report_vulnerability_with_source(call.span(), "Function", source_hint);
                    return true;
                }
            }
        }
        false
    }
    /// `Reflect.apply(fn, thisArg, [args])` — resolve the target function and propagate taint through it as if it had been called directly.
    pub(super) fn handle_reflect_apply(&mut self, call: &CallExpression<'a>) -> bool {
        // Handle Reflect.apply(targetFn, thisArg, argsArray)
        if let Some(callee_name) = self.get_expr_string(&call.callee)
            && callee_name == "Reflect.apply"
            && call.arguments.len() >= 3
        {
            let target_arg = call.arguments.first();
            let target_expr = target_arg.and_then(|arg| arg.as_expression());
            let target_alias_owned = target_arg
                .and_then(|arg0| self.get_callable_target_alias_from_argument(arg0))
                .cloned();
            let mut target_summary_key =
                target_arg.and_then(|arg0| self.get_callable_target_key_from_argument(arg0));

            if target_summary_key
                .as_ref()
                .and_then(|k| self.summary(k))
                .is_none()
                && let Some(alias) = target_alias_owned.as_ref()
            {
                target_summary_key = Some(alias.target.clone());
            }

            if let Some(summary_key) = target_summary_key
                && let Some(param_sinks) =
                    self.summary(&summary_key).map(FunctionSummary::param_sinks)
            {
                for reached in param_sinks {
                    let (tainted, source_hint) = self.resolve_reflect_apply_param_argument_taint(
                        call,
                        target_alias_owned.as_ref(),
                        reached.param,
                    );
                    if tainted {
                        self.report_summary_sink(call.span(), &reached, None, source_hint);
                        return true;
                    }
                }
            }

            let mut target_sink_name =
                target_expr.and_then(|expr| self.get_sink_name_for_callable_expr(expr));
            if target_sink_name.is_none()
                && let Some(alias) = target_alias_owned.as_ref()
                && self.sinks.contains(alias.target.as_str())
            {
                target_sink_name = Some(alias.target.clone());
            }

            if let Some(sink_name) = target_sink_name {
                if let Some(target_alias) = target_alias_owned.as_ref()
                    && self.sinks.contains(target_alias.target.as_str())
                {
                    for bound_arg in &target_alias.bound_args {
                        if bound_arg.tainted {
                            self.report_vulnerability_with_source(
                                call.span(),
                                &sink_name,
                                bound_arg.source.clone(),
                            );
                            return true;
                        }
                    }
                }

                if let Some(arg_array) = call.arguments.get(2) {
                    let target_method_name = target_expr
                        .and_then(|expr| self.get_callee_property_name(expr))
                        .or_else(|| {
                            if self.sinks.contains(sink_name.as_str()) {
                                Some(sink_name.clone())
                            } else {
                                None
                            }
                        });

                    if target_method_name.as_deref() == Some("setAttribute") {
                        let attr_name_lc = self
                            .resolve_apply_static_string_at(arg_array, 0)
                            .map(|name| name.to_ascii_lowercase());
                        if let Some(name) = attr_name_lc {
                            let dangerous = Self::is_dangerous_attr_name(&name);
                            if dangerous {
                                let (tainted, source_hint) =
                                    self.resolve_apply_argument_taint_at(arg_array, 1);
                                if tainted {
                                    self.report_vulnerability_with_source(
                                        call.span(),
                                        &format!("setAttribute:{name}"),
                                        source_hint,
                                    );
                                    return true;
                                }
                            }
                        }
                    } else if target_method_name.as_deref() == Some("execCommand") {
                        let cmd_name_lc = self
                            .resolve_apply_static_string_at(arg_array, 0)
                            .map(|name| name.to_ascii_lowercase());
                        if let Some(cmd) = cmd_name_lc
                            && cmd == "inserthtml"
                        {
                            let (tainted, source_hint) =
                                self.resolve_apply_argument_taint_at(arg_array, 2);
                            if tainted {
                                self.report_vulnerability_with_source(
                                    call.span(),
                                    "execCommand:insertHTML",
                                    source_hint,
                                );
                                return true;
                            }
                        }
                    } else if target_method_name.as_deref() == Some("insertAdjacentHTML") {
                        let (tainted, source_hint) =
                            self.resolve_apply_argument_taint_at(arg_array, 1);
                        if tainted {
                            self.report_vulnerability_with_source(
                                call.span(),
                                "insertAdjacentHTML",
                                source_hint,
                            );
                            return true;
                        }
                    } else {
                        let (tainted, source_hint) = self.argument_taint_and_source(arg_array);
                        if tainted {
                            self.report_vulnerability_with_source(
                                call.span(),
                                &sink_name,
                                source_hint,
                            );
                            return true;
                        }
                    }
                }
            }
        }
        false
    }
    /// `addEventListener('x', handler)` — walk the handler body with the event parameter bound, so `e.data`-style sources are seen.
    pub(super) fn handle_add_event_listener(&mut self, call: &CallExpression<'a>) -> bool {
        // Check if this is an addEventListener call with a function argument
        let receiver = match &call.callee {
            Expression::StaticMemberExpression(member)
                if member.property.name == "addEventListener" =>
            {
                Some(&member.object)
            }
            // Bare, it is the window's, unless the page has its own.
            Expression::Identifier(id)
                if id.name == "addEventListener"
                    && !self.is_local_name(&id.name)
                    && !self.function_summaries.contains_key(id.name.as_str()) =>
            {
                None
            }
            _ => return false,
        };
        if call.arguments.len() >= 2 {
            let event_source = self.event_listener_source(receiver, call.arguments.first());
            let (Some(event_source), Some(handler)) = (
                event_source.as_deref(),
                call.arguments.get(1).and_then(|arg| arg.as_expression()),
            ) else {
                return false;
            };
            // The handler's first parameter is the event object.
            let handler = self.unwrap_handler(handler);
            let walked = match handler {
                Expression::FunctionExpression(func) => func.body.as_ref().is_some_and(|body| {
                    self.with_own_this(|v| {
                        v.walk_event_handler_param(
                            func.params.items.first(),
                            event_source,
                            &body.statements,
                        )
                    })
                }),
                Expression::ArrowFunctionExpression(arrow) => self.walk_event_handler_param(
                    arrow.params.items.first(),
                    event_source,
                    &arrow.body.statements,
                ),
                _ => false,
            };
            if walked {
                return true;
            }

            // Handle named callback references:
            // window.addEventListener('message', handleMessage)
            if let Some(sink_name) = self
                .handler_summary_key(handler)
                .and_then(|key| self.summary_handler_sink(&key, event_source))
            {
                self.report_vulnerability_with_source(
                    call.span(),
                    &sink_name,
                    Some(event_source.to_string()),
                );
                return true;
            }
        }
        false
    }
    /// jQuery's `$(tainted)` / `jQuery(tainted)`: a string whose first non-whitespace char is `<` makes jQuery build live DOM nodes, running `onerror`/`onload`. Fires only when the argument is tainted and not pinned into selector mode by a constant prefix.
    pub(super) fn handle_jquery_html_constructor(&mut self, call: &CallExpression<'a>) {
        // jQuery `$(tainted)` / `jQuery(tainted)` selector-to-HTML constructor
        // (issue #1021). A string whose first non-whitespace char is `<` makes
        // jQuery build live DOM nodes (running onerror/onload). Fire only when
        // the argument is tainted AND not pinned into selector mode by a
        // constant `#`/`.`/tag prefix — see `jquery_arg_forces_selector`.
        if let Expression::Identifier(id) = &call.callee
            && (id.name == "$" || id.name == "jQuery")
            // A local helper with the same name disables this rule throughout
            // the script because function summaries are keyed by name alone.
            && !self.function_summaries.contains_key(id.name.as_str())
            && let Some(arg0) = call.arguments.first()
            && let Some(arg_expr) = arg0.as_expression()
            && self.is_tainted(arg_expr)
            && !self.jquery_arg_forces_selector(arg_expr)
            // `$(location).attr('href')` wraps the object; nothing is parsed.
            && !self.expr_is_location_object(arg_expr)
        {
            let source = self.find_source_in_expr(arg_expr);
            // A sink nested in the argument (`$(eval(location.hash))`) is
            // reported by the argument walk at the end of `walk_call_expression`.
            self.report_vulnerability_with_source(call.span(), "jQuery$", source);
        }
    }
    /// A hyperscript call that sets `innerHTML` as an element prop:
    /// `h("div", {innerHTML: x})`, and what Vue 3 compiles `v-html` to,
    /// `createElementVNode("div", {innerHTML: x}, null, 8, ["innerHTML"])`.
    /// The callee is whatever the minifier renamed it to, so the shape is the
    /// anchor: argument 0 a string literal naming an element, argument 1 an
    /// object literal (or Vue's `mergeProps(…)` / `normalizeProps(…)` around
    /// one). An `innerHTML` key anywhere else (a translation table, an event
    /// payload, a component's props) stays an ordinary key.
    pub(super) fn report_vnode_inner_html(&mut self, call: &CallExpression<'a>) {
        let mut args = call.arguments.iter().map(Argument::as_expression);
        let (Some(Some(tag)), Some(Some(props))) = (args.next(), args.next()) else {
            return;
        };
        let Expression::StringLiteral(tag) = tag.without_parentheses() else {
            return;
        };
        // React's element factories ignore an `innerHTML` prop.
        let react_factory = resolve::unwrap_comma_callee(&call.callee)
            .and_then(|callee| self.get_callee_property_name(callee))
            .is_some_and(|name| {
                matches!(name.as_str(), "createElement" | "jsx" | "jsxs" | "jsxDEV")
            });
        let tag = tag.value.as_str();
        if react_factory || !resolve::is_markup_element_name(tag) {
            return;
        }
        let mut literals = Vec::new();
        Self::props_literals(props, 2, &mut literals);
        for props in literals {
            // A `<script>`'s content runs, unless its `type` says it is data.
            let sink = if tag != "script" {
                "innerHTML"
            } else if Self::props_type_is_data(props) {
                continue;
            } else {
                "script.innerHTML"
            };
            self.report_tainted_html_key(props, &["innerHTML", ".innerHTML"], sink);
        }
    }
    /// The object literals a vnode's props argument is built from: itself, or
    /// the literal arguments of the call(s) wrapping it (`mergeProps(a, {…})`,
    /// `normalizeProps(guardReactiveProps({…}))`).
    fn props_literals<'b>(
        expr: &'b Expression<'a>,
        depth: u8,
        out: &mut Vec<&'b ObjectExpression<'a>>,
    ) {
        match expr.without_parentheses() {
            Expression::ObjectExpression(object) => out.push(object),
            Expression::CallExpression(call) if depth > 0 => {
                for arg in call.arguments.iter().filter_map(Argument::as_expression) {
                    Self::props_literals(arg, depth - 1, out);
                }
            }
            _ => {}
        }
    }
    /// A `<script>` vnode whose literal `type` is not JavaScript
    /// (`application/ld+json`): its content is data, never run.
    fn props_type_is_data(props: &ObjectExpression<'a>) -> bool {
        props.properties.iter().any(|prop| {
            if let ObjectPropertyKind::ObjectProperty(p) = prop
                && !p.computed
                && p.key.static_name().as_deref() == Some("type")
                && let Expression::StringLiteral(ty) = p.value.without_parentheses()
            {
                let ty = ty.value.to_ascii_lowercase();
                !(ty.is_empty() || ty == "module" || ty.contains("javascript"))
            } else {
                false
            }
        })
    }
    /// Angular's `DomSanitizer.bypassSecurityTrustHtml` / `…ResourceUrl` and
    /// AngularJS's `$sce.trustAsHtml` / `trustAsResourceUrl` /
    /// `trustAs(type, value)`: calls that exist only to mark a value safe for
    /// an HTML or resource-URL binding, so a tainted argument reaches that
    /// binding unsanitized. The method names survive minification; the
    /// receiver (`this.s`, an injected `e`) does not, so it is not checked —
    /// except that a method the page defines under one of these names is
    /// judged by its own body.
    pub(super) fn report_trust_bypass(&mut self, call: &CallExpression<'a>) {
        let Some(method) = self.get_callee_property_name(&call.callee) else {
            return;
        };
        let (sink, value) = if method == "trustAs" {
            let kind = call.arguments.first().and_then(Argument::as_expression);
            let kind = kind.and_then(|kind| match kind.without_parentheses() {
                Expression::StringLiteral(s) => Some(s.value.to_string()),
                Expression::StaticMemberExpression(m) => Some(m.property.name.to_string()),
                _ => None,
            });
            let sink = match kind.as_deref() {
                Some("html" | "HTML") => "trustAsHtml",
                Some("resourceUrl" | "RESOURCE_URL") => "trustAsResourceUrl",
                _ => return,
            };
            (sink, call.arguments.get(1))
        } else if resolve::is_trust_bypass_sink(&method) {
            (method.as_str(), call.arguments.first())
        } else {
            return;
        };
        let Some(value) = value else {
            return;
        };
        if self
            .get_summary_key_for_callee_expr(&call.callee)
            .is_some_and(|key| self.summary(&key).is_some())
        {
            return;
        }
        let (tainted, source) = self.for_sink(sink, |v| v.argument_taint_and_source(value));
        let pinned = value
            .as_expression()
            .is_some_and(|e| self.url_sink_is_pinned(sink, e));
        if tainted && !pinned {
            self.report_vulnerability_with_source(call.span(), sink, source);
        }
    }
    /// `Object.assign(target, {...})` writing a sink property.
    ///
    /// The property setter still runs, so `Object.assign(location, {href: q})`
    /// navigates exactly like `location.href = q` — but the sink never appears
    /// in assignment position, so the assignment walk never sees it. Same for a
    /// merge onto an element (`Object.assign(el, {innerHTML: q})`).
    ///
    /// Gated on the *target*, not the key: `href` / `src` / `innerHTML` are
    /// perfectly ordinary keys on a plain configuration object, so a merge is
    /// only a sink when the receiver is provably the `Location` object or a DOM
    /// element the page just looked up. Only object *literal* sources are
    /// inspected — a spread or a variable would need the key set proven, and
    /// guessing there is how this check would start firing on config merges.
    pub(super) fn handle_object_assign_sink(&mut self, call: &CallExpression<'a>) -> bool {
        if self.get_expr_string(&call.callee).as_deref() != Some("Object.assign") {
            return false;
        }
        let Some(target) = call.arguments.first().and_then(|arg| arg.as_expression()) else {
            return false;
        };
        let is_location = self.expr_is_location_object(target);
        if !is_location && !self.expr_is_dom_element_receiver(target) {
            return false;
        }

        for arg in call.arguments.iter().skip(1) {
            let Some(Expression::ObjectExpression(obj)) = arg.as_expression() else {
                continue;
            };
            for prop in &obj.properties {
                let ObjectPropertyKind::ObjectProperty(p) = prop else {
                    continue;
                };
                let Some(key) = self.get_property_key_name(&p.key) else {
                    continue;
                };
                // On `Location` only `href` navigates to an arbitrary scheme;
                // `search` / `hash` / `pathname` cannot carry `javascript:`.
                let is_sink_key = if is_location {
                    key == "href"
                } else {
                    self.is_assignment_sink_property(&key)
                };
                if !is_sink_key || !self.is_tainted(&p.value) {
                    continue;
                }
                let source = self.find_source_in_expr(&p.value);
                let sink_name = if is_location {
                    "location.href".to_string()
                } else {
                    key
                };
                self.report_vulnerability_with_source(call.span(), &sink_name, source);
                return true;
            }
        }
        false
    }
    /// True when `expr` denotes the `Location` object, in any of its global
    /// spellings.
    pub(super) fn expr_is_location_object(&self, expr: &Expression<'a>) -> bool {
        self.get_expr_string(expr)
            .is_some_and(|path| is_location_object_path(&path))
    }
    /// True when `expr` is an element the page just looked up or created.
    /// Deliberately narrow — the point is to separate a DOM node from a plain
    /// options object, not to resolve arbitrary element-valued expressions.
    pub(super) fn expr_is_dom_element_receiver(&self, expr: &Expression<'a>) -> bool {
        match expr {
            Expression::ParenthesizedExpression(paren) => {
                self.expr_is_dom_element_receiver(&paren.expression)
            }
            Expression::CallExpression(call) => matches!(
                self.get_callee_property_name(&call.callee).as_deref(),
                Some(
                    "getElementById"
                        | "querySelector"
                        | "createElement"
                        | "createElementNS"
                        | "closest"
                )
            ),
            Expression::StaticMemberExpression(member) => matches!(
                self.get_member_string(member).as_deref(),
                Some("document.body" | "document.head" | "document.documentElement")
            ),
            _ => false,
        }
    }
    /// An iteration method handed a code-execution sink as its callback —
    /// `q.split('\n').map(eval)`.
    ///
    /// `eval` never appears in call position here, so neither the sink-name
    /// lookup nor the argument scan sees it; what makes the flow real is that
    /// the *receiver* is tainted, since the iteratee is applied to each of its
    /// elements. Restricted to callbacks that genuinely execute their argument:
    /// `arr.map(Function)` builds functions without running them, and
    /// `arr.map(Number)` is not a sink at all.
    pub(super) fn handle_exec_callback_iteration(&mut self, call: &CallExpression<'a>) -> bool {
        let Some(method) = self.get_callee_property_name(&call.callee) else {
            return false;
        };
        if !matches!(
            method.as_str(),
            "map" | "forEach" | "flatMap" | "filter" | "find" | "findLast" | "some" | "every"
        ) {
            return false;
        }
        let Some(receiver) = self.get_callee_object_expr(&call.callee) else {
            return false;
        };
        if !self.is_tainted(receiver) {
            return false;
        }
        let Some(callback) = call.arguments.first().and_then(|arg| arg.as_expression()) else {
            return false;
        };
        let Some(name) = self.get_expr_string(callback) else {
            return false;
        };
        if !matches!(
            name.as_str(),
            "eval" | "window.eval" | "self.eval" | "globalThis.eval" | "execScript"
        ) {
            return false;
        }
        let source = self.find_source_in_expr(receiver);
        self.report_vulnerability_with_source(call.span(), &name, source);
        // Consuming the call skips the trailing callee walk, so descend the
        // receiver here — a sink nested inside it (`eval(t).split(',').map(eval)`)
        // would otherwise go unreported.
        self.walk_expression(receiver);
        true
    }
    /// Walk through a call expression
    pub(super) fn walk_call_expression(&mut self, call: &CallExpression<'a>) {
        self.note_return_callable_capability(&call.callee);
        if !matches!(
            call.callee,
            Expression::FunctionExpression(_) | Expression::ArrowFunctionExpression(_)
        ) && call.arguments.iter().any(|arg| match arg {
            Argument::SpreadElement(spread) => {
                self.return_argument_exposes_window(&spread.argument)
            }
            _ => arg
                .as_expression()
                .is_some_and(|expr| self.return_argument_exposes_window(expr)),
        }) {
            self.note_return_write(String::new());
        }
        // Standalone `trustedTypes.createPolicy('default', {...})` (not bound to
        // a variable) still registers the auto-applied default policy.
        if let Some((name, config)) = self.tt_create_policy_config(call)
            && name.as_deref() == Some("default")
        {
            let info = self.build_tt_policy_info(config);
            self.default_tt_policy = Some(info);
        }

        // fetch().then(...) response-source chains (issue #1024) and async
        // source chains such as `navigator.clipboard.readText().then(...)`.
        // Drive the whole chain here so each callback body is walked with the
        // resolved Response / tainted value bound to its parameter, then return.
        if Self::promise_method_name(call).is_some()
            && self.promise_chain_roots_at_untrusted_source(call)
        {
            self.promise_kind_of_call(call);
            return;
        }

        self.record_css_custom_property_write(call);
        self.note_xhr_open(call);

        for arg in &call.arguments {
            if let Some(
                pick @ (Expression::ConditionalExpression(_) | Expression::LogicalExpression(_)),
            ) = arg.as_expression()
            {
                self.note_picked_source(pick);
            }
        }

        self.handle_jquery_html_constructor(call);

        if let Expression::StaticMemberExpression(member) = &call.callee
            && member.property.name.as_str() == "set"
            && call.arguments.len() >= 2
        {
            let (value_tainted, source_hint) = self.argument_taint_and_source(&call.arguments[1]);
            if value_tainted && let Expression::Identifier(obj_id) = &member.object {
                self.taint_var(obj_id.name.to_string());
                if let Some(source) = source_hint {
                    self.var_aliases.insert(obj_id.name.to_string(), source);
                }
            }
        }

        if self.handle_add_event_listener(call) {
            return;
        }

        if self.handle_iife(call) {
            return;
        }

        if self.handle_object_assign_sink(call) {
            return;
        }

        self.report_vnode_inner_html(call);
        self.report_trust_bypass(call);

        if self.handle_exec_callback_iteration(call) {
            return;
        }

        if self.handle_reflect_apply(call) {
            return;
        }

        if self.handle_reflect_construct(call) {
            return;
        }

        if self.handle_wrapper_invocation(call) {
            return;
        }

        self.propagate_mutation_taint(call);

        if self.handle_summary_and_sink_call(call) {
            return;
        }

        if self.handle_member_method_sink(call) {
            return;
        }
        // Walk the callee. `function () { … }.bind(this)` runs with the
        // enclosing `this`, not one of its own.
        if let Expression::StaticMemberExpression(member) = &call.callee
            && member.property.name == "bind"
            && let Expression::FunctionExpression(func) = member.object.without_parentheses()
            && let Some(Argument::ThisExpression(_)) = call.arguments.first()
        {
            if let Some(body) = &func.body {
                self.walk_function_scope(&func.params, &body.statements, &[], true);
            }
        } else {
            self.walk_expression(&call.callee);
        }

        // Descend into function/arrow callbacks passed as arguments so a
        // source→sink flow that lives *inside* a deferred callback is still
        // analyzed. The classic shape is a `setTimeout` / `setInterval` /
        // `requestAnimationFrame` / `queueMicrotask` body — e.g.
        // `setTimeout(function(){ el.innerHTML = location.search }, 0)`. The
        // callback never runs at parse time, and the trailing
        // `walk_expression(&call.callee)` only descends the callee, so this is
        // where the arguments — callbacks and data alike — get walked.
        // Cases that own their callback walking (`addEventListener`, `.then`
        // chains, `Reflect.apply`, …) `return` early and never reach here.
        self.walk_callback_argument_bodies(call);
    }
    /// Walk function/arrow callbacks passed as call arguments, each with an
    /// isolated taint scope so a callback-local variable (`var q = …` inside
    /// the callback) does not leak taint into the enclosing scope. Data
    /// arguments are walked as ordinary expressions.
    pub(super) fn walk_callback_argument_bodies(&mut self, call: &CallExpression<'a>) {
        // `$.get(url, data => …)`: every callback gets the response.
        if let Some(label) = self.picked_library_response(call) {
            for arg in &call.arguments {
                if let Argument::Identifier(id) = arg {
                    let response = PromiseValueKind::Tainted(label.clone());
                    self.named_promise_callback_kind(id.name.as_str(), id.span, &response);
                } else if let Some(expr) = arg.as_expression() {
                    self.walk_callback_argument_expression(expr, &[(0, label.clone())]);
                }
            }
            return;
        }
        let element_seeds = self.iteration_callback_seeds(call);
        for (idx, arg) in call.arguments.iter().enumerate() {
            if let Some(expr) = arg.as_expression() {
                let seeds = if idx == 0 {
                    element_seeds.as_slice()
                } else {
                    &[]
                };
                self.walk_callback_argument_expression(expr, seeds);
            }
        }
    }
    /// The callback parameter an iteration method fills with an element of a
    /// tainted receiver — `[q].forEach(v => …)`, `params.forEach(v => …)`,
    /// `list.reduce((acc, v) => …)` — as a seed for its body walk.
    fn iteration_callback_seeds(&self, call: &CallExpression<'a>) -> Vec<(usize, String)> {
        let Some(method) = self.get_callee_property_name(&call.callee) else {
            return Vec::new();
        };
        let element_param = match method.as_str() {
            "forEach" | "map" | "flatMap" | "filter" | "find" | "findIndex" | "findLast"
            | "findLastIndex" | "some" | "every" => 0,
            "reduce" | "reduceRight" => 1,
            _ => return Vec::new(),
        };
        let Some(receiver) = self.get_callee_object_expr(&call.callee) else {
            return Vec::new();
        };
        if !self.is_tainted(receiver) {
            return Vec::new();
        }
        let source = self
            .find_source_in_expr(receiver)
            .unwrap_or_else(|| "unknown source".to_string());
        vec![(element_param, source)]
    }
    /// An immediately invoked function — `(function (v) { … })(location.hash)`
    /// — runs its body with the call's arguments bound to its parameters,
    /// which the generic callee walk (parameters shadowed, clean) cannot see.
    pub(super) fn handle_iife(&mut self, call: &CallExpression<'a>) -> bool {
        let mut callee = &call.callee;
        while let Expression::ParenthesizedExpression(paren) = callee {
            callee = &paren.expression;
        }
        let (params, statements) = match callee {
            Expression::FunctionExpression(func) => match &func.body {
                Some(body) => (&func.params, &body.statements),
                None => return false,
            },
            Expression::ArrowFunctionExpression(arrow) => (&arrow.params, &arrow.body.statements),
            _ => return false,
        };
        let mut seeds: Vec<(usize, String)> = call
            .arguments
            .iter()
            .enumerate()
            .filter_map(|(idx, arg)| {
                let (tainted, source) = self.argument_taint_and_source(arg);
                tainted.then(|| (idx, source.unwrap_or_else(|| "unknown source".to_string())))
            })
            .collect();
        // A parameter the call leaves out takes its default. With a spread
        // the count is unknown, so the body walk assumes the defaults.
        if !call
            .arguments
            .iter()
            .any(|arg| matches!(arg, Argument::SpreadElement(_)))
        {
            self.arity_known.insert(params.span);
            for (idx, param) in params.items.iter().enumerate().skip(call.arguments.len()) {
                if let Some(default) = param.initializer.as_deref()
                    && self.is_tainted(default)
                {
                    let source = self
                        .find_source_in_expr(default)
                        .unwrap_or_else(|| "unknown source".to_string());
                    seeds.push((idx, source));
                }
            }
        }
        // `(function (w, d) { … })(window, document)`.
        self.pending_param_aliases = params
            .items
            .iter()
            .zip(&call.arguments)
            .filter_map(|(param, arg)| {
                let BindingPattern::BindingIdentifier(id) = &param.pattern else {
                    return None;
                };
                let global = self.global_alias_of(arg.as_expression()?)?;
                Some((id.name.to_string(), global))
            })
            .collect();
        // `(function (App, $) { … })(App, jQuery)`: `App` inside is `App` outside.
        self.iife_passthrough = params
            .items
            .iter()
            .zip(&call.arguments)
            .filter_map(|(param, arg)| {
                let BindingPattern::BindingIdentifier(id) = &param.pattern else {
                    return None;
                };
                // …unless the outer one is itself a parameter.
                (matches!(arg.as_expression()?, Expression::Identifier(outer) if outer.name == id.name)
                    && !self.shadow_params.contains(id.name.as_str()))
                .then(|| id.name.to_string())
            })
            .collect();
        self.walk_function_literal_body_seeded(params, statements, &seeds);
        self.pending_param_aliases.clear();
        self.iife_passthrough.clear();
        self.walk_callback_argument_bodies(call);
        true
    }
    /// A callback reaches a call either directly (`setTimeout(fn)`) or as a
    /// property of an options object (`$.ajax({ success: fn })`) — the shape
    /// every jQuery/axios-style API uses. Both defer the body the same way, so
    /// both are descended; anything else is left to taint evaluation.
    ///
    /// Any other argument is walked as an ordinary expression, so a sink call
    /// nested in it (`el.appendChild(range.createContextualFragment(q))`) is
    /// still seen.
    fn walk_callback_argument_expression(
        &mut self,
        expr: &Expression<'a>,
        seeds: &[(usize, String)],
    ) {
        let Some(_guard) = self.enter_recursion() else {
            return;
        };
        match expr {
            Expression::FunctionExpression(func) => {
                if let Some(body) = &func.body {
                    self.walk_isolated_callback_body(&func.params, &body.statements, seeds);
                }
            }
            Expression::ArrowFunctionExpression(arrow) => {
                self.walk_isolated_callback_body(&arrow.params, &arrow.body.statements, seeds);
            }
            Expression::ObjectExpression(object) => {
                self.register_webpack_modules(object);
                for property in &object.properties {
                    if let ObjectPropertyKind::ObjectProperty(property) = property {
                        self.report_dangerously_set_inner_html(property);
                        // `$.ajax({ url, success: data => … })`.
                        let seeds = if property.key.is_specific_static_name("success") {
                            seeds
                        } else {
                            &[]
                        };
                        self.walk_callback_argument_expression(&property.value, seeds);
                    }
                }
            }
            Expression::ParenthesizedExpression(paren) => {
                self.walk_callback_argument_expression(&paren.expression, seeds);
            }
            _ => self.walk_expression(expr),
        }
    }
    /// A callback body additionally isolates `field_taints`: an argument
    /// callback runs later and elsewhere, so an `obj.x = …` inside it must not
    /// be read back as a fact about the enclosing scope's `obj`.
    fn walk_isolated_callback_body(
        &mut self,
        params: &FormalParameters<'a>,
        statements: &[Statement<'a>],
        seeds: &[(usize, String)],
    ) {
        // A journal checkpoint, not a clone — see `walk_function_literal_body`.
        let field_taints_checkpoint = self.field_taints.checkpoint();
        self.walk_function_literal_body_seeded(params, statements, seeds);
        self.rollback_fields_keeping_this(field_taints_checkpoint);
    }
}

/// The global spellings of the `Location` object.
fn is_location_object_path(path: &str) -> bool {
    matches!(
        path,
        "location"
            | "window.location"
            | "document.location"
            | "self.location"
            | "top.location"
            | "parent.location"
            | "globalThis.location"
    )
}

/// Strips one leading `window.`, `globalThis.`, `self.` or `top.` prefix
/// (`window.parseInt` → `parseInt`). Other names, including `parent.`, are
/// returned unchanged.
pub(super) fn strip_global_object(name: &str) -> &str {
    ["window.", "globalThis.", "self.", "top."]
        .iter()
        .find_map(|p| name.strip_prefix(p))
        .unwrap_or(name)
}

impl<'a> DomXssVisitor<'a> {
    /// Whether `expr` evaluates to a genuine numeric built-in: a reference to
    /// one the page has not overridden, or `X || fallback` / `X ?? fallback`
    /// whose `X` is one (the fallback only runs where the built-in is missing).
    fn is_builtin_coercion(&self, expr: &Expression<'a>) -> bool {
        match expr {
            Expression::ParenthesizedExpression(p) => self.is_builtin_coercion(&p.expression),
            Expression::LogicalExpression(l)
                if matches!(l.operator, LogicalOperator::Or | LogicalOperator::Coalesce) =>
            {
                self.is_builtin_coercion(&l.left)
            }
            Expression::Identifier(_) | Expression::StaticMemberExpression(_) => {
                self.get_expr_string(expr).is_some_and(|n| {
                    let n = strip_global_object(&n);
                    NUMERIC_COERCIONS.contains(&n) && !self.overridden_coercions.contains(n)
                })
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strip_global_object_strips_one_global_prefix() {
        for (input, expected) in [
            ("window.parseInt", "parseInt"),
            ("globalThis.Number", "Number"),
            ("self.parseFloat", "parseFloat"),
            ("top.parseInt", "parseInt"),
            // Only one prefix is stripped per call.
            ("window.window.parseInt", "window.parseInt"),
            // `parent.` is not a global alias here, and the match is case-sensitive.
            ("parent.parseInt", "parent.parseInt"),
            ("Window.parseInt", "Window.parseInt"),
            ("parseInt", "parseInt"),
        ] {
            assert_eq!(strip_global_object(input), expected, "input: {input}");
        }
    }

    #[test]
    fn is_location_object_path_matches_global_spellings_only() {
        for path in [
            "location",
            "window.location",
            "document.location",
            "self.location",
            "top.location",
            "parent.location",
            "globalThis.location",
        ] {
            assert!(is_location_object_path(path), "{path} should match");
        }
        for path in [
            "location.href",
            "Location",
            "window.top.location",
            "window.location.hash",
            "",
        ] {
            assert!(!is_location_object_path(path), "{path} should not match");
        }
    }
}
