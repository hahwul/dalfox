//! Where the scripts of a page may write markup, and what a function declares.
//!
//! That no sink got the value proves nothing if one of them was never run, or if what it got
//! is not known. So every place is noted before the scripts are run, and struck off then.

use oxc_ast::ast::*;
use oxc_ast_visit::{Visit, walk};

/// Properties that take markup.
pub(super) const PROPS: &[&str] = &["innerHTML", "outerHTML", "srcdoc"];

/// Methods that take markup, of an element, a document or jQuery.
const METHODS: &[&str] = &[
    "after",
    "append",
    "before",
    "createContextualFragment",
    "html",
    "insertAdjacentHTML",
    "parseHTML",
    "parseHTMLUnsafe",
    "prepend",
    "replaceWith",
    "setHTML",
    "setHTMLUnsafe",
    "wrap",
    "wrapAll",
    "wrapInner",
    "write",
    "writeln",
];

/// Names of an object for a function that makes an element of it.
const KEYS: &[&str] = &["__html", "html", "innerHTML", "outerHTML", "srcdoc"];

/// The name of a member, if it is written in the script, and where.
pub(super) fn name_of<'a>(member: &MemberExpression<'a>) -> Option<(&'a str, u32)> {
    match member {
        MemberExpression::StaticMemberExpression(member) => {
            Some((member.property.name.as_str(), member.property.span.start))
        }
        MemberExpression::ComputedMemberExpression(member) => match &member.expression {
            Expression::StringLiteral(name) => Some((name.value.as_str(), name.span.start)),
            _ => None,
        },
        MemberExpression::PrivateFieldExpression(_) => None,
    }
}

/// The start of each place in a script. One that writes a constant without `marker` is none.
pub(super) struct Sites<'m> {
    pub(super) marker: &'m str,
    pub(super) found: Vec<u32>,
}

impl Sites<'_> {
    /// Whether `value` is a text of the page that stands in the script as it is.
    fn is_constant(&self, value: &Expression) -> bool {
        match value.get_inner_expression() {
            Expression::StringLiteral(text) => !text.value.contains(self.marker),
            Expression::TemplateLiteral(text) => {
                let is_own = |text: &TemplateElement| text.value.raw.contains(self.marker);
                text.expressions.is_empty() && !text.quasis.iter().any(is_own)
            }
            Expression::NumericLiteral(_)
            | Expression::BooleanLiteral(_)
            | Expression::NullLiteral(_) => true,
            _ => false,
        }
    }
}

impl<'a> Visit<'a> for Sites<'_> {
    fn visit_assignment_expression(&mut self, assignment: &AssignmentExpression<'a>) {
        walk::walk_assignment_expression(self, assignment);
        let member = assignment.left.as_member_expression().and_then(name_of);
        if let Some((_, own)) = member.filter(|_| self.is_constant(&assignment.right)) {
            self.found.retain(|at| *at != own);
        }
    }

    fn visit_assignment_target(&mut self, target: &AssignmentTarget<'a>) {
        let member = target.as_member_expression().and_then(name_of);
        let place = member.filter(|(name, _)| PROPS.contains(name));
        self.found.extend(place.map(|(_, at)| at));
        walk::walk_assignment_target(self, target);
    }

    fn visit_call_expression(&mut self, call: &CallExpression<'a>) {
        let callee = call.callee.get_inner_expression();
        if let Some((name, at)) = callee.as_member_expression().and_then(name_of) {
            // `setAttribute("srcdoc", …)`
            let sets_markup = || match call.arguments.first() {
                Some(Argument::StringLiteral(first)) => {
                    let first = first.value.to_ascii_lowercase();
                    first == "srcdoc" || first.starts_with("on")
                }
                _ => false,
            };
            let is_constant =
                |arg: &Argument| arg.as_expression().is_some_and(|arg| self.is_constant(arg));
            let writes = METHODS.contains(&name) && !call.arguments.iter().all(is_constant);
            if writes || matches!(name, "setAttribute" | "attr") && sets_markup() {
                self.found.push(at);
            }
        }
        if let Expression::Identifier(callee) = callee
            && callee.name == "eval"
        {
            self.found.push(callee.span.start);
        }
        walk::walk_call_expression(self, call);
    }

    fn visit_object_property(&mut self, property: &ObjectProperty<'a>) {
        if let Some(name) = property.key.static_name()
            && KEYS.contains(&&*name)
            && !self.is_constant(&property.value)
        {
            self.found.push(property.span.start);
        }
        walk::walk_object_property(self, property);
    }
}

/// The names that a function declares with `var` anywhere in it.
#[derive(Default)]
pub(super) struct Declared<'a>(pub(super) Vec<&'a str>);

impl<'a> Visit<'a> for Declared<'a> {
    // They have names of their own.
    fn visit_function_body(&mut self, _: &FunctionBody<'a>) {}

    fn visit_static_block(&mut self, _: &StaticBlock<'a>) {}

    fn visit_variable_declaration(&mut self, declaration: &VariableDeclaration<'a>) {
        if declaration.kind == VariableDeclarationKind::Var {
            for variable in &declaration.declarations {
                let names = variable.id.get_binding_identifiers();
                self.0.extend(names.iter().map(|id| id.name.as_str()));
            }
        }
    }
}
