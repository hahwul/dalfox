//! Variables that stand for a URI encoder: `var enc = window.encodeURIComponent`.
//!
//! Reading `enc(x)` as the encoder hides a flow, so the name has to be proven:
//! the script binds or writes it exactly once, anywhere, and that one time is
//! a declaration initialised with the encoder. That also makes the fact
//! independent of the order the walk meets the declaration and its uses in.

use super::*;
use oxc_ast::AstKind;

pub(super) struct EncoderAlias {
    /// What the encoder was read off (`window`, or the `w` of an IIFE handed
    /// `window`); resolved where the alias is called.
    pub(super) root: Option<String>,
    pub(super) encoder: &'static str,
    /// The function the variable belongs to: outside it, the same name is
    /// another script's.
    pub(super) scope: oxc_span::Span,
}

/// AST nodes the collector descends through. oxc builds `a+a+a…` without
/// recursing, so a hostile page could otherwise overflow the stack here. A
/// node costs a few frames, and the walk runs on `ANALYZE_STACK_BYTES`.
pub(super) const MAX_COLLECT_DEPTH: usize = 4096;

#[derive(Default)]
struct Collector<'a> {
    depth: usize,
    /// Something nested past [`MAX_COLLECT_DEPTH`] was not read: it may write
    /// any name, so nothing is proven.
    truncated: bool,
    scopes: Vec<oxc_span::Span>,
    /// How often each name is bound, assigned, or written as a property.
    writes: HashMap<&'a str, u32>,
    aliases: Vec<(&'a str, EncoderAlias)>,
}

impl<'a> Collector<'a> {
    fn note_write(&mut self, name: &'a str) {
        *self.writes.entry(name).or_default() += 1;
    }

    fn may_descend(&mut self) -> bool {
        self.truncated |= self.depth >= MAX_COLLECT_DEPTH;
        !self.truncated
    }
}

impl<'a> Visit<'a> for Collector<'a> {
    fn enter_node(&mut self, kind: AstKind<'a>) {
        self.depth += 1;
        match kind {
            AstKind::Program(_) | AstKind::Function(_) | AstKind::ArrowFunctionExpression(_) => {
                self.scopes.push(kind.span());
            }
            AstKind::BindingIdentifier(id) => self.note_write(id.name.as_str()),
            AstKind::AssignmentTargetPropertyIdentifier(target) => {
                self.note_write(target.binding.name.as_str());
            }
            AstKind::VariableDeclarator(decl) => {
                if let BindingPattern::BindingIdentifier(id) = &decl.id
                    && let Some((root, encoder)) = decl.init.as_ref().and_then(encoder_reference)
                    && let Some(scope) = self.scopes.last().copied()
                {
                    let alias = EncoderAlias {
                        root,
                        encoder,
                        scope,
                    };
                    self.aliases.push((id.name.as_str(), alias));
                }
            }
            _ => {}
        }
    }

    fn leave_node(&mut self, kind: AstKind<'a>) {
        self.depth -= 1;
        if matches!(
            kind,
            AstKind::Program(_) | AstKind::Function(_) | AstKind::ArrowFunctionExpression(_)
        ) {
            self.scopes.pop();
        }
    }

    fn visit_expression(&mut self, expr: &Expression<'a>) {
        if self.may_descend() {
            ast_visit_walk::walk_expression(self, expr);
        }
    }

    fn visit_statement(&mut self, stmt: &Statement<'a>) {
        if self.may_descend() {
            ast_visit_walk::walk_statement(self, stmt);
        }
    }

    fn visit_simple_assignment_target(&mut self, target: &SimpleAssignmentTarget<'a>) {
        match target {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(id) => {
                self.note_write(id.name.as_str());
            }
            SimpleAssignmentTarget::StaticMemberExpression(member) => {
                self.note_write(member.property.name.as_str());
            }
            _ => {}
        }
        ast_visit_walk::walk_simple_assignment_target(self, target);
    }
}

/// `encodeURIComponent` or `<name>.encodeURIComponent`, as `(name, encoder)`.
fn encoder_reference(init: &Expression) -> Option<(Option<String>, &'static str)> {
    let (root, name) = match init.without_parentheses() {
        Expression::Identifier(id) => (None, id.name.as_str()),
        Expression::StaticMemberExpression(member) => match &member.object {
            Expression::Identifier(root) => {
                (Some(root.name.to_string()), member.property.name.as_str())
            }
            _ => return None,
        },
        _ => return None,
    };
    let encoder = URI_ENCODERS.iter().find(|encoder| **encoder == name)?;
    Some((root, encoder))
}

/// Whether `source` holds `= encodeURI…` or `= x.encodeURI…` that is not a
/// call. Nearly every script fails this, and skips the extra AST pass.
fn mentions_alias(source: &str) -> bool {
    let is_name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$');
    source.match_indices("encodeURI").any(|(at, name)| {
        let rest = &source[at + name.len()..];
        let rest = rest.strip_prefix("Component").unwrap_or(rest);
        let head = source[..at]
            .strip_suffix('.')
            .map_or(&source[..at], |root| root.trim_end_matches(is_name));
        head.trim_end().ends_with('=') && !rest.starts_with(|c| is_name(c) || c == '(')
    })
}

/// The variables of `program` that hold a URI encoder and nothing else.
pub(super) fn collect(source: &str, program: &Program<'_>) -> HashMap<String, EncoderAlias> {
    if !mentions_alias(source) {
        return HashMap::new();
    }
    let mut found = Collector::default();
    found.visit_program(program);
    if found.truncated {
        return HashMap::new();
    }
    let Collector {
        writes, aliases, ..
    } = found;
    aliases
        .into_iter()
        .filter(|(name, alias)| writes.get(name) == Some(&1) && !writes.contains_key(alias.encoder))
        .map(|(name, alias)| (name.to_string(), alias))
        .collect()
}
