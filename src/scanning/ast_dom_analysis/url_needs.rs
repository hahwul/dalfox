//! What the page's URL has to contain for a flow to be taken.
//!
//! `if (params.get('preview') === '1') el.innerHTML = params.get('html')` runs
//! only on a link that carries `preview=1` too, so a PoC link without it shows
//! nothing. The walk keeps the tests it is inside of, and a finding takes a
//! copy (see [`UrlNeed`]).
//!
//! Only tests on the URL are read, and only the outcomes that ask for
//! something: `!== '1'` holds on any link. A need that is missed or wrong
//! leaves the finding as it is and only changes its link.

use super::*;

/// Something the page's URL has to contain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UrlNeed {
    /// This query parameter with this value; `None` stands for any value.
    Query(String, Option<String>),
    /// This text at the start of the fragment; `None` stands for any text.
    Fragment(Option<String>),
    /// This parameter with this value in a fragment written like a query.
    FragmentParam(String, Option<String>),
    /// This URL (see `url_identity`) must be on a host the page picks. For
    /// `requested_url`; a finding never has one.
    OwnHost(String),
}

impl UrlNeed {
    /// Whether it is in the fragment, and the parameter.
    fn place(&self) -> (bool, Option<&str>) {
        match self {
            UrlNeed::Query(key, _) => (false, Some(key)),
            UrlNeed::Fragment(_) => (true, None),
            UrlNeed::FragmentParam(key, _) => (true, Some(key)),
            UrlNeed::OwnHost(url) => (false, Some(url)),
        }
    }

    fn text(&self) -> Option<&str> {
        match self {
            UrlNeed::Query(_, text) | UrlNeed::Fragment(text) | UrlNeed::FragmentParam(_, text) => {
                text.as_deref()
            }
            UrlNeed::OwnHost(_) => None,
        }
    }

    fn same_place(&self, other: &Self) -> bool {
        self.place() == other.place()
    }

    fn is_exact(&self) -> bool {
        self.text().is_some()
    }
}

/// What a condition asks of the URL to be true, and to be false.
#[derive(Clone, Default)]
pub(super) struct Condition {
    when_true: Vec<UrlNeed>,
    when_false: Vec<UrlNeed>,
    /// For a variable: the part of the URL it is a copy of.
    copy: Option<Copied>,
}

/// The part of the URL a compared value comes from.
#[derive(Clone, PartialEq)]
enum Subject {
    Param(String),
    Fragment,
    /// A parameter of `new URLSearchParams(location.hash.slice(1))`.
    FragmentParam(String),
    /// The query string as a whole.
    Query,
    /// In a function's summary: what its caller passes.
    Argument,
}

/// A part of the URL, and the text that was cut off its start.
type Copied = (Subject, String);

/// Longest `.slice(n)` whose text is put back. Of several, no more than
/// [`MAX_NEED_LEN`]: every variable on the way keeps a copy.
const MAX_CUT: f64 = 16.0;

impl Condition {
    fn is_empty(&self) -> bool {
        self.when_true.is_empty() && self.when_false.is_empty()
    }
}

/// Needs kept per finding and per condition. A page tests a handful.
const MAX_NEEDS: usize = 8;

/// Needs of the tests around one statement. A script can pile up early returns
/// without end, and every value picked after them takes a copy.
const MAX_OPEN_NEEDS: usize = 32;

/// Longest name or value of a need, for the same reason.
const MAX_NEED_LEN: usize = 256;

/// Most needs known to be one of several. With more, no need rules another out.
const MAX_CHOICES: usize = 64;

/// Add `need` to the needs of a condition. Without the limit,
/// `const b = a && a` doubles them each time it is repeated.
fn add_need(out: &mut Vec<UrlNeed>, need: UrlNeed) {
    let len = need.place().1.map_or(0, str::len) + need.text().map_or(0, str::len);
    if out.len() < MAX_NEEDS && len <= MAX_NEED_LEN && !out.contains(&need) {
        out.push(need);
    }
}

impl<'a> DomXssVisitor<'a> {
    pub(super) fn condition(&self, test: &Expression<'a>) -> Condition {
        let mut condition = Condition::default();
        self.collect_needs(test, true, &mut condition.when_true);
        self.collect_needs(test, false, &mut condition.when_false);
        condition
    }

    /// Walk with what `condition` asks for when it comes out as `outcome`.
    pub(super) fn under_condition(
        &mut self,
        condition: &Condition,
        outcome: bool,
        walk: impl FnOnce(&mut Self),
    ) {
        let outer = self.url_needs.len();
        self.assume(condition, outcome);
        walk(self);
        self.url_needs.truncate(outer);
    }

    /// `condition` came out as `outcome` until the branch or function body ends.
    pub(super) fn assume(&mut self, condition: &Condition, outcome: bool) {
        let needs = if outcome {
            &condition.when_true
        } else {
            &condition.when_false
        };
        let room = MAX_OPEN_NEEDS.saturating_sub(self.url_needs.len());
        self.url_needs.extend(needs.iter().take(room).cloned());
    }

    /// The needs of a finding whose data comes from `source`: those of the
    /// branches around it and of the branch that picked the value. One per
    /// place in the URL, the innermost exact one. The source may have been
    /// picked for another sink, so its needs yield to the ones around this one.
    pub(super) fn needs_for(&self, source: &str) -> Vec<UrlNeed> {
        let payload_place = subject_of_source(source)
            .filter(|place| *place != Subject::Fragment)
            .and_then(|place| need_of((place, String::new()), None));
        let picked = self.source_needs.get(source).map_or(&[][..], Vec::as_slice);
        let settled_here = |need: &&UrlNeed| {
            let mut around = self.url_needs.iter();
            around.any(|own| own.is_exact() && own.same_place(need))
        };
        let picked = picked.iter().filter(|need| !settled_here(need));
        // The payload is the parameter's value.
        let own_place = |need: &&UrlNeed| (payload_place.iter()).any(|own| own.same_place(need));
        one_per_place(
            (self.url_needs.iter().chain(picked)).filter(|need| !own_place(need)),
            &self.need_choices.borrow(),
        )
    }

    /// Report a sink a called function reaches with its parameter: `source`,
    /// or what `argument` makes the function request.
    pub(super) fn report_summary_sink(
        &mut self,
        span: oxc_span::Span,
        reached: &ParamSink,
        argument: Option<&Expression<'a>>,
        source: Option<String>,
    ) {
        let source = match &reached.label {
            Some(label) => self.label_through_call(label, argument, source),
            None => source,
        };
        let outer = self.url_needs.len();
        self.url_needs.extend_from_slice(&reached.needs);
        self.report_vulnerability_with_source(span, &reached.sink, source);
        self.url_needs.truncate(outer);
    }

    /// `const preview = params.get('preview') === '1'`: what a later test of
    /// `preview` asks for. A copy of a part of the URL is noted when a test of
    /// it sees another text than the URL has.
    pub(super) fn note_flag(&mut self, name: &str, value: &Expression<'a>) {
        let mut condition = match value.without_parentheses() {
            Expression::BinaryExpression(_)
            | Expression::LogicalExpression(_)
            | Expression::UnaryExpression(_)
            | Expression::CallExpression(_) => self.condition(value),
            _ => Condition::default(),
        };
        condition.copy = self.url_subject(value);
        let mut same_text = (condition.copy.as_ref()).is_some_and(|(_, cut)| cut.is_empty());
        if condition.copy.is_none() {
            // As if it had the text of the URL, unless it is known to differ.
            let is_tainted = self.is_tainted(value);
            same_text = match is_tainted {
                true => !self.changes_text(value),
                false => !self.var_aliases.contains_key(name),
            };
            condition.copy = (is_tainted && same_text)
                .then(|| subject_of_source(&self.find_source_in_expr(value)?))
                .flatten()
                .map(|subject| (subject, String::new()));
        }
        if same_text && condition.is_empty() {
            self.url_flags.remove(name);
        } else {
            self.url_flags.insert(name.to_string(), condition);
        }
    }

    /// A tainted value picked on a branch (`html = preview ? params.get('html')
    /// : ''`) reaches a sink after it: the branch's needs go with its source.
    pub(super) fn note_picked_source(&mut self, value: &Expression<'a>) {
        let (picks, condition): (Vec<(&Expression<'a>, bool)>, _) =
            match value.without_parentheses() {
                Expression::ConditionalExpression(cond) => (
                    vec![(&cond.consequent, true), (&cond.alternate, false)],
                    self.condition(&cond.test),
                ),
                Expression::LogicalExpression(logical) => match logical.operator {
                    LogicalOperator::And => {
                        (vec![(&logical.right, true)], self.condition(&logical.left))
                    }
                    LogicalOperator::Or => {
                        (vec![(&logical.right, false)], self.condition(&logical.left))
                    }
                    LogicalOperator::Coalesce => return,
                },
                // `if (preview) html = params.get('html');`
                _ if !self.url_needs.is_empty() => (vec![(value, true)], Condition::default()),
                _ => return,
            };
        for (value, outcome) in picks {
            // Kept for each source, so no more than a finding can have.
            let asked = match outcome {
                true => &condition.when_true,
                false => &condition.when_false,
            };
            let needs = one_per_place(
                self.url_needs.iter().chain(asked),
                &self.need_choices.borrow(),
            );
            if !needs.is_empty()
                && self.is_tainted(value)
                && let Some(source) = self.find_source_in_expr(value)
            {
                self.source_needs.insert(source, needs);
            }
        }
    }

    /// What a `case` of `switch (subject)` asks for.
    pub(super) fn case_condition(
        &self,
        subject: &Expression<'a>,
        case: &Expression<'a>,
    ) -> Condition {
        let mut condition = Condition::default();
        if let Some(need) = self.equality_need(subject, case, true) {
            add_need(&mut condition.when_true, need);
        }
        condition
    }

    /// Collect what the URL needs for `test` to evaluate to `outcome`.
    fn collect_needs(&self, test: &Expression<'a>, outcome: bool, out: &mut Vec<UrlNeed>) {
        let Some(_guard) = self.enter_recursion() else {
            return;
        };
        match test.without_parentheses() {
            Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::LogicalNot => {
                self.collect_needs(&unary.argument, !outcome, out);
            }
            // Either side is enough for `a || b` to hold, and for `a && b` not to.
            Expression::LogicalExpression(logical)
                if (logical.operator == LogicalOperator::And) != outcome =>
            {
                let mut has_other = true;
                for side in [&logical.left, &logical.right] {
                    let mut needs = Vec::new();
                    self.collect_needs(side, outcome, &mut needs);
                    // The host that passes one side may not be the page's.
                    needs.retain(|need| !matches!(need, UrlNeed::OwnHost(_)));
                    if needs.iter().any(|need| self.is_ruled_out(need, out)) {
                        has_other = false;
                    } else if !needs.is_empty() {
                        if has_other {
                            self.note_choices(&needs);
                        }
                        needs.into_iter().for_each(|need| add_need(out, need));
                        break;
                    }
                }
            }
            Expression::LogicalExpression(logical) => {
                self.collect_needs(&logical.left, outcome, out);
                self.collect_needs(&logical.right, outcome, out);
            }
            Expression::BinaryExpression(binary) => self.comparison_needs(binary, outcome, out),
            Expression::Identifier(id)
                if (self.url_flags.get(id.name.as_str())).is_some_and(|flag| !flag.is_empty()) =>
            {
                if let Some(flag) = self.url_flags.get(id.name.as_str()) {
                    let needs = if outcome {
                        &flag.when_true
                    } else {
                        &flag.when_false
                    };
                    needs.iter().for_each(|need| add_need(out, need.clone()));
                }
            }
            Expression::CallExpression(call) if self.is_boolean_cast(call) => {
                if let Some(arg) = call.arguments.first().and_then(Argument::as_expression) {
                    self.collect_needs(arg, outcome, out);
                }
            }
            Expression::CallExpression(call)
                if self.get_callee_property_name(&call.callee).as_deref() == Some("has") =>
            {
                if outcome
                    && let Some(params) = self.get_callee_object_expr(&call.callee)
                    && let Some(source) = self.url_search_params_get_source(call, params)
                    && let Some(subject) = subject_of_source(&source)
                    && let Some(need) = need_of((subject, String::new()), None)
                {
                    add_need(out, need);
                }
            }
            Expression::CallExpression(call)
                if self
                    .get_callee_property_name(&call.callee)
                    .is_some_and(|m| matches!(m.as_str(), "includes" | "startsWith" | "test")) =>
            {
                if outcome {
                    let needs = [self.own_host_need(call), self.containment_need(call)];
                    (needs.into_iter().flatten()).for_each(|need| add_need(out, need));
                }
            }
            // The value itself: anything but an empty one.
            value if outcome => {
                let subject = match value {
                    Expression::Identifier(id) => self.subject_of_variable(id.name.as_str()),
                    _ => self.url_subject(value).map(|(subject, _)| subject),
                };
                if let Some(need) = subject.and_then(|s| need_of((s, String::new()), None)) {
                    add_need(out, need);
                }
            }
            _ => {}
        }
    }

    /// Whether the tests around this one, or `beside` it, hold only for another
    /// text in the place of `need`.
    fn is_ruled_out(&self, need: &UrlNeed, beside: &[UrlNeed]) -> bool {
        let choices = self.need_choices.borrow();
        if choices.len() >= MAX_CHOICES {
            return false;
        }
        (self.url_needs.iter().chain(beside)).any(|known| {
            let (Some(text), Some(other)) = (need.text(), known.text()) else {
                return false;
            };
            need.same_place(known)
                // It may be all of the text or its start.
                && !text.starts_with(other)
                && !other.starts_with(text)
                && !choices.contains(known)
        })
    }

    /// Another URL than one with these `needs` passes the same test.
    fn note_choices(&self, needs: &[UrlNeed]) {
        let mut choices = self.need_choices.borrow_mut();
        for need in needs {
            if choices.len() < MAX_CHOICES && !choices.contains(need) {
                choices.push(need.clone());
            }
        }
    }

    fn is_boolean_cast(&self, call: &CallExpression<'a>) -> bool {
        matches!(&call.callee, Expression::Identifier(id) if id.name == "Boolean")
    }

    fn comparison_needs(
        &self,
        binary: &BinaryExpression<'a>,
        outcome: bool,
        out: &mut Vec<UrlNeed>,
    ) {
        use BinaryOperator as Op;
        let (left, right) = (&binary.left, &binary.right);
        let holds = match binary.operator {
            Op::StrictEquality | Op::Equality => outcome,
            Op::StrictInequality | Op::Inequality => !outcome,
            Op::GreaterThan | Op::GreaterEqualThan => {
                if outcome {
                    if let Some(need) = self.found_need(left, binary.operator, right) {
                        add_need(out, need);
                    }
                    self.number_above(left, right, out);
                }
                return;
            }
            Op::LessThan | Op::LessEqualThan => {
                if !outcome {
                    self.number_above(left, right, out);
                }
                return;
            }
            _ => return,
        };
        // `x.has('k') === true`, `new URL(u).origin === location.origin`
        for (value, literal) in [(left, right), (right, left)] {
            if holds && let Some(need) = self.tested_host(value, literal) {
                add_need(out, need);
            }
            if let Expression::BooleanLiteral(literal) = literal.without_parentheses() {
                self.collect_needs(value, literal.value == holds, out);
                return;
            }
        }
        if let Some(need) = self
            .equality_need(left, right, holds)
            .or_else(|| self.equality_need(right, left, holds))
        {
            add_need(out, need);
            return;
        }
        // `hash.indexOf('#msg=') === 0`, `search.indexOf('debug=1') !== -1`
        let operator = if holds { Op::Equality } else { Op::Inequality };
        if let Some(need) = self.found_need(left, operator, right) {
            add_need(out, need);
        }
    }

    /// `subject === literal` holding, or not.
    fn equality_need(
        &self,
        subject: &Expression<'a>,
        literal: &Expression<'a>,
        holds: bool,
    ) -> Option<UrlNeed> {
        let text = match literal.without_parentheses() {
            Expression::StringLiteral(text) => text.value.to_string(),
            Expression::NumericLiteral(number) => number.value.to_string(),
            Expression::TemplateLiteral(t) if t.expressions.is_empty() => {
                t.quasis.first()?.value.cooked.as_ref()?.to_string()
            }
            Expression::NullLiteral(_) => String::new(),
            Expression::Identifier(id) if id.name == "undefined" => String::new(),
            _ => return None,
        };
        // Only "not empty" says something when it does not hold.
        if holds == text.is_empty() {
            return None;
        }
        self.url_subject(subject)
            .filter(|(subject, _)| *subject != Subject::Query)
            .and_then(|copied| need_of(copied, holds.then_some(&text)))
    }

    /// `text.indexOf('x')` compared so that `x` is in the text.
    fn found_need(
        &self,
        call: &Expression<'a>,
        operator: BinaryOperator,
        number: &Expression<'a>,
    ) -> Option<UrlNeed> {
        use BinaryOperator as Op;
        let Expression::CallExpression(call) = call.without_parentheses() else {
            return None;
        };
        if self.get_callee_property_name(&call.callee).as_deref() != Some("indexOf") {
            return None;
        }
        let number = match number.without_parentheses() {
            Expression::NumericLiteral(n) if n.value == 0.0 => 0,
            Expression::UnaryExpression(u)
                if u.operator == UnaryOperator::UnaryNegation
                    && matches!(&u.argument, Expression::NumericLiteral(n) if n.value == 1.0) =>
            {
                -1
            }
            _ => return None,
        };
        matches!(
            (operator, number),
            (Op::Equality | Op::GreaterEqualThan | Op::GreaterThan, 0)
                | (Op::Inequality | Op::GreaterThan, -1)
        )
        .then(|| self.containment_need(call))?
    }

    /// `Number(params.get('step')) > 2`
    fn number_above(
        &self,
        subject: &Expression<'a>,
        bound: &Expression<'a>,
        out: &mut Vec<UrlNeed>,
    ) {
        if let Expression::NumericLiteral(bound) = bound.without_parentheses()
            && let Some(copied @ (Subject::Param(_) | Subject::FragmentParam(_), _)) =
                self.url_subject(subject)
            && let Some(need) = need_of(copied, Some(&(bound.value.floor() + 1.0).to_string()))
        {
            add_need(out, need);
        }
    }

    /// `text.includes('x')`, `text.startsWith('x')`, `text.indexOf('x')`,
    /// `['x', 'y'].includes(text)` or `/[?&]x=1/.test(text)` finding its text.
    fn containment_need(&self, call: &CallExpression<'a>) -> Option<UrlNeed> {
        let receiver = self
            .get_callee_object_expr(&call.callee)?
            .without_parentheses();
        let arg = call.arguments.first()?.as_expression()?;
        let (subject, wanted) = match receiver {
            Expression::ArrayExpression(list) => {
                let first = list.elements.first()?.as_expression()?;
                let need = self.equality_need(arg, first, true)?;
                if list.elements.len() > 1 {
                    self.note_choices(std::slice::from_ref(&need));
                }
                return Some(need);
            }
            Expression::RegExpLiteral(re) => {
                let (pattern, _) = self.regex_literal_parts(re.span)?;
                (self.url_subject(arg)?, query_pair_in(pattern)?)
            }
            _ => (
                self.url_subject(receiver)?,
                Self::extract_static_string_argument(call, 0)?,
            ),
        };
        if wanted.is_empty() {
            return None;
        }
        need_of(subject, Some(&wanted))
    }

    /// `url.startsWith('/api/')` or `/^\/[a-z]/.test(url)` being true.
    fn own_host_need(&self, call: &CallExpression<'a>) -> Option<UrlNeed> {
        let receiver = self.get_callee_object_expr(&call.callee)?;
        let (url, fixed) = match receiver.without_parentheses() {
            Expression::RegExpLiteral(re) => {
                let (pattern, flags) = self.regex_literal_parts(re.span)?;
                let fixed = !flags.contains('m') && regex_fixes_host(pattern);
                (call.arguments.first()?.as_expression()?, fixed)
            }
            url if self.get_callee_property_name(&call.callee)? == "startsWith"
                && call.arguments.len() == 1 =>
            {
                let start = Self::extract_static_string_argument(call, 0)?;
                (url, fixes_host(&start))
            }
            _ => return None,
        };
        fixed.then(|| self.url_identity(url).map(UrlNeed::OwnHost))?
    }

    /// `url.origin`, `new URL(u, base).host` compared with a host of the page's.
    fn tested_host(&self, expr: &Expression<'a>, host: &Expression<'a>) -> Option<UrlNeed> {
        let Expression::StaticMemberExpression(member) = expr.without_parentheses() else {
            return None;
        };
        // A `data:` URL has neither.
        const NO_HOST: &[&str] = &["", "null"];
        let is_none = matches!(
            host.without_parentheses(),
            Expression::StringLiteral(text) if NO_HOST.contains(&text.value.as_str())
        );
        let part = member.property.name.as_str();
        let fixed = matches!(part, "origin" | "host" | "hostname")
            && !is_none
            && !self.is_tainted(host)
            && self.url_object_source_for_expr(&member.object).is_some();
        fixed.then(|| self.url_identity(&member.object).map(UrlNeed::OwnHost))?
    }

    /// The part of the URL `expr` is a copy of, through conversions that keep
    /// the text comparable or cut off its start.
    fn url_subject(&self, expr: &Expression<'a>) -> Option<Copied> {
        self.url_subject_of(expr)
            .filter(|(_, cut)| cut.len() <= MAX_NEED_LEN)
    }

    /// Whether `expr`, which is no copy that [`Self::url_subject`] can follow,
    /// has another text than the URL for certain.
    fn changes_text(&self, expr: &Expression<'a>) -> bool {
        let Some(_guard) = self.enter_recursion() else {
            return true;
        };
        let method_of = |call: &CallExpression<'a>| match &call.callee {
            Expression::StaticMemberExpression(member) => member.property.name.as_str(),
            _ => "",
        };
        match expr.without_parentheses() {
            Expression::BinaryExpression(_) | Expression::TemplateLiteral(_) => true,
            Expression::CallExpression(call) => match &call.callee {
                Expression::Identifier(id) => {
                    let name = id.name.as_str();
                    is_base64(name) || self.summary(name).is_some()
                }
                _ => matches!(
                    method_of(call),
                    "slice" | "substring" | "substr" | "replace" | "replaceAll" | "concat"
                ),
            },
            Expression::ComputedMemberExpression(member) => {
                matches!(&member.object, Expression::CallExpression(call) if method_of(call) == "split")
            }
            Expression::LogicalExpression(logical) => {
                self.changes_text(&logical.left) || self.changes_text(&logical.right)
            }
            Expression::ConditionalExpression(cond) => {
                self.changes_text(&cond.consequent) || self.changes_text(&cond.alternate)
            }
            _ => false,
        }
    }

    fn url_subject_of(&self, expr: &Expression<'a>) -> Option<Copied> {
        let _guard = self.enter_recursion()?;
        match expr.without_parentheses() {
            Expression::Identifier(id) => {
                let subject = self.subject_of_variable(id.name.as_str())?;
                match self.url_flags.get(id.name.as_str()) {
                    // The name may be another variable's by now.
                    Some(flag) => flag.copy.clone().filter(|(part, _)| *part == subject),
                    None => Some((subject, String::new())),
                }
            }
            Expression::UnaryExpression(unary) if unary.operator == UnaryOperator::UnaryPlus => {
                self.url_subject(&unary.argument)
            }
            // `p.get('v') || 'list'`, `p.has('v') && p.get('v')`
            Expression::LogicalExpression(logical) => (logical.operator != LogicalOperator::And)
                .then(|| self.url_subject(&logical.left))
                .flatten()
                .or_else(|| self.url_subject(&logical.right)),
            Expression::ConditionalExpression(cond) => self
                .url_subject(&cond.consequent)
                .or_else(|| self.url_subject(&cond.alternate)),
            // `x + ''`, `` `${x}` ``
            Expression::BinaryExpression(binary) if binary.operator == BinaryOperator::Addition => {
                let empty = |side: &Expression<'a>| matches!(side, Expression::StringLiteral(s) if s.value.is_empty());
                match (empty(&binary.left), empty(&binary.right)) {
                    (_, true) => self.url_subject(&binary.left),
                    (true, _) => self.url_subject(&binary.right),
                    _ => None,
                }
            }
            Expression::TemplateLiteral(t)
                if t.expressions.len() == 1 && t.quasis.iter().all(|q| q.value.raw.is_empty()) =>
            {
                self.url_subject(&t.expressions[0])
            }
            // `hash.split('?')[0]`, `hash.split('#')[1]`
            Expression::ComputedMemberExpression(member) => {
                let (Expression::CallExpression(call), Expression::NumericLiteral(index)) =
                    (&member.object, &member.expression)
                else {
                    return None;
                };
                if self.get_callee_property_name(&call.callee).as_deref() != Some("split") {
                    return None;
                }
                let copied = self.url_subject(self.get_callee_object_expr(&call.callee)?)?;
                let after_marker = || {
                    let by = Self::extract_static_string_argument(call, 0)?;
                    (by == "#" && copied == (Subject::Fragment, String::new()))
                        .then_some((Subject::Fragment, by))
                };
                match index.value {
                    1.0 => after_marker(),
                    0.0 => Some(copied),
                    _ => None,
                }
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::CallExpression(call) => self.url_subject_of_call(call),
                _ => None,
            },
            Expression::CallExpression(call) => self.url_subject_of_call(call),
            Expression::StaticMemberExpression(member) => {
                let part = self.url_object_part_source(member).or_else(|| {
                    let path = self.get_expr_string(expr.without_parentheses())?;
                    match self.field_taints.get(&path) {
                        Some(source) => Some(source.clone()),
                        None => self.expr_is_location_object(&member.object).then_some(path),
                    }
                })?;
                Some((subject_of_source(&part)?, String::new()))
            }
            _ => None,
        }
    }

    /// `getParam('v')` or `clean(p.get('v'))` of the page's own.
    fn url_subject_through(
        &self,
        call: &CallExpression<'a>,
        summary: &FunctionSummary,
    ) -> Option<Copied> {
        if let (Some(source), Some(cut)) =
            (&summary.return_without_tainted_params, &summary.return_cut)
        {
            let source = self.named_by_key(call, summary, source.clone());
            return Some((subject_of_source(&source)?, cut.clone()));
        }
        // Taken out of the query by hand.
        if summary.lookup != Lookup::None
            && Self::extract_static_string_argument(call, 0).is_some()
            && let Some(source) = self.call_taint_and_source(call).1
            && let Some(subject @ (Subject::Param(_) | Subject::FragmentParam(_))) =
                subject_of_source(&source)
        {
            return Some((subject, String::new()));
        }
        summary.param_return_cuts.iter().find_map(|(idx, cut)| {
            let argument = call.arguments.get(*idx)?.as_expression()?;
            let (subject, mut before) = self.url_subject(argument)?;
            // A fragment that is cut loses the `#` first.
            match cut.chars().next() {
                Some(first) if before.is_empty() && subject == Subject::Fragment => {
                    before.push('#');
                    before.push_str(&cut[first.len_utf8()..]);
                }
                _ => before.push_str(cut),
            }
            Some((subject, before))
        })
    }

    /// The start of the URL's text that the tainted `value` leaves out; `None` if it
    /// is known to be no copy of that text.
    pub(super) fn copied_text_cut(&self, value: &Expression<'a>) -> Option<String> {
        match self.url_subject(value) {
            Some((_, cut)) => Some(cut),
            None => (!self.changes_text(value)).then(String::new),
        }
    }

    fn subject_of_variable(&self, name: &str) -> Option<Subject> {
        subject_of_source(self.var_aliases.get(name)?)
    }

    fn url_subject_of_call(&self, call: &CallExpression<'a>) -> Option<Copied> {
        let name = self.get_expr_string(&call.callee).unwrap_or_default();
        if matches!(
            super::sinks::strip_global_object(&name),
            "Number"
                | "String"
                | "parseInt"
                | "parseFloat"
                | "decodeURIComponent"
                | "decodeURI"
                | "unescape"
        ) {
            return self.url_subject(call.arguments.first()?.as_expression()?);
        }
        if let Expression::Identifier(id) = &call.callee {
            let name = id.name.as_str();
            if let Some(summary) = self.summary(name) {
                return self.url_subject_through(call, summary);
            }
            // Another file's `clean(p.get('v'))` most likely leaves it as it is.
            let source = self
                .call_taint_and_source(call)
                .1
                .filter(|_| !is_base64(name));
            return Some((subject_of_source(&source?)?, String::new()));
        }
        let receiver = self.get_callee_object_expr(&call.callee)?;
        match self.get_callee_property_name(&call.callee)?.as_str() {
            "get" => {
                let source = self.url_search_params_get_source(call, receiver)?;
                Some((subject_of_source(&source)?, String::new()))
            }
            "toLowerCase" | "toUpperCase" | "toLocaleLowerCase" | "toLocaleUpperCase" | "trim"
            | "trimStart" | "trimEnd" | "toString" => self.url_subject(receiver),
            "slice" | "substring" | "substr" => {
                let copied = self.url_subject(receiver)?;
                match call.arguments.first()?.as_expression()? {
                    Expression::NumericLiteral(n) if n.value <= MAX_CUT => {
                        Some(cut_chars(copied, n.value as usize))
                    }
                    // Counted from the end.
                    Expression::UnaryExpression(_) => Some(copied),
                    // `.slice('#tab='.length)`
                    Expression::StaticMemberExpression(member)
                        if member.property.name == "length" =>
                    {
                        let Expression::StringLiteral(text) = &member.object else {
                            return None;
                        };
                        Some((copied.0, copied.1 + text.value.as_str()))
                    }
                    _ => None,
                }
            }
            "replace" | "replaceAll" => {
                let (subject, cut) = self.url_subject(receiver)?;
                let start = match call.arguments.first()?.as_expression()? {
                    Expression::StringLiteral(text) => text.value.to_string(),
                    Expression::RegExpLiteral(re) => {
                        regex_start(self.regex_literal_parts(re.span)?.0)
                    }
                    _ => String::new(),
                };
                // The link can leave out what is replaced, but not the `#`.
                if subject != Subject::Fragment || !cut.is_empty() || !start.starts_with('#') {
                    return Some((subject, cut));
                }
                let by = Self::extract_static_string_argument(call, 1)?;
                // `.replace(/^#(\w+).*/, '$1')` keeps what comes after the `#`.
                (by.is_empty() || by == "$1").then_some((subject, start))
            }
            _ => None,
        }
    }
}

/// One need per place in the URL, the last exact one. One that asks for a part of
/// the text before it adds nothing, unless that is one of several `choices`.
fn one_per_place<'n>(all: impl Iterator<Item = &'n UrlNeed>, choices: &[UrlNeed]) -> Vec<UrlNeed> {
    let has_already = |known: &UrlNeed, need: &UrlNeed| {
        (known.text().zip(need.text())).is_some_and(|(all, part)| all.contains(part))
            && !choices.contains(known)
    };
    let mut needs: Vec<UrlNeed> = Vec::new();
    for need in all.filter(|need| !matches!(need, UrlNeed::OwnHost(_))) {
        match needs.iter().position(|known| known.same_place(need)) {
            Some(at) if need.is_exact() && !has_already(&needs[at], need) => {
                needs[at] = need.clone();
            }
            None if needs.len() < MAX_NEEDS => needs.push(need.clone()),
            _ => {}
        }
    }
    needs
}

/// Every URL that starts with `text` is on the same host: `/api/` or
/// `https://a.test/`, but not `/`, which `//evil.test` starts with too.
fn fixes_host(text: &str) -> bool {
    match text.split_once("//") {
        Some((_, rest)) => (rest.split_once('/')).is_some_and(|(host, _)| !host.is_empty()),
        None => text.len() > 1 && text.starts_with('/') && !text.starts_with("/\\"),
    }
}

/// The same for what `pattern` matches: a slash, then text that is no other
/// one, as in `^\/api` and `^\/[a-z]`.
fn regex_fixes_host(pattern: &str) -> bool {
    let rest = pattern.strip_prefix("^\\/").unwrap_or_default();
    let (next, after) = match rest
        .strip_prefix('[')
        .and_then(|class| class.split_once(']'))
    {
        Some(class) => class,
        None => rest.split_at(rest.chars().next().map_or(0, char::len_utf8)),
    };
    let next = next.replace("\\w", "w").replace("\\d", "0");
    // `[A-z]` has the backslash in it.
    let class = |c: &u8| (c.is_ascii_digit(), c.is_ascii_uppercase());
    let is_wide =
        (next.as_bytes().windows(3)).any(|w| w[1] == b'-' && class(&w[0]) != class(&w[2]));
    !next.is_empty()
        && !is_wide
        && (next.chars()).all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        && !after.starts_with(['*', '?', '{'])
        && !rest.contains('|')
}

/// `.slice(count)`. What it cuts off after the `#` can be anything.
fn cut_chars((subject, mut cut): Copied, count: usize) -> Copied {
    for _ in 0..count {
        let marker = cut.is_empty() && subject == Subject::Fragment;
        cut.push(if marker { '#' } else { '/' });
    }
    (subject, cut)
}

/// The text matches of `pattern` start with: `#/` of `^#\/`, `#` of `^#\/?(.*)`.
fn regex_start(pattern: &str) -> String {
    let mut text = pattern.trim_start_matches('^').replace("\\/", "/");
    if text.contains(|c| "\\.[](){}|$?*+".contains(c)) {
        text.truncate(text.starts_with('#') as usize);
    }
    text
}

/// What the URL has to contain for a copy of it to hold `text`; `None` stands
/// for any text.
fn need_of((subject, cut): Copied, text: Option<&str>) -> Option<UrlNeed> {
    match subject {
        Subject::Param(key) => Some(UrlNeed::Query(key, text.map(|text| cut + text))),
        Subject::FragmentParam(key) => {
            Some(UrlNeed::FragmentParam(key, text.map(|text| cut + text)))
        }
        Subject::Fragment => Some(UrlNeed::Fragment(
            text.map(|text| fragment_text(&(cut + text))),
        )),
        Subject::Query => {
            let pair = text?.trim_start_matches(['?', '&']);
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = (!value.is_empty()).then(|| value.to_string());
            is_plain_key(key).then(|| UrlNeed::Query(key.to_string(), value))
        }
        Subject::Argument => None,
    }
}

/// The part of the URL a source label names.
fn subject_of_source(source: &str) -> Option<Subject> {
    let param = |prefix| source.strip_prefix(prefix)?.strip_suffix(')');
    let in_fragment = param("URLSearchParams(location.hash).get(");
    if let Some(key) = in_fragment.or_else(|| param("URLSearchParams.get(")) {
        // `get(a).get(b)` is a parameter inside a parameter.
        return (!key.contains(").get(")).then(|| match in_fragment {
            Some(key) => Subject::FragmentParam(key.to_string()),
            None => Subject::Param(key.to_string()),
        });
    }
    let name = ["window.", "self.", "document."]
        .iter()
        .fold(source, |name, prefix| {
            name.strip_prefix(prefix).unwrap_or(name)
        });
    match name {
        "location.hash" => Some(Subject::Fragment),
        "location.search" | "location.href" | "URL" => Some(Subject::Query),
        name if name.starts_with("fn_param_") => Some(Subject::Argument),
        _ => None,
    }
}

fn is_base64(function: &str) -> bool {
    matches!(function, "atob" | "btoa")
}

/// The part of the URL that `source` is all of, if `key` can be a parameter there.
pub(super) fn base_of_param(source: &str, key: &str, lookup: Lookup) -> Option<&'static str> {
    match subject_of_source(source).filter(|_| is_plain_key(key))? {
        Subject::Query if lookup == Lookup::None => None,
        // `location.href` has the fragment as well.
        Subject::Query if lookup < Lookup::QueryOfUrl && !source.ends_with("search") => None,
        Subject::Query => Some("location.search"),
        Subject::Fragment if lookup != Lookup::None => Some("location.hash"),
        _ => None,
    }
}

fn fragment_text(text: &str) -> String {
    text.strip_prefix('#').unwrap_or(text).to_string()
}

fn is_plain_key(key: &str) -> bool {
    !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// The `debug=1` of `[?&]debug=1(&|$)`.
fn query_pair_in(pattern: &str) -> Option<String> {
    let (before, after) = pattern.split_once('=')?;
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    let key = before.rsplit(|c| !word(c)).next()?;
    let value = after.split(|c| !word(c)).next()?;
    (!key.is_empty() && !value.is_empty()).then(|| format!("{key}={value}"))
}

#[cfg(test)]
mod tests {
    use super::super::*;

    /// The needs of the flows in `code`, after `const p = new
    /// URLSearchParams(location.search)`, written `key=value` or `#text`, with
    /// `*` for any.
    fn needs(code: &str) -> Vec<String> {
        let code = format!("const p = new URLSearchParams(location.search);\n{code}");
        let found = AstDomAnalyzer::new().analyze(&code).expect("valid script");
        assert_eq!(found.len(), 1, "one flow expected in {code}");
        found[0]
            .url_needs
            .iter()
            .map(|need| match need {
                UrlNeed::Query(key, value) => format!("{key}={}", value.as_deref().unwrap_or("*")),
                UrlNeed::Fragment(text) => format!("#{}", text.as_deref().unwrap_or("*")),
                UrlNeed::FragmentParam(key, value) => {
                    format!("#{key}={}", value.as_deref().unwrap_or("*"))
                }
                UrlNeed::OwnHost(source) => source.clone(),
            })
            .collect()
    }

    #[test]
    fn the_tests_on_the_way_to_a_sink_are_kept() {
        for (code, want) in [
            ("if (p.get('a') === '1') SINK", &["a=1"][..]),
            ("if ('1' == p.get('a')) SINK", &["a=1"]),
            ("if (p.get('a') !== '1') {} else SINK", &["a=1"]),
            ("if (p.has('a')) SINK", &["a=*"]),
            ("if (p.has('a') === true) SINK", &["a=*"]),
            ("if (p.get('a')) SINK", &["a=*"]),
            ("if (p.get('a') !== null) SINK", &["a=*"]),
            ("if (p.get('a')) { if (p.get('a') === '2') SINK }", &["a=2"]),
            ("if (p.get('a') === '2') { if (p.get('a')) SINK }", &["a=2"]),
            (
                "if (p.get('a') === '1' && p.has('b')) SINK",
                &["a=1", "b=*"],
            ),
            ("if (window.x || p.has('b')) SINK", &["b=*"]),
            ("if (p.has('a') || p.has('b')) SINK", &["a=*"]),
            (
                "if (p.has('a') && (p.has('a') || p.has('b'))) SINK",
                &["a=*"],
            ),
            ("if (!(p.has('a') && p.has('b'))) SINK", &[]),
            ("if (Number(p.get('a')) > 2) SINK", &["a=3"]),
            (
                "if (p.get('a').toLowerCase().startsWith('v')) SINK",
                &["a=v"],
            ),
            ("if (['x', 'y'].includes(p.get('a'))) SINK", &["a=x"]),
            ("if (location.search.includes('a=1')) SINK", &["a=1"]),
            ("if (location.search.indexOf('?a') > -1) SINK", &["a=*"]),
            ("if (/[?&]a=1(&|$)/.test(location.search)) SINK", &["a=1"]),
            ("if (location.hash === '#a') SINK", &["#a"]),
            ("if (location.hash === `#a`) SINK", &["#a"]),
            ("if (Boolean(p.get('a'))) SINK", &["a=*"]),
            ("if (+p.get('a') >= 2) SINK", &["a=3"]),
            ("if ((p.get('a') || '') === '1') SINK", &["a=1"]),
            ("if (p.get('a')?.trim() === 'v') SINK", &["a=v"]),
            ("if (location.hash.indexOf('#a') === 0) SINK", &["#a"]),
            ("if (location.hash) SINK", &["#*"]),
            ("if (p.get('a') !== '1') throw 0; SINK", &["a=1"]),
            (
                "(function () { if (!p.has('a')) return; SINK })()",
                &["a=*"],
            ),
            (
                "(function () { if (p.has('a')) { x = 1 } else { return } SINK })()",
                &["a=*"],
            ),
            (
                "(function () { try { if (p.get('a') !== '1') return; SINK } catch (e) {} })()",
                &["a=1"],
            ),
            (
                "(function () { if (p.has('q')) { if (p.get('a') !== '1') return; SINK } })()",
                &["a=1"],
            ),
            (
                "(function () { for (const x of y) { if (p.get('a') !== '1') return; SINK } })()",
                &["a=1"],
            ),
            ("p.has('a') && document.write(p.get('q'))", &["a=*"]),
            ("p.has('a') ? document.write(p.get('q')) : 0", &["a=*"]),
            (
                "switch (p.get('a')) { case 'x': break; case 'y': SINK }",
                &["a=y"],
            ),
            // Through a variable, and through the value a branch picks.
            ("const on = p.get('a') === '1'; if (on) SINK", &["a=1"]),
            ("const a = p.get('a'); if (a === '1') SINK", &["a=1"]),
            (
                "let h = ''; if (p.has('a')) { h = p.get('q') } document.write(h)",
                &["a=*"],
            ),
            (
                "const h = p.has('a') ? p.get('q') : ''; document.write(h)",
                &["a=*"],
            ),
            ("document.write(p.has('a') ? p.get('q') : '')", &["a=*"]),
            // The same source, picked for something else on another branch.
            (
                "let t; if (p.get('a') === '1') { t = p.get('q') } else if (p.get('a') === '2') SINK",
                &["a=2"],
            ),
            (
                "let t; if (location.hash === '#1') t = p.get('q'); \
                 switch (location.hash) { case '#2': SINK }",
                &["#2"],
            ),
            (
                "let t; if (p.get('a') === '1') t = p.get('q'); if (p.has('a')) SINK",
                &["a=1"],
            ),
            // A parameter of the fragment is not one of the query.
            (
                "const h = new URLSearchParams(location.hash.slice(1)); \
                 if (h.get('a') === '1' && h.has('q') && p.has('a')) SINK",
                &["#a=1", "#q=*", "a=*"],
            ),
            // In the function that holds the sink.
            (
                "const show = h => { if (p.has('a')) document.write(h) }; show(p.get('q'))",
                &["a=*"],
            ),
        ] {
            let code = code.replace("SINK", "document.write(p.get('q'));");
            assert_eq!(needs(&code), want, "{code}");
        }
    }

    /// The page compares the URL's text after cutting something off, and the
    /// link needs that too.
    #[test]
    fn text_cut_off_before_a_test_is_put_back() {
        for (test, want) in [
            ("location.hash.slice(1) === 'a'", &["#a"][..]),
            ("location.hash.slice(2) === 'a'", &["#/a"]),
            ("location.hash.substr(1, 3) === 'tab'", &["#tab"]),
            ("location.hash.slice(0, 2) === '#a'", &["#a"]),
            ("location.hash.replace('#', '') === 'a'", &["#a"]),
            ("location.hash.replace('#!/', '') === 'a'", &["#!/a"]),
            ("location.hash.replace(/^#\\/?/, '') === 'a'", &["#a"]),
            ("location.hash.replace(/^#\\//, '') === 'a'", &["#/a"]),
            ("location.hash.replace('#', '/') === '/a'", &[]),
            ("p.get('v').slice(1) === '2'", &["v=/2"]),
            ("p.get('v').slice(0, 1) === '2'", &["v=2"]),
            ("p.get('v').replace('v', '') === '2'", &["v=2"]),
            ("p.get('v').slice(n) === '2'", &[]),
            ("p.get('v').slice(1e9) === '2'", &[]),
        ] {
            let sink = "document.write(p.get('q'));";
            assert_eq!(needs(&format!("if ({test}) {sink}")), want, "{test}");
            // The same through a variable.
            if let Some((value, rest)) = test.split_once(" === ")
                && !value.contains("indexOf")
            {
                let code = format!("const x = {value}; if (x === {rest}) {sink}");
                assert_eq!(needs(&code), want, "{code}");
            }
        }
        // Text that is no copy asks for something, but not for this.
        for code in [
            "const t = location.hash.split('/')[1]; if (t === 'a') SINK",
            "let t; t = location.hash.split('/')[1]; if (t === 'a') SINK",
            "const t = 'tab-' + p.get('t'); if (t === 'tab-a') SINK",
        ] {
            let code = code.replace("SINK", "document.write(p.get('q'));");
            assert_eq!(needs(&code), [""; 0], "{code}");
        }
        let code = "const t = location.hash.split('/')[1]; if (t) document.write(p.get('q'))";
        assert_eq!(needs(code), ["#*"]);
    }

    /// The text of the URL in another wrapping, or read by the page's own function.
    #[test]
    fn a_tested_variable_need_not_be_a_plain_copy() {
        for (value, want) in [
            ("p.get('v') || window.mode", "v=a"),
            ("p.get('v') ?? cfg.view", "v=a"),
            ("p.has('v') && p.get('v')", "v=a"),
            ("p.has('v') ? p.get('v') : 'list'", "v=a"),
            ("p.get('v').split(',')[0]", "v=a"),
            ("`${p.get('v')}`", "v=a"),
            ("p.get('v') + ''", "v=a"),
            ("unescape(p.get('v'))", "v=a"),
            ("window.decodeURIComponent(p.get('v'))", "v=a"),
            ("p.get('v').trimEnd().toLocaleLowerCase()", "v=a"),
            ("mode()", "v=a"),
            ("location.hash ? location.hash.substring(2) : 'home'", "#/a"),
            ("location.hash.split('#')[1]", "#a"),
            ("location.hash.slice(2).split('?')[0]", "#/a"),
            ("location.hash.match(/^#(\\w+)/)[1]", "#a"),
            ("location.hash.replace(/^#(\\w+).*/, '$1')", "#a"),
            ("location.hash.replaceAll('#', '')", "#a"),
            ("location.hash.slice('#tab='.length)", "#tab=a"),
        ] {
            let code = format!(
                "function mode() {{ return new URLSearchParams(location.search).get('v') }} \
                 const x = {value}; if (x === 'a') document.write(p.get('q'));"
            );
            assert_eq!(needs(&code), [want], "{value}");
        }
    }

    /// What the page's own function returns is a copy only if its body says so.
    #[test]
    fn a_function_of_the_page_may_change_the_text() {
        for (body, call, want) in [
            ("return s.get('v')", "f()", &["v=a"][..]),
            ("return s.get(k)", "f('v')", &["v=a"]),
            (
                "return location.hash.slice(2).split('/')[0] || 'home'",
                "f()",
                &["#/a"],
            ),
            (
                "if (x) return 'home'; return location.hash.slice(1)",
                "f()",
                &["#a"],
            ),
            ("return k.trim()", "f(p.get('v'))", &["v=a"]),
            ("return k.slice(1)", "f(p.get('v'))", &["v=/a"]),
            ("return k.slice(2)", "f(location.hash)", &["#/a"]),
            ("return k.slice(1)", "f(location.hash.slice(1))", &["#/a"]),
            ("return location.hash.split('/')[1]", "f()", &[]),
            ("return 'tab-' + s.get('v')", "f()", &[]),
            ("return x ? s.get('v') : s.get('v') + 1", "f()", &["v=a"]),
            (
                "if (x) return location.hash; return location.hash.slice(1)",
                "f()",
                &[],
            ),
            ("return k", "atob(p.get('v'))", &[]),
            // Not known to change it.
            ("return k", "clean(p.get('v'))", &["v=a"]),
            ("return k", "clean(location.hash.slice(1))", &["#a"]),
            (
                "const m = /^(\\w+)$/.exec(k); return m ? m[1] : ''",
                "f(p.get('v'))",
                &["v=a"],
            ),
        ] {
            for test in [
                format!("if ({call} === 'a') SINK"),
                format!("const t = {call}; if (t === 'a') SINK"),
                format!("switch ({call}) {{ case 'a': SINK }}"),
            ] {
                let test = test.replace("SINK", "document.write(p.get('q'));");
                let code = format!(
                    "function f(k) {{ const s = new URLSearchParams(location.search); {body} }} {test}"
                );
                assert_eq!(needs(&code), want, "{code}");
            }
        }
    }

    #[test]
    fn a_variable_of_a_block_or_callback_is_not_the_outer_one() {
        for inner in [
            "{ const t = p.get('t').slice(1); w = t; }",
            "if (p.has('t')) { let t = p.get('t').slice(1); w = t; }",
            "for (const t of p.get('t').slice(1)) { w = t; }",
            "[p.get('t').slice(1)].forEach(t => { w = t; });",
            "[1].forEach(() => { const t = p.get('t').slice(1); w = t; });",
        ] {
            let code =
                format!("const t = p.get('t'); {inner} if (t === 'a') document.write(p.get('q'));");
            assert_eq!(needs(&code), ["t=a"], "{code}");
        }
        let code = "const t = p.get('t').slice(1); \
            [p.get('t')].forEach(t => { if (t === 'a') document.write(p.get('q')); });";
        assert_eq!(needs(code), ["t=a"]);
    }

    /// Of `a || b`, the side that the tests around it leave open.
    #[test]
    fn one_of_two_tests_must_not_contradict_the_others() {
        for (code, want) in [
            (
                "(function () { if (v === 'a') { if (!x && v !== 'b') return; SINK } })()",
                &["v=a"][..],
            ),
            (
                "if (v === 'a') { if (v === 'b' || p.has('c')) SINK }",
                &["v=a", "c=*"],
            ),
            (
                "if (v === 'a' && (v === 'b' || p.has('c'))) SINK",
                &["v=a", "c=*"],
            ),
            ("if (v === 'a' && (v === 'a' || p.has('c'))) SINK", &["v=a"]),
            (
                "if (v === 'a' && (v === 'b' && p.has('d') || p.has('c'))) SINK",
                &["v=a", "c=*"],
            ),
            ("if (v === 'b' || p.has('c')) SINK", &["v=b"]),
            // Of two texts, the one that has the other in it.
            (
                "if (v === 'abc') { if (v.startsWith('ab')) SINK }",
                &["v=abc"],
            ),
            (
                "if (v.startsWith('ab')) { if (v === 'abc') SINK }",
                &["v=abc"],
            ),
            ("if (v === 'abc' && v.includes('b')) SINK", &["v=abc"]),
            (
                "if (['abc', 'b'].includes(v)) { if (v === 'b') SINK }",
                &["v=b"],
            ),
            (
                "if (location.hash.startsWith('#/a/b')) { \
                 if (location.hash.startsWith('#/a') || p.has('c')) SINK }",
                &["#/a/b"],
            ),
            // The tests around it leave more than one text.
            (
                "if (['a', 'b', 'c'].includes(v)) { if (v === 'b' || v === 'c') SINK }",
                &["v=b"],
            ),
            (
                "if (v === 'a' || v === 'b') { if (v === 'b' || window.x) SINK }",
                &["v=b"],
            ),
            (
                "(function () { if (v !== 'a' && v !== 'b') return; if (v === 'b' || v === 'c') SINK })()",
                &["v=b"],
            ),
            (
                "if (location.hash.startsWith('#/ad')) { \
                 if (location.hash === '#/admin' || location.hash === '#/adm') SINK }",
                &["#/admin"],
            ),
        ] {
            let sink = "document.write(p.get('q'));";
            let code = format!("const v = p.get('v'); {}", code.replace("SINK", sink));
            assert_eq!(needs(&code), want, "{code}");
        }
    }

    /// Each of these made the needs grow without limit: doubled by every flag,
    /// or copied for every value picked after a pile of early returns.
    #[test]
    fn needs_stay_few_and_short() {
        let mut flags = "const a0 = p.has('a');".to_string();
        for i in 1..64 {
            flags.push_str(&format!("const a{i} = a{0} && a{0};", i - 1));
        }
        let sink = "document.write(p.get('q'));";
        assert_eq!(needs(&format!("{flags} if (a63) {sink}")), ["a=*"]);

        let returns: String = (0..500)
            .map(|i| format!("if (!p.has('k{i}')) return;"))
            .collect();
        let found = needs(&format!("(function () {{ {returns} {sink} }})()"));
        assert_eq!(found.len(), super::MAX_NEEDS);
        assert_eq!(found[0], "k0=*");

        // Each source keeps its own.
        let throws = returns.replace("return", "throw 0");
        let src =
            format!("const p = new URLSearchParams(location.search); {throws} x = p.get('q');");
        let allocator = Allocator::default();
        let ret = Parser::new(&allocator, &src, SourceType::default()).parse();
        let mut visitor = DomXssVisitor::new(&src);
        visitor.walk_statements(&ret.program.body);
        let kept = visitor.source_needs.get("URLSearchParams.get(q)");
        assert_eq!(kept.map(Vec::len), Some(super::MAX_NEEDS));

        // Each variable keeps the text that was cut off.
        let cuts = "x = x.slice(16);".repeat(100);
        let code = format!("let x = location.hash; {cuts} if (x === 'a') {sink}");
        assert_eq!(needs(&code), [""; 0]);

        // Each level of a nested call is read once.
        let nested = format!("{}p.get('v'){}", "f(".repeat(200), ")".repeat(200));
        let tests = format!("if ({nested} === 'a') go();").repeat(50);
        let code =
            format!("function f(a) {{ return a.trim() }} {tests} if ({nested} === 'a') {sink}");
        let start = std::time::Instant::now();
        assert_eq!(needs(&code), ["v=a"]);
        assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());

        let long = "k".repeat(super::MAX_NEED_LEN + 1);
        assert_eq!(needs(&format!("if (p.has('{long}')) {sink}")), [""; 0]);
    }

    #[test]
    fn what_any_link_meets_is_not_a_need() {
        for code in [
            "SINK",
            "if (p.get('a') !== '1') SINK",
            "if (!p.has('a')) SINK",
            "if (p.get('a') === null) SINK",
            "if (location.search.indexOf('a=1') === -1) SINK",
            "if (window.ready) SINK",
            "if (location.search === '?a=1') SINK",
            "if (location.search.indexOf('a=1') === 5) SINK",
            "if (location.search.includes('')) SINK",
            // The payload is the parameter's value.
            "if (p.get('q')) SINK",
            // Over by the time the sink runs.
            "if (p.has('a')) { window.x = 1 } SINK",
            "(function () { if (!p.has('a')) return; })(); SINK",
            "(function () { if (x) { if (!p.has('a')) return; } SINK })()",
            "try { if (!p.has('a')) throw 0; } catch (e) { SINK }",
            "let on = p.has('a'); on = window.x; if (on) SINK",
        ] {
            let code = code.replace("SINK", "document.write(p.get('q'));");
            assert_eq!(needs(&code), [""; 0], "{code}");
        }
    }
}
