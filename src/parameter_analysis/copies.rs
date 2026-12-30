//! Which copy of a value to attack when a page shows it more than once.
//!
//! A search page often has its term in `<title>`, in a script and in the input,
//! each written by other code: the script gets a JSON string with `<` as
//! `\u003c`, the input gets the raw value. Discovery names one context for the
//! parameter, and a script wins over markup there. When the active probe shows
//! that nothing gets out of that copy, but out of another one, the other one is
//! the context to scan.

use super::*;
use crate::scanning::check_reflection::decode_html_entities;
use crate::utils::html::find_ascii_case_insensitive;
use crate::utils::html::segments::{Segment, SegmentKind, segments};
use std::collections::BTreeSet;
use std::hash::{Hash, Hasher};

/// More copies than this are lists that repeat one template.
const MAX_COPIES: usize = 64;

/// One copy of the active probe in a page.
#[derive(Debug, PartialEq)]
pub(super) struct ProbeCopy<'a> {
    pub(super) context: InjectionContext,
    /// What came back between the markers.
    pub(super) segment: &'a str,
    /// See [`Param::js_breakout`].
    pub(super) js_breakout: Option<String>,
}

/// The copy of the probe in `body` that a payload can get out of: one in the
/// `current` context if there is any, else the most direct one. `None` if there
/// is none, or if the page holds a single copy.
pub(super) fn best_copy<'a>(body: &'a str, current: &InjectionContext) -> Option<ProbeCopy<'a>> {
    best_copy_but(body, current, &[])
}

/// Which copies of a `\\` in `body` have it escaped. A quote that comes back as `\\"` does not
/// end the string there.
pub(super) fn with_escaped_slash(body: &str) -> Vec<bool> {
    let [open, close] = [
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker(),
    ];
    let mut copies = Vec::new();
    let mut rest = body;
    while let Some(at) = find_ascii_ci(rest, open).filter(|_| copies.len() < MAX_COPIES) {
        rest = &rest[at + open.len()..];
        let end = find_ascii_ci(rest, close).unwrap_or(rest.len());
        copies.push(rest[..end].contains("\\\\"));
    }
    copies
}

/// [`best_copy`] of an answer to a quote alone, if [`with_escaped_slash`] is known.
pub(super) fn best_copy_but<'a>(
    body: &'a str,
    current: &InjectionContext,
    with_escaped_slash: &[bool],
) -> Option<ProbeCopy<'a>> {
    let (open, close) = (
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker(),
    );
    // A filter may change the case of letters, those of the markers too.
    let find = |from: usize, to: usize, marker: &str| {
        find_ascii_ci(&body[from..to], marker).map(|at| from + at)
    };
    let first = find(0, body.len(), open)?;
    let is_only = find(first + open.len(), body.len(), open).is_none();
    // Of one copy, the context is known but for a handler that keeps the value in its
    // string and not in its attribute.
    let counts = |context: &InjectionContext| {
        !is_only
            || matches!(current, InjectionContext::Javascript(_))
                && matches!(context, InjectionContext::Attribute(_))
    };
    let mut best: Option<(u8, ProbeCopy)> = None;
    let mut copies = 0;
    for html in segments(body) {
        let mut from = html.start;
        while let Some(at) = find(from, html.end, open) {
            copies += 1;
            from = at + open.len();
            if copies > MAX_COPIES || html.kind == SegmentKind::Unparsed {
                return best.map(|(_, copy)| copy);
            }
            let Some(end) = find(from, body.len(), close) else {
                return best.map(|(_, copy)| copy);
            };
            // Cut off before its own close marker.
            if find(from, end, open).is_some() {
                continue;
            }
            let segment = &body[from..end];
            let context = open_context(body, &html, at, segment, Shown::Probe);
            let Some((rank, context)) = context.filter(|(_, context)| counts(context)) else {
                continue;
            };
            let ends_string = |quote| segment.contains('<') || ends_js_string(segment, quote);
            let is_open = match &context {
                _ if with_escaped_slash.get(copies - 1) != Some(&true) => true,
                InjectionContext::Javascript(Some(DelimiterType::DoubleQuote)) => ends_string('"'),
                InjectionContext::Javascript(Some(DelimiterType::SingleQuote)) => ends_string('\''),
                _ => true,
            };
            if !is_open {
                continue;
            }
            let rank = if context == *current { 0 } else { rank };
            if best.as_ref().is_none_or(|(r, _)| rank < *r) {
                let js_breakout = match &html.kind {
                    SegmentKind::RawText { open_tag, .. }
                        if matches!(context, InjectionContext::Javascript(_))
                            && find(html.start, at, open).is_none() =>
                    {
                        let tag = open_tag.as_ptr() as usize - body.as_ptr() as usize;
                        mining::detect_js_breakout_with_marker(&body[tag..], &body[at..from])
                    }
                    _ => None,
                };
                let copy = ProbeCopy {
                    context,
                    segment,
                    js_breakout,
                };
                best = Some((rank, copy));
            }
        }
    }
    best.map(|(_, copy)| copy)
}

/// The number of copies of the probe in `body` if none of them lets a payload out:
/// all are whole, and none passes [`open_context`]. Else none.
pub(super) fn sealed_copies(body: &str) -> Sealed {
    let open = crate::scanning::markers::open_marker();
    let close = crate::scanning::markers::close_marker();
    sealed_copies_between(body, open, close, Shown::Probe)
}

/// [`sealed_copies`] of a value that has other words around it than the markers, and that
/// is no probe: it is judged as it is.
pub(super) fn sealed_copies_of_value(body: &str, before: &str, behind: &str) -> Sealed {
    sealed_copies_between(body, before, behind, Shown::Value)
}

/// What a page shows: the active probe, of which a character that came back stands for all
/// that it could do, or another value, judged as it is.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Shown {
    Probe,
    Value,
}

impl Shown {
    /// Whether `segment` ends the string of a script that stands in `quote`s.
    fn ends_string(self, segment: &str, quote: char) -> bool {
        match self {
            Self::Probe => closes_js_string(segment, quote),
            Self::Value => ends_js_string(segment, quote),
        }
    }

    /// Whether `segment` leads out of a comment that has `before` in front of it, to a `<`.
    fn leaves_comment(self, before: &str, segment: &str) -> bool {
        if self == Self::Probe {
            return ['<', '>', '-'].iter().all(|c| segment.contains(*c));
        }
        let ends_at = |at: usize| {
            let head = &segment[..at];
            let is_first = before.is_empty() && matches!(head, "" | "-");
            is_first || head.ends_with("--") || head.ends_with("--!") || {
                let joined = head.trim_start_matches(['-', '!']).is_empty();
                joined && [before, head].concat().ends_with("--")
            }
        };
        let mut ends = segment.match_indices('>');
        ends.any(|(at, _)| segment[at..].contains('<') && ends_at(at))
    }

    /// Whether `segment` ends `element`, which has no markup in it.
    fn ends_element(self, segment: &str, element: &str) -> bool {
        match self {
            Self::Probe => segment.contains('<') && raw_slash(segment),
            Self::Value => find_ascii_ci(segment, &format!("</{element}")).is_some(),
        }
    }
}

/// How many bytes are read again for the copies of a value that a page shows more than
/// [`MAX_COPIES`] times. One with many questions in it is there as often.
const MAX_REREAD: usize = 32 * 1024 * 1024;

fn sealed_copies_between(body: &str, open: &str, close: &str, shown: Shown) -> Sealed {
    let none = Sealed::default();
    let find = |from: usize, to: usize, marker: &str| {
        find_ascii_ci(&body[from..to], marker).map(|at| from + at)
    };
    let mut on_page = 0usize;
    let mut from = 0;
    while let Some(at) = find(from, body.len(), open) {
        on_page += 1;
        from = at + open.len();
        let is_cheap = shown == Shown::Value && on_page.saturating_mul(body.len()) <= MAX_REREAD;
        if on_page > MAX_COPIES && !is_cheap {
            return none;
        }
    }
    let mut sealed = Sealed {
        outside: Some(Outside {
            needed: Default::default(),
            counts: Outside::count_in(body, false),
            refused: false,
            names_only: false,
            in_handlers: false,
            refusal: None,
        }),
        ..none
    };
    let mut unquoted = false;
    for html in segments(body) {
        let mut from = html.start;
        while let Some(at) = find(from, html.end, open) {
            sealed.copies += 1;
            from = at + open.len();
            if html.kind == SegmentKind::Unparsed {
                return none;
            }
            let Some(end) = find(from, body.len(), close) else {
                return none;
            };
            let segment = &body[from..end];
            sealed.with_raw_lt += usize::from(segment.contains('<'));
            // `${` runs code in a template literal without ending it.
            let interpolates = segment.contains('$') && segment.contains('{') && {
                let before = &body[html.start..at];
                // The probe has a backtick too, and may stand there in another string.
                before.contains('`') && {
                    let quote = mining::open_quote(&decode_html_entities(before));
                    !matches!(
                        quote,
                        Some(DelimiterType::SingleQuote | DelimiterType::DoubleQuote)
                    )
                }
            };
            let ways = match html.kind {
                // Out of the comment, it still takes a tag.
                SegmentKind::Comment if !segment.is_empty() && !segment.contains('<') => {
                    Some(WayOut::Tag.into())
                }
                _ => ways_out(body, &html, at),
            };
            // The probe has no white space, so that one is left to the payloads.
            let is_unquoted = ways.is_some_and(|ways| ways.needs(WayOut::White));
            let is_open = match is_unquoted {
                true => segment.contains('>'),
                false => open_context(body, &html, at, segment, shown).is_some(),
            };
            if find(from, end, open).is_some() || interpolates || is_open {
                return none;
            }
            unquoted |= is_unquoted;
            sealed.outside = match (sealed.outside, ways) {
                (Some(mut all), Some(ways)) => {
                    all.needed.add(ways);
                    for (count, own) in all.counts.iter_mut().zip(Outside::count_in(segment, false))
                    {
                        *count = count.saturating_sub(own);
                    }
                    Some(all)
                }
                _ => None,
            };
        }
    }
    // One outside every segment is in a tag, but not in a value. Of its name nothing
    // can be made without white space, for which there are `observed` payloads.
    let in_names = tag_name_copies(body, open, close);
    if in_names.clone().any(|copy| copy.contains(['<', '>'])) {
        return none;
    }
    let in_names = in_names.count();
    if in_names > 0 {
        sealed.copies += in_names;
        sealed.outside = None;
    }
    // Without `outside`, white space that got out of a value would go unnoticed.
    if sealed.copies == on_page && !(unquoted && sealed.outside.is_none()) {
        sealed
    } else {
        none
    }
}

/// What is left of the probe in the names of tags: `<h{{n}}>` and `</h{{n}}>`.
fn tag_name_copies<'a>(
    body: &'a str,
    open: &'a str,
    close: &'a str,
) -> impl Iterator<Item = &'a str> + Clone {
    let mut held: Vec<(usize, usize)> = Vec::new();
    if find_ascii_ci(body, open).is_some() {
        held.extend(segments(body).map(|html| (html.start, html.end)));
    }
    let mut from = 0;
    std::iter::from_fn(move || {
        let at = from + find_ascii_ci(&body[from..], open)?;
        from = at + open.len();
        Some((at, from))
    })
    .take(MAX_COPIES)
    .filter(move |(at, _)| {
        let next = held.partition_point(|(_, end)| end <= at);
        let is_name = |c: char| c.is_ascii_alphanumeric() || c == '-';
        let before = body[..*at].trim_end_matches(is_name);
        !held.get(next).is_some_and(|(start, _)| start <= at)
            && (before.ends_with('<') || before.ends_with("</"))
    })
    .map(move |(_, from)| {
        let rest = &body[from..];
        &rest[..find_ascii_ci(rest, close).unwrap_or(rest.len())]
    })
}

/// Whether the value names an element.
pub(super) fn names_element(body: &str) -> bool {
    let open = crate::scanning::markers::open_marker();
    let close = crate::scanning::markers::close_marker();
    tag_name_copies(body, open, close).next().is_some()
}

/// What a payload needs a character of to get out of any copy of the probe in `body`.
/// `None` if it can do without in one of them, or if one is where nothing is known of.
pub(super) fn ways_out_of_all(body: &str) -> Option<WaysOut> {
    let open = crate::scanning::markers::open_marker();
    let mut all = WaysOut::default();
    let mut copies = 0;
    for html in segments(body) {
        let mut from = html.start;
        while let Some(at) = find_ascii_ci(&body[from..html.end], open).map(|at| from + at) {
            copies += 1;
            if copies > MAX_COPIES {
                return None;
            }
            all.add(ways_out(body, &html, at)?);
            from = at + open.len();
        }
    }
    let mut on_page = 0;
    let mut rest = body;
    while let Some(at) = find_ascii_ci(rest, open) {
        on_page += 1;
        rest = &rest[at + open.len()..];
    }
    (copies > 0 && copies == on_page).then_some(all)
}

/// Whether every copy of the value on the page `body` is in a string of the code that an
/// attribute has: `onclick="go('…')"`. A template literal is none: a `${` is enough there.
pub(super) fn are_in_code_strings(body: &str) -> bool {
    let open = crate::scanning::markers::open_marker();
    let (mut copies, mut others) = (0, 0);
    for html in segments(body) {
        let own = &body[html.start..html.end];
        for (at, _) in own.match_indices(open).take(MAX_COPIES + 1) {
            let is_code = match &html.kind {
                SegmentKind::AttrValue { element, name } => {
                    let holds_markup = name.eq_ignore_ascii_case("srcdoc")
                        || name.eq_ignore_ascii_case("innerhtml")
                        || ["set", "animate"]
                            .iter()
                            .any(|own| element.eq_ignore_ascii_case(own));
                    let before = decode_html_entities(&own[..at]);
                    !holds_markup
                        && (runs_its_value(element, name)
                            || mining::attribute_holds_script(name, &before))
                        && crate::scanning::framework_code::open_string(&before)
                            .is_some_and(|(quote, _)| quote != '`')
                }
                _ => false,
            };
            copies += 1;
            others += usize::from(!is_code);
        }
    }
    copies > 0 && others == 0 && copies == body.matches(open).count()
}

/// [`ways_out_of_all`] for a value that is in strings of handlers alone (`onclick="go('…')"`),
/// if nobody does something with these: then a payload has to end one.
pub(crate) fn ways_out_of_handlers(body: &str, open: &str) -> Option<WaysOut> {
    let mut all = WaysOut::default();
    let mut copies = 0;
    for html in segments(body) {
        let own = &body[html.start..html.end];
        for (at, _) in own.match_indices(open).take(MAX_COPIES + 1) {
            let SegmentKind::AttrValue { name, .. } = &html.kind else {
                return None;
            };
            if !name.get(..2)?.eq_ignore_ascii_case("on") {
                return None;
            }
            all.add(match body.as_bytes().get(html.start.checked_sub(1)?) {
                Some(b'"') => WayOut::DoubleQuote.into(),
                Some(b'\'') => WayOut::SingleQuote.into(),
                _ => return None,
            });
            all.add(way_out_of_string(&decode_html_entities(&own[..at]))?.into());
            copies += 1;
        }
    }
    (copies > 0 && copies == body.matches(open).count()).then_some(all)
}

/// What leads out of the answer to a plain value, if the value is in it.
pub(super) fn ways_out_of_plain(body: &str) -> Option<PlainWays> {
    let open = crate::scanning::markers::open_marker();
    let is_markup = body.trim_start().starts_with('<');
    find_ascii_ci(body, open).map(|_| PlainWays {
        page: ways_out_of_all(body),
        script: (!is_markup).then(|| ways_out_of_strings(body)).flatten(),
    })
}

/// An address that loads a picture or a sound: no scheme runs there.
fn is_inert_address(element: &str, name: &str) -> bool {
    let is_media = ["img", "image", "video", "audio", "source", "track"]
        .iter()
        .any(|e| element.eq_ignore_ascii_case(e));
    is_media && !name.eq_ignore_ascii_case("data")
}

/// Whether the value of an attribute in `html` is in a frame that runs no script, whatever its
/// address is.
fn is_in_shut_frame(body: &str, html: &Segment, element: &str) -> bool {
    /// Before and behind the value.
    const MAX_TAG: usize = 4096;
    if !element.eq_ignore_ascii_case("iframe") {
        return false;
    }
    let from = body.floor_char_boundary(html.start.saturating_sub(MAX_TAG));
    let to = body.floor_char_boundary(html.end.saturating_add(MAX_TAG));
    let Some(open) = body[from..html.start].rfind('<') else {
        return false;
    };
    let before = &body[from + open..html.start];
    let tag = scraper::Html::parse_fragment(&format!("{before}{}", &body[html.end..to]));
    let frame = tag.root_element().child_elements().next();
    frame.is_some_and(|frame| crate::scanning::live_code::is_shut_frame(frame.value()))
}

/// Whether the value at `at` starts the address in `html`, and may bring a scheme.
fn starts_address(body: &str, html: &Segment, at: usize, (element, name): (&str, &str)) -> bool {
    mining::is_url_like_attribute(name)
        && !is_inert_address(element, name)
        && !is_in_shut_frame(body, html, element)
        && body[html.start..at].trim().is_empty()
}

/// An address whose answer runs: a value in it may be the name of a callback.
fn loads_script(element: &str, name: &str) -> bool {
    element.eq_ignore_ascii_case("script") && mining::is_url_like_attribute(name)
}

/// The quote that ends the string at the end of the script `before` a value. `None` in
/// code, and in a template literal, which a `${` is enough for.
fn way_out_of_string(before: &str) -> Option<WayOut> {
    match crate::payload::js_breakout::enclosing_js_quote(before)? {
        '"' => Some(WayOut::StringDoubleQuote),
        '\'' => Some(WayOut::StringSingleQuote),
        _ => None,
    }
}

/// [`ways_out_of_all`] for a `script` that is a response of its own.
pub(super) fn ways_out_of_strings(script: &str) -> Option<WaysOut> {
    let open = crate::scanning::markers::open_marker();
    let mut all = WaysOut::default();
    let (mut from, mut copies) = (0, 0);
    while let Some(at) = find_ascii_ci(&script[from..], open).map(|at| from + at) {
        copies += 1;
        if copies > MAX_COPIES {
            return None;
        }
        all.add(way_out_of_string(&script[..at])?.into());
        from = at + open.len();
    }
    (copies > 0).then_some(all)
}

/// Without what nothing gets out of the value at `at` in `html`. `None` where a
/// payload can do without: code runs as it is, and markup in some attributes too.
fn ways_out(body: &str, html: &Segment, at: usize) -> Option<WaysOut> {
    let one = |way: WayOut| Some(way.into());
    match &html.kind {
        SegmentKind::Text => one(WayOut::Tag),
        SegmentKind::Comment => {
            let before = &body[html.start..at];
            Some(WaysOut {
                empty_comment: before.is_empty() || before.ends_with(['-', '!']),
                ..WayOut::Gt.into()
            })
        }
        SegmentKind::RawText {
            element, open_tag, ..
        } => {
            let runs = element.eq_ignore_ascii_case("script")
                && crate::scanning::js_context_verify::open_tag_is_javascript(open_tag);
            let is_open = |name: &&str| name.eq_ignore_ascii_case(element);
            let bit = RAW_TEXT_ELEMENTS.iter().position(is_open)?;
            let mut ways = WaysOut {
                elements: 1 << bit,
                ..WayOut::EndTag.into()
            };
            if !runs {
                return Some(ways);
            }
            ways.add(way_out_of_string(&body[html.start..at])?.into());
            Some(ways)
        }
        SegmentKind::AttrValue { element, name }
            if !runs_its_value(element, name)
                && !loads_script(element, name)
                && !starts_address(body, html, at, (element, name)) =>
        {
            let before = &body[html.start..at];
            let is_address = mining::is_url_like_attribute(name);
            // The quotes of its script are none of the page, and may be references.
            if is_address && mining::attribute_holds_script(name, &decode_html_entities(before)) {
                return None;
            }
            let mut ways = match body.as_bytes().get(html.start.checked_sub(1)?) {
                Some(b'"') => WayOut::DoubleQuote.into(),
                Some(b'\'') => WayOut::SingleQuote.into(),
                _ => WaysOut::from(WayOut::White).with(WayOut::ValueGt.into()),
            };
            ways.in_address = is_address
                && !is_inert_address(element, name)
                && !before.contains(['?', '#'])
                && !is_in_shut_frame(body, html, element);
            Some(ways)
        }
        _ => None,
    }
}

/// [`mining::detect_inert_closer`] for the copies that something gets out of. If
/// there are none, for all: a payload that the server decodes may still get out.
pub(super) fn inert_closer(body: &str) -> Option<String> {
    let marker = crate::scanning::markers::open_marker();
    let lower;
    let body = match body.contains(marker) {
        true => body,
        // A page may write every value in capitals.
        false => {
            lower = body.to_ascii_lowercase();
            &lower
        }
    };
    let open = without_shut_copies(body).filter(|open| open.contains(marker));
    mining::detect_inert_closer(open.as_deref().unwrap_or(body), marker)
}

/// `body` without the markers of the copies that nothing gets out of, an escaped
/// one beside a raw one say. `None` if there are more copies than are looked at.
fn without_shut_copies(body: &str) -> Option<String> {
    let (open, close) = (
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker(),
    );
    let mut out = String::with_capacity(body.len());
    let (mut done, mut copies) = (0, 0);
    for html in segments(body) {
        for (at, _) in body[html.start..html.end].match_indices(open) {
            copies += 1;
            if copies > MAX_COPIES {
                return None;
            }
            let (at, from) = (html.start + at, html.start + at + open.len());
            let is_shut = html.kind != SegmentKind::Unparsed
                && body[from..].split_once(close).is_some_and(|(segment, _)| {
                    let is_open = || open_context(body, &html, at, segment, Shown::Probe);
                    !segment.contains(open) && is_open().is_none()
                });
            if is_shut {
                out.push_str(&body[done..at]);
                done = from;
            }
        }
    }
    out.push_str(&body[done..]);
    Some(out)
}

/// What tells the page of one request from that of another with the same probe: the
/// places that show it, what is left of it there, and the scripts. Texts and numbers are
/// left out, since each page of a shop has its own.
pub(super) fn page_traits(body: &str) -> BTreeSet<u64> {
    use crate::scanning::js_context_verify::open_tag_is_javascript;
    let (open, close) = (
        crate::scanning::markers::open_marker(),
        crate::scanning::markers::close_marker(),
    );
    // The special characters between the markers may break the markup.
    let mut page = String::with_capacity(body.len());
    let mut rest = body;
    let mut shown = BTreeSet::new();
    while let Some(at) = find_ascii_ci(rest, open) {
        page.push_str(&rest[..at]);
        page.push_str(open);
        rest = &rest[at + open.len()..];
        let near = &rest[..rest.floor_char_boundary(MAX_PROBE_ECHO)];
        if let Some(end) = find_ascii_ci(near, close) {
            shown.insert(&rest[..end]);
            rest = &rest[end + close.len()..];
        }
    }
    page.push_str(rest);

    let mut traits: BTreeSet<u64> = shown.iter().map(|text| hash_of(("shown", text))).collect();
    for html in segments(&page) {
        let text = &page[html.start..html.end];
        let is_shown = text.contains(open);
        match &html.kind {
            SegmentKind::RawText {
                element, open_tag, ..
            } => {
                if element.eq_ignore_ascii_case("script") && open_tag_is_javascript(open_tag) {
                    traits.insert(hash_of(names_in_script(text)));
                }
                if is_shown {
                    traits.insert(hash_of(element));
                }
            }
            SegmentKind::AttrValue { element, name } => {
                if element.eq_ignore_ascii_case("script") && name.eq_ignore_ascii_case("src") {
                    let path = text.split(['?', '#']).next().unwrap_or(text);
                    traits.insert(hash_of(("script", path)));
                } else if is_shown {
                    traits.insert(hash_of((element, name)));
                }
            }
            SegmentKind::Text if is_shown => {
                let tag = page[..html.start].rsplit('<').next().unwrap_or_default();
                let mut words = tag.split(|c: char| !c.is_ascii_alphanumeric() && c != '/');
                traits.insert(hash_of(("in", words.next())));
            }
            SegmentKind::Comment if is_shown => {
                traits.insert(hash_of("<!--"));
            }
            _ => {}
        }
    }
    traits
}

/// The hash of `page` without what may be new in every answer: the words with a digit in
/// them, as a page of a refusal has the number of the incident. A marker is none of them.
pub(super) fn page_hash(page: &str) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    let is_in_word = |b: &u8| b.is_ascii_alphanumeric();
    for word in page
        .as_bytes()
        .chunk_by(|a, b| is_in_word(a) && is_in_word(b))
    {
        let is_new = word.iter().any(u8::is_ascii_digit) && {
            let has = |marker| find_ascii_case_insensitive(word, 0, marker).is_some();
            !has(b"dlx") && !has(b"xld")
        };
        if !is_new {
            hasher.write(word);
        }
    }
    hasher.finish()
}

pub(super) fn hash_of(it: impl Hash) -> u64 {
    let mut hasher = std::hash::DefaultHasher::new();
    it.hash(&mut hasher);
    hasher.finish()
}

/// Longest echo of the active probe that [`page_traits`] looks for.
const MAX_PROBE_ECHO: usize = 512;

/// The names in a script: no strings and nothing with a digit in it, which may be
/// new in every answer.
fn names_in_script(js: &str) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    let bytes = js.as_bytes();
    let is_name = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$');
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let start = at;
        at += 1;
        if matches!(byte, b'"' | b'\'') {
            while let Some(&inner) = bytes.get(at) {
                at += if inner == b'\\' { 2 } else { 1 };
                if inner == byte || inner == b'\n' {
                    break;
                }
            }
        } else if is_name(&byte) {
            at += bytes[at..].iter().take_while(|b| is_name(b)).count();
            let name = &js[start..at];
            let is_value = matches!(name, "true" | "false" | "null" | "undefined");
            if !is_value && !name.bytes().any(|b| b.is_ascii_digit()) {
                names.insert(name);
            }
        }
    }
    names
}

/// Whether the value of this attribute is code or markup, or sets another one.
fn runs_its_value(element: &str, name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    let is_directive = name.starts_with([':', '@', '[', '(', '*'])
        || ["v-", "x-", "ng-"]
            .iter()
            .any(|start| name.starts_with(start));
    is_directive
        || mining::is_event_handler_attribute(&name)
        || matches!(&*name, "srcdoc" | "innerhtml" | "data-bind")
        || ["set", "animate"]
            .iter()
            .any(|e| element.eq_ignore_ascii_case(e))
}

/// Whether a copy of `marker` stands in the value of an attribute, so that references in it
/// are decoded before anything reads it.
pub(crate) fn is_in_attribute(body: &str, marker: &str) -> bool {
    segments(body).any(|html| {
        let is_value = matches!(html.kind, SegmentKind::AttrValue { .. });
        is_value && body[html.start..html.end].contains(marker)
    })
}

/// Whether an escaped payload does nothing wherever `body` has `marker`: it is all
/// text, comments and attributes that are no URL and run nothing.
pub(crate) fn are_plain_text(body: &str, marker: &str) -> bool {
    are_plain(body, marker, false, |_, _| false)
}

/// [`are_plain_text`] for a `marker` that spells every sign another way, `as_references` or
/// percent-encoded. Neither ends a value, and an address needs its scheme in plain text. The
/// name of a tag or an attribute has its references as they are.
pub(crate) fn are_undecoded(body: &str, marker: &str, as_references: bool) -> bool {
    let is_whole = !marker.contains(|c: char| c.is_ascii_whitespace() || c == '>');
    are_plain(
        body,
        marker,
        as_references && is_whole,
        |html, before| match &html.kind {
            SegmentKind::RawText { .. } => as_references,
            SegmentKind::AttrValue { element, name } => {
                is_whole
                    && !runs_its_value(element, name)
                    && !mining::attribute_holds_script(name, before)
            }
            _ => false,
        },
    )
}

/// Whether every copy of `marker` is in plain text, `in_names` if that is allowed, or in a
/// segment that `is_other_way`: it gets what stands before the first copy there.
fn are_plain(
    body: &str,
    marker: &str,
    in_names: bool,
    is_other_way: impl Fn(&Segment, &str) -> bool,
) -> bool {
    let mut copies = body.match_indices(marker).map(|(at, _)| at).peekable();
    let is_there = copies.peek().is_some();
    // Whether one is in a tag, as the name of an attribute say.
    let mut in_name = false;
    for html in segments(body) {
        while copies.next_if(|at| *at < html.start).is_some() {
            in_name = true;
        }
        let is_inside = |at: &usize| at + marker.len() <= html.end;
        let Some(first) = copies.next_if(is_inside) else {
            continue;
        };
        while copies.next_if(is_inside).is_some() {}
        let is_plain = match &html.kind {
            SegmentKind::Text | SegmentKind::Comment => true,
            SegmentKind::RawText { element, .. } => !["script", "style"]
                .iter()
                .any(|e| element.eq_ignore_ascii_case(e)),
            // A space ends one without quotes, and an animation sets another one.
            SegmentKind::AttrValue { element, name } => {
                let before = html.start.checked_sub(1).map(|at| body.as_bytes()[at]);
                matches!(before, Some(b'"' | b'\''))
                    && !runs_its_value(element, name)
                    && !mining::is_url_like_attribute(name)
            }
            SegmentKind::Unparsed => false,
        };
        if !is_plain && !is_other_way(&html, &body[html.start..first]) {
            return false;
        }
    }
    in_name |= copies.next().is_some();
    is_there && (in_names || !in_name)
}

/// Whether the script `before` a value leaves no string open. The nearest quote may
/// say otherwise: in `a='1\', b='@'` it is the one that ends the string.
fn is_in_code(before: &str) -> bool {
    crate::payload::js_breakout::enclosing_js_quote(before).is_none()
}

/// The context of the copy at `at`, if the characters that lead out of it came
/// back unchanged in `segment`, with a rank (lower is more direct).
fn open_context(
    body: &str,
    html: &Segment,
    at: usize,
    segment: &str,
    shown: Shown,
) -> Option<(u8, InjectionContext)> {
    let quote_of = |delim: &DelimiterType| match delim {
        DelimiterType::SingleQuote => '\'',
        DelimiterType::DoubleQuote => '"',
        _ => '`',
    };
    let (rank, context, open) = match &html.kind {
        SegmentKind::Text => (3, InjectionContext::Html(None), segment.contains('<')),
        SegmentKind::Comment => (
            3,
            InjectionContext::Html(Some(DelimiterType::Comment)),
            shown.leaves_comment(&body[html.start..at], segment),
        ),
        SegmentKind::RawText {
            element, open_tag, ..
        } => {
            let (before, after) = (&body[html.start..at], &body[at..html.end]);
            let end_tag = shown.ends_element(segment, element);
            if element.eq_ignore_ascii_case("script")
                && crate::scanning::js_context_verify::open_tag_is_javascript(open_tag)
            {
                let delim = mining::quote_around(before, after);
                let out = is_in_code(before)
                    || delim
                        .as_ref()
                        .is_none_or(|d| shown.ends_string(segment, quote_of(d)));
                (1, InjectionContext::Javascript(delim), out || end_tag)
            } else if element.eq_ignore_ascii_case("style") {
                let delim = mining::quote_around(before, after);
                (1, InjectionContext::Css(delim), end_tag)
            } else {
                (3, InjectionContext::Html(None), end_tag)
            }
        }
        SegmentKind::AttrValue { element, name } => {
            let quote = match body.as_bytes().get(html.start.checked_sub(1)?) {
                Some(b'"') => Some(DelimiterType::DoubleQuote),
                Some(b'\'') => Some(DelimiterType::SingleQuote),
                _ => None,
            };
            let ends_value = quote.as_ref().is_none_or(|q| segment.contains(quote_of(q)));
            // The browser decodes the attribute before it compiles it.
            let decode = decode_html_entities;
            let before = decode(&body[html.start..at]);
            if mining::attribute_holds_script(name, &before) {
                // The value may have ended the attribute, and with it the string.
                let delim = mining::quote_around(&before, &decode(&body[at..html.end]))
                    .or_else(|| mining::open_quote(&before));
                let out = is_in_code(&before)
                    || delim
                        .as_ref()
                        .is_none_or(|d| shown.ends_string(&decode(segment), quote_of(d)));
                let context = match ends_value && !out {
                    true => InjectionContext::Attribute(quote),
                    false => InjectionContext::Javascript(delim),
                };
                (2, context, out || ends_value)
            } else if mining::is_url_like_attribute(name) {
                // Percent-encoded, a `:` ends no scheme.
                let brings_scheme = starts_address(body, html, at, (element, name))
                    && decode(segment).contains(':');
                (
                    2,
                    InjectionContext::AttributeUrl(quote),
                    brings_scheme || ends_value,
                )
            } else {
                (2, InjectionContext::Attribute(quote), ends_value)
            }
        }
        SegmentKind::Unparsed => return None,
    };
    open.then_some((rank, context))
}

/// A `/` that is not written `\/`.
fn raw_slash(segment: &str) -> bool {
    segment
        .match_indices('/')
        .any(|(at, _)| !segment[..at].ends_with('\\'))
}

/// Whether `quote`, or `\` and `quote`, ends a JS string for the server that
/// turned the probe into `segment`. The probe has a `\` in front of its `'`.
pub(super) fn closes_js_string(segment: &str, quote: char) -> bool {
    let Some(at) = segment.find(quote) else {
        return false;
    };
    let slashes = segment[..at]
        .bytes()
        .rev()
        .take_while(|b| *b == b'\\')
        .count();
    match quote {
        // `\'` as sent, `\\'` with one of the two escaped, `\\\'` with both.
        '\'' => slashes < 3,
        // Escaped, which `\"` undoes unless the backslash is escaped as well.
        _ => slashes % 2 == 0 || !segment.contains("\\\\"),
    }
}

/// Whether `quote` is in `segment` with nothing that escapes it.
fn ends_js_string(segment: &str, quote: char) -> bool {
    let mut is_escaped = false;
    segment.chars().any(|c| {
        let ends = c == quote && !is_escaped;
        is_escaped = c == '\\' && !is_escaped;
        ends
    })
}

#[cfg(test)]
mod tests;
