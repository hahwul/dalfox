//! What a blocking WAF refuses, learned per parameter, so that payloads already
//! known to be refused are not sent.
//!
//! Signature rules are monotone: text added around a refused piece does not make
//! it pass. So once a WAF blocks payloads of a parameter that answers a harmless
//! value normally, a few probes ask which pieces of the payloads still to be sent
//! are refused on their own ([`RefusedToken`]), and payloads containing one are
//! left out. Payloads in an encoding the server demonstrably leaves as it is
//! ([`Family`]) are left out as well, WAF or not.
//!
//! A filter of the application that drops a value for a word in it, removes the word
//! or escapes the value for it is learned the same way ([`FilterCheck`]): to come
//! back changed is to be refused. Only words are learned then. A character that the
//! filter changes may be of no matter to the payload.
//!
//! What keeps a bypass from being lost:
//! * A token is learned from two refusals with an accepted harmless value of the
//!   same length between them. It covers only what was proven: the exact bytes
//!   (other letter cases only when a case-scrambled form was refused too), no
//!   deeper in the value and in no longer a value than probed.
//! * Of the payloads left out, every one with a piece not sent before goes out
//!   anyway, and so does every [`SAMPLE_EVERY`]th. One that gets through drops the
//!   token and puts back what was left out because of it.
//! * Refused harmless text means a rate limit or a ban: nothing is learned.
//!
//! What is not monotone is a rule with an exemption. One that hangs on a single
//! piece or on two neighbours is found by the first payload that has them; one
//! that takes two known pieces far apart only by the regular sample.

use super::*;
use crate::parameter_analysis::copies::are_undecoded;
use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::ops::Range;
use std::sync::LazyLock;

/// Refused payloads that no known token explains before probes are spent. A
/// weaker WAF is usually past by then.
const REFUSALS_BEFORE_PROBING: u32 = 10;
/// Probes one parameter may cost, harmless ones included.
const MAX_PROBES: usize = 24;
/// Tokens tried together, between two harmless values.
const TOKENS_PER_ROUND: usize = 5;
/// Unsent payloads a token must occur in to be worth its probes.
const MIN_COVERAGE: usize = 12;
/// Every how many left-out payloads one is sent anyway.
const SAMPLE_EVERY: u64 = 50;
/// Unchanged echoes that show the server does not undo an encoding.
const FAMILY_PROOFS: u32 = 3;
/// Rounds that may end in a refused harmless value before learning stops.
const MAX_ABORTS: u32 = 2;
/// Unsent payloads looked at when choosing tokens, spread over the whole list.
const CANDIDATE_SAMPLE: usize = 1500;
/// Accepted payloads kept as evidence of what is not refused.
const MAX_ACCEPTED: usize = 256;
/// Longest value probed. A payload past it is always sent.
const MAX_PROBE_LEN: usize = 1024;
/// How far behind a value its sentinel is, whatever it was escaped to.
const LONGEST_ESCAPE: usize = 16;
/// Pieces joined into one token at most.
const MAX_TOKEN_PIECES: usize = 4;

/// A handler that does not exist. What refuses it refuses all of them, but for those with a
/// longer name: the rule may count. A list has too many names to ask for each.
const ANY_HANDLER: &str = "onqzvwkjqzvwkjqzvw=";

/// Where the handlers in `text` are that [`ANY_HANDLER`] stands for.
fn handlers(text: &str) -> impl Iterator<Item = Range<usize>> {
    static HANDLER: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"(?i)\b(on[a-z]{3,16}=)").expect("a valid pattern"));
    HANDLER.find_iter(text).map(|handler| handler.range())
}

/// What one answer says about the value sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    Refused,
    Accepted,
    /// An application error, or a request that never left: no evidence.
    Unknown,
}

/// Why a payload is not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Skip {
    Refused,
    /// `reflected` when the DOM phase would have counted its echo.
    Undecoded {
        reflected: bool,
    },
}

/// How to tell from a page that the application's own filter changed a value.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FilterCheck {
    /// Goes with every probe: what a filter would escape if the word before it made it
    /// do so, and lets through otherwise.
    sentinel: &'static str,
    /// The characters that come back as they are sent.
    passes: Vec<char>,
}

impl FilterCheck {
    /// `None` where a changed value may run all the same, as in a script, and where
    /// nothing can be told.
    fn new(param: &Param) -> Option<Self> {
        use crate::parameter_analysis::{DelimiterType, InjectionContext as Ctx};
        let passes = param.filter.as_ref()?.allowed.clone();
        let sentinel = match param.injection_context.as_ref()? {
            Ctx::Html(_) => "<q7z>",
            Ctx::Attribute(delimiter) | Ctx::AttributeUrl(delimiter) => match delimiter {
                Some(DelimiterType::DoubleQuote) => "\"q7z",
                Some(DelimiterType::SingleQuote) => "'q7z",
                _ => "q7z",
            },
            _ => return None,
        };
        let is_plain = !param.case_folded
            && param.length_limit.is_none()
            && param.pre_encoding.is_none()
            && param.pre_encoding_pipeline.is_none();
        let first = sentinel.chars().next()?;
        (is_plain && (first == 'q' || passes.contains(&first))).then_some(Self { sentinel, passes })
    }

    /// Whether a word is missing from `text` on the page, or something was done to it
    /// that characters like these do not bring about. Another case is no change: a page
    /// may write every value in lowercase.
    fn is_changed(&self, text: &str, body: &str) -> bool {
        if body.contains(text) {
            return false;
        }
        let (text, body) = (&text.to_ascii_lowercase(), &body.to_ascii_lowercase());
        if body.contains(text) {
            return false;
        }
        if shape_proof::whole_copies(body, text) == 0 {
            return true;
        }
        // Up to the first word: `<svg`, `"><img`, `" on`.
        let word = |c: char| c.is_ascii_alphanumeric();
        let start = text.find(word).unwrap_or(text.len());
        let end = text[start..]
            .find(|c| !word(c))
            .map_or(text.len(), |n| start + n);
        let lead_passes = text[..start]
            .chars()
            .all(|c| c == ' ' || self.passes.contains(&c));
        start > 0 && lead_passes && !body.contains(&text[..end])
    }

    /// What became of `value` with the sentinel behind it, but for white space, case, and a
    /// `\` that the page puts before a quote: it escapes nothing in HTML.
    fn verdict(&self, value: &str, body: &str) -> Verdict {
        let probe = format!("{value}{}", self.sentinel);
        if body.contains(&probe) {
            return Verdict::Accepted;
        }
        let squeeze = |text: &str| -> String {
            let words = text.split(|c: char| c.is_ascii_whitespace() || c == '\\');
            words.map(str::to_ascii_lowercase).collect()
        };
        let (body, value) = (squeeze(body), squeeze(value));
        if body.contains(&squeeze(&probe)) {
            return Verdict::Accepted;
        }
        // A copy that lost the sentinel alone has another filter than the one it is for.
        let lost_it = |(at, _): (usize, &str)| {
            let behind = body[at + value.len()..].chars().take(LONGEST_ESCAPE);
            !behind.collect::<String>().contains("q7z")
        };
        match body.match_indices(&value).any(lost_it) {
            true => Verdict::Unknown,
            false => Verdict::Refused,
        }
    }

    /// Whether a probe with `text` in it says nothing of a value without a `>`.
    fn closes(&self, text: &str) -> bool {
        self.sentinel.contains('>') && text.contains('<') && !text.contains('>')
    }
}

/// A piece of text the WAF refused on its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RefusedToken {
    /// Lowercase when `any_case`.
    text: String,
    any_case: bool,
    /// Most text in front of it, and longest value, it was refused with.
    depth: usize,
    len: usize,
    /// It starts a tag, and was refused with a `>` behind it. A filter for whole tags
    /// takes one that has none.
    closed: bool,
}

impl RefusedToken {
    fn covers(&self, value: &Value) -> bool {
        value.len() <= self.len
            && self.places(value).first().is_some_and(|place| {
                wire_len(&value.text[..place.start]) <= self.depth
                    && (!self.closed || value.text[place.end..].contains('>'))
            })
    }

    fn is_any_handler(&self) -> bool {
        self.text.ends_with(ANY_HANDLER)
    }

    /// Where it is in `value`.
    fn places(&self, value: &Value) -> Vec<Range<usize>> {
        // Lowercasing ASCII keeps every byte offset.
        let haystack = match self.any_case {
            true => value.lower(),
            false => &value.text,
        };
        match self.text.strip_suffix(ANY_HANDLER) {
            Some(left) => handlers(haystack)
                .filter(|name| {
                    let is_lower = !haystack[name.clone()].contains(char::is_uppercase);
                    is_lower && haystack[..name.start].ends_with(left)
                })
                .collect(),
            None => {
                let found = haystack.match_indices(&self.text);
                found.map(|(at, text)| at..at + text.len()).collect()
            }
        }
    }
}

/// A payload as the first URL-decoding leaves it, which is what a rule reads.
struct Value<'a> {
    text: Cow<'a, str>,
    lower: std::cell::OnceCell<String>,
}

impl<'a> Value<'a> {
    /// A query value keeps the `%XX` a payload already carries, so `%3Csvg` and
    /// `<svg` are one request. Everywhere else `%` is a character like any other.
    /// `None` when that does not give text: such a payload is always sent.
    fn new(param: &Param, payload: &'a str) -> Option<Self> {
        let text = if percent_passes_through(param) {
            urlencoding::decode(payload).ok()?
        } else {
            Cow::Borrowed(payload)
        };
        Some(Self {
            text,
            lower: Default::default(),
        })
    }

    fn lower(&self) -> &str {
        self.lower.get_or_init(|| self.text.to_ascii_lowercase())
    }

    fn len(&self) -> usize {
        wire_len(&self.text)
    }
}

/// `text` with one name for all handlers.
fn with_any_handler(text: &str) -> Value<'static> {
    let mut out = String::with_capacity(text.len());
    let mut from = 0;
    for name in handlers(text) {
        out.push_str(&text[from..name.start]);
        out.push_str(ANY_HANDLER);
        from = name.end;
    }
    out.push_str(&text[from..]);
    Value {
        text: Cow::Owned(out),
        lower: Default::default(),
    }
}

pub(super) fn percent_passes_through(param: &Param) -> bool {
    param.location == crate::parameter_analysis::Location::Query
        && param.pre_encoding.is_none()
        && param.pre_encoding_pipeline.is_none()
}

/// `payload` as a filter gets to see it (see [`Value::new`]).
pub(super) fn as_it_arrives<'a>(param: &Param, payload: &'a str) -> Cow<'a, str> {
    Value::new(param, payload).map_or(Cow::Borrowed(payload), |value| value.text)
}

/// The payload that arrives as `text`: the inverse of [`Value::new`].
fn payload_for(param: &Param, text: &str) -> String {
    if percent_passes_through(param) {
        text.replace('%', "%25")
    } else {
        text.to_string()
    }
}

/// Upper bound for the length of `text` however a rule measures it, percent-encoded
/// or not. Filler is letters and digits, one byte either way, so filler of this
/// length pushes a token at least as deep as `text` does.
fn wire_len(text: &str) -> usize {
    text.bytes()
        .map(|b| if b.is_ascii_alphanumeric() { 1 } else { 3 })
        .sum()
}

/// `n` harmless letters and digits that spell nothing.
fn filler(n: usize) -> String {
    "q7z3k9w5".chars().cycle().take(n).collect()
}

/// `text` in a letter case different from the one given and from all-lower and
/// all-upper, as far as its length allows.
fn scramble_case(text: &str) -> String {
    let mut upper = !text.starts_with(|c: char| c.is_ascii_uppercase());
    let mut out: String = text
        .chars()
        .map(|c| {
            if !c.is_ascii_alphabetic() {
                return c;
            }
            let c = if upper {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            upper = !upper;
            c
        })
        .collect();
    if out == text {
        out = text
            .chars()
            .map(|c| {
                if c.is_ascii_uppercase() {
                    c.to_ascii_lowercase()
                } else {
                    c.to_ascii_uppercase()
                }
            })
            .collect();
    }
    out
}

/// Split a value into the pieces rules are written about: tag openers, handler
/// attributes with their `=`, schemes, words, character references, percent
/// escapes, white space runs, and single characters for the rest.
fn pieces(text: &str) -> Vec<Range<usize>> {
    let bytes = text.as_bytes();
    let run = |from: usize, keep: fn(&u8) -> bool| {
        from + bytes[from..].iter().take_while(|b| keep(b)).count()
    };
    let word = |b: &u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$');
    let space = |b: &u8| b.is_ascii_whitespace() || *b == 0x0b;
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let end = match bytes[at] {
            b'<' => {
                let name = at + 1 + usize::from(matches!(bytes.get(at + 1), Some(b'/')));
                if bytes.get(name).is_some_and(u8::is_ascii_alphabetic) {
                    run(name, |b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'-' | b':')
                    })
                } else if matches!(bytes.get(at + 1), Some(b'!' | b'?')) {
                    run(at + 2, |b| *b == b'-')
                } else {
                    at + 1
                }
            }
            b'&' => {
                let mut end = run(at + 1, |b| b.is_ascii_alphanumeric() || *b == b'#');
                end += usize::from(end > at + 1 && bytes.get(end) == Some(&b';'));
                end
            }
            b'%' if bytes.len() > at + 2
                && bytes[at + 1].is_ascii_hexdigit()
                && bytes[at + 2].is_ascii_hexdigit() =>
            {
                at + 3
            }
            b if space(&b) => run(at, space),
            b if word(&b) => {
                let end = run(at, word);
                let after = run(end, space);
                if end - at > 3
                    && bytes[at..at + 2].eq_ignore_ascii_case(b"on")
                    && bytes.get(after) == Some(&b'=')
                {
                    after + 1
                } else {
                    end + usize::from(end - at > 2 && bytes.get(end) == Some(&b':'))
                }
            }
            _ => at + text[at..].chars().next().map_or(1, char::len_utf8),
        };
        out.push(at..end);
        at = end;
    }
    out
}

/// How likely a piece is to be what a rule looks for; `0` never asks about it.
fn suspicion(text: &str, piece: &Range<usize>) -> usize {
    let p = &text[piece.clone()];
    let Some(first) = p.bytes().next() else {
        return 0;
    };
    // The scan's own marker, and the attribute that carries it.
    let own = |t: &str| {
        t.starts_with(crate::scanning::markers::class_marker())
            || t.starts_with(crate::scanning::markers::id_marker())
    };
    if own(p)
        || text[piece.end..].strip_prefix('=').is_some_and(own)
        || first.is_ascii_digit()
        || first.is_ascii_whitespace()
        || first == 0x0b
    {
        0
    } else if p.len() > 1 && (first == b'<' || p.ends_with(['=', ':'])) {
        8
    } else if first.is_ascii_alphabetic() {
        // `src=`, `autofocus `: rules rarely care for what is no call or value.
        let plain = text[piece.end..].starts_with(|c: char| c == '=' || c.is_ascii_whitespace());
        if plain || p.len() < 4 { 1 } else { 8 }
    } else if p.len() > 1 {
        4
    } else {
        2
    }
}

fn hash_of(parts: impl Hash) -> u64 {
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    parts.hash(&mut hasher);
    hasher.finish()
}

/// Encodings only a server-side decoding step turns back into a payload.
/// `zwsp` alone is not one: it leaves quotes and brackets as they are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Family {
    /// Every character a `&#x003c;`-style reference.
    Entity,
    /// [`Self::Entity`] with zero padding, letters and digits left alone.
    PaddedEntity,
    /// [`Self::Entity`] with zero-width spaces between the references.
    SpacedEntity,
    Fullwidth,
    /// Percent-encoded this many times on top of the transport's own.
    Url(usize),
    /// In plain text, but for the `=` of its handlers. No browser takes a reference there.
    Equals,
}

/// The `=` of a handler as a payload spells it for a filter that takes it out.
const EQUALS_REFERENCE: &str = "&#61;";

/// Most percent-encoding rounds told apart.
const MAX_URL_ROUNDS: usize = 4;

impl Family {
    /// The family `value` is wholly encoded in, and what it encodes. Payloads
    /// that merely contain a reference or an escape belong to none.
    fn of(value: &str) -> Option<(Self, String)> {
        if value.contains(['<', '>', '"', '\'']) {
            let decoded = value.replace(EQUALS_REFERENCE, "=");
            let is_handler = decoded != value && with_reference(value).next().is_some();
            return is_handler.then_some((Self::Equals, decoded));
        }
        if value.contains('\u{200b}') {
            return match Self::of(&value.replace('\u{200b}', ""))? {
                (Self::Entity, decoded) => Some((Self::SpacedEntity, decoded)),
                _ => None,
            };
        }
        if value.starts_with("&#x") || value.contains("&#x00000") {
            let decoded = decode_html_entities(value);
            if crate::encoding::html_entity_encode(&decoded) == value {
                return Some((Self::Entity, decoded));
            }
            return (decoded != value
                && crate::encoding::html_entity_zero_padded_encode(&decoded) == value)
                .then_some((Self::PaddedEntity, decoded));
        }
        if value.contains('%') {
            let mut decoded = value.to_string();
            let mut rounds = 0;
            while rounds < MAX_URL_ROUNDS {
                match urlencoding::decode(&decoded) {
                    Ok(next) if next != decoded => decoded = next.into_owned(),
                    _ => break,
                }
                rounds += 1;
            }
            return (rounds > 0 && crate::encoding::repeat_url_encode(&decoded, rounds) == value)
                .then_some((Self::Url(rounds), decoded));
        }
        let wide = |c: char| ('\u{ff01}'..='\u{ff5e}').contains(&c);
        if !value.contains(wide) || value.contains(|c: char| c.is_ascii_graphic()) {
            return None;
        }
        let decoded = value
            .chars()
            .map(|c| match wide(c) {
                true => char::from_u32(c as u32 - 0xff01 + 0x21).unwrap_or(c),
                false => c,
            })
            .collect();
        Some((Self::Fullwidth, decoded))
    }

    fn slot(self) -> usize {
        match self {
            Self::Entity => 0,
            Self::PaddedEntity => 1,
            Self::SpacedEntity => 2,
            Self::Fullwidth => 3,
            Self::Url(rounds) => 3 + rounds,
            Self::Equals => 4 + MAX_URL_ROUNDS,
        }
    }

    /// The characters of `decoded` this family spells differently. A server that
    /// undoes it for some of them only is not caught by the others.
    fn encoded(self, decoded: &str) -> impl Iterator<Item = char> {
        decoded.chars().filter(move |c| match self {
            Self::Url(_) => !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | '.' | '~'),
            Self::PaddedEntity => !c.is_ascii_alphanumeric() && *c != ' ',
            Self::Entity | Self::SpacedEntity | Self::Fullwidth => true,
            Self::Equals => *c == '=',
        })
    }

    /// `body` hands `value` back exactly as sent, or escaped once more, where that does
    /// nothing, and nowhere decoded.
    fn echoed_undecoded(self, value: &str, decoded: &str, body: &str) -> bool {
        let (value, decoded) = match self {
            // The rest of it may come back in some other way.
            Self::Equals => match with_reference(value).next() {
                Some(name) => (name, name.replace(EQUALS_REFERENCE, "=")),
                None => return false,
            },
            _ => (value, decoded.to_string()),
        };
        let forms = written_forms(value);
        let Some(form) = forms.iter().find(|form| body.contains(form.as_str())) else {
            return false;
        };
        let as_references = !matches!(self, Self::Url(_));
        if self != Self::Fullwidth && !are_undecoded(body, form, as_references) {
            return false;
        }
        // Apart from those echoes, no layer on the way down to the payload.
        let rest = body.replace(form.as_str(), "");
        let unescaped = decode_html_entities(&rest);
        let mut layer = decoded;
        let mut layers = vec![layer.clone()];
        if let Self::Url(rounds) = self {
            for _ in 1..rounds {
                layer = crate::encoding::repeat_url_encode(&layer, 1);
                layers.push(layer.clone());
            }
        }
        !layers
            .iter()
            .any(|l| rest.contains(l.as_str()) || unescaped.contains(l.as_str()))
    }
}

/// Each handler in `value` with its [`EQUALS_REFERENCE`].
fn with_reference(value: &str) -> impl Iterator<Item = &str> {
    value
        .match_indices(EQUALS_REFERENCE)
        .filter_map(|(at, reference)| {
            let start = value[..at]
                .trim_end_matches(|c: char| c.is_ascii_alphabetic())
                .len();
            let is_handler = value[start..at]
                .get(..2)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("on"));
            is_handler.then(|| &value[start..at + reference.len()])
        })
}

/// Whether all of `payload` is in fullwidth characters.
pub(super) fn is_fullwidth(payload: &str) -> bool {
    !payload.is_ascii() && matches!(Family::of(payload), Some((Family::Fullwidth, _)))
}

/// Whether nothing but handlers could run in `payload`, and `body` has none of them: each is
/// spelled with a reference that is not decoded where it stands.
pub(super) fn is_dead_spelling(payload: &str, body: &str) -> bool {
    let Some((Family::Equals, decoded)) = Family::of(payload) else {
        return false;
    };
    let lower = payload.to_ascii_lowercase();
    let runs_otherwise = ["script", "data:"].iter().any(|word| lower.contains(word));
    !runs_otherwise
        && handlers(payload).next().is_none()
        && Family::Equals.echoed_undecoded(payload, &decoded, body)
}

/// `value` as a page may write it: as it is, escaped once more, and in one case.
fn written_forms(value: &str) -> Vec<String> {
    let with = |ampersand: &str| value.replace('&', ampersand);
    let encoded = urlencoding::encode(value);
    let mut forms = vec![value.to_string()];
    if value.contains('&') {
        forms.extend(["&amp;", "\\u0026", "&#38;", "&#038;", "&#x26;"].map(with));
    }
    forms.extend([value.to_ascii_uppercase(), value.to_ascii_lowercase()]);
    forms.extend([encoded.replace("%20", "+"), encoded.into_owned()]);
    forms
}

/// What is known about one [`Family`] on this parameter.
#[derive(Default)]
struct FamilyProof {
    /// Unchanged echoes seen.
    echoes: u32,
    /// Characters those echoes encoded.
    chars: HashSet<char>,
    /// The last of them counted as reflected.
    reflected: bool,
    /// An answer that was not an unchanged echo: the family stays in for good.
    kept: bool,
}

impl FamilyProof {
    fn covers(&self, family: Family, decoded: &str) -> bool {
        !self.kept
            && self.echoes >= FAMILY_PROOFS
            && family.encoded(decoded).all(|c| self.chars.contains(&c))
    }
}

/// See the module docs. One per parameter.
#[derive(Default)]
pub(crate) struct BlockLearner {
    tokens: Vec<RefusedToken>,
    families: [FamilyProof; 5 + MAX_URL_ROUNDS],
    on: bool,
    /// Blocking is established: payloads are refused, harmless text is not.
    engaged: bool,
    refusals: u32,
    /// Refusals no token covers, since the last round of probes.
    unexplained: u32,
    /// `unexplained` at which the next round is due.
    due_at: u32,
    probes: usize,
    aborts: u32,
    /// The first accepted payloads, and pieces accepted on their own.
    accepted: Vec<String>,
    accepted_pieces: HashSet<u64>,
    /// [`Self::features`] of the payloads sent.
    sent_features: HashSet<u64>,
    /// Payloads a token or a family covered, sent as a sample or not.
    covered: u64,
    /// Left out of the phase that is running, and of the reflection phase.
    left_out: Vec<Payload>,
    left_out_of_reflection: Vec<Payload>,
    /// A sample got through: something may have to be put back.
    disproved: bool,
    dropped: Vec<RefusedToken>,
    filter: Option<FilterCheck>,
}

impl BlockLearner {
    fn new(on: bool) -> Self {
        Self {
            on,
            due_at: REFUSALS_BEFORE_PROBING,
            ..Default::default()
        }
    }

    /// A round of probes is due.
    pub(crate) fn due(&self) -> bool {
        self.on
            && self.unexplained >= self.due_at
            && self.aborts < MAX_ABORTS
            && self.probes + 4 <= MAX_PROBES
    }

    /// Payloads may be left out, so every answer has to be looked at.
    pub(crate) fn engaged(&self) -> bool {
        let is_proven = |proof: &FamilyProof| !proof.kept && proof.echoes >= FAMILY_PROOFS;
        self.engaged || self.families.iter().any(is_proven)
    }

    fn family_of(param: &Param, value: &Value) -> Option<(Family, String)> {
        // With a recorded pre-encoding the server does decode something.
        if param.pre_encoding.is_some() || param.pre_encoding_pipeline.is_some() {
            return None;
        }
        let (family, decoded) = Family::of(&value.text)?;
        // An address may have its scheme in references.
        let is_address = matches!(
            param.injection_context,
            Some(crate::parameter_analysis::InjectionContext::AttributeUrl(_))
        );
        (!is_address || shape_proof::scheme_of(&decoded).is_none()).then_some((family, decoded))
    }

    /// Fold in the answer to a payload. `body` is the response text, when the
    /// caller has it; `reflected` as in `DomVerifyOutcome`.
    fn observe(
        &mut self,
        param: &Param,
        payload: &str,
        verdict: Verdict,
        body: Option<&str>,
        reflected: bool,
    ) {
        if !self.on {
            return;
        }
        let Some(value) = Value::new(param, payload) else {
            return;
        };
        if verdict == Verdict::Accepted
            && let Some(body) = body
        {
            self.observe_family(param, &value, body, reflected);
        }
        // Before the first refusal there is no WAF to learn about.
        if self.refusals == 0 && verdict != Verdict::Refused {
            return;
        }
        match verdict {
            Verdict::Unknown => {}
            Verdict::Refused => {
                self.refusals += 1;
                if !self.tokens.iter().any(|t| t.covers(&value)) {
                    self.unexplained += 1;
                }
            }
            Verdict::Accepted => {
                let (dropped, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut self.tokens)
                    .into_iter()
                    .partition(|t| t.covers(&value));
                self.tokens = kept;
                self.disproved |= !dropped.is_empty();
                self.dropped.extend(dropped);
                if self.accepted.len() < MAX_ACCEPTED {
                    self.accepted.push(value.text.clone().into_owned());
                }
            }
        }
    }

    /// Fold in a page that took `value`, if it is all in an encoding.
    fn observe_family(&mut self, param: &Param, value: &Value, body: &str, reflected: bool) {
        let Some((family, decoded)) = Self::family_of(param, value) else {
            return;
        };
        let proof = &mut self.families[family.slot()];
        if proof.kept {
            return;
        }
        if family.echoed_undecoded(&value.text, &decoded, body) {
            proof.echoes += 1;
            proof.reflected = reflected;
            proof.chars.extend(family.encoded(&decoded));
        } else {
            proof.kept = true;
            self.disproved |= proof.echoes >= FAMILY_PROOFS;
        }
    }

    fn cover(&self, param: &Param, value: &Value) -> Option<Skip> {
        if self.tokens.iter().any(|t| t.covers(value)) {
            return Some(Skip::Refused);
        }
        let (family, decoded) = Self::family_of(param, value)?;
        let proof = &self.families[family.slot()];
        proof.covers(family, &decoded).then_some(Skip::Undecoded {
            reflected: proof.reflected,
        })
    }

    /// The pieces, and pairs of neighbouring pieces, that make a payload
    /// different from others. Encoded variants repeat the shapes of the plain
    /// ones, so only their single pieces count.
    fn features(value: &Value) -> Vec<u64> {
        let (tag, text) = match Family::of(&value.text) {
            Some((family, decoded)) => (family.slot() + 2, Cow::Owned(decoded)),
            None if value.text.contains('\u{200b}') => {
                (1, Cow::Owned(value.text.replace('\u{200b}', "")))
            }
            None => (0, Cow::Borrowed(&*value.text)),
        };
        let pieces = pieces(&text);
        let mut out: Vec<u64> = pieces
            .iter()
            .map(|p| hash_of((tag, &text[p.clone()])))
            .collect();
        if tag == 0 {
            out.extend(
                pieces
                    .windows(2)
                    .map(|w| hash_of((tag, &text[w[0].start..w[1].end]))),
            );
        }
        out
    }

    /// Mark a payload as sent. `true` when it had a piece none before it had.
    fn note_sent(&mut self, value: &Value) -> bool {
        let before = self.sent_features.len();
        self.sent_features.extend(Self::features(value));
        self.sent_features.len() > before
    }

    /// [`Self::note_sent`] for what touches the refused tokens in the payload only.
    fn note_sent_near_token(&mut self, value: &Value) -> bool {
        let text = &*value.text;
        let pieces = pieces(text);
        let mut near = Vec::new();
        for token in self.tokens.iter().filter(|t| t.covers(value)) {
            for Range { start: at, end } in token.places(value) {
                let first = pieces.iter().position(|p| p.end > at).unwrap_or(0);
                let last = pieces.iter().position(|p| p.end >= end).unwrap_or(first);
                // One name is as good as another.
                let own = if token.is_any_handler() {
                    at..end
                } else {
                    end..at
                };
                let left = &text[pieces[first.saturating_sub(1)].start..own.start];
                let right = &text[own.end..pieces[(last + 1).min(pieces.len() - 1)].end];
                near.extend([hash_of(("left", left)), hash_of(("right", right))]);
            }
        }
        let before = self.sent_features.len();
        self.sent_features.extend(near);
        self.sent_features.len() > before
    }

    fn refuses_any_handler(&self, value: &Value) -> bool {
        let mut any = self.tokens.iter().filter(|t| t.is_any_handler());
        any.any(|t| t.covers(value))
    }

    /// Decide about the next payload of the list: `None` sends it.
    fn skip(&mut self, param: &Param, payload: &Payload) -> Option<Skip> {
        let value = Value::new(param, payload)?;
        let skip = self.cover(param, &value);
        let new = match skip {
            // What an undecoded payload spells out is of no matter.
            Some(Skip::Undecoded { .. }) => false,
            // Nor is what stands far from the word that a filter looks for.
            Some(Skip::Refused) if self.filter.is_some() => self.note_sent_near_token(&value),
            Some(Skip::Refused) if self.refuses_any_handler(&value) => {
                self.note_sent(&with_any_handler(&value.text))
            }
            _ => self.note_sent(&value),
        };
        let skip = skip?;
        self.covered += 1;
        if new || self.covered.is_multiple_of(SAMPLE_EVERY) {
            return None;
        }
        self.left_out.push(payload.clone());
        Some(skip)
    }

    /// After an answer disproved something: the payloads of this phase, and of
    /// the reflection phase before it, that no longer have a reason to be left
    /// out.
    fn take_restored(&mut self, param: &Param) -> (Vec<Payload>, Vec<Payload>) {
        if !std::mem::take(&mut self.disproved) {
            return Default::default();
        }
        let split = |list: Vec<Payload>, this: &Self| -> (Vec<Payload>, Vec<Payload>) {
            list.into_iter().partition(|p| {
                Value::new(param, p).is_none_or(|value| this.cover(param, &value).is_none())
            })
        };
        let (phase, still) = split(std::mem::take(&mut self.left_out), self);
        self.left_out = still;
        let (reflection, still) = split(std::mem::take(&mut self.left_out_of_reflection), self);
        self.left_out_of_reflection = still;
        (phase, reflection)
    }
}

/// A token to ask about.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Candidate {
    text: String,
    /// Characters it most often stands between.
    left: Option<char>,
    right: Option<char>,
    /// Learned on another parameter of this target.
    known: Option<RefusedToken>,
}

impl Candidate {
    /// The token together with its usual neighbours.
    fn in_context(&self) -> String {
        self.left
            .into_iter()
            .chain(self.text.chars())
            .chain(self.right)
            .collect()
    }
}

/// The unsent payloads a round of probes looks at.
struct Unsent<'a> {
    values: Vec<(Value<'a>, Vec<Range<usize>>)>,
    /// How many unsent payloads each of `values` stands for.
    weight: usize,
}

impl BlockLearner {
    fn unsent<'a>(&self, param: &Param, payloads: &'a [Payload]) -> Unsent<'a> {
        let weight = payloads.len().div_ceil(CANDIDATE_SAMPLE).max(1);
        let values = payloads
            .iter()
            .step_by(weight)
            .filter_map(|p| Value::new(param, p))
            .filter(|v| self.cover(param, v).is_none())
            // What an encoded variant spells out is hidden from a rule.
            .filter(|v| {
                !matches!(
                    Family::of(&v.text),
                    Some((Family::Fullwidth | Family::Entity | Family::Equals, _))
                )
            })
            .map(|v| {
                let pieces = pieces(&v.text);
                (v, pieces)
            })
            .collect();
        Unsent { values, weight }
    }

    /// Pick up to `count` tokens that together cover the most unsent payloads:
    /// tokens refused on another parameter first, then the pieces of the payloads
    /// themselves. Pieces that are fine alone are tried joined with their
    /// neighbours, for rules that want both.
    ///
    /// Also returns how deep and how long the probes have to be to speak for the
    /// payloads the tokens occur in.
    fn choose(
        &self,
        param: &Param,
        unsent: &[Payload],
        shared: &[RefusedToken],
        count: usize,
    ) -> (Vec<Candidate>, usize, usize) {
        let unsent = &self.unsent(param, unsent);
        let mut chosen: Vec<Candidate> = Vec::new();
        let mut open: Vec<bool> = vec![true; unsent.values.len()];
        let enough = |covered: usize| covered * unsent.weight >= MIN_COVERAGE;
        for token in shared {
            if chosen.len() == count {
                break;
            }
            if self.accepted_pieces.contains(&hash_of(token.text.as_str())) {
                continue;
            }
            // Whether it goes this deep here is for this parameter's probe to say.
            let anywhere = RefusedToken {
                depth: usize::MAX,
                len: usize::MAX,
                ..token.clone()
            };
            let hits: Vec<usize> = (0..open.len())
                .filter(|&i| open[i] && anywhere.covers(&unsent.values[i].0))
                .collect();
            if enough(hits.len()) {
                hits.iter().for_each(|&i| open[i] = false);
                chosen.push(Candidate {
                    text: token.text.clone(),
                    left: None,
                    right: None,
                    known: Some(token.clone()),
                });
            }
        }
        let with_handler: Vec<usize> = (0..open.len())
            .filter(|&i| open[i] && handlers(&unsent.values[i].0.text).next().is_some())
            .collect();
        if chosen.len() < count
            && enough(with_handler.len())
            && !self.accepted_pieces.contains(&hash_of(ANY_HANDLER))
        {
            with_handler.iter().for_each(|&i| open[i] = false);
            chosen.push(Candidate {
                text: ANY_HANDLER.to_string(),
                left: Some(' '),
                right: None,
                known: None,
            });
        }
        while chosen.len() < count {
            let mut score: HashMap<&str, (usize, usize)> = HashMap::new();
            for ((value, pieces), _) in unsent.values.iter().zip(&open).filter(|(_, open)| **open) {
                let text = &*value.text;
                let mut seen: HashSet<&str> = HashSet::new();
                let fine = |weight: usize, token: &str| {
                    weight == 0 || self.accepted_pieces.contains(&hash_of(token))
                };
                for from in 0..pieces.len() {
                    let mut weight = 0;
                    for to in from..pieces.len().min(from + MAX_TOKEN_PIECES) {
                        let last = suspicion(text, &pieces[to]);
                        if to > from && !fine(last, &text[pieces[to].clone()]) {
                            break;
                        }
                        weight = weight.max(last);
                        let token = &text[pieces[from].start..pieces[to].end];
                        if !fine(weight, token) {
                            if seen.insert(token) {
                                let entry = score.entry(token).or_default();
                                entry.0 += 1;
                                // Most rules look for one piece.
                                entry.1 += (weight << 6) >> (2 * (to - from));
                            }
                            break;
                        }
                    }
                }
            }
            let best = score
                .into_iter()
                .filter(|(token, (covered, _))| {
                    enough(*covered)
                        && (self.filter.is_none() || is_word(token))
                        && !chosen.iter().any(|c| c.text.eq_ignore_ascii_case(token))
                })
                // The text itself breaks ties, so a scan is repeatable.
                .max_by(|a, b| (a.1.1, a.1.0, b.0).cmp(&(b.1.1, b.1.0, a.0)))
                .map(|(token, _)| token.to_string());
            let Some(text) = best else { break };
            let mut around: HashMap<(Option<char>, Option<char>), usize> = HashMap::new();
            for (i, (value, _)) in unsent.values.iter().enumerate() {
                if open[i]
                    && let Some(at) = value.text.find(&text)
                {
                    open[i] = false;
                    let left = value.text[..at].chars().next_back();
                    let right = value.text[at + text.len()..].chars().next();
                    *around.entry((left, right)).or_default() += 1;
                }
            }
            let (left, right) = around
                .into_iter()
                .max_by_key(|&(sides, n)| (n, sides))
                .map(|(sides, _)| sides)
                .unwrap_or_default();
            chosen.push(Candidate {
                text,
                left,
                right,
                known: None,
            });
        }
        let (depth, len) = Self::reach(unsent, &chosen);
        (chosen, depth, len)
    }

    fn reach(unsent: &Unsent, candidates: &[Candidate]) -> (usize, usize) {
        let (mut depth, mut len) = (0, 0);
        for candidate in candidates {
            let token = candidate.text.to_ascii_lowercase();
            for (value, _) in &unsent.values {
                let at = match token.as_str() {
                    ANY_HANDLER => handlers(value.lower()).next().map(|name| name.start),
                    _ => value.lower().find(&token),
                };
                if let Some(at) = at {
                    let size = value.len();
                    if size <= MAX_PROBE_LEN {
                        depth = depth.max(wire_len(&value.text[..at]));
                        len = len.max(size);
                    }
                }
            }
        }
        (depth, len)
    }
}

fn is_word(token: &str) -> bool {
    token.bytes().filter(u8::is_ascii_alphabetic).count() >= 3
}

/// `middle` behind `depth` characters, in a value of at least `len`, with nothing
/// but letters and digits touching it.
fn embed(middle: &str, depth: usize, len: usize) -> String {
    let head = filler(depth.max(6));
    let rest = len.saturating_sub(head.len() + middle.len()).max(6);
    format!("{head}{middle}{}", filler(rest))
}

/// The part of a payload list to send next.
pub(crate) struct Batch {
    /// Indices of the payloads to send.
    pub(crate) picked: Vec<usize>,
    /// Where the search for the batch after this one starts.
    pub(crate) end: usize,
    /// Payloads passed over, and how many of them would have used up some of the
    /// phase's budget of inert echoes.
    pub(crate) skipped: usize,
    pub(crate) inert: u32,
    /// How many were passed over because they are known to be refused.
    pub(crate) refused: usize,
}

impl Batch {
    /// Nothing to send, and all payloads before `end` are done.
    pub(crate) fn done(end: usize) -> Self {
        Self {
            picked: Vec::new(),
            end,
            skipped: 0,
            inert: 0,
            refused: 0,
        }
    }
}

impl ScanWorkerCtx {
    /// Whether anything may be learned for `param`. Not when the operator asked
    /// for every payload or for no WAF handling, not under `--sxss` (its requests
    /// report no status), and not when a wrapper such as base64 hides from the
    /// probes what a rule sees.
    pub(crate) fn block_learner(&self, param: &Param) -> BlockLearner {
        use crate::encoding::pre_encoding::PreEncodingType;
        let transparent = param.pre_encoding_pipeline.is_none()
            && param.pre_encoding.as_deref().is_none_or(|name| {
                matches!(
                    PreEncodingType::parse(name),
                    Some(
                        PreEncodingType::DoubleUrl
                            | PreEncodingType::TripleUrl
                            | PreEncodingType::QuadUrl
                            | PreEncodingType::WafWindowPad
                    )
                )
            });
        BlockLearner {
            filter: FilterCheck::new(param),
            ..BlockLearner::new(
                transparent
                    && !self.args.deep_scan
                    && !self.args.sxss
                    && !self.args.only_custom_payload
                    && self.args.waf_bypass != "off",
            )
        }
    }

    /// What `status` says about the value sent. `harmless` is the status a
    /// harmless value gets, if known.
    fn block_verdict(
        &self,
        param: &Param,
        status: u16,
        block_page: bool,
        harmless: Option<u16>,
    ) -> Verdict {
        match status {
            _ if block_page => Verdict::Refused,
            // A header value may be one the client itself will not send.
            0 if param.location == crate::parameter_analysis::Location::Header => Verdict::Unknown,
            0 => Verdict::Refused,
            _ if harmless == Some(status) || (200..300).contains(&status) => Verdict::Accepted,
            403 | 406 | 429 | 503 => Verdict::Refused,
            // What an application answers to input it cannot handle. That is not
            // monotone: a lone `'` or `(` fails where a balanced pair does not.
            400 | 404 | 410 | 411 | 413 | 414 | 415 | 422 | 431 | 500 | 502 | 504 => {
                Verdict::Unknown
            }
            // Asked about before anything is learned; see `harmless_passes`.
            _ if harmless.is_some() || self.waf_active() => Verdict::Refused,
            _ => Verdict::Unknown,
        }
    }

    /// Fold the answer to a payload into what is known about the WAF.
    pub(crate) fn observe_answer(
        &self,
        param: &Param,
        payload: &str,
        status: u16,
        body: Option<&str>,
        reflected: bool,
        state: &mut ParamScanState,
    ) {
        if !state.learner.on {
            return;
        }
        let block_page = self.waf_active() && body.is_some_and(crate::waf::is_block_page);
        let mut verdict = self.block_verdict(param, status, block_page, state.harmless_status);
        if verdict == Verdict::Accepted
            && !reflected
            && let Some(filter) = &state.learner.filter
            && let Some(value) = Value::new(param, payload)
        {
            verdict = match body {
                Some(body) if filter.is_changed(&value.text, body) => Verdict::Refused,
                Some(_) => verdict,
                None => Verdict::Unknown,
            };
        }
        state
            .learner
            .observe(param, payload, verdict, body, reflected);
    }

    /// Send `values` and read the answers.
    async fn ask(
        &self,
        param: &Param,
        values: &[String],
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> Vec<(Verdict, u16)> {
        state.learner.probes += values.len();
        let mut out = Vec::with_capacity(values.len());
        for batch in values.chunks(self.request_concurrency()) {
            let sentinel = state.learner.filter.as_ref().map_or("", |f| f.sentinel);
            let answers = futures::future::join_all(batch.iter().map(|value| async move {
                let payload = payload_for(param, &format!("{value}{sentinel}"));
                self.fetch_reflection(param, &payload, waf_streak, false)
                    .await
            }))
            .await;
            out.extend(
                answers
                    .into_iter()
                    .zip(batch)
                    .map(|((_, body, status, ..), value)| {
                        let body = body.as_ref().map_or("", |body| body.text.as_str());
                        let page = self.waf_active() && crate::waf::is_block_page(body);
                        let verdict =
                            self.block_verdict(param, status, page, state.harmless_status);
                        let filter = state.learner.filter.as_ref();
                        match filter.filter(|_| verdict == Verdict::Accepted) {
                            Some(filter) => match filter.verdict(value, body) {
                                Verdict::Accepted => (verdict, status),
                                changed => (changed, 0),
                            },
                            None => (verdict, status),
                        }
                    }),
            );
        }
        out
    }

    /// Send one harmless value of `len`. `false` when it is refused as well.
    async fn harmless_passes(
        &self,
        param: &Param,
        len: usize,
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> bool {
        let value = [embed(" ", 6, len)];
        let answer = self.ask(param, &value, state, waf_streak).await;
        match (answer[0], state.harmless_status) {
            ((Verdict::Accepted, status), _) => {
                state.harmless_status.get_or_insert(status);
                true
            }
            // An endpoint that answers everything with a redirect or a 405.
            ((Verdict::Refused, status), None) if !matches!(status, 0 | 403 | 406 | 429 | 503) => {
                state.harmless_status = Some(status);
                true
            }
            _ => false,
        }
    }

    /// Ask what in `unsent` the WAF refuses, in rounds of a few tokens each.
    ///
    /// A round sends every token once the way payloads usually have it, then a
    /// harmless value, then the refused ones again: deep in a long value, in
    /// another letter case, touching nothing but letters and digits. A token
    /// refused in both forms is refused wherever it stands. One that is not is
    /// tried a third time together with its usual neighbours, which is what a
    /// rule such as `alert\(` or `<svg\s` needs. The round ends with a second
    /// harmless value; if either is refused, the round says nothing.
    pub(crate) async fn learn_refused_tokens(
        &self,
        param: &Param,
        sent: &[Payload],
        unsent: &[Payload],
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) {
        let probes_before = state.learner.probes;
        let tokens_before = state.learner.tokens.len();
        state.learner.fold_accepted(param);
        let passes = self.learning_rounds(param, unsent, state, waf_streak).await;
        if !passes {
            state.learner.aborts += 1;
            crate::dbg_log!(
                "WAF learning (param={}): harmless text is refused too, nothing learned from this round",
                param.name,
            );
        }
        let learner = &mut state.learner;
        for value in sent.iter().filter_map(|p| Value::new(param, p)) {
            learner.note_sent(&value);
        }
        learner.unexplained = 0;
        // At the end of a phase there may be nothing left to ask about. The next one has
        // other payloads.
        if !passes || learner.probes > probes_before + 1 {
            learner.due_at = learner.due_at.saturating_mul(4);
        }
        crate::dbg_log!(
            "WAF learning (param={}): {} probes, refused on their own: {:?}",
            param.name,
            learner.probes - probes_before,
            learner.tokens[tokens_before..]
                .iter()
                .map(|t| &t.text)
                .collect::<Vec<_>>(),
        );
    }

    /// `false` when a harmless value was refused.
    async fn learning_rounds(
        &self,
        param: &Param,
        unsent: &[Payload],
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> bool {
        if state.harmless_status.is_none() {
            if !self.harmless_passes(param, 24, state, waf_streak).await {
                return false;
            }
            state.learner.engaged = true;
        }
        while !self.cancelled() {
            // Two harmless values, and at least two probes per token.
            let room = MAX_PROBES.saturating_sub(state.learner.probes + 2) / 2;
            let shared = self
                .refused_tokens
                .lock()
                .map(|tokens| tokens.clone())
                .unwrap_or_default();
            let (candidates, depth, len) =
                state
                    .learner
                    .choose(param, unsent, &shared, room.min(TOKENS_PER_ROUND));
            if candidates.is_empty() {
                return true;
            }
            let (mut suspects, fresh): (Vec<_>, Vec<_>) =
                candidates.into_iter().partition(|c| c.known.is_some());
            let shallow: Vec<String> = fresh
                .iter()
                .map(|c| format!("{0} {1} {0}", filler(6), c.in_context()))
                .collect();
            let answers = self.ask(param, &shallow, state, waf_streak).await;
            for (candidate, (verdict, _)) in fresh.into_iter().zip(answers) {
                if verdict == Verdict::Refused {
                    suspects.push(candidate);
                } else {
                    state.learner.engaged |= verdict == Verdict::Accepted;
                    state.learner.not_refused(&candidate.text);
                    state.learner.not_refused(&candidate.in_context());
                }
            }
            if suspects.is_empty() {
                continue;
            }
            if !self.harmless_passes(param, len, state, waf_streak).await {
                return false;
            }
            state.learner.engaged = true;

            let deep: Vec<String> = suspects
                .iter()
                .map(|c| match &c.known {
                    Some(token) if !token.any_case => embed(&c.text, depth, len),
                    _ => embed(&scramble_case(&c.text), depth, len),
                })
                .collect();
            let answers = self.ask(param, &deep, state, waf_streak).await;
            let filter = state.learner.filter.clone();
            let closed = |text: &str| filter.as_ref().is_some_and(|f| f.closes(text));
            let mut round = Vec::new();
            for (candidate, (verdict, _)) in suspects.into_iter().zip(answers) {
                if verdict == Verdict::Refused {
                    let any_case = candidate.known.is_none_or(|t| t.any_case);
                    let text = if any_case {
                        candidate.text.to_ascii_lowercase()
                    } else {
                        candidate.text
                    };
                    round.push(RefusedToken {
                        closed: closed(&text),
                        text,
                        any_case,
                        depth,
                        len,
                    });
                    continue;
                }
                state.learner.not_refused(&candidate.text);
                if candidate.known.is_some() || state.learner.probes + 2 > MAX_PROBES {
                    continue;
                }
                let text = candidate.in_context();
                let probe = [embed(&text, depth, len)];
                if self.ask(param, &probe, state, waf_streak).await[0].0 == Verdict::Refused {
                    round.push(RefusedToken {
                        closed: closed(&text),
                        text,
                        any_case: false,
                        depth,
                        len,
                    });
                } else {
                    state.learner.not_refused(&text);
                }
            }
            if round.is_empty() {
                continue;
            }
            if !self.harmless_passes(param, len, state, waf_streak).await {
                return false;
            }
            if let Ok(mut shared) = self.refused_tokens.lock() {
                for token in &round {
                    let same =
                        |t: &RefusedToken| t.any_case == token.any_case && t.text == token.text;
                    if !shared.iter().any(same) {
                        shared.push(token.clone());
                    }
                }
            }
            state.learner.tokens.extend(round);
        }
        true
    }

    /// The next `size` payloads of `payloads[from..limit]` there is no reason to
    /// leave out.
    pub(crate) fn next_batch(
        &self,
        param: &Param,
        payloads: &[Payload],
        (from, limit): (usize, usize),
        size: usize,
        reflection_phase: bool,
        state: &mut ParamScanState,
    ) -> Batch {
        let ParamScanState {
            learner,
            repeats,
            dead_end,
            dom_reuse,
            ..
        } = state;
        let mut batch = Batch {
            picked: Vec::with_capacity(size),
            end: from,
            skipped: 0,
            inert: 0,
            refused: 0,
        };
        let mut repeated = 0;
        while batch.end < limit && batch.picked.len() < size {
            let skip = match learner.engaged() {
                true => learner.skip(param, &payloads[batch.end]),
                false => None,
            };
            let mut is_dead = || {
                let end = dead_end.as_mut();
                end.is_some_and(|end| end.leaves_out(&payloads[batch.end], &self.shapes))
            };
            match skip {
                // Its verdict is known.
                None if dom_reuse.contains_key(&payloads[batch.end]) => {
                    batch.picked.push(batch.end)
                }
                None if is_dead() => {
                    batch.skipped += 1;
                    repeated += 1;
                }
                None => match repeats.leaves_out(payloads, batch.end, &self.shapes) {
                    None => batch.picked.push(batch.end),
                    Some(repeat) => {
                        batch.skipped += 1;
                        repeated += 1;
                        batch.inert += u32::from(repeat.inert);
                    }
                },
                Some(why) => {
                    batch.skipped += 1;
                    if let Skip::Undecoded { reflected } = why {
                        batch.inert += u32::from(reflection_phase || reflected);
                    }
                }
            }
            batch.end += 1;
        }
        batch.refused = batch.skipped - repeated;
        if batch.skipped > 0 {
            // Not sent is not tested: the bars get shorter instead of fuller.
            for bar in self.pb.iter().chain(self.overall_pb.as_deref()) {
                bar.dec_length(batch.skipped as u64);
            }
            if let Some(stats) = &self.request_target().mutation_stats {
                stats.record_skipped(batch.refused as u64);
            }
        }
        batch
    }

    /// Put back what an answer showed was wrongly left out: this phase's payloads
    /// next in `payloads`, the reflection phase's there as well or, in the DOM
    /// phase, behind it. `true` when there was any.
    pub(crate) fn restore_left_out(
        &self,
        param: &Param,
        payloads: &mut Vec<Payload>,
        at: usize,
        reflection_phase: bool,
        state: &mut ParamScanState,
    ) -> bool {
        let (mut phase, reflection) = state.learner.take_restored(param);
        let dropped = std::mem::take(&mut state.learner.dropped);
        if !dropped.is_empty()
            && let Ok(mut shared) = self.refused_tokens.lock()
        {
            shared.retain(|t| !dropped.iter().any(|d| d.text == t.text));
        }
        let count = phase.len() + reflection.len();
        if count == 0 {
            return false;
        }
        crate::dbg_log!(
            "WAF learning (param={}): a sample got through, {} payloads put back",
            param.name,
            count,
        );
        if let Some(stats) = &self.request_target().mutation_stats {
            stats.record_restored(count as u64);
        }
        if reflection_phase {
            phase.extend(reflection);
        } else {
            state.late_reflection.extend(reflection);
        }
        self.resize_progress(0, phase.len());
        payloads.splice(at..at, phase);
        true
    }

    /// Close a phase and say what it did not send.
    pub(crate) fn end_learning_phase(
        &self,
        param: &Param,
        reflection: bool,
        learner: &mut BlockLearner,
    ) {
        let left_out = std::mem::take(&mut learner.left_out);
        if left_out.is_empty() {
            return;
        }
        crate::dbg_log!(
            "WAF learning (param={}): {} payloads left out of the {} phase, known to be refused or not decoded",
            param.name,
            left_out.len(),
            if reflection { "reflection" } else { "dom" },
        );
        if reflection {
            learner.left_out_of_reflection.extend(left_out);
        }
    }
}

impl BlockLearner {
    fn not_refused(&mut self, text: &str) {
        self.accepted_pieces.insert(hash_of(text));
    }

    /// Everything inside an accepted payload is not refused on its own.
    fn fold_accepted(&mut self, param: &Param) {
        for payload in std::mem::take(&mut self.accepted) {
            let pieces = pieces(&payload);
            for from in 0..pieces.len() {
                for to in from..pieces.len().min(from + MAX_TOKEN_PIECES) {
                    self.not_refused(&payload[pieces[from].start..pieces[to].end]);
                }
            }
        }
        for special in param.valid_specials.iter().flatten() {
            self.not_refused(special.encode_utf8(&mut [0; 4]));
        }
    }
}

#[cfg(test)]
mod tests;
