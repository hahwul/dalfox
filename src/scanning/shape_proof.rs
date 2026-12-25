//! Ends a phase early for a parameter whose characters all come back changed.
//!
//! A page that writes `<` as `&lt;`, `"` as `\"` or drops both cannot be
//! attacked with any payload, however it is spelled, as long as it treats one
//! character like the next. The bulk probe shows what happens to each character
//! and the context of every copy, which makes the parameter a candidate. It does
//! not show that the filter works character by character: an allow-list
//! sanitizer encodes a lone `<>` too and still passes one tag. So one payload of
//! every shape in the catalog is sent ([`shapes_of`]), and all of them have to
//! come back with every letter in place, in every copy that the page has of the
//! value, and nothing a payload could use. What is left then only combines the
//! same parts in another way.
//!
//! A filter that removes words leaves few payloads in one piece. Where the probe
//! has shown which character leads out of each copy ([`Outside`]), it is enough
//! that the page has no more of these than before. A filter in front of the page
//! refuses payloads whole, which says nothing about the page: those it takes speak
//! for the others, and the elements it never took are asked for by name.
//!
//! One exception at any point (a raw echo, a word that is gone where nothing else is
//! known) and the phase goes on with the rest of the catalog, in its order and on
//! the normal budget.

use super::check_dom_verification::payload_is_in_a_tag;
use super::check_reflection::decode_html_entities;
use super::markers;
use super::param_jobs::Payload;
use crate::parameter_analysis::{Outside, Sealed, WaysOut};
use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::{LazyLock, Mutex, PoisonError};

/// Payloads sent in catalog order before the samples. A filter that lets the
/// first requests pass, or the first match, shows it on more than one shape.
const FIRST_PAYLOADS: usize = 8;

/// Fewer letters and digits than this may be on the page by chance.
const MIN_SAMPLE_LETTERS: usize = 10;

/// How many of the shortest payloads that open a tag are samples whatever their
/// shape. The page may have a limit that the probe was too long for, and then the
/// first payloads are as well.
const SHORT_PAYLOADS: usize = 4;

/// The hashes of [`shapes_of`] for each payload. The parameters of a target share
/// most of their payloads, and working the shapes out costs more than all else
/// that a scan does for a parameter that a small page escapes.
#[derive(Default)]
pub(super) struct ShapeCache {
    shapes: Mutex<HashMap<Payload, Box<[u64]>>>,
    marks: Mutex<HashMap<Payload, Box<[MarkId]>>>,
}

/// A detail of a payload, and how many payloads with it are enough to know what a
/// filter does with it.
pub(super) type MarkId = (u64, u32);

/// The state of the proof for one phase.
#[derive(Default)]
pub(super) struct ShapeProof {
    pub(super) holds: bool,
    /// A payload got further than the probe.
    pub(super) refuted: bool,
    /// Where the samples end in the payload list.
    samples_end: usize,
    /// Which payloads before `samples_end` are there only for their shape.
    moved: Vec<bool>,
    /// How many answers said something.
    told: usize,
    /// How many of them had a character that leads out of the value's place, for a
    /// parameter of which that character is known ([`Outside`]).
    tested: usize,
    /// The elements in the payloads so far, and whether an answer to one with it said
    /// something.
    elements: HashMap<String, bool>,
    /// Each character that leads out was refused on its own ([`Outside::is_refused`]).
    ways_refused: bool,
    /// An answer had not all of the payload. What the filter took it out for may be a
    /// word in it, so nothing is known of its element.
    pub(super) removed: bool,
    /// An answer had not all letters of the payload, so another way to write it may do.
    pub(super) lossy: bool,
    seen: HashSet<u64>,
}

/// So many payloads of different shapes that a page took and let nothing out of
/// speak for those that a filter in front of the page refused.
const ENOUGH_TESTED: usize = 12;

/// Payloads after which a filter that has refused all of them is asked about first.
const SILENT_PAYLOADS: usize = 32;

/// Payloads the page has to have taken for [`harmless_markup`] to speak for the
/// others.
const MIN_TOLD: usize = 4;

/// Every way out of a text or a quoted value that the catalog has, without the code
/// that a filter in front of the page looks for. Those that it may still refuse by
/// their name are in values of their own.
pub(super) fn harmless_markup() -> [String; 5] {
    let mark = |parts: &[&str]| -> String {
        let (open, close) = (markers::open_marker(), markers::close_marker());
        parts.iter().map(|p| format!("{open}{p}{close}")).collect()
    };
    [
        mark(&[
            "<b>",
            "<a>",
            "<p>",
            "<x-a>",
            "<xss>",
            "<details>",
            "<i/>",
            "<b ",
            "</title>",
            "</textarea>",
            "<<b>",
            "\">",
            "'>",
            "\" ",
            "' ",
            "\"/",
            "'/",
            "\"b",
            "'b",
            "\\\"",
            "\\'",
            "\"\"",
            "''",
        ]),
        mark(&[
            "<math>", "<input>", "<form>", "<video>", "<!--", "-->", "--!>",
        ]),
        mark(&[
            "<svg>",
            "<animate>",
            "<img>",
            "<body>",
            "<style>",
            "<object>",
        ]),
        mark(&["<iframe>"]),
        mark(&["<script>", "</script>"]),
    ]
}

/// What [`ScanWorkerCtx::settle_proof`] found out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Settled {
    /// Nothing that speaks against the proof.
    Stands,
    /// An element got through, so what it came with was refused.
    GotThrough,
    /// The filter takes a harmless value as a whole for something in it, so each element
    /// has to be asked for on its own.
    Unclear,
}

impl ShapeProof {
    /// Move one payload per shape that is not in `seen` to the front of
    /// `payloads`, behind the first ones and those that are `free` to judge. It is
    /// the shortest of its shape: the page may cut off a long one. One that is
    /// `stale` tells nothing, so it is taken only if there is no other.
    ///
    /// If the proof has failed before (`disproved`), what is `free` stays in its
    /// place. Judged first, it would use up the budget of the catalog.
    pub(super) fn plan(
        payloads: &mut Vec<Payload>,
        mut seen: HashSet<u64>,
        cache: &ShapeCache,
        (free, stale): (impl Fn(&Payload) -> bool, impl Fn(&Payload) -> bool),
        disproved: bool,
    ) -> Self {
        let mut shapes = cache.reader();
        // A phase that has all shapes behind it needs no warm-up.
        let warm_up = seen.is_empty();
        let first = if warm_up { FIRST_PAYLOADS } else { 0 };
        let known: Vec<bool> = payloads
            .iter()
            .enumerate()
            .map(|(at, p)| at < first || free(p))
            .collect();
        let stale: Vec<bool> = payloads.iter().map(stale).collect();
        for (at, payload) in payloads.iter().enumerate() {
            if known[at] && !stale[at] {
                seen.extend(shapes(payload));
            }
        }
        let mut sample: Vec<bool> = known
            .iter()
            .enumerate()
            .map(|(at, known)| at < first || (*known && !disproved))
            .collect();
        let mut by_length: Vec<usize> = (0..payloads.len()).filter(|&at| !known[at]).collect();
        by_length.sort_by_cached_key(|&at| {
            let payload = payloads[at].as_str();
            let mut letters = payload.chars().filter(|c| c.is_alphanumeric());
            let short = letters.nth(MIN_SAMPLE_LETTERS - 1).is_none();
            (stale[at], short, payload.len())
        });
        let mut leads = HashSet::new();
        for at in by_length {
            let before = seen.len();
            seen.extend(shapes(&payloads[at]));
            let lead = lead(&payloads[at]);
            let short = warm_up
                && leads.len() < SHORT_PAYLOADS
                && lead.contains('<')
                && leads.insert(lead.to_string());
            sample[at] = short || seen.len() > before;
        }
        let sampled = sample.iter().enumerate().filter(|(_, sample)| **sample);
        let moved = sampled.map(|(at, _)| at >= first).collect();
        let mut is_sample = sample.iter();
        let (samples, rest): (Vec<Payload>, Vec<Payload>) = payloads
            .drain(..)
            .partition(|_| is_sample.next().is_some_and(|&sample| sample));
        let samples_end = samples.len();
        payloads.extend(samples);
        payloads.extend(rest);
        Self {
            holds: !disproved,
            refuted: false,
            samples_end,
            moved,
            told: 0,
            tested: 0,
            elements: HashMap::new(),
            ways_refused: false,
            removed: false,
            lossy: false,
            seen,
        }
    }

    /// Fold in one response: whether the payload came back with nothing it could
    /// use, or `None` if that cannot be told.
    pub(super) fn observe(&mut self, inert: Option<bool>) {
        self.refuted |= inert == Some(false);
        self.holds &= !self.refuted;
        self.told += usize::from(inert.is_some());
    }

    /// [`Self::observe`] for the answer to `payload`, where `outside` is known.
    pub(super) fn observe_payload(
        &mut self,
        payload: &str,
        inert: Option<bool>,
        outside: Option<Outside>,
    ) {
        if self.holds && inert == Some(false) {
            crate::dbg_log!("not every shape is harmless: {}", payload);
        }
        self.observe(inert);
        let Some(outside) = outside.filter(|_| self.holds) else {
            return;
        };
        self.ways_refused = outside.is_refused();
        self.tested += usize::from(inert.is_some() && outside.is_tested_by(payload));
        if !outside.takes_elements() {
            return;
        }
        for tag in TAG.captures_iter(&decode(payload)) {
            let name = tag[1].trim_start_matches(['/', '!', '?']);
            *self.elements.entry(name.to_ascii_lowercase()).or_default() |= inert.is_some();
        }
    }

    /// The elements that every payload with one of them was refused for, once all
    /// samples are sent. Given once.
    pub(super) fn unanswered_elements(&mut self, sent: usize) -> Vec<String> {
        if !self.holds || sent < self.samples_end {
            return Vec::new();
        }
        let elements = std::mem::take(&mut self.elements);
        let unanswered = elements.into_iter().filter(|(_, answered)| !answered);
        let mut names: Vec<String> = unanswered.map(|(name, _)| name).collect();
        names.sort_unstable();
        names
    }

    /// The samples are still being sent, and some of them were answered.
    pub(super) fn is_under_way(&self, sent: usize) -> bool {
        self.holds && (self.told > 0 || sent < SILENT_PAYLOADS)
    }

    /// Everything is sent and nothing got out, but too much was refused or removed to say
    /// so of the page: see [`harmless_markup`].
    pub(super) fn needs_answers(&self, sent: usize) -> bool {
        self.holds
            && sent >= self.samples_end
            && (self.removed || !self.has_enough())
            && self.told >= MIN_TOLD
    }

    /// Whether no payload with a way out was answered because these are refused one by
    /// one, which is an answer too as long as the parameter takes other values.
    pub(super) fn is_refused(&self, sent: usize) -> bool {
        self.holds && sent >= self.samples_end && !self.has_enough() && self.ways_refused
    }

    /// The parameter still takes a harmless value, or not.
    pub(super) fn note_control(&mut self, taken: bool) {
        self.holds &= taken;
        self.tested += ENOUGH_TESTED;
    }

    /// The page took [`harmless_markup`] and escaped all of it, or not.
    pub(super) fn note_markup(&mut self, inert: bool) {
        self.holds &= inert;
        self.tested += ENOUGH_TESTED;
    }

    fn has_enough(&self) -> bool {
        self.told * 2 >= self.samples_end || self.tested >= ENOUGH_TESTED
    }

    /// The payload at `at` is in the front for its shape only. It must not count
    /// toward a budget, whether the proof holds or not: the budget still covers as
    /// much of the catalog as it would without samples.
    pub(super) fn is_extra(&self, at: usize) -> bool {
        self.moved.get(at) == Some(&true)
    }

    /// `count` payloads were put in at `at`. They end the proof and, like samples,
    /// come on top of the budget.
    pub(super) fn make_room(&mut self, at: usize, count: usize) {
        self.holds = false;
        if at < self.moved.len() {
            self.moved.splice(at..at, vec![true; count]);
            self.samples_end += count;
        }
    }

    /// The payloads of the plan come after `sent` others.
    pub(super) fn starts_at(&mut self, sent: usize) {
        self.samples_end += sent;
        self.moved.splice(0..0, std::iter::repeat_n(false, sent));
    }

    /// The payloads from `sent` on are others now.
    pub(super) fn abandon(&mut self, sent: usize) {
        self.holds = false;
        self.samples_end = self.samples_end.min(sent);
        self.moved.truncate(self.samples_end);
    }

    /// Where the next batch must stop at the latest.
    pub(super) fn batch_limit(&self, total: usize) -> usize {
        if self.holds {
            self.samples_end.min(total)
        } else {
            total
        }
    }

    /// Whether the phase can end with `sent` payloads done.
    pub(super) fn complete(&mut self, sent: usize) -> bool {
        let done = sent >= self.samples_end;
        // Samples that tell nothing prove nothing.
        if self.holds && done && !self.has_enough() {
            crate::dbg_log!(
                "too few answers for a proof: {} of {} samples, {} with a way out",
                self.told,
                self.samples_end,
                self.tested
            );
        }
        self.holds &= !done || self.has_enough();
        done && self.holds
    }

    /// The shapes this phase has shown to be harmless with `sent` payloads: none
    /// if it ended before the last sample.
    pub(super) fn into_seen(mut self, sent: usize) -> HashSet<u64> {
        match self.complete(sent) {
            true => self.seen,
            false => HashSet::new(),
        }
    }
}

impl ShapeCache {
    /// Gives the shapes of a payload. The cache is held as long as it lives: a
    /// parameter that waits for it finds its shapes ready.
    fn reader(&self) -> impl FnMut(&Payload) -> Vec<u64> {
        let mut cache = self.shapes.lock().unwrap_or_else(PoisonError::into_inner);
        move |payload| {
            let shapes = cache
                .entry(payload.clone())
                .or_insert_with(|| shapes_of(payload).iter().map(hash_of).collect());
            shapes.to_vec()
        }
    }

    /// The hashes of [`shapes_of`].
    pub(super) fn shapes(&self, payload: &Payload) -> Vec<u64> {
        self.reader()(payload)
    }

    /// The shapes of `payload` as one number, and one for each other detail that a
    /// filter may look at on its own ([`details_of`]).
    pub(super) fn marks(&self, payload: &Payload) -> Box<[MarkId]> {
        let lock = || self.marks.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(marks) = lock().get(payload) {
            return marks.clone();
        }
        let shapes = hash_of(&self.reader()(payload));
        let details = details_of(payload);
        let marks: Box<[MarkId]> = std::iter::once((shapes, 2))
            .chain(
                details
                    .iter()
                    .map(|(detail, enough)| (hash_of(detail), *enough)),
            )
            .collect();
        lock().insert(payload.clone(), marks.clone());
        marks
    }

    /// The first `count` of `payloads` that a filter cannot tell from `payload`.
    pub(super) fn alike(
        &self,
        payload: &Payload,
        payloads: &[Payload],
        count: usize,
    ) -> Vec<Payload> {
        let mut shapes = self.reader();
        let wanted = shapes(payload);
        let alike = payloads.iter().filter(|p| shapes(p) == wanted);
        alike.take(count).cloned().collect()
    }
}

fn hash_of(value: &impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    value.hash(&mut hasher);
    hasher.finish()
}

/// Each handler in `payload`, and its scheme, with the calls behind them: one payload for
/// every pair. Then what stands in front of a handler, how its value starts, and how the
/// payload ends.
fn details_of(payload: &str) -> Vec<(String, u32)> {
    static HANDLER: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)(^|[^a-z])(on[a-z]{3,})(\s*=?\s*["'`&\\]?)"#));
    static CALL: LazyLock<Regex> = LazyLock::new(|| regex(r"[A-Za-z_$][\w$]*\s*[(`]"));

    let mut details = Vec::new();
    let calls = CALL.find_iter(payload).map(|call| call.as_str());
    let calls = calls.collect::<Vec<_>>().join(" ");
    let with_calls = |place: &str| (format!("{} {calls}", place.to_ascii_lowercase()), 1);
    for handler in HANDLER.captures_iter(payload) {
        details.push(with_calls(&handler[2]));
        details.push((format!("before {}", &handler[1]), 2));
        details.push((format!("value {}", &handler[3]), 2));
    }
    details.extend(scheme_of(payload).map(with_calls));
    let end = payload.chars().next_back();
    let end = end.filter(|c| !c.is_alphanumeric());
    details.push((format!("end {end:?}"), 2));
    details
}

/// `javascript` and its spellings, if `payload` starts with one.
pub(super) fn scheme_of(payload: &str) -> Option<&str> {
    let (scheme, _) = payload.split_once(':')?;
    let is_word = |c: char| c.is_ascii_alphabetic() || c.is_whitespace();
    (!scheme.is_empty() && scheme.chars().all(is_word)).then_some(scheme)
}

static TAG: LazyLock<Regex> = LazyLock::new(|| regex(r"<([/!?]?[A-Za-z][\w:-]*)([\s/>]?)"));

/// What tells `payload` from others to a filter: the tags in it, the way it
/// leaves the context it lands in, how it is spelled, and the words in it.
fn shapes_of(payload: &str) -> Vec<String> {
    static CALL: LazyLock<Regex> =
        LazyLock::new(|| regex(r"([A-Za-z_$][\w$]*|[\])}])\s*(\(|`|\?\.)"));

    let mut shapes = Vec::new();
    let decoded = decode(payload);
    let start = lead(&decoded).len();
    for tag in TAG.captures_iter(&decoded) {
        // Markup in a string of the payload's own is there for its code only.
        let before = decoded.get(start..tag.get(0).map_or(0, |tag| tag.start()));
        let quoted = before.is_some_and(|before| {
            let odd = |quote| before.matches(quote).count() % 2 == 1;
            ['"', '\'', '`'].into_iter().any(odd)
        });
        shapes.push(format!("<{}{quoted}", tag[1].to_ascii_lowercase()));
        shapes.push(format!("<x{}", &tag[2]));
    }
    // A filter for whole tags leaves this to the browser, which finds a `>`.
    let open = decoded
        .rsplit('>')
        .next()
        .is_some_and(|end| TAG.is_match(end));
    if open {
        shapes.push("<x".to_string());
    }
    shapes.push(format!(
        "^{}",
        lead(payload).chars().take(8).collect::<String>()
    ));
    // In a value without quotes, what ends it is not in the lead.
    let white = payload.chars().find(|c| c.is_ascii_whitespace());
    if let Some(white) = white.filter(|_| payload.starts_with(char::is_alphanumeric)) {
        shapes.push(format!("x{white:?}"));
    }
    if let Some(scheme) = scheme_of(payload) {
        let word: String = scheme.split_whitespace().collect();
        let (split, lower) = (word != scheme, word.to_ascii_lowercase());
        shapes.push(format!("{lower}:{split}{}", word == lower));
    }
    for encoded in ["&#", "&lt;", "%3", "%2", "\\u", "\\x"] {
        if payload.contains(encoded) {
            let raw = payload.contains(['<', '"', '\'']);
            shapes.push(format!("{encoded}{raw}"));
        }
    }
    if !payload.is_ascii() {
        shapes.push("non-ascii".to_string());
    }

    // The server may decode what its filter did not look into: then the payload
    // behind the encoding has to fit the context.
    let has_tag = TAG.is_match(&decoded);
    if decoded != payload {
        let encoding = ['%', '&', '\\'].into_iter().find(|&c| payload.contains(c));
        let first = lead(&decoded).trim().chars().next();
        shapes.push(format!("{encoding:?}{first:?}{has_tag}"));
    }
    for call in CALL.captures_iter(&decoded) {
        let name = call[1].to_ascii_lowercase();
        let with_tag = has_tag && DIALOGS.contains(&name.as_str());
        shapes.push(format!("{name}{}{with_tag}", &call[2]));
    }
    shapes.push(words_of(payload, &decoded, has_tag));
    shapes
}

/// The functions a payload calls to prove itself.
pub(super) const DIALOGS: &[&str] = &["alert", "confirm", "prompt"];

/// How many of the words in a payload, sent as `raw`, are on every block list. A
/// list has several, so a payload without any of them must be among the samples,
/// and one for each place that can hold the last of them.
fn words_of(raw: &str, payload: &str, has_tag: bool) -> String {
    static HANDLER: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bon[a-z]{3,}\s*="));
    static USUAL_HANDLER: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?i)\bon(?:load|error|click|mouse\w*|focus|blur|key\w*)\s*="));
    static USUAL_TAG: LazyLock<Regex> =
        LazyLock::new(|| regex(r"(?i)<(?:script|img|svg|iframe|a|body)\b"));
    static DIALOG_CALL: LazyLock<Regex> =
        LazyLock::new(|| regex(&format!(r"(?:{})\s*\(", DIALOGS.join("|"))));

    let rank = |any: bool, usual: bool| u8::from(any) + u8::from(usual);
    let handler = rank(HANDLER.is_match(payload), USUAL_HANDLER.is_match(payload));
    let tag = rank(has_tag, USUAL_TAG.is_match(payload));
    let named = DIALOGS.iter().any(|name| payload.contains(name));
    let call = rank(named, DIALOG_CALL.is_match(payload));
    // What hides the name is on some lists as well.
    let syntax = !named && (raw != payload || raw.contains(['\\', ';', '{', '|']));
    // `<svg/onload=alert(1)>`
    let one_word = !payload.contains(char::is_whitespace);
    format!("words {handler}{tag}{call}{syntax}{one_word}")
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}

/// What stands before the first letter or digit.
fn lead(payload: &str) -> &str {
    let end = payload.find(|c: char| c.is_ascii_alphanumeric());
    &payload[..end.unwrap_or(payload.len())]
}

/// How many copies of `payload` are in `body` with every letter and digit in one
/// piece, and only the characters between them changed or gone. The server may
/// have decoded a payload that is encoded, more than once.
pub(super) fn whole_copies(body: &str, payload: &str) -> usize {
    let once = decode(payload);
    // A letter that is not ASCII is another special character to a filter.
    let ascii_only = letters(payload, true).len() >= MIN_SAMPLE_LETTERS;
    let letters = |text: &str| letters(text, ascii_only);
    let mut wanted = [letters(payload), letters(&once), letters(&decode(&once))];
    // The encoded form may have the decoded one in it.
    wanted.sort_by_key(|wanted| std::cmp::Reverse(wanted.len()));
    let count_in = |mut body: String| {
        let mut copies = 0;
        for wanted in wanted.iter().filter(|wanted| !wanted.is_empty()) {
            let found = body.matches(wanted.as_str()).count();
            if found > 0 {
                copies += found;
                body = body.replace(wanted.as_str(), " ");
            }
        }
        copies
    };
    count_in(letters(body)).max(count_in(letters(&decode(body))))
}

/// Whether `body` has the start of `payload` and not its end. A filter that takes a word
/// out there looks the same.
pub(super) fn lost_its_end(body: &str, payload: &str) -> bool {
    const PIECE: usize = 8;
    let wanted = letters(payload, true);
    if wanted.len() < 4 * PIECE {
        return false;
    }
    let (start, end) = (&wanted[..2 * PIECE], &wanted[wanted.len() - PIECE..]);
    let is_cut = |body: String| {
        let has_start = body.contains(&start[..PIECE]) || body.contains(&start[PIECE..]);
        has_start && !body.contains(end)
    };
    is_cut(letters(&decode(body), true))
}

/// Whether `payload`, for which nothing is reported, got further than the active
/// probe: a `<` came back that did not then, or it added an attribute to a tag.
/// It is harmless there, but another one of the same shape need not be.
pub(super) fn got_further(body: &str, payload: &str, sealed: Sealed) -> bool {
    let once = decode(payload);
    let raw_lt = |form: &str| form.contains('<') && body.matches(form).count() > sealed.with_raw_lt;
    raw_lt(payload) || raw_lt(&once) || raw_lt(&decode(&once)) || payload_is_in_a_tag(payload, body)
}

/// Whether `body` has a sign of `payload` that the page changes as it was sent, next to
/// the code that stands there in it: then the filter changes the first one only. `changed`
/// are the signs, each with whether it is taken out.
pub(super) fn sign_came_back(body: &str, payload: &str, changed: &[(char, bool)]) -> bool {
    /// How much of what stands before a sign, and behind it, tells it from the page's own.
    const BEFORE: usize = 7;
    const BEHIND: usize = 12;
    // One that is encoded has its signs once the server has decoded it.
    let payload = decode(payload);
    let mut first = HashSet::new();
    payload.char_indices().any(|(at, sign)| {
        let Some((_, is_gone)) = changed.iter().find(|(c, _)| *c == sign) else {
            return false;
        };
        if first.insert(sign) {
            return false;
        }
        let end = at + sign.len_utf8();
        let from = payload[..at].char_indices().rev().nth(BEFORE - 1);
        let to = payload[end..].char_indices().nth(BEHIND);
        // The page may have one of its own where the value ends, or a tag of the value was.
        let next = payload[end..].char_indices().nth(2);
        let before = match (from, next) {
            (Some((from, _)), Some((next, _))) => Some(&payload[from..end + next]),
            (Some((from, _)), None) if !is_gone && sign != '<' => Some(&payload[from..end]),
            _ => None,
        };
        let behind = to.map(|(to, _)| &payload[at..end + to]);
        // `</script>` is in most pages.
        let has_code = |piece: &&str| piece.contains(['=', '(', '`']);
        let mut pieces = before.into_iter().chain(behind).filter(has_code);
        pieces.any(|piece| body.contains(piece))
    })
}

fn letters(text: &str, ascii_only: bool) -> String {
    text.chars()
        .filter(|c| c.is_ascii_alphanumeric() || !ascii_only && c.is_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

/// Whether `payload` gets out of a value by one of the `ways` when it is decoded, or
/// may be another spelling of one that does.
pub(super) fn leads_out(payload: &str, ways: WaysOut) -> bool {
    /// As often as an encoder of the catalog encodes.
    const LAYERS: usize = 4;
    if !payload.is_ascii() || ways.is_replaced_by(payload) || is_base64(payload) {
        return true;
    }
    let mut text = std::borrow::Cow::Borrowed(payload);
    for layer in 0.. {
        if let Some(at) = ways.taken_by(&text) {
            return !is_address(&text) || brings_markup(&text[at..]);
        }
        if layer == LAYERS || !text.contains(['&', '%', '\\']) {
            break;
        }
        let decoded = decode(&text);
        if decoded == *text {
            break;
        }
        text = decoded.into();
    }
    false
}

/// Made by an encoder that [`decode`] does not undo.
fn is_base64(payload: &str) -> bool {
    let body = payload.trim_end_matches('=');
    let is_digit = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/');
    payload.len() >= 12 && payload.len().is_multiple_of(4) && body.bytes().all(is_digit)
}

/// `javascript:…` and its spellings. The quotes in one are for its own code.
fn is_address(payload: &str) -> bool {
    let is_scheme = |c: char| c.is_ascii_alphabetic() || c.is_whitespace();
    let lead = payload.trim_start();
    lead.starts_with(|c: char| c.is_ascii_alphabetic())
        && lead.trim_start_matches(is_scheme).starts_with(':')
}

/// Whether an element or an event handler is in `rest`.
fn brings_markup(rest: &str) -> bool {
    static HANDLER: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bon[a-z]{3,}\s*="));
    TAG.is_match(rest) || HANDLER.is_match(rest)
}

fn decode(text: &str) -> String {
    decode_escapes(&decode_html_entities(text))
}

/// `\u003c`, `\x3c`, `\n` and `%3c` without the letters that belong to the
/// spelling.
fn decode_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(['\\', '%']) {
        out.push_str(&rest[..at]);
        let escape = &rest[at..];
        let hex = |from: usize, len: usize| {
            escape
                .get(from..from + len)
                .and_then(|digits| u32::from_str_radix(digits, 16).ok())
                .and_then(char::from_u32)
        };
        let (decoded, len) = match escape.as_bytes().get(1) {
            Some(b'u') if escape.starts_with('\\') => (hex(2, 4), 6),
            Some(b'x') if escape.starts_with('\\') => (hex(2, 2), 4),
            Some(b'n' | b'r' | b't' | b'b' | b'f' | b'v') if escape.starts_with('\\') => {
                (Some(' '), 2)
            }
            _ if escape.starts_with('%') => (hex(1, 2), 3),
            _ => (None, 1),
        };
        out.push(decoded.unwrap_or(' '));
        rest = &escape[if decoded.is_some() { len } else { 1 }..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests;
