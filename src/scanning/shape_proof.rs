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
use super::lone_ways::{Answer, LEADS, LISTED};
use super::markers;
use super::param_jobs::Payload;
use super::sheets::{self, Traits};
use super::tag_probe;
use crate::parameter_analysis::{Outside, Param, Sealed, WaysOut};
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
    /// Which of them are sent on their own in any case.
    alone: Vec<bool>,
    /// Where those end that need a request of their own (see [`sheets`]).
    alone_end: usize,
    /// Every answer so far had all letters of the payload.
    all_whole: bool,
    /// None of them was a refusal.
    all_taken: bool,
    /// One of the first payloads was refused, so the others wait for questions as well.
    was_refused: bool,
    /// The first payloads are followed by questions (see [`lone_ways`](super::lone_ways)).
    asks_next: bool,
    /// They are asked, so the ways out of the samples that may be sent in sheets are known.
    has_asked: bool,
    /// The page left a way out as it is. Then what became of one payload says nothing of
    /// another: each sample needs a request of its own, and they prove nothing.
    pub(super) is_conditional: bool,
    /// See [`Self::has_list_of_elements`].
    knows_list: bool,
    /// The parameter was seen to take a harmless value after all that it refused.
    controlled: bool,
    /// How many answers said something.
    told: usize,
    /// How many samples have something that is refused in a harmless value. That says all
    /// of them.
    explained: usize,
    /// How many of them had a character that leads out of the value's place, for a
    /// parameter of which that character is known ([`Outside`]).
    tested: usize,
    /// The elements in the payloads so far.
    elements: HashMap<String, Answered>,
    /// There was no answer to some payloads.
    has_gaps: bool,
    /// Each character that leads out was refused on its own ([`Outside::is_refused`]).
    ways_refused: bool,
    /// An element came back as it was in harmless markup.
    pub(super) element_passes: bool,
    /// An answer had not all of the payload. What the filter took it out for may be a
    /// word in it, so nothing is known of its element.
    pub(super) removed: bool,
    /// An answer had not all letters of the payload, so another way to write it may do.
    pub(super) lossy: bool,
    pub(super) seen: Seen,
}

/// What the samples were that a parameter let nothing out of.
#[derive(Clone, Debug, Default)]
pub(super) struct Seen {
    shapes: HashSet<u64>,
    /// The traits of those that were sent on their own.
    pub(super) alone: Vec<Traits>,
    /// What the page does with a way out in a harmless value.
    pub(super) ways: HashMap<String, Answer>,
    /// How many there were, how many were answered, and how many of those had a way out.
    samples: usize,
    told: usize,
    tested: usize,
    /// It was asked for [`short_markup`].
    short_tags: bool,
    /// The elements that it was asked for on their own.
    pub(super) elements: HashSet<String>,
}

/// How an element was in a value that there was an answer to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Answered {
    #[default]
    Never,
    /// In a payload, with a handler or an address.
    WithMore,
    /// As a tag without anything.
    Alone,
}

/// So many payloads of different shapes that a page took and let nothing out of
/// speak for those that a filter in front of the page refused.
const ENOUGH_TESTED: usize = 12;

/// Payloads after which a filter that has refused all of them is asked about first.
const SILENT_PAYLOADS: usize = 32;

/// Payloads the page has to have taken for [`harmless_markup`] to speak for the
/// others.
const MIN_TOLD: usize = 4;

/// What a list of allowed elements has some of.
const USUALLY_ALLOWED: &[&str] = &[
    "a", "b", "br", "details", "div", "em", "i", "img", "math", "p", "span", "strong", "svg",
    "table", "u",
];

/// The tags of [`USUALLY_ALLOWED`] in as few values as possible of no more than `limit`
/// characters, and what stands around them. The catalog has few elements in payloads that
/// are so short. A `<` may be written as `&lt;` before the length is looked at.
pub(super) fn short_markup(limit: usize) -> (Vec<String>, [&'static str; 2]) {
    let bounds @ [before, behind] = ["zq7", "7qz"];
    let room = limit.saturating_sub(before.len() + behind.len());
    let length = |tags: &str| tags.len() + tags.matches('<').count() * "lt;".len();
    let mut values: Vec<String> = Vec::new();
    for tag in USUALLY_ALLOWED.iter().map(|name| format!("<{name}>")) {
        match values.last_mut() {
            _ if length(&tag) > room => {}
            Some(value) if length(value) + length(&tag) <= room => value.push_str(&tag),
            _ => values.push(tag),
        }
    }
    let around = |tags: &String| format!("{before}{tags}{behind}");
    (values.iter().map(around).collect(), bounds)
}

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

/// `markup` of [`harmless_markup`] in two, if it has more than a few pieces.
pub(super) fn in_halves(markup: &str) -> Option<(String, String)> {
    const FEW: usize = 6;
    let pieces: Vec<&str> = markup.split_inclusive(markers::close_marker()).collect();
    let (left, right) = pieces.split_at(pieces.len() / 2);
    (pieces.len() > FEW).then(|| (left.concat(), right.concat()))
}

/// What [`ScanWorkerCtx::settle_proof`] found out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Settled {
    /// Nothing that speaks against the proof.
    Stands,
    /// Harmless markup is refused like all else.
    Refused,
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
        mut seen: Seen,
        cache: &ShapeCache,
        (free, stale): (impl Fn(&Payload) -> bool, impl Fn(&Payload) -> bool),
        disproved: bool,
    ) -> Self {
        let mut shapes = cache.reader();
        // A phase that has all shapes behind it needs no warm-up.
        let warm_up = seen.shapes.is_empty();
        let first = if warm_up { FIRST_PAYLOADS } else { 0 };
        let known: Vec<bool> = payloads
            .iter()
            .enumerate()
            .map(|(at, p)| at < first || free(p))
            .collect();
        let stale: Vec<bool> = payloads.iter().map(stale).collect();
        for (at, payload) in payloads.iter().enumerate() {
            if known[at] && !stale[at] {
                seen.shapes.extend(shapes(payload));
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
        let mut alone = known;
        for at in by_length {
            let before = seen.shapes.len();
            seen.shapes.extend(shapes(&payloads[at]));
            let lead = lead(&payloads[at]);
            let short = warm_up
                && leads.len() < SHORT_PAYLOADS
                && lead.contains('<')
                && leads.insert(lead.to_string());
            sample[at] = short || seen.shapes.len() > before;
            alone[at] = short;
        }
        let sampled = sample.iter().enumerate().filter(|(_, sample)| **sample);
        let moved = sampled.map(|(at, _)| at >= first).collect();
        let mut is_sample = sample.iter();
        let (samples, rest): (Vec<Payload>, Vec<Payload>) = payloads
            .drain(..)
            .partition(|_| is_sample.next().is_some_and(|&sample| sample));
        let samples_end = samples.len();
        let alone = alone.into_iter().zip(&sample);
        let alone = alone.filter_map(|(alone, sample)| sample.then_some(alone));
        payloads.extend(samples);
        payloads.extend(rest);
        Self {
            holds: !disproved,
            refuted: false,
            samples_end,
            moved,
            alone: alone.collect(),
            alone_end: samples_end,
            all_whole: true,
            all_taken: true,
            was_refused: false,
            asks_next: false,
            has_asked: false,
            is_conditional: false,
            knows_list: false,
            controlled: false,
            told: 0,
            explained: 0,
            tested: 0,
            elements: HashMap::new(),
            has_gaps: false,
            ways_refused: false,
            element_passes: false,
            removed: false,
            lossy: false,
            seen,
        }
    }

    /// Move the samples that may be sent many at a time behind the others. `payloads` are
    /// those of [`Self::plan`].
    pub(super) fn split(&mut self, param: &Param, payloads: &mut [Payload]) {
        let Some(samples) = payloads.get_mut(..self.samples_end).filter(|_| self.holds) else {
            return;
        };
        let mut alone = std::mem::take(&mut self.alone);
        let harmless = vec![false; samples.len()];
        sheets::split(
            param,
            samples,
            (&mut alone, &harmless),
            &mut self.seen.alone,
        );
        self.alone_end = alone.iter().filter(|alone| **alone).count();
        let mut is_alone = alone.iter();
        let (mut sorted, others): (Vec<Payload>, Vec<Payload>) =
            (samples.iter().cloned()).partition(|_| is_alone.next().is_some_and(|alone| *alone));
        sorted.extend(others);
        samples.clone_from_slice(&sorted);
    }

    /// Ask what becomes of the ways out after the first payloads. Those that are free to
    /// judge are no reason to wait.
    pub(super) fn ask_early(&mut self) {
        self.asks_next = self.holds;
        self.alone_end = self.moved.iter().take_while(|moved| !**moved).count();
    }

    /// The samples behind the first `sent` payloads, if it is time to ask what becomes of
    /// their ways out. Given once.
    pub(super) fn take_for_questions(&mut self, sent: usize) -> Option<std::ops::Range<usize>> {
        let is_due = self.holds && self.asks_next && sent == self.alone_end;
        self.asks_next &= !is_due;
        self.has_asked |= is_due;
        is_due.then_some(sent..self.samples_end)
    }

    /// What the page does with `way`.
    pub(super) fn note_way(&mut self, way: &str, answer: Answer) {
        match answer {
            Answer::Harmless => {
                self.observe(Some(true));
                self.tested += 1;
            }
            Answer::GetsThrough => self.is_conditional = true,
            Answer::Refused | Answer::Unknown => {}
        }
        if answer != Answer::Unknown {
            self.seen.ways.insert(way.to_string(), answer);
        }
    }

    /// The page takes a way out in a harmless value, and not only that of a tag in a list. So
    /// what the payloads were refused for is something else in them.
    pub(super) fn lets_any_tag_out(&self) -> bool {
        self.is_conditional
            && self.seen.ways.iter().any(|(way, answer)| {
                *answer == Answer::GetsThrough && !super::lone_ways::is_listed(way)
            })
    }

    /// The page takes a tag by its name, so it has a list of what it takes. Given once.
    pub(super) fn has_list_of_elements(&mut self) -> bool {
        let is_list = |lead: &str| {
            let answer = |tag: &str| self.seen.ways.get(&format!("{lead}{tag}"));
            let gets_through = |tag: &&str| answer(tag) == Some(&Answer::GetsThrough);
            // A filter that changes the first `<` only leaves the end of a tag as it is.
            let is_first_only = self.seen.ways.iter().any(|(way, answer)| {
                way.starts_with('<')
                    && way[1..].contains('<')
                    && !way.contains("</")
                    && *answer == Answer::GetsThrough
            });
            LISTED.iter().any(gets_through)
                && !is_first_only
                && matches!(answer("<x"), Some(Answer::Harmless | Answer::Refused))
        };
        let is_due = !self.knows_list && LEADS.into_iter().any(is_list);
        self.knows_list |= is_due;
        is_due
    }

    /// The samples before `end` need a request of their own.
    pub(super) fn send_alone(&mut self, end: usize) {
        self.alone_end = end;
    }

    /// The samples behind the first `sent`, if these showed that a filter refuses many of
    /// them, and all of their ways out are known to be harmless. Given once.
    pub(super) fn take_for_markup(&mut self, sent: usize) -> Option<std::ops::Range<usize>> {
        let is_known = self.has_asked && !self.is_conditional && self.was_refused;
        let is_known = is_known && sent >= self.alone_end;
        let is_due = self.holds && is_known && sent < self.samples_end;
        self.was_refused &= !is_due;
        is_due.then_some(sent..self.samples_end)
    }

    /// So many of the samples have something that is refused in a harmless value.
    pub(super) fn note_explained(&mut self, samples: usize) {
        self.explained += samples;
    }

    /// `count` payloads were left out behind the first `sent`, for something that is known
    /// to be refused.
    pub(super) fn note_left_out(&mut self, sent: usize, count: usize) {
        self.note_explained(count.min(self.samples_end.saturating_sub(sent)));
    }

    /// An answer had all letters of its payload, or not, and was a page that `took` it.
    pub(super) fn note_answer(&mut self, whole: bool, took: bool) {
        self.all_whole &= whole;
        self.all_taken &= took;
        self.was_refused |= !took;
    }

    /// The samples that may be sent many at a time, if `sent` is where they start, and
    /// whether the page shows all letters of a value. Given once.
    pub(super) fn take_for_sheets(
        &mut self,
        sent: usize,
    ) -> Option<(std::ops::Range<usize>, bool)> {
        let is_due = self.holds
            && self.all_taken
            && !self.asks_next
            && !self.is_conditional
            && sent == self.alone_end;
        self.all_taken &= !is_due;
        is_due.then_some((sent..self.samples_end, self.all_whole))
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
        self.has_gaps |= inert.is_none();
        let Some(outside) = outside.filter(|_| self.holds) else {
            return;
        };
        self.ways_refused |= outside.is_refused();
        self.tested += usize::from(inert.is_some() && outside.is_tested_by(payload));
        if !outside.needs_elements() {
            return;
        }
        for name in elements_in(&decode(payload)) {
            self.elements.entry(name).or_default();
        }
        // A tag that is encoded was not looked at as one.
        if inert.is_some() {
            self.note_elements(payload, Answered::WithMore);
        }
    }

    /// [`Self::observe_payload`] for one that was not sent: harmless markup stands for all
    /// of it but its elements.
    pub(super) fn observe_unsent(&mut self, payload: &str, outside: Option<Outside>) {
        let names = elements_in(&decode(payload)).collect::<Vec<_>>();
        let known = names.into_iter().map(|name| {
            let answered = self.elements.get(&name).copied();
            (name, answered.unwrap_or_default())
        });
        let known: Vec<(String, Answered)> = known.collect();
        self.observe_payload(payload, Some(true), outside);
        self.elements.extend(known);
    }

    /// There was an answer to `value`, so its elements need no other.
    pub(super) fn note_elements(&mut self, value: &str, how: Answered) {
        for name in elements_in(value) {
            let answered = self.elements.entry(name).or_default();
            *answered = how.max(*answered);
        }
    }

    /// The elements that every payload with one of them was refused for, once all
    /// samples are sent. Given once.
    pub(super) fn unanswered_elements(&mut self, sent: usize) -> Vec<String> {
        if !self.holds || sent < self.samples_end {
            return Vec::new();
        }
        let mut elements = std::mem::take(&mut self.elements);
        // A list may have one that no payload of the samples has. Many cost no more than a few.
        if self.has_gaps && !elements.is_empty() && !self.refuses_tags() {
            for name in tag_probe::names() {
                elements.entry(name.to_string()).or_default();
            }
        }
        // If some payloads were refused, those that were not may all have something that a
        // list of allowed elements does not take with one.
        let enough = match self.has_gaps {
            true => Answered::Alone,
            false => Answered::WithMore,
        };
        let unanswered = elements.into_iter().filter(|(_, how)| *how < enough);
        let was_asked = |name: &str| {
            let tags = [format!("<{name}>"), format!("<{name}></{name}>")];
            let ways = (LEADS.iter()).flat_map(|lead| tags.iter().map(move |tag| (lead, tag)));
            let mut ways = ways.map(|(lead, tag)| format!("{lead}{tag}"));
            ways.any(|way| self.seen.ways.contains_key(&way))
        };
        let unanswered =
            unanswered.filter(|(name, _)| !was_asked(name) && !self.seen.elements.contains(name));
        // A page that refuses a value for a `<` may have a list of what it takes. It has at
        // least one of these then.
        let is_any_likely = !(self.ways_refused && self.refuses_tags());
        let is_likely = |name: &str| is_any_likely || USUALLY_ALLOWED.contains(&name);
        let unanswered = unanswered.filter(|(name, _)| is_likely(name));
        let mut names: Vec<String> = unanswered.map(|(name, _)| name).collect();
        names.sort_unstable();
        names
    }

    /// Whether every tag was refused that a list of allowed ones is likely to have.
    pub(super) fn refuses_tags(&self) -> bool {
        let answers = LEADS.iter().flat_map(|lead| {
            let ways = LISTED.iter().map(move |tag| format!("{lead}{tag}"));
            ways.filter_map(|way| self.seen.ways.get(&way))
        });
        let mut answers = answers.peekable();
        answers.peek().is_some() && answers.all(|answer| *answer == Answer::Refused)
    }

    /// Whether to ask for [`short_markup`], with all samples sent, where a start tag leads
    /// `outside`. Given once.
    pub(super) fn asks_for_short_tags(&mut self, sent: usize, outside: Option<Outside>) -> bool {
        let is_due = self.holds
            && sent >= self.samples_end
            && outside.is_some_and(|outside| outside.takes_elements())
            && !self.seen.short_tags;
        self.seen.short_tags |= is_due;
        is_due
    }

    /// All samples are sent.
    pub(super) fn is_at_end(&self, sent: usize) -> bool {
        sent >= self.samples_end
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
        let is_due = self.ways_refused && !self.controlled;
        self.holds && sent >= self.samples_end && is_due && !self.has_enough()
    }

    /// The parameter still takes a harmless value, or not.
    pub(super) fn note_control(&mut self, taken: bool) {
        self.holds &= taken;
        self.tested += ENOUGH_TESTED;
        self.controlled = true;
    }

    /// The page took [`harmless_markup`] and escaped all of it, or not.
    pub(super) fn note_markup(&mut self, inert: bool) {
        self.holds &= inert;
        self.tested += ENOUGH_TESTED;
    }

    fn has_enough(&self) -> bool {
        let samples = self.seen.samples + self.samples_end.saturating_sub(self.explained);
        let told = self.seen.told + self.told;
        // If all are refused, the parameter may take nothing any more.
        let is_answered = self.explained == 0 || told >= MIN_TOLD;
        is_answered && told * 2 >= samples || self.seen.tested + self.tested >= ENOUGH_TESTED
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
        self.alone_end += sent;
        self.moved.splice(0..0, std::iter::repeat_n(false, sent));
    }

    /// The payloads from `sent` on are others now.
    pub(super) fn abandon(&mut self, sent: usize) {
        self.holds = false;
        self.samples_end = self.samples_end.min(sent);
        self.moved.truncate(self.samples_end);
    }

    /// Where the next batch after `sent` payloads must stop at the latest.
    pub(super) fn batch_limit(&self, sent: usize, total: usize) -> usize {
        let stops_early = self.all_taken || self.asks_next || self.has_asked;
        if self.holds && stops_early && sent < self.alone_end {
            self.alone_end.min(total)
        } else if self.holds {
            self.samples_end.min(total)
        } else {
            total
        }
    }

    /// Whether the samples were all judged by now and nothing got out of any.
    pub(super) fn stands(&self, sent: usize) -> bool {
        self.holds && sent >= self.samples_end && self.has_enough() && !self.is_conditional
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
        self.holds &= !done || self.has_enough() && !self.is_conditional;
        done && self.holds
    }

    /// What this phase has shown to be harmless with `sent` payloads: nothing if it
    /// ended before the last sample.
    pub(super) fn into_seen(mut self, sent: usize) -> Seen {
        if !self.complete(sent) {
            return Seen::default();
        }
        self.seen.samples += self.samples_end.saturating_sub(self.explained);
        self.seen.told += self.told;
        self.seen.tested += self.tested;
        self.seen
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

pub(super) static TAG: LazyLock<Regex> =
    LazyLock::new(|| regex(r"<([/!?]?[A-Za-z][\w:-]*)([\s/>]?)"));

/// The names of the elements in `text`.
pub(super) fn elements_in(text: &str) -> impl Iterator<Item = String> {
    let tags = TAG.captures_iter(text);
    tags.map(|tag| {
        tag[1]
            .trim_start_matches(['/', '!', '?'])
            .to_ascii_lowercase()
    })
}

pub(super) static HANDLER: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bon[a-z]{3,}\s*="));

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

/// Whether `body` has every sign of `payload`, as it is or escaped. The server may have
/// decoded it.
pub(super) fn is_all_there(body: &str, payload: &str) -> bool {
    /// More places than that, and the whole body is read at once.
    const MAX_PLACES: usize = 16;
    // A `\` that a script has in front of a quote is decoded to a space.
    let squeeze = |text: &str| -> String { text.split_whitespace().collect() };
    let once = decode(payload);
    let wanted = [squeeze(payload), squeeze(&once)];
    let is_in = |part: &str| {
        let part = squeeze(&decode(part));
        (wanted.iter()).any(|wanted| !wanted.is_empty() && part.contains(wanted))
    };
    // No page writes letters and digits in another way. So only what stands around the longest
    // word has to be decoded.
    let word_of = |text: &str| -> String {
        let words = text.split(|c: char| !c.is_ascii_alphanumeric());
        words
            .max_by_key(|word| word.len())
            .unwrap_or("")
            .to_string()
    };
    let (word, decoded_word) = (word_of(payload), word_of(&once));
    if word.len() < 3 || decoded_word.len() < 3 {
        return is_in(body);
    }
    let mut places: Vec<usize> = (body.match_indices(&word).take(MAX_PLACES + 1))
        .map(|(at, _)| at)
        .collect();
    if decoded_word != word {
        let more = body.match_indices(&decoded_word).take(MAX_PLACES + 1);
        places.extend(more.map(|(at, _)| at));
    }
    if places.len() > MAX_PLACES {
        return is_in(body);
    }
    // A sign takes up to ten bytes: `&amp;#x27;`.
    let reach = payload.len() * 10 + 64;
    places.into_iter().any(|at| {
        let start = body.floor_char_boundary(at.saturating_sub(reach));
        let end = body.ceil_char_boundary((at + reach).min(body.len()));
        is_in(&body[start..end])
    })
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

/// Whether `form` leads out of no place that `body` has it in: only a quote ends the value
/// of an attribute, which may be on another page than the one that the probe got.
pub(super) fn stays_in_place(body: &str, form: &str) -> bool {
    let marked = body.replace(form, crate::scanning::markers::open_marker());
    WaysOut::of(&marked).is_some_and(|ways| !leads_out(form, ways))
}

/// Whether `payload`, for which nothing is reported, got further than the active
/// probe: a `<` came back that did not then, or it added an attribute to a tag.
/// It is harmless there, but another one of the same shape need not be.
pub(super) fn got_further(body: &str, payload: &str, sealed: Sealed) -> bool {
    let once = decode(payload);
    let raw_lt = |form: &str| {
        form.contains('<')
            && body.matches(form).count() > sealed.with_raw_lt
            && !stays_in_place(body, form)
    };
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
    TAG.is_match(rest) || HANDLER.is_match(rest)
}

pub(super) fn decode(text: &str) -> String {
    decode_escapes(&decode_html_entities(text))
}

/// The character that `escape` starts with, percent-encoded as UTF-8 or else as a byte of
/// its own, and how much of `escape` it takes.
fn percent_decoded(escape: &str) -> (Option<char>, usize) {
    const PER_BYTE: usize = 3;
    let mut bytes = Vec::with_capacity(4);
    let mut rest = escape;
    while bytes.len() < 4
        && let Some(byte) = rest.strip_prefix('%').and_then(|rest| rest.get(..2))
        && let Ok(byte) = u8::from_str_radix(byte, 16)
    {
        bytes.push(byte);
        rest = &rest[PER_BYTE..];
        if let Some(c) = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| s.chars().next())
        {
            return (Some(c), PER_BYTE * bytes.len());
        }
    }
    (bytes.first().map(|&byte| char::from(byte)), PER_BYTE)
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
            _ if escape.starts_with('%') => percent_decoded(escape),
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
