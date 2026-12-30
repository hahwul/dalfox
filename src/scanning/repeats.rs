//! Leaves out payloads that only repeat what others have shown.
//!
//! The catalog spells the same idea many times over, for a filter that looks at one
//! detail of it. Where nothing has worked for a while, one or two payloads that a
//! filter cannot tell apart are enough: the rest of the requests goes to the ones that
//! are different. What a filter can tell apart is in [`ShapeCache::marks`].
//!
//! A payload shorter than all those like it is always sent, for a limit on the
//! length.

use super::param_jobs::Payload;
use super::shape_proof::{MarkId, ShapeCache};
use super::*;

/// Payloads before anything is left out. By then most parameters that can be
/// exploited are, and the others get here without the cost of a comparison.
const PAYLOADS_BEFORE: usize = 64;

/// Payloads that one phase may still send once the filter has answered all questions of
/// [`rewrite`] and nothing came of it.
const BUDGET: u32 = 256;

/// The same if it was asked for spellings that it does not know as well ([`waf_search`]).
/// Where that finds none, hardly a payload of the catalog runs: behind 654 made-up filters a
/// budget of 256 found no more.
const BUDGET_AFTER_SEARCH: u32 = 64;

/// The same if the value is in a string of the code in an attribute
/// ([`Param::in_code_string`]): the spellings of a scheme or of a tag are no way out of it, and
/// those of its quote are few.
const BUDGET_IN_STRING: u32 = 96;

/// What the payloads with one mark have shown.
struct Mark {
    sent: u32,
    shortest: usize,
    /// How many of them came back inert.
    inert: u32,
}

/// The payloads that one phase has sent for a parameter.
#[derive(Default)]
pub(super) struct Repeats {
    marks: HashMap<u64, Mark>,
    /// How many payloads of the list are counted.
    counted: usize,
    /// Those that came back inert before the counting began.
    inert: HashSet<Payload>,
    /// What was not sent.
    left_out: HashSet<Payload>,
    on: bool,
    /// One payload with a mark is enough from the first on, and there is a [`BUDGET`].
    is_strict: bool,
    /// The filter was asked for spellings that it does not know, too.
    pub(super) is_searched: bool,
    pub(super) in_code_string: bool,
    /// Payloads sent since then in this phase.
    pub(super) asked: u32,
    /// The shapes of all that the reflection phase sent.
    seen: HashSet<u64>,
}

/// Why a payload is left out.
pub(super) struct Repeat {
    /// Those like it came back inert, so it would have used up some of the budget.
    pub(super) inert: bool,
}

impl Repeats {
    /// Whether the payload at `at` repeats others in `payloads`. If not, it counts as
    /// sent.
    pub(super) fn leaves_out(
        &mut self,
        payloads: &[Payload],
        at: usize,
        cache: &ShapeCache,
    ) -> Option<Repeat> {
        if !self.on || at < PAYLOADS_BEFORE && !self.is_strict {
            return None;
        }
        if self.counted == 0 {
            for payload in &payloads[..at] {
                let inert = self.inert.contains(payload);
                self.count(&cache.marks(payload), payload, inert);
            }
            self.inert.clear();
        }
        self.counted = at + 1;
        let payload = &payloads[at];
        let marks = cache.marks(payload);
        let is_strict = self.is_strict;
        let enough = |enough: &u32| if is_strict { 1 } else { *enough };
        let repeats = |(mark, count): &MarkId| {
            let mark = self.marks.get(mark);
            mark.is_some_and(|m| m.sent >= enough(count) && m.shortest <= payload.len())
        };
        if marks.iter().all(repeats) {
            let is_inert = |(mark, count): &MarkId| {
                let mark = self.marks.get(mark);
                mark.is_some_and(|m| m.inert >= enough(count))
            };
            let inert = marks.first().is_some_and(is_inert);
            self.left_out.insert(payload.clone());
            return Some(Repeat { inert });
        }
        self.count(&marks, payload, false);
        self.asked += u32::from(self.is_strict);
        None
    }

    /// The filter has answered all questions of [`rewrite`], and no payload came of it: from
    /// here on, only one that is new is sent. After a search ([`waf_search`]) that goes for
    /// the payloads of a WAF bypass as well.
    pub(super) fn be_strict(&mut self, is_searched: bool, in_code_string: bool) {
        self.in_code_string = in_code_string;
        self.on |= is_searched;
        self.is_strict = self.on;
        self.is_searched = is_searched;
    }

    pub(super) fn is_strict(&self) -> bool {
        self.is_strict
    }

    pub(super) fn is_used_up(&self) -> bool {
        let budget = match self.is_searched {
            true => BUDGET_AFTER_SEARCH,
            false if self.in_code_string => BUDGET_IN_STRING,
            false => BUDGET,
        };
        self.is_strict && self.asked >= budget
    }

    /// Move those that have a shape of their own to the front of `unsent`, and those that
    /// run nothing by themselves to the end. What was sent before in this phase is in `sent`.
    pub(super) fn sort(&self, sent: &[Payload], unsent: &mut [Payload], cache: &ShapeCache) {
        let mut seen = self.seen.clone();
        for payload in sent {
            seen.extend(cache.shapes(payload));
        }
        let clobbering = crate::payload::get_dom_clobbering_payloads();
        // A WAF that takes no code at all may still take one of them.
        let mut wants_one = self.is_searched;
        unsent.sort_by_cached_key(|payload| {
            if clobbering.iter().any(|text| payload.contains(text)) {
                return match payload.contains("<form") && std::mem::take(&mut wants_one) {
                    true => 0,
                    false => 2,
                };
            }
            let before = seen.len();
            seen.extend(cache.shapes(payload));
            u8::from(seen.len() == before)
        });
    }

    /// The reflection phase ends with `sent`.
    pub(super) fn remember(&mut self, sent: &[Payload], cache: &ShapeCache) {
        if self.is_strict {
            self.seen = sent.iter().flat_map(|p| cache.shapes(p)).collect();
        }
    }

    /// These for the DOM phase, which starts with `new`. What the reflection phase sent does
    /// not count where it found something: that one may still be proven to run.
    pub(super) fn next_phase(self, new: Self, counts: bool) -> Self {
        let counts = counts && self.is_strict;
        Self {
            marks: if counts { self.marks } else { new.marks },
            seen: if counts { self.seen } else { new.seen },
            is_strict: self.is_strict,
            is_searched: self.is_searched,
            in_code_string: self.in_code_string,
            on: new.on || self.is_strict,
            ..new
        }
    }

    /// Nothing is left out from here on. Gives what was.
    pub(super) fn end(&mut self) -> HashSet<Payload> {
        std::mem::take(self).left_out
    }

    fn count(&mut self, marks: &[MarkId], payload: &Payload, inert: bool) {
        for (mark, _) in marks {
            let mark = self.marks.entry(*mark).or_insert(Mark {
                sent: 0,
                shortest: usize::MAX,
                inert: 0,
            });
            mark.sent += 1;
            mark.shortest = mark.shortest.min(payload.len());
            mark.inert += u32::from(inert);
        }
    }

    /// The answer to `payload`: whether there was one, and if it had nothing to use.
    pub(super) fn note(
        &mut self,
        payload: &Payload,
        answered: bool,
        inert: bool,
        cache: &ShapeCache,
    ) {
        if !self.on || (answered && !inert) {
            return;
        }
        if self.counted == 0 {
            if inert {
                self.inert.insert(payload.clone());
            }
            return;
        }
        for (mark, _) in cache.marks(payload) {
            if let Some(mark) = self.marks.get_mut(&mark) {
                mark.inert += u32::from(inert);
                // It says nothing of those like it.
                mark.sent -= u32::from(!answered && mark.sent > 0);
            }
        }
    }
}

impl ScanWorkerCtx {
    /// Not when the operator asked for every payload, or for some of their own. A WAF
    /// looks at more than the page's own filter, and its variants are there to differ
    /// in one detail.
    pub(super) fn repeats(&self) -> Repeats {
        Repeats {
            on: self.may_skip_payloads() && !self.waf_active(),
            ..Default::default()
        }
    }

    pub(super) fn may_skip_payloads(&self) -> bool {
        !self.args.deep_scan
            && !self.args.only_custom_payload
            && self.args.custom_payload.is_none()
            && self.args.remote_payloads.is_empty()
    }

    /// Fold in the answer to `payload`, and whether it was `inert`.
    pub(super) fn note_repeat(
        &self,
        payload: &Payload,
        status: u16,
        inert: bool,
        state: &mut ParamScanState,
    ) {
        // Requests under `--sxss` report no status.
        let answered = self.args.sxss || !matches!(status, 0 | 429 | 503);
        state.repeats.note(payload, answered, inert, &self.shapes);
    }
}
