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
        if !self.on || at < PAYLOADS_BEFORE {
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
        let repeats = |(mark, enough): &MarkId| {
            let mark = self.marks.get(mark);
            mark.is_some_and(|m| m.sent >= *enough && m.shortest <= payload.len())
        };
        if marks.iter().all(repeats) {
            let is_inert = |(mark, enough): &MarkId| {
                let mark = self.marks.get(mark);
                mark.is_some_and(|m| m.inert >= *enough)
            };
            let inert = marks.first().is_some_and(is_inert);
            self.left_out.insert(payload.clone());
            return Some(Repeat { inert });
        }
        self.count(&marks, payload, false);
        None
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
