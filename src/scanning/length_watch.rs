//! Finds a length limit that the active probe was too short for.
//!
//! A server that keeps the first 80 characters shows the whole probe, and loses the end of
//! every payload that is longer. That looks like a filter: it breaks the proof that nothing
//! gets out of a page, and the payloads that no longer have their code are requests for
//! nothing. So the first answers to long payloads are looked at, and one plain value of a
//! length that all payloads have room in tells the limit.

use super::*;
use crate::parameter_analysis::LengthLimit;

/// Longer than the active probe, which came back in one piece.
const LONG: usize = 60;

/// Longer than nearly all payloads.
const LONGEST: usize = 320;

/// Long payloads that are looked at.
const MAX_SEEN: u32 = 12;

/// How many of them have to be refused, and no other, for a limit to be the reason.
const REFUSED: u32 = 6;

#[derive(Default)]
pub(super) struct LengthWatch {
    on: bool,
    seen: u32,
    refused: u32,
    /// Whether an answer lost the end of its payload.
    is_cut: bool,
    /// What was found.
    pub(super) limit: Option<LengthLimit>,
}

impl LengthWatch {
    /// Fold in the answer to `payload`, which did not come back whole. Returns whether it
    /// lost its end.
    pub(super) fn note(&mut self, payload: &str, status: u16, body: Option<&str>) -> bool {
        if !self.on || self.seen == MAX_SEEN || payload.len() <= LONG {
            return false;
        }
        self.seen += 1;
        let is_page = (200..300).contains(&status);
        let is_cut = is_page && body.is_some_and(|body| shape_proof::lost_its_end(body, payload));
        self.is_cut |= is_cut;
        self.refused += u32::from(!is_page && status != 0);
        is_cut
    }

    /// Another long value lost its end.
    pub(super) fn suspect(&mut self) {
        self.is_cut = true;
    }

    fn is_due(&self) -> bool {
        self.on && (self.is_cut || self.refused == self.seen && self.refused >= REFUSED)
    }
}

impl ScanWorkerCtx {
    pub(super) fn length_watch(&self, param: &Param) -> LengthWatch {
        LengthWatch {
            on: self.may_skip_payloads()
                && !self.args.sxss
                && !self.waf_active()
                && param.length_limit.is_none()
                && param.pre_encoding.is_none()
                && param.pre_encoding_pipeline.is_none(),
            ..Default::default()
        }
    }

    /// The limit that the answers so far point to, if there is one. Asked for once.
    pub(super) async fn ask_for_length(
        &self,
        param: &Param,
        state: &mut ParamScanState,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> Option<LengthLimit> {
        if !state.length_watch.is_due() || self.cancelled() {
            return None;
        }
        state.length_watch.on = false;
        let send = |value: String| async move {
            let (_, body, status, ..) = self
                .fetch_reflection(param, &value, waf_streak, false)
                .await;
            // Too many requests, or a server in trouble, is no verdict on the value.
            let is_verdict = !matches!(status, 0 | 429 | 502..=504);
            is_verdict.then(|| body.map_or(String::new(), |body| body.text.clone()))
        };
        let limit = LengthLimit::find(send, LONG, LONGEST).await;
        crate::dbg_log!("param {}: {:?}", param.name, limit);
        state.length_watch.limit = limit;
        limit
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAYLOAD: &str = "<details open ontoggle=alert(1) class=dlx0a1b2c3d id=dlxmid4e5f6a7b>x";

    fn watch() -> LengthWatch {
        LengthWatch {
            on: true,
            ..Default::default()
        }
    }

    #[test]
    fn a_payload_that_lost_its_end_points_to_a_limit() {
        let page = |shown: &str| format!("<p>{shown}</p>");
        let mut cut = watch();
        assert!(cut.note(PAYLOAD, 200, Some(&page(&PAYLOAD[..48]))));
        assert!(cut.is_due());
        for shown in [PAYLOAD, "", &PAYLOAD[30..], &PAYLOAD.replace('<', "&lt;")] {
            let mut other = watch();
            assert!(!other.note(PAYLOAD, 200, Some(&page(shown))), "{shown}");
            assert!(!other.is_due(), "{shown}");
        }
        // As long as the probe.
        assert!(!watch().note(&PAYLOAD[..LONG], 200, Some(&page(&PAYLOAD[..40]))));
        let mut off = LengthWatch::default();
        off.suspect();
        assert!(!off.note(PAYLOAD, 200, Some(&page(&PAYLOAD[..48]))) && !off.is_due());
    }

    #[test]
    fn only_a_row_of_refusals_points_to_a_limit() {
        let refused = |others: &[u16]| {
            let mut watch = watch();
            for status in others.iter().chain(&[403; REFUSED as usize]) {
                watch.note(PAYLOAD, *status, None);
            }
            watch.is_due()
        };
        assert!(refused(&[]));
        assert!(!refused(&[200]));
        // No answer at all.
        assert!(!refused(&[0]));
    }
}
