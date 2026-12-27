//! Asks with harmless values what a page does with each way out of a value's place.
//!
//! That a page escaped some payloads says little of the others: it may escape a value only
//! for a digit, a word or a tag that these had. So each way out that the samples of a
//! [`ShapeProof`] take is sent once with nothing around it but letters (`<x`, `"`). If the
//! page leaves one as it is, its filter looks at something else, and the proof has failed.
//! If it escapes them all, it does so for something that every payload with them has.
//!
//! The same goes for a page that refuses a value, empties it or cuts it off: what has a way
//! out that is refused is refused as well, and needs no request.
//!
//! What a list of allowed elements lets through is not known then. The samples show it, many
//! at a time (see [`sheets`](super::sheets)), or harmless markup if a filter in front of the
//! page refuses these.

use super::block_learner::as_it_arrives;
use super::shape_proof::{ShapeProof, decode};
use super::*;
use crate::parameter_analysis::{Sealed, WayOut, WaysOut};

/// More kinds of ways out than the catalog has for one page.
const MAX_QUESTIONS: usize = 24;

/// What stands around a way out and between two: letters that spell nothing.
const LETTERS: [&str; 3] = ["qzjvkw", "zvqjw", "wkvjzq"];

/// Tags for a page that takes some by their name. One of them is closed, for a filter that
/// takes only what is well-formed, and two stand in lists that have nothing else: those for a
/// picture, and for what other sites give to be embedded.
pub(super) const LISTED: [&str; 5] = ["<b>", "<a>", "<p></p>", "<img>", "<iframe>"];
/// Where a value may stand from which a tag is asked for: in a text or in a comment.
pub(super) const LEADS: [&str; 2] = ["", "-->"];

/// Whether `way` asks for one of the tags in [`LISTED`].
pub(super) fn is_listed(way: &str) -> bool {
    let tag = way.trim_start_matches(['-', '!', '>']);
    LISTED.contains(&tag)
}

/// What a page did with a way out in a harmless value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Answer {
    /// It was escaped or taken out.
    Harmless,
    /// The page took nothing of the value, or nothing from there on.
    Refused,
    GetsThrough,
    /// The request failed.
    Unknown,
}

/// What `payload`, as the filter gets it, has to have to get out of a place that `ways` lead
/// out of: one group for each thing, with all that a filter may tell it from others by.
/// `None` if it has one encoded, or replaces an address: no harmless value stands for it.
fn ways_in(payload: &str, ways: WaysOut) -> Option<Vec<Vec<String>>> {
    let taken = ways.which_taken_by(payload);
    let hidden = ways.which_taken_by(&decode(payload)) & !taken;
    if hidden != 0 || ways.is_replaced_by(payload) {
        return None;
    }
    let mut found: Vec<Vec<String>> = Vec::new();
    let takes = |way: WayOut| taken >> way as u16 & 1 == 1;
    let tags = tags_in(payload);
    if takes(WayOut::Tag) {
        // A filter that takes out what stands between makes a tag of it.
        if tags.is_empty() {
            return None;
        }
        found.push(tags.iter().map(|tag| tag.to_string()).collect());
    }
    if takes(WayOut::EndTag) {
        for name in ways.raw_text_elements() {
            for (at, _) in payload.match_indices("</") {
                let written = payload.get(at + 2..at + 2 + name.len());
                let written = written.filter(|written| written.eq_ignore_ascii_case(name));
                found.extend(written.map(|written| vec![format!("</{written}>")]));
            }
        }
    }
    if takes(WayOut::Gt) {
        let mut ends = vec!["-->", "--!>"];
        ends.retain(|end| payload.contains(end));
        if ends.is_empty() {
            ends.push(">");
        }
        // Out of the comment, it still takes a tag.
        let tags = if tags.is_empty() { &[""][..] } else { &tags };
        for end in ends {
            found.push(tags.iter().map(|tag| format!("{end}{tag}")).collect());
        }
    }
    if takes(WayOut::ValueGt) && payload.contains('>') {
        found.push(vec![">".into()]);
    }
    if takes(WayOut::White) {
        let white = payload.chars().filter(char::is_ascii_whitespace);
        found.extend(white.map(|white| vec![white.to_string()]));
    }
    for (quote, kinds) in [
        ('"', [WayOut::DoubleQuote, WayOut::StringDoubleQuote]),
        ('\'', [WayOut::SingleQuote, WayOut::StringSingleQuote]),
    ] {
        if !kinds.into_iter().any(takes) {
            continue;
        }
        // Some take no value with one that is not closed.
        let is_even = payload.matches(quote).count().is_multiple_of(2);
        found.push(vec![match is_even {
            true => format!("{quote}{}{quote}", LETTERS[1]),
            false => quote.into(),
        }]);
        // A page that escapes the quote only makes it one that is not.
        let escaped = format!("\\{quote}");
        if takes(kinds[1]) && payload.contains(&escaped) {
            found.push(vec![escaped]);
        }
    }
    found.sort_unstable();
    found.dedup();
    Some(found)
}

/// What a filter may tell the start tags in `payload` from others by.
fn tags_in(payload: &str) -> Vec<&'static str> {
    let mut found = Vec::new();
    for (at, _) in payload.match_indices('<') {
        let rest = &payload[at + 1..];
        match rest.bytes().next() {
            Some(b'a'..=b'z') => found.push("<x"),
            Some(b'A'..=b'Z') => found.push("<X"),
            _ => continue,
        }
        if rest.contains('>') {
            // Most lists of allowed elements have one of these.
            found.extend(LISTED);
        }
    }
    found.sort_unstable();
    found.dedup();
    found
}

/// What `answers` to the groups of [`ways_in`] say of a payload. A filter may refuse one tag
/// for its name, or one that is not closed. So a group is refused only if all of it is.
fn told_by<'a>(groups: &[Vec<String>], answer_to: impl Fn(&str) -> Option<&'a Answer>) -> Told {
    let told_of = |group: &Vec<String>| {
        let all = |wanted: Answer| group.iter().all(|way| answer_to(way) == Some(&wanted));
        match () {
            () if all(Answer::Refused) => Told::Refused,
            () if all(Answer::Harmless) => Told::Harmless,
            () => Told::Nothing,
        }
    };
    groups.iter().map(told_of).min().unwrap_or(Told::Harmless)
}

/// The plainest way out of each place that `ways` lead out of, and the one for a filter that
/// changes no more than the first `<` and the first `>`.
fn all_ways(ways: WaysOut) -> impl Iterator<Item = String> {
    let single = [
        (WayOut::Tag, "<x"),
        (WayOut::Tag, "<<x"),
        (WayOut::Gt, "--><x"),
        (WayOut::Gt, "<>--><x"),
        (WayOut::DoubleQuote, "\""),
        (WayOut::StringDoubleQuote, "\""),
        (WayOut::SingleQuote, "'"),
        (WayOut::StringSingleQuote, "'"),
    ];
    let single = single.into_iter().filter(move |(way, _)| ways.needs(*way));
    let end_tags = ways.raw_text_elements();
    let end_tags = end_tags.flat_map(|name| ["", "<>"].map(|bait| format!("{bait}</{name}>")));
    end_tags.chain(single.map(|(_, way)| way.to_string()))
}

/// The end tag or the end of a comment in `way`, and what stands before it.
fn end_in(way: &str) -> Option<(String, String)> {
    let at = way.find("</").or_else(|| way.find("-->"))?;
    let (bait, end) = way.split_at(at);
    let end = &end[..=end.find('>')?];
    Some((bait.to_string(), end.to_ascii_lowercase()))
}

/// The harmless value that asks for `way`.
fn question(way: &str) -> String {
    let [before, _, behind] = LETTERS;
    format!("{before}{way}{behind}")
}

/// Whether nothing came back of a [`question`] from its way out on.
fn is_gone(body: &str) -> bool {
    let body = body.to_ascii_lowercase();
    let [before, _, behind] = LETTERS;
    // It was escaped, and what follows was cut off for something else.
    let is_escaped = |copy: &str| copy.starts_with(['&', '\\', '%']);
    !body.contains(behind) && !body.split(before).skip(1).any(is_escaped)
}

/// What the answers say of a payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Told {
    /// It has something that is refused.
    Refused,
    /// Nothing is known.
    Nothing,
    /// None of its ways out leads anywhere.
    Harmless,
}

impl ScanWorkerCtx {
    /// What `param` does with each of `ways`, asked side by side, and whether it stays in
    /// its place.
    async fn ask_for_ways(
        &self,
        param: &Param,
        ways: &[String],
        spell: impl Fn(&str) -> String,
        proof: &mut ShapeProof,
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> Vec<(Answer, Option<bool>)> {
        let ask = |way: &String| {
            let question = question(way);
            let sent = spell(&question);
            async move {
                let answer = self.fetch_reflection(param, &sent, waf_streak, false);
                let (_, body, status, ..) = answer.await;
                (question, body, status)
            }
        };
        let answers = futures::future::join_all(ways.iter().map(ask)).await;
        let mut told = Vec::with_capacity(ways.len());
        for (way, mut answer) in ways.iter().zip(answers) {
            if answer.2 == 429 || answer.2 >= 500 {
                // The server may have trouble with something else.
                answer = ask(way).await;
            }
            let (question, body, status) = answer;
            let body = body.as_ref().map(|body| body.text.as_str());
            let [before, _, behind] = LETTERS;
            // The probe has no white space, so nothing is known of a place that it ends.
            let stays = (body.filter(|_| !way.starts_with(char::is_whitespace)))
                .and_then(|body| Sealed::holds_between(body, before, behind));
            let is_open = stays == Some(false)
                && (param.sealed.outside.zip(param.ways_out))
                    .is_some_and(|(outside, ways)| !outside.counts_all(ways, &question));
            let whole = Self::came_back_whole(param, &question, body);
            // An end tag may get out, so that any start tag does as well.
            let by_name = (param.sealed.outside).is_some_and(|outside| outside.counts_names());
            let is_shut = stays == Some(true) && !by_name;
            let harmless =
                self.came_back_harmless(param, is_shut, (status, body), state, waf_streak);
            let harmless = harmless.await;
            let answer = match state.unless_refused(harmless, body, [before, behind]) {
                _ if status == 0 => Answer::Unknown,
                _ if is_open => Answer::GetsThrough,
                None => Answer::Refused,
                Some(false) => Answer::GetsThrough,
                Some(true) if !whole && body.is_some_and(is_gone) => Answer::Refused,
                Some(true) => Answer::Harmless,
            };
            if answer == Answer::Harmless {
                proof.note_answer(whole, true);
            }
            told.push((answer, stays));
        }
        told
    }

    /// Whether a way out that is sent as `spell` makes it leads out of the place of `param`,
    /// as far as it is known.
    pub(super) async fn gets_out_as(
        &self,
        param: &Param,
        spell: impl Fn(&str) -> String,
        proof: &mut ShapeProof,
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> bool {
        let Some(ways) = param.ways_out else {
            return true;
        };
        let ways: Vec<String> = all_ways(ways).collect();
        for some in ways.chunks(self.request_concurrency()) {
            let answers = self.ask_for_ways(param, some, &spell, proof, state, waf_streak);
            for (way, (answer, _)) in some.iter().zip(answers.await) {
                crate::dbg_log!("param {}: {way:?}, encoded, is {answer:?}", param.name);
                if matches!(answer, Answer::GetsThrough | Answer::Unknown) {
                    return true;
                }
            }
        }
        false
    }

    /// Ask what becomes of the ways out in the samples from `at` on, if it is time to. Those
    /// that are refused for one are moved to the front of them, and come first in the count
    /// of those that need no request. Behind them is what still has to be sent alone.
    pub(super) async fn prove_by_ways(
        &self,
        param: &Param,
        payloads: &mut [Payload],
        at: usize,
        proof: &mut ShapeProof,
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> usize {
        let Some((outside, ways)) = param.sealed.outside.zip(param.ways_out) else {
            return 0;
        };
        let Some(samples) = proof.take_for_questions(at) else {
            return 0;
        };
        let Some(samples) = payloads.get_mut(samples) else {
            return 0;
        };
        let taken: Vec<Option<Vec<Vec<String>>>> = (samples.iter())
            .map(|payload| ways_in(&as_it_arrives(param, payload), ways))
            .collect();
        let groups = taken.iter().flatten().flatten();
        let mut open: Vec<String> = groups.flatten().cloned().collect();
        // The list for the other phase may take what this one leaves out.
        open.extend(all_ways(ways));
        open.sort_unstable();
        open.dedup();
        open.retain(|way| !proof.seen.ways.contains_key(way));
        // The probe asked for each character on its own. That tells nothing of two quotes, or
        // of an element that is allowed.
        open.retain(|way| {
            let is_single = !way.contains(LETTERS[1]) && !is_listed(way);
            let is_refused = is_single && outside.is_refused() && outside.is_tested_by(way);
            if is_refused {
                proof.note_way(way, Answer::Refused);
            }
            !is_refused
        });
        open.truncate(MAX_QUESTIONS);
        let mut answered: Vec<(&String, (Answer, Option<bool>))> = Vec::with_capacity(open.len());
        for some in open.chunks(self.request_concurrency()) {
            if self.cancelled() {
                return 0;
            }
            let answers = self
                .ask_for_ways(param, some, str::to_string, proof, state, waf_streak)
                .await;
            answered.extend(some.iter().zip(answers));
        }
        // Where only the names of tags count: what leads to a place for one does not get out.
        let is_end = |way: &str| way.contains("</") || way.starts_with(['-', '>']);
        let mut ends = answered.iter().filter(|(way, _)| is_end(way));
        let is_shut = ends.all(|(_, (_, stays))| *stays == Some(true));
        let answered = answered.into_iter().map(|(way, (answer, stays))| {
            let is_harmless = is_shut && stays == Some(true) && answer == Answer::GetsThrough;
            (
                way,
                if is_harmless {
                    Answer::Harmless
                } else {
                    answer
                },
            )
        });
        let answered: Vec<(&String, Answer)> = answered.collect();
        let mut passing: Vec<String> = (answered.iter())
            .filter(|(way, answer)| *answer == Answer::GetsThrough && is_listed(way))
            .flat_map(|(way, _)| shape_proof::elements_in(way))
            .collect();
        passing.sort_unstable();
        passing.dedup();
        let is_open =
            |(way, answer): &(&String, Answer)| *answer == Answer::GetsThrough && !is_listed(way);
        let is_plain_only = !answered.iter().any(is_open)
            && Box::pin(self.takes_plain_tags_only(param, &passing, state, waf_streak)).await;
        let own_end = tag_probe::closer(param).to_ascii_lowercase();
        let ends = answered.iter().filter(|(way, answer)| {
            *answer == Answer::GetsThrough && !is_plain_only && !is_listed(way)
        });
        let ends = ends.filter_map(|(way, _)| end_in(way));
        state.other_end = (ends.filter(|(_, end)| !own_end.contains(end.as_str())))
            .min_by_key(|(bait, _)| bait.len());
        for (way, mut answer) in answered {
            if is_plain_only && answer == Answer::GetsThrough {
                answer = Answer::Harmless;
            }
            crate::dbg_log!("param {}: {way:?} is {answer:?}", param.name);
            proof.note_way(way, answer);
        }
        let told = |way: &str| proof.seen.ways.get(way);
        // Behind the end of a comment as well.
        state.refuses_closed_tags |= proof.seen.ways.iter().any(|(way, answer)| {
            let end = way.strip_suffix("<x");
            *answer == Answer::GetsThrough
                && end.is_some_and(|end| {
                    LISTED.iter().all(|tag| {
                        let answer = told(&format!("{end}{tag}"));
                        matches!(answer, Some(Answer::Refused | Answer::Harmless))
                    })
                })
        });
        if proof.is_conditional {
            return 0;
        }
        let told_of = |groups: &Option<Vec<Vec<String>>>| {
            let groups = groups.as_ref();
            groups.map_or(Told::Nothing, |groups| told_by(groups, told))
        };
        let told: Vec<Told> = taken.iter().map(told_of).collect();
        let mut alone: Vec<bool> = told.iter().map(|told| *told == Told::Refused).collect();
        let refused = alone.iter().filter(|refused| **refused).count();
        let harmless: Vec<bool> = told.iter().map(|told| *told == Told::Harmless).collect();
        sheets::split(
            param,
            samples,
            (&mut alone, &harmless),
            &mut proof.seen.alone,
        );
        let order = |at: usize| match told[at] {
            Told::Refused => 0,
            _ if alone[at] => 1,
            _ => 2,
        };
        let mut sorted: Vec<usize> = (0..samples.len()).collect();
        sorted.sort_by_key(|at| order(*at));
        let sorted: Vec<Payload> = sorted.iter().map(|&at| samples[at].clone()).collect();
        samples.clone_from_slice(&sorted);
        proof.send_alone(at + alone.iter().filter(|alone| **alone).count());
        crate::dbg_log!(
            "param {}: {refused} of {} payloads are refused for a way out",
            param.name,
            samples.len(),
        );
        for payload in &samples[..refused] {
            proof.observe_payload(payload, None, Some(outside));
        }
        proof.note_explained(refused);
        refused
    }

    /// The samples from `at` on are refused by a filter in front of the page, or many of
    /// them at a time are. All of their ways out are harmless, so what is left to know is
    /// whether the page leaves some elements as they are. How many there are, if it does not.
    pub(super) async fn prove_by_markup(
        &self,
        param: &Param,
        payloads: &[Payload],
        at: usize,
        proof: &mut ShapeProof,
        state: &mut ParamScanState,
        waf_streak: &AtomicU32,
    ) -> usize {
        let Some(samples) = proof.take_for_markup(at) else {
            return 0;
        };
        let answer = Box::pin(self.ask_for_markup(param, proof, state, waf_streak)).await;
        proof.element_passes |= answer == Settled::GotThrough;
        if answer != Settled::Stands {
            return 0;
        }
        let samples = payloads.get(samples).unwrap_or_default();
        for payload in samples {
            proof.observe_unsent(payload, param.sealed.outside);
        }
        samples.len()
    }
}

#[cfg(test)]
mod tests;
