//! Sends the samples of a [`ShapeProof`] many at a time.
//!
//! A filter that works character by character, or knows some words, treats a payload the
//! same whatever stands next to it. So once the page has changed the first payloads and
//! let nothing out, the others go into a few long values (sheets). If each comes back with
//! every letter and no way out of its place, all of the payloads in it would.
//!
//! A page that takes something out of a value shows no whole one. Then the sheets have a
//! mark before and after each payload, and one is harmless if the page still has both.
//!
//! What one payload in a sheet does to the others is the exception: a filter may change the
//! whole value for something in it, and then the others tell nothing. Such a filter changed
//! the bulk probe too, for one of its signs or its length, and may know some words as well.
//! So a payload goes into a sheet only if one was sent on its own that is no longer and has
//! no sign that it has not, and one that has none but its words ([`Traits`]). What does not
//! come back like that is sent one by one.

use super::block_learner::{as_it_arrives, percent_passes_through};
use super::shape_proof::{HANDLER, ShapeProof, TAG, decode, whole_copies};
use super::*;
use crate::parameter_analysis::WaysOut;

/// What a filter for whole values may look at.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Traits {
    /// The characters that are neither letters nor digits, one bit for each of ASCII and one
    /// for all others.
    signs: u128,
    length: usize,
    /// One bit for each of [`WORDS`], and one for any handler.
    words: u32,
    /// An address that runs, which it does only at the start of a value.
    is_address: bool,
    /// The ways that it takes out of the places on the page, one bit for each. If they are
    /// not known, which of [`SYNTAX`] it has.
    ways: u16,
}

/// What is on every block list. A payload may have it encoded.
const WORDS: [&str; 17] = [
    "<script",
    "<img",
    "<svg",
    "<iframe",
    "<a",
    "<body",
    "onload",
    "onerror",
    "onclick",
    "onmouse",
    "onfocus",
    "onblur",
    "onkey",
    "alert",
    "confirm",
    "prompt",
    "javascript",
];

/// What may end the place of a value. One that has none of these may come back as it was
/// sent, and be harmless for that alone.
const SYNTAX: [char; 9] = ['<', '>', '"', '\'', '`', '/', '*', '\n', '$'];

impl Traits {
    /// Nothing if `payload` takes none of the `ways` out.
    fn of(payload: &str, known_ways: Option<WaysOut>) -> Self {
        let is_address = super::live_code::is_executable_url(payload);
        let decoded = decode(payload);
        let ways = match known_ways {
            Some(ways) => ways.which_taken_by(payload) | ways.which_taken_by(&decoded),
            None => {
                let has = SYNTAX.iter().enumerate();
                let has = has.filter(|(_, sign)| decoded.contains(**sign));
                has.fold(0, |all, (bit, _)| all | 1 << bit)
            }
        };
        if ways == 0 && known_ways.is_some_and(|ways| !ways.is_replaced_by(payload)) {
            return Self::default();
        }
        // The bit of a control character that no payload has.
        const NOT_ASCII: u32 = 0;
        let signs = payload.chars().filter(|c| !c.is_ascii_alphanumeric());
        let signs = signs.fold(0, |all, c| {
            let bit = if c.is_ascii() {
                u32::from(c)
            } else {
                NOT_ASCII
            };
            all | 1 << bit
        });
        let text = decoded.to_ascii_lowercase();
        let has = |word: &str| match word.strip_prefix('<') {
            Some(name) => TAG.captures_iter(&text).any(|tag| &tag[1] == name),
            None => text.contains(word),
        };
        let words = WORDS.iter().enumerate().filter(|(_, word)| has(word));
        let words = words.fold(0, |all, (bit, _)| all | 1 << bit);
        Self {
            signs,
            length: payload.len(),
            words: words | u32::from(HANDLER.is_match(&text)) << WORDS.len(),
            is_address,
            ways,
        }
    }

    /// Whether one with these leads out of the same place as one with `other`.
    fn is_like(self, other: Self) -> bool {
        self.ways == other.ways && self.is_address == other.is_address
    }

    /// Whether a filter that changes a value for a sign or for its length, and changed one
    /// with these, changes one with `other` too.
    fn signs_speak_for(self, other: Self) -> bool {
        self.signs & !other.signs == 0 && self.length <= other.length && self.is_like(other)
    }

    /// The same for a filter that knows some words. One without any is no attack.
    fn words_speak_for(self, other: Self) -> bool {
        self.words != 0 && self.words & !other.words == 0 && self.is_like(other)
    }
}

/// Which of the `payloads` for `param` need a request of their own, next to those that are
/// not sent in a sheet anyway (`alone`): not one of which is known that it is `harmless`, or
/// of which another speaks. `known` are the traits of others that were sent before, and gets
/// those of all that are sent alone. One that does not get out on the page says nothing of
/// the others.
pub(super) fn split(
    param: &Param,
    payloads: &[Payload],
    (alone, harmless): (&mut [bool], &[bool]),
    known: &mut Vec<Traits>,
) {
    let traits_of = |payload| Traits::of(&as_it_arrives(param, payload), param.ways_out);
    let traits: Vec<Traits> = payloads.iter().map(|p| traits_of(p)).collect();
    let is_attack = |traits: &Traits| *traits != Traits::default();
    let sent = traits.iter().zip(&*alone).filter(|(_, alone)| **alone);
    known.extend(sent.map(|(traits, _)| *traits).filter(is_attack));
    let mut order: Vec<usize> = (0..payloads.len())
        .filter(|&at| !alone[at] && !harmless[at] && is_attack(&traits[at]))
        .collect();
    let mut pick = |order: &[usize], is_known: fn(Traits, Traits) -> bool| {
        for &at in order {
            if !alone[at] && !known.iter().any(|known| is_known(*known, traits[at])) {
                alone[at] = true;
                known.push(traits[at]);
            }
        }
    };
    order.sort_by_key(|&at| traits[at].length);
    pick(&order, Traits::signs_speak_for);
    order.retain(|&at| traits[at].words != 0);
    order.sort_by_key(|&at| traits[at].words.count_ones());
    pick(&order, Traits::words_speak_for);
}

/// Characters of a sheet once it is encoded for a URL. Some servers take no more than 2048
/// in a query.
const SHEET_LENGTH: usize = 1800;

/// Many payloads in one value.
#[derive(Debug, Default)]
struct Sheet {
    value: String,
    /// Where they stand in the list.
    payloads: Vec<usize>,
}

/// What stands between two payloads of a sheet, for a page that takes some of them out:
/// letters and digits, which no filter has a reason to touch.
fn mark(at: usize) -> String {
    format!("zq{at:02}qz")
}

/// `payloads` in as few values as possible for `param`. Those that hide what follows from an
/// HTML parser are at the end.
fn sheets_of(param: &Param, payloads: &[Payload], marked: bool) -> Vec<Sheet> {
    let on_wire = |text: &str| {
        let text = crate::encoding::pre_encoding::apply_pre_encoding(text, &param.pre_encoding);
        let kept = match percent_passes_through(param) {
            true => text.matches('%').count() * "25".len(),
            false => 0,
        };
        urlencoding::encode(&text).len() - kept
    };
    let (open, closed): (Vec<usize>, Vec<usize>) =
        (0..payloads.len()).partition(|&at| hides_what_follows(&payloads[at]));
    let mark = |at| match marked {
        true => mark(at),
        false => String::new(),
    };
    let start = |sheets: &mut Vec<Sheet>| {
        let value = mark(0);
        let length = on_wire(&value);
        sheets.push(Sheet {
            value,
            payloads: Vec::new(),
        });
        length
    };
    let mut sheets: Vec<Sheet> = Vec::new();
    let mut length = 0;
    for at in closed.into_iter().chain(open) {
        let next = |sheet: &Sheet| {
            let space = if sheet.value.is_empty() { "" } else { " " };
            let end = match marked {
                true => format!(" {}", mark(sheet.payloads.len() + 1)),
                false => String::new(),
            };
            format!("{space}{}{end}", payloads[at])
        };
        if sheets.is_empty() {
            length = start(&mut sheets);
        }
        let mut more = sheets.last().map(next).unwrap_or_default();
        if length + on_wire(&more) > SHEET_LENGTH
            && sheets.last().is_some_and(|s| !s.payloads.is_empty())
        {
            length = start(&mut sheets);
            more = sheets.last().map(next).unwrap_or_default();
        }
        length += on_wire(&more);
        if let Some(sheet) = sheets.last_mut() {
            sheet.value.push_str(&more);
            sheet.payloads.push(at);
        }
    }
    sheets
}

impl Sheet {
    /// Those of its payloads that each of at least `copies` copies of the value in `body`
    /// has both marks of.
    fn between_marks<'a>(&'a self, body: &str, copies: usize) -> impl Iterator<Item = usize> + 'a {
        let body = body.to_ascii_lowercase();
        let shown: Vec<Vec<bool>> = (body.split(&mark(0)).skip(1))
            .map(|copy| {
                let mut rest = Some(copy);
                let mut has = vec![true];
                for at in 1..=self.payloads.len() {
                    let found = rest.and_then(|rest| rest.split_once(&mark(at)));
                    rest = found.map(|(_, behind)| behind).or(rest);
                    has.push(found.is_some());
                }
                has
            })
            .collect();
        let is_shown = move |at: usize| {
            shown.len() >= copies && shown.iter().all(|has| has[at] && has[at + 1])
        };
        let payloads = self.payloads.iter().enumerate();
        payloads
            .filter(move |(at, _)| is_shown(*at))
            .map(|(_, &payload)| payload)
    }
}

/// Whether a parser takes what stands behind `payload` for a part of it.
fn hides_what_follows(payload: &str) -> bool {
    let lower = payload.to_ascii_lowercase();
    let is_odd = |quote| lower.matches(quote).count() % 2 == 1;
    let is_open = lower.rfind('<') > lower.rfind('>') || lower.contains("<!--");
    let is_raw_text = |name: &&str| {
        let start = lower.rfind(&format!("<{name}"));
        start.is_some() && start > lower.rfind(&format!("</{name}"))
    };
    let mut raw_text = crate::utils::html::segments::RAW_TEXT_ELEMENTS.iter();
    is_odd('"') || is_odd('\'') || is_open || raw_text.any(is_raw_text)
}

impl ScanWorkerCtx {
    /// Send the samples from `at` on in sheets. Those that came back harmless are moved
    /// to the front of them, and `proof` is told. How many there are.
    pub(super) async fn prove_in_sheets(
        &self,
        param: &Param,
        payloads: &mut [Payload],
        at: usize,
        proof: &mut ShapeProof,
        waf_streak: &std::sync::atomic::AtomicU32,
    ) -> usize {
        let Some(outside) = param.sealed.outside else {
            return 0;
        };
        let Some((samples, whole)) = proof.take_for_sheets(at) else {
            return 0;
        };
        let Some(samples) = payloads.get_mut(samples) else {
            return 0;
        };
        let sheets = sheets_of(param, samples, !whole);
        // It has to be worth a second try.
        if samples.is_empty() || sheets.len() * 3 > samples.len() {
            return 0;
        }
        let copies = param.sealed.copies.max(1);
        let mut harmless = vec![false; samples.len()];
        let mut sent = 0;
        while sent < sheets.len() && !self.cancelled() {
            // The first one shows whether the others are worth it.
            let some = match sent {
                0 if !whole => &sheets[..1],
                _ => &sheets[sent..sheets.len().min(sent + self.request_concurrency())],
            };
            let asked = some
                .iter()
                .map(|sheet| self.fetch_reflection(param, &sheet.value, waf_streak, false));
            let answers = futures::future::join_all(asked).await;
            sent += some.len();
            let mut is_worth_it = true;
            for (sheet, (kind, body, status, ..)) in some.iter().zip(answers) {
                let text = body.as_ref().map(|body| body.text.as_str());
                let is_page = (200..300).contains(&status);
                // Nor is there anything of the value on the page.
                let is_gone = |body: &str| !whole && !body.to_ascii_lowercase().contains(&mark(0));
                if kind.is_none()
                    && status != 0
                    && (!is_page
                        || text.is_some_and(|text| outside.is_refusal(text) || is_gone(text)))
                {
                    proof.note_answer(true, false);
                }
                let body = body.filter(|_| kind.is_none() && is_page);
                let body = body.filter(|body| outside.is_all_of(&body.text));
                let Some(body) = body.map(|body| body.text) else {
                    is_worth_it = false;
                    continue;
                };
                let is_whole = |value: &str| whole_copies(&body, value) >= copies;
                if !whole {
                    let mut found = 0;
                    for at in sheet.between_marks(&body, copies) {
                        harmless[at] = true;
                        found += 1;
                    }
                    is_worth_it &= found * 2 > sheet.payloads.len();
                } else if is_whole(&sheet.value)
                    // Payloads that are encoded in different ways are not decoded alike.
                    || sheet.payloads.iter().all(|&at| is_whole(&samples[at]))
                {
                    sheet.payloads.iter().for_each(|&at| harmless[at] = true);
                } else {
                    is_worth_it = false;
                }
            }
            if !is_worth_it {
                break;
            }
        }
        let proven = harmless.iter().filter(|harmless| **harmless).count();
        crate::dbg_log!(
            "{proven} of {} payloads came back harmless in {sent} requests (param={})",
            samples.len(),
            param.name,
        );
        let mut is_harmless = harmless.iter();
        let (mut sorted, others): (Vec<Payload>, Vec<Payload>) = (samples.iter().cloned())
            .partition(|_| is_harmless.next().is_some_and(|harmless| *harmless));
        for payload in &sorted {
            proof.removed |= !whole && outside.takes_elements();
            proof.observe_payload(payload, Some(true), Some(outside));
        }
        sorted.extend(others);
        samples.clone_from_slice(&sorted);
        proven
    }
}

#[cfg(test)]
mod tests;
