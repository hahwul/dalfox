//! What became of each parameter: why a target without a finding has none.
//!
//! A page that escapes every payload and a WAF that refuses every one of them both end
//! without a finding. This tells them apart by the answers that the scan got anyway; it
//! sends nothing of its own.

use crate::parameter_analysis::{FilterFingerprint, Location, Param};
use crate::scanning::result::{FindingMethod, Result as ScanResult};
use crate::target_parser::Target;
use crate::target_parser::session::Unshown;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The signs without which hardly a payload gets out of its place.
const MARKUP: [char; 4] = ['<', '>', '"', '\''];

// Plain comments on the variants: doc comments would go into the schema of the MCP tools, where
// each byte costs every session.
/// How the scan of one parameter ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ParamResult {
    // There is a finding for it.
    Finding,
    // Payloads came back escaped, or where nothing runs.
    Inert,
    // The page changes the payloads or takes something out, and what is left does not run.
    Filtered,
    // Payloads were refused: a WAF, an error status, a block page. What the page itself
    // would do with them is not known.
    Blocked,
    // Every value is answered with a redirect that does not have it.
    Redirected,
    // The value is not in the response.
    NotReflected,
    // `--sxss`: no page shows what was stored.
    NotStored,
    // Requests got no answer.
    Failed,
    // The scan ended first.
    Incomplete,
}

impl ParamResult {
    /// For a parameter whose value is not in the answer to a harmless one.
    pub(super) fn without_value(status: Option<u16>) -> Self {
        match status {
            None | Some(0) => Self::Failed,
            Some(401 | 403 | 406 | 429 | 503) => Self::Blocked,
            Some(300..=399) => Self::Redirected,
            Some(_) => Self::NotReflected,
        }
    }
}

/// How many payloads, sent one by one, were answered in which way.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Replies {
    /// Came back escaped, or where it cannot run.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub inert: u32,
    /// Answered with the page, but the payload is not in it as it was sent.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub removed: u32,
    /// Refused with an error status or a block page.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub blocked: u32,
    /// Redirected like any other value.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub redirected: u32,
    /// No answer.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failed: u32,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// One parameter of a target, and how its scan ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct ParamOutcome {
    pub param: String,
    /// Where it is sent, as in a finding.
    pub location: String,
    /// The address of its form, if that is not the target.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    pub result: ParamResult,
    /// Only with `inert` and `filtered`: whether payloads of every kind were judged, so that
    /// more of them would hardly change the result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conclusive: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replies: Option<Replies>,
    /// How the page treats special characters, as in a finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<FilterFingerprint>,
}

impl ParamOutcome {
    /// `param` before anything is known: what a worker that stops early, or panics, leaves.
    pub(super) fn untested(param: &Param) -> Self {
        Self {
            action: param.form_action_url.clone(),
            filter: param.filter.clone(),
            ..Self::of(&param.name, &param.location, ParamResult::Incomplete)
        }
    }

    pub(super) fn of(param: &str, location: &Location, result: ParamResult) -> Self {
        Self {
            param: param.to_string(),
            location: format!("{location:?}"),
            action: None,
            result,
            conclusive: None,
            replies: None,
            filter: None,
        }
    }

    /// There is a finding, and that has all the rest.
    pub(super) fn set_found(&mut self) {
        *self = Self {
            param: std::mem::take(&mut self.param),
            location: std::mem::take(&mut self.location),
            action: self.action.take(),
            result: ParamResult::Finding,
            conclusive: None,
            replies: None,
            filter: None,
        };
    }

    /// The result in a sentence, for a reader.
    pub(crate) fn describe(&self) -> String {
        let why = match self.result {
            ParamResult::Finding => "there is a finding for it",
            ParamResult::Inert => "payloads came back escaped, or where nothing runs",
            ParamResult::Filtered => "the page changes the payloads or takes something out",
            ParamResult::Blocked => "payloads were refused, the page itself may still be open",
            ParamResult::Redirected => "every value is answered with a redirect without it",
            ParamResult::NotReflected => "the value is not in the response",
            ParamResult::NotStored => "no page shows the stored value",
            ParamResult::Failed => "requests got no answer",
            ParamResult::Incomplete => "not tested to the end",
        };
        let signs = |signs: &[char]| signs.iter().filter(|sign| MARKUP.contains(sign)).collect();
        let (label, signs): (_, String) = match (&self.filter, self.result) {
            (Some(filter), ParamResult::Inert) => ("escapes", signs(&filter.encoded)),
            (Some(filter), ParamResult::Filtered) => ("removes", signs(&filter.blocked)),
            _ => ("", String::new()),
        };
        let mut notes = Vec::new();
        if !signs.is_empty() {
            notes.push(format!("{label} {signs}"));
        }
        if self.conclusive == Some(false) {
            notes.push("not every kind of payload was tried".to_string());
        }
        match notes.is_empty() {
            true => why.to_string(),
            false => format!("{why} ({})", notes.join("; ")),
        }
    }
}

/// The report for all parameters of `target`. `scanned` has those that got payloads, each with
/// its key, and `findings` is for [`mark_found`]. What the request has and no response showed
/// is added. Under `is_stored` that says nothing: those were not looked for on other pages.
pub(super) fn settle(
    target: &Target,
    scanned: Vec<(String, ParamOutcome)>,
    findings: HashSet<(&str, &str)>,
    is_stored: bool,
) -> Vec<ParamOutcome> {
    // Workers with one key share a finding.
    let found: HashSet<String> = (scanned.iter())
        .filter(|(_, outcome)| outcome.result == ParamResult::Finding)
        .map(|(key, _)| key.clone())
        .collect();
    let mut outcomes = Vec::with_capacity(scanned.len());
    for (key, mut outcome) in scanned {
        if found.contains(&key) {
            outcome.set_found();
        }
        outcome.action = (outcome.action.take()).filter(|action| !target.is_own_page(action));
        outcomes.push(outcome);
    }
    for (name, location, unshown) in target.session.unshown() {
        let result = match unshown {
            Unshown::Answered(status) if !is_stored => ParamResult::without_value(status),
            _ => ParamResult::Incomplete,
        };
        outcomes.push(ParamOutcome::of(&name, &location, result));
    }
    mark_found(&mut outcomes, &findings, false);
    outcomes
}

/// Mark the parameters that `results` has a finding for. A callback may have brought one since.
pub(crate) fn mark_results<'a>(
    outcomes: &mut [ParamOutcome],
    results: impl IntoIterator<Item = &'a ScanResult>,
) {
    let mut places = [HashSet::new(), HashSet::new()];
    for result in results {
        let is_late = result.detection_method == FindingMethod::Oob;
        places[usize::from(is_late)].insert((result.param.as_str(), result.location.as_str()));
    }
    let [known, late] = places;
    mark_found(outcomes, &known, false);
    mark_found(outcomes, &late, true);
}

/// Mark the parameters of a target that `findings` has, by their name and location. Those that
/// `are_late` were not there when the workers noted theirs.
fn mark_found(outcomes: &mut [ParamOutcome], findings: &HashSet<(&str, &str)>, are_late: bool) {
    if findings.is_empty() {
        return;
    }
    // How many have a place, and how many of them are known to have the finding.
    let mut places: HashMap<(String, String), (usize, usize)> = HashMap::new();
    for outcome in outcomes.iter() {
        let place = (outcome.param.clone(), outcome.location.clone());
        let (all, found) = places.entry(place).or_default();
        *all += 1;
        *found += usize::from(outcome.result == ParamResult::Finding);
    }
    let query = format!("{:?}", Location::Query);
    for outcome in outcomes {
        if outcome.result == ParamResult::Finding {
            continue;
        }
        let place = (outcome.param.as_str(), outcome.location.as_str());
        // What the scripts of the page read from its address is reported without a location.
        let is_of_page = place.1 == query && outcome.action.is_none();
        let from_address = is_of_page && findings.contains(&(place.0, ""));
        let (all, found) = places[&(outcome.param.clone(), outcome.location.clone())];
        if from_address || all == 1 && findings.contains(&place) {
            outcome.set_found();
        } else if (found == 0 || are_late) && findings.contains(&place) {
            // Two forms may have a field of one name, and the finding does not tell which it
            // is for.
            outcome.conclusive = None;
        }
    }
}

/// Whether `outcomes` are as good as those of an earlier scan of the same target. Of one that
/// was cut short less is known.
pub(crate) fn tells_more(outcomes: &[ParamOutcome], known: &[ParamOutcome]) -> bool {
    let untested = |outcomes: &[ParamOutcome]| {
        let is_untested = |outcome: &&ParamOutcome| outcome.result == ParamResult::Incomplete;
        outcomes.iter().filter(is_untested).count()
    };
    known.is_empty() || !outcomes.is_empty() && untested(outcomes) <= untested(known)
}

/// What was judged while the session may have been lost proves nothing.
pub(crate) fn doubt(outcomes: &mut [ParamOutcome]) {
    for outcome in outcomes {
        outcome.conclusive = outcome.conclusive.map(|_| false);
    }
}

/// The answers to the payloads of one parameter, while it is scanned.
#[derive(Debug, Default)]
pub(super) struct Tally {
    /// Came back and cannot run.
    inert: u32,
    /// How many of those had a sign that may lead out of a place. The others say nothing
    /// of what the page does with one.
    inert_with_sign: u32,
    /// Came back on an error page, by status: how many, and how many with a sign. Such a page
    /// may be a refusal.
    on_error: BTreeMap<u16, (u32, u32)>,
    /// Answers without the payload, by status.
    gone: BTreeMap<u16, u32>,
    block_pages: u32,
    /// It was shown, by the last phase that sent any, that no kind of payload does better.
    pub(super) proven: bool,
    /// That phase sent all payloads there are. This alone proves nothing if they were refused.
    pub(super) sent_all: bool,
    /// What it is if none of them comes back: a harmless value did not either.
    pub(super) unseen: Option<ParamResult>,
    /// A harmless value came back in a response that runs nothing, such as a JSON body.
    pub(super) is_data: bool,
    /// The page of a harmless value has the words of a block page too, so they tell nothing.
    pub(super) looks_blocked: bool,
    /// Something was reported.
    pub(super) reported: bool,
}

impl Tally {
    /// Note the answer to `payload`, for which nothing was reported.
    pub(super) fn note(&mut self, payload: &str, came_back: bool, status: u16, block_page: bool) {
        if came_back {
            let has_sign = u32::from(payload.contains(['<', '>', '"', '\'', '`', '\\']));
            if status >= 400 {
                let (all, with_sign) = self.on_error.entry(status).or_default();
                *all += 1;
                *with_sign += has_sign;
                return;
            }
            self.inert += 1;
            self.inert_with_sign += has_sign;
        } else if block_page {
            self.block_pages += 1;
        } else {
            *self.gone.entry(status).or_default() += 1;
        }
    }

    /// Fold the answers into `outcome`. `harmless` is the status that a harmless value gets, if
    /// it is known: the page of a path that does not exist is a 404 for every value.
    pub(super) fn conclude(&self, harmless: Option<u16>, outcome: &mut ParamOutcome) {
        if self.reported {
            return outcome.set_found();
        }
        let harmless = harmless.filter(|status| *status != 0);
        let mut inert = self.inert;
        let mut inert_with_sign = self.inert_with_sign;
        let mut refusals = self.block_pages;
        for (&status, &(all, with_sign)) in &self.on_error {
            if harmless == Some(status) {
                inert += all;
                inert_with_sign += with_sign;
            } else {
                refusals += all;
            }
        }
        if let Some(unseen) = self.unseen.filter(|_| inert == 0) {
            let is_untried = self.gone.is_empty() && refusals == 0;
            if unseen != ParamResult::Inert || is_untried {
                outcome.result = unseen;
                // A harmless value was there, and no payload was sent.
                outcome.conclusive = (unseen == ParamResult::Inert).then_some(false);
                return;
            }
        }
        let mut replies = Replies {
            inert,
            blocked: refusals,
            ..Replies::default()
        };
        for (&status, &count) in &self.gone {
            let is_usual = harmless.is_none_or(|harmless| harmless == status);
            let slot = match status {
                0 => &mut replies.failed,
                200..300 => &mut replies.removed,
                300..400 if is_usual => &mut replies.redirected,
                _ if harmless == Some(status) => &mut replies.removed,
                _ => &mut replies.blocked,
            };
            *slot += count;
        }
        let refused = replies.blocked + replies.redirected + replies.failed;
        let conclusive = self.proven || self.sent_all && refused == 0;
        // Of as many answers of two kinds, the less reassuring one counts.
        let by_count = [
            (inert_with_sign, ParamResult::Inert),
            (replies.redirected, ParamResult::Redirected),
            (replies.removed, ParamResult::Filtered),
            (replies.blocked, ParamResult::Blocked),
            (replies.failed, ParamResult::Failed),
        ];
        let most = by_count.into_iter().max_by_key(|(count, _)| *count);
        outcome.result = match most {
            // What a filter in front of the page lets through speaks for the rest.
            _ if self.proven && inert_with_sign > 0 => ParamResult::Inert,
            Some((1.., result)) => result,
            _ => ParamResult::Inert,
        };
        // Payloads that need a sign which the page takes out are not sent at all.
        let takes_out =
            |filter: &FilterFingerprint| filter.blocked.iter().any(|sign| MARKUP.contains(sign));
        if outcome.result == ParamResult::Inert && outcome.filter.as_ref().is_some_and(takes_out) {
            outcome.result = ParamResult::Filtered;
        }
        let is_judged = matches!(outcome.result, ParamResult::Inert | ParamResult::Filtered);
        outcome.conclusive = is_judged.then_some(conclusive);
        outcome.replies = (replies != Replies::default()).then_some(replies);
    }
}

#[cfg(test)]
mod tests;
