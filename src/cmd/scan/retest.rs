//! `--retest`: scan again only what a saved report found, and say for each
//! finding whether it is still there.
//!
//! The report names the endpoint and the parameter; the scan of each is the
//! ordinary one, with the whole payload set. Replaying the saved payload alone
//! would call a filter that blocks that one string a fix.
//!
//! A finding is `not_found` only when its request was tested from start to end.
//! Anything less (an unreachable target, a dead session, a login page, a
//! request body the report does not hold) is `not_tested`, with the reason.

use super::args::{DEFAULT_METHOD, ScanArgs};
use super::baseline::{self, SavedFinding};
use super::output::RequestTally;
use super::{ScanOutcome, ScanState, TargetRef, emit_error};
use crate::scanning::result::Result as Finding;
use crate::target_parser::Target;
use crate::utils::term::sanitize_display;
use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::OnceLock;
use url::Url;

/// Stands in for the payload in what the saved report recorded.
const PLACEHOLDER: &str = "1";

/// How many pages are searched for a form whose own page the report does not
/// name.
const MAX_FORM_PAGES: usize = 10;

/// One or more saved findings at the same place: the endpoint and parameter, or
/// the source and sink.
struct Place {
    key: String,
    finding: SavedFinding,
    /// [`Target::state_key`]s of the requests that test it, or why none can.
    requests: std::result::Result<Vec<String>, String>,
}

/// What one request has to test.
#[derive(Default)]
struct Plan {
    /// `-p` specs.
    params: Vec<String>,
    ast: bool,
    external_js: bool,
    libraries: bool,
}

pub(crate) struct Retest {
    path: String,
    places: Vec<Place>,
    plans: HashMap<String, Plan>,
    targets: Vec<Target>,
    /// This run has no login, and the report does not say whether its scan had
    /// one.
    login_unknown: bool,
    verdict: OnceLock<Verdict>,
}

struct Row {
    /// `None` when the finding could not be tested.
    found: Option<bool>,
    was: String,
    now: Option<Finding>,
    reason: String,
    method: String,
    url: String,
    param: String,
    location: String,
}

/// What a target answers to a request without a payload.
struct Page {
    /// The request carried the body that has the field.
    posted: bool,
    /// It has a login form, on a URL that is not a login page's.
    login: bool,
    text: String,
}

impl Page {
    fn has_field(&self, name: &str) -> bool {
        let quoted = ["\"", "'"]
            .iter()
            .any(|quote| self.text.contains(&format!("name={quote}{name}{quote}")));
        let bare = format!("name={name}");
        quoted
            || self.text.match_indices(&bare).any(|(at, _)| {
                let next = self.text[at + bare.len()..].chars().next();
                next.is_none_or(|c| c.is_whitespace() || matches!(c, '>' | '/'))
            })
    }
}

/// The answer for every place in the report.
pub(crate) struct Verdict {
    path: String,
    rows: Vec<Row>,
}

/// `V` before `A` before `R` before `I`.
fn rank(tier: &str) -> usize {
    ["V", "A", "R", "I"]
        .iter()
        .position(|t| *t == tier)
        .unwrap_or(usize::MAX)
}

/// A request the saved report lists as scanned.
struct Scanned {
    url: Url,
    method: String,
}

fn scanned(meta: Option<&serde_json::Value>) -> Vec<Scanned> {
    let Some(summary) = meta.and_then(|m| m["target_summary"].as_array()) else {
        return Vec::new();
    };
    summary
        .iter()
        .filter(|t| t["findings_count"].as_u64() != Some(0))
        .filter_map(|t| {
            let redirect = &t["redirect"];
            // The page is there.
            let address = match redirect["followed"] == true {
                true => &redirect["location"],
                false => &t["target"],
            };
            Some(Scanned {
                url: Url::parse(address.as_str()?).ok()?,
                method: t["method"].as_str().unwrap_or(DEFAULT_METHOD).to_string(),
            })
        })
        .collect()
}

impl SavedFinding {
    fn is_ast(&self) -> bool {
        self.detection_method == "ast"
            || (self.detection_method.is_empty() && self.evidence.contains("(Source: "))
    }

    fn in_body(&self) -> bool {
        matches!(
            self.location.as_str(),
            "Body" | "JsonBody" | "MultipartBody" | "GraphqlBody" | "XmlBody"
        )
    }

    fn path_segment(&self) -> Option<usize> {
        self.param.strip_prefix("path_segment_")?.parse().ok()
    }

    /// The `-p` specs that test this finding's parameter.
    fn specs(&self) -> Vec<String> {
        let kinds: &[&str] = match self.location.as_str() {
            "Query" => &["query"],
            "Body" => &["body"],
            "JsonBody" => &["json"],
            "MultipartBody" => &["multipart"],
            "GraphqlBody" => &["graphql"],
            "XmlBody" => &["xml"],
            "Path" => &["path"],
            "Fragment" => &["fragment"],
            // A report does not tell a cookie from a header.
            "Header" => &["header", "cookie"],
            // A flow in the page's own script: no parameter to inject.
            _ if self.is_ast() || self.param.is_empty() => return Vec::new(),
            _ => return vec![self.param.clone()],
        };
        kinds
            .iter()
            .map(|kind| format!("{}:{kind}", self.param))
            .collect()
    }

    /// The finding's URL as it was before the payload went in, as far as the
    /// finding alone tells.
    fn page(&self) -> Option<Url> {
        let mut url = Url::parse(&self.data).ok()?;
        let holds_payload =
            |text: &str| !self.payload.is_empty() && text.contains(self.payload.as_str());
        if let Some(index) = self.path_segment().filter(|_| self.location != "Header") {
            // A `/` in the payload is not one of the page's.
            if self.payload.contains('/')
                && let Ok(path) = urlencoding::decode(url.path())
                && holds_payload(&path)
            {
                let path = path.replacen(&self.payload, PLACEHOLDER, 1);
                url.set_path(&path);
            }
            let path = crate::scanning::url_inject::replace_nonempty_path_segment(
                url.path(),
                index,
                PLACEHOLDER,
            )?;
            url.set_path(&path);
        }
        if self.is_ast()
            && let Some((parent, last)) = url.path().rsplit_once('/')
            && urlencoding::decode(last).is_ok_and(|last| holds_payload(&last))
        {
            let parent = format!("{parent}/");
            url.set_path(&parent);
        }
        if url.query().is_some() {
            let own = |name: &str| {
                name == self.param && (self.location == "Query" || self.location.is_empty())
            };
            let pairs: Vec<(String, String)> = url
                .query_pairs()
                .map(|(name, value)| {
                    let value = if own(&name) || holds_payload(&value) {
                        PLACEHOLDER.to_string()
                    } else {
                        value.into_owned()
                    };
                    (name.into_owned(), value)
                })
                .collect();
            url.query_pairs_mut().clear().extend_pairs(pairs);
        }
        let fragment = (self.location == "Fragment")
            .then(|| format!("{}={PLACEHOLDER}", urlencoding::encode(&self.param)));
        url.set_fragment(fragment.as_deref());
        Some(url)
    }

    /// The recorded request body with the payload taken out, and the headers
    /// that describe it. Needs a report written with `--include-request`.
    fn body(&self) -> Option<Target> {
        let recorded =
            crate::target_parser::parse_raw_http_request(self.request.as_deref()?).ok()?;
        let body = recorded.data.as_deref()?;
        let data = if let Ok(mut json) = serde_json::from_str::<serde_json::Value>(body) {
            replace_in_json(&mut json, &self.payload);
            json.to_string()
        } else if recorded.multipart || self.location == "XmlBody" {
            [
                self.payload.clone(),
                self.payload
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;"),
            ]
            .iter()
            .filter(|payload| !payload.is_empty())
            .fold(body.to_string(), |body, payload| {
                body.replace(payload.as_str(), PLACEHOLDER)
            })
        } else {
            let mut out = url::form_urlencoded::Serializer::new(String::new());
            for (name, value) in url::form_urlencoded::parse(body.as_bytes()) {
                let own = name == self.param && self.location == "Body";
                let harmless = own.then(|| without_payload(&value, &self.payload));
                out.append_pair(&name, harmless.as_deref().unwrap_or(&value));
            }
            out.finish()
        };
        Some(Target {
            data: Some(data),
            multipart: recorded.multipart,
            headers: recorded
                .headers
                .iter()
                .filter(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .cloned()
                .collect(),
            ..Target::for_url(recorded.url)
        })
    }

    /// Why this run cannot test the finding, whatever the target answers.
    fn out_of_reach(&self, args: &ScanArgs) -> Option<&'static str> {
        let path = self.location == "Path" || self.path_segment().is_some();
        if self.data.starts_with("file:") {
            Some("found in a file: run `dalfox analyze` on it again")
        } else if self.detection_method == "oob" {
            Some("found through a callback, which can come long after a scan")
        } else if self.stored_on.is_some() && !args.sxss {
            Some("stored XSS: add --sxss")
        } else if self.param.contains(':') && !self.specs().is_empty() {
            Some("the parameter name contains `:`")
        } else if self.is_ast() && args.skip_ast_analysis {
            Some("--skip-ast-analysis is set")
        } else if path && (args.skip_discovery || args.skip_reflection_path) {
            Some("path discovery is off")
        } else if !self.is_ast() && args.skip_xss_scanning {
            Some("--skip-xss-scanning is set")
        } else {
            None
        }
    }
}

/// `value` without `payload`. What stands around it was needed to get it onto the page: the
/// rest of a JSON document or of an address, or a number.
fn without_payload(value: &str, payload: &str) -> String {
    let in_json = serde_json::to_string(payload).unwrap_or_default();
    // `\"` of a document has the `"` of the payload in it, so that comes first.
    let in_json = in_json.get(1..in_json.len().saturating_sub(1));
    let spellings = [
        in_json.unwrap_or_default(),
        payload,
        &*urlencoding::encode(payload),
    ];
    let spelling = spellings
        .into_iter()
        .find(|payload| !payload.is_empty() && value.contains(payload));
    match spelling {
        Some(payload) => value.replace(payload, PLACEHOLDER),
        None => PLACEHOLDER.to_string(),
    }
}

fn replace_in_json(value: &mut serde_json::Value, payload: &str) {
    match value {
        serde_json::Value::String(text) if !payload.is_empty() && text.contains(payload) => {
            *text = PLACEHOLDER.to_string();
        }
        serde_json::Value::Array(items) => {
            items.iter_mut().for_each(|v| replace_in_json(v, payload));
        }
        serde_json::Value::Object(map) => {
            map.values_mut().for_each(|v| replace_in_json(v, payload));
        }
        _ => {}
    }
}

/// Whether both URLs name the same page, leaving out the query and the path
/// segment that carried a payload.
fn same_page(a: &Url, b: &Url, segment: Option<usize>) -> bool {
    let path = |url: &Url| {
        segment
            .and_then(|index| {
                crate::scanning::url_inject::with_path_segment(url.path(), index, "*")
            })
            .unwrap_or_else(|| url.path().to_string())
            .trim_end_matches('/')
            .to_string()
    };
    a.origin() == b.origin() && path(a) == path(b)
}

/// The requests that test `finding`, or why the report is not enough to build
/// one.
fn requests_for(
    finding: &SavedFinding,
    scanned: &[Scanned],
    args: &ScanArgs,
) -> std::result::Result<Vec<Target>, String> {
    if let Some(reason) = finding.out_of_reach(args) {
        return Err(reason.to_string());
    }
    let page = finding
        .page()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .ok_or("the report has no usable URL for it")?;
    let segment = finding.path_segment();
    let is_get = |s: &&Scanned| s.method.eq_ignore_ascii_case("GET");
    let here: Vec<&Scanned> = scanned
        .iter()
        .filter(|s| same_page(&s.url, &page, segment))
        .collect();

    // The page of a form is scanned with GET, and its fields are found there
    // again, together with a new anti-CSRF token.
    let mut chosen: Vec<&Scanned> = here
        .iter()
        .copied()
        .filter(|s| {
            s.method.eq_ignore_ascii_case(&finding.method) || (finding.in_body() && is_get(s))
        })
        .collect();
    if chosen.is_empty() {
        chosen = here;
    }
    if chosen.is_empty() && finding.in_body() {
        // The form was on another page.
        chosen = scanned
            .iter()
            .filter(is_get)
            .filter(|s| s.url.origin() == page.origin() || scanned.len() == 1)
            .collect();
        if chosen.len() > MAX_FORM_PAGES {
            return Err("the report does not say which page has the form".to_string());
        }
    } else if chosen.len() > 1 {
        // One endpoint listed with several queries: take the one it was found on.
        let rest = |url: &Url| -> Vec<(String, String)> {
            url.query_pairs()
                .filter(|(name, _)| *name != finding.param)
                .map(|(name, value)| (name.into_owned(), value.into_owned()))
                .collect()
        };
        let wanted = rest(&page);
        let exact: Vec<&Scanned> = chosen
            .iter()
            .copied()
            .filter(|s| rest(&s.url) == wanted)
            .collect();
        if !exact.is_empty() {
            chosen = exact;
        }
    }
    // A `\` in another parameter ends the string before the payload's: the report
    // has it, the scanned URL does not.
    let ends_string = |url: &Url| {
        url.query_pairs()
            .any(|(name, value)| name != finding.param && value.ends_with('\\'))
    };
    if finding.location == "Query"
        && ends_string(&page)
        && !chosen.iter().any(|s| ends_string(&s.url))
    {
        chosen.clear();
    }
    if chosen.is_empty() && (finding.location == "Path" || segment.is_some()) {
        return Err("the report does not hold the URL that was scanned".to_string());
    }
    let alone = [Scanned {
        url: page,
        method: if finding.in_body() && finding.request.is_none() && args.data.is_none() {
            // Perhaps the form posts to its own page.
            "GET".to_string()
        } else {
            finding.method.to_ascii_uppercase()
        },
    }];
    if chosen.is_empty() {
        chosen.extend(&alone);
    }

    // `-X` cannot be combined with `--retest`, but a config file can set it.
    let overrides = ScanArgs {
        method: DEFAULT_METHOD.to_string(),
        data: None,
        ..args.clone()
    };
    let mut targets = Vec::new();
    for Scanned { url, method } in chosen {
        let mut url = url.clone();
        if finding.location == "Query" && !url.query_pairs().any(|(n, _)| n == finding.param) {
            url.query_pairs_mut()
                .append_pair(&finding.param, PLACEHOLDER);
        }
        let mut target = Target::for_url(url);
        if !matches!(method.as_str(), "GET" | "HEAD" | "") {
            target.method.clone_from(method);
            if let Some(data) = &args.data {
                target.data = Some(data.clone());
                target.multipart = crate::target_parser::is_raw_multipart(data);
            } else if let Some(recorded) = finding.body() {
                target.data = recorded.data;
                target.multipart = recorded.multipart;
                target.headers = recorded.headers;
            } else {
                continue;
            }
        }
        super::input::apply_request_cli_overrides(&mut target, &overrides);
        targets.push(target);
    }
    if targets.is_empty() {
        return Err(
            "the report does not hold the request body: add -d, or use a report written with --include-request"
                .to_string(),
        );
    }
    Ok(targets)
}

impl Retest {
    /// Read `--retest` and plan its requests. An unreadable report ends the
    /// run: there is nothing else to scan.
    pub(crate) fn load(args: &ScanArgs) -> std::result::Result<Option<Self>, ScanOutcome> {
        let Some(path) = &args.retest else {
            return Ok(None);
        };
        let report = baseline::read_report("--retest", path).map_err(|e| {
            emit_error(
                &args.format,
                crate::cmd::error_codes::FILE_READ_ERROR,
                &crate::utils::log::sanitize_log_message(&e),
            );
            ScanOutcome::Error
        })?;
        let scanned = scanned(report.meta.as_ref());
        let given: Vec<&str> = args
            .headers
            .iter()
            .map(|header| header.split(':').next().unwrap_or_default().trim())
            .collect();
        let has_login = !args.cookies.is_empty()
            || args.cookie_from_raw.is_some()
            || given
                .iter()
                .any(|name| super::state_file::is_credential_header(name));
        let missing_headers = report
            .meta
            .as_ref()
            .and_then(|m| m["custom_headers"].as_array())
            .into_iter()
            .flatten()
            .filter_map(|name| name.as_str())
            .filter(|name| !given.iter().any(|g| g.eq_ignore_ascii_case(name)))
            .collect::<Vec<_>>()
            .join(", ");
        let had_login = report
            .meta
            .as_ref()
            .and_then(|m| m["credentials"].as_bool());
        let mut retest = Self {
            login_unknown: had_login.is_none() && !has_login,
            path: path.clone(),
            places: Vec::new(),
            plans: HashMap::new(),
            targets: Vec::new(),
            verdict: OnceLock::new(),
        };
        let mut known: HashMap<String, usize> = HashMap::new();
        for finding in report.findings {
            let key = baseline::place_key(&finding.identity());
            if let Some(&index) = known.get(&key) {
                let place = &mut retest.places[index];
                if rank(&finding.tier) < rank(&place.finding.tier) {
                    place.finding.tier = finding.tier;
                }
                continue;
            }
            known.insert(key.clone(), retest.places.len());
            let requests = match requests_for(&finding, &scanned, args) {
                Ok(_) if had_login == Some(true) && !has_login => Err(
                    "the scan sent cookies or a login header: add --cookies or -H again"
                        .to_string(),
                ),
                Ok(_) if !missing_headers.is_empty() => Err(format!(
                    "the scan sent other headers: add -H again for {missing_headers}"
                )),
                requests => requests.map(|targets| retest.plan(&finding, targets)),
            };
            retest.places.push(Place {
                key,
                finding,
                requests,
            });
        }
        super::logging::log_info(
            args,
            &format!(
                "retest: {} finding(s) from {}, {} request(s) to scan",
                retest.places.len(),
                crate::utils::log::sanitize_log_message(path),
                retest.targets.len()
            ),
        );
        Ok(Some(retest))
    }

    fn plan(&mut self, finding: &SavedFinding, targets: Vec<Target>) -> Vec<String> {
        let mut keys = Vec::with_capacity(targets.len());
        for target in targets {
            let key = target.state_key();
            if !self.plans.contains_key(&key) {
                self.targets.push(target);
            }
            let plan = self.plans.entry(key.clone()).or_default();
            for spec in finding.specs() {
                if !plan.params.contains(&spec) {
                    plan.params.push(spec);
                }
            }
            plan.ast |= finding.is_ast();
            plan.external_js |= finding.is_ast() && finding.evidence.contains(" [script: ");
            plan.libraries |= finding.detection_method == "library";
            keys.push(key);
        }
        keys
    }

    pub(super) fn targets(&self) -> Vec<Target> {
        self.targets.clone()
    }

    /// Limit the scan of `target` to what the report found there.
    pub(super) fn narrow(&self, target: &Target, args: &mut ScanArgs) {
        let Some(plan) = self.plans.get(&target.state_key()) else {
            return;
        };
        args.data.clone_from(&target.data);
        args.skip_mining = true;
        args.skip_discovery |= plan.params.is_empty();
        args.skip_ast_analysis |= !plan.ast;
        args.analyze_external_js |= plan.external_js;
        args.detect_outdated_libs |= plan.libraries;
        args.param.clone_from(&plan.params);
    }

    /// Compare the report with everything this run found, before any output
    /// filter drops a finding.
    pub(super) async fn judge(
        &self,
        results: &[Finding],
        state: &ScanState,
        all_targets: &[TargetRef],
        requests: RequestTally,
    ) -> &Verdict {
        let mut now: HashMap<String, &Finding> = HashMap::new();
        for result in results {
            let entry = now
                .entry(baseline::place_key_for_result(result))
                .or_insert(result);
            if rank(result.result_type.short()) < rank(entry.result_type.short()) {
                *entry = result;
            }
        }
        let skipped = state.skipped_targets.lock().await;
        let session_lost = state.session_lost.lock().await;
        let interrupted = state.interrupted_targets.lock().await;
        let ast_skipped = state.ast_skipped.lock().await;
        // Why the scan of a target proves nothing about a finding it missed.
        let untested = |key: &String, ast: bool| -> Option<String> {
            if !all_targets.iter().any(|t| t.key == *key) {
                return Some("left out of this run".to_string());
            }
            if let Some(code) = skipped.get(key) {
                return Some(format!("skipped: {code}"));
            }
            if session_lost.contains_key(key) {
                return Some(crate::cmd::error_codes::SESSION_LOST.to_string());
            }
            if let Some(code) = interrupted.get(key) {
                return Some(code.unwrap_or("the scan stopped early").to_string());
            }
            if ast && ast_skipped.contains_key(key) {
                return Some("a script of the page was not analyzed".to_string());
            }
            requests
                .is_incomplete()
                .then(|| "too many requests failed".to_string())
        };
        let mut answers = HashMap::new();
        let mut rows = Vec::with_capacity(self.places.len());
        for place in &self.places {
            let finding = &place.finding;
            let now = now.get(&place.key).map(|r| (*r).clone());
            let mut reason = None;
            match &place.requests {
                _ if now.is_some() => {}
                Err(why) => reason = Some(why.clone()),
                Ok(keys) => {
                    reason = keys.iter().find_map(|key| untested(key, finding.is_ast()));
                    if reason.is_none() {
                        reason = self.refused(finding, keys, &mut answers).await;
                    }
                }
            }
            rows.push(Row {
                found: reason.is_none().then_some(now.is_some()),
                was: finding.tier.clone(),
                now,
                reason: reason.unwrap_or_default(),
                method: finding.method.clone(),
                url: finding.data.clone(),
                param: finding.param.clone(),
                location: finding.location.clone(),
            });
        }
        self.verdict.get_or_init(|| Verdict {
            path: self.path.clone(),
            rows,
        })
    }

    /// Why the requests in `keys` could not show `finding`, although their scan
    /// went through.
    async fn refused<'a>(
        &self,
        finding: &SavedFinding,
        keys: &'a [String],
        answers: &mut HashMap<&'a String, std::result::Result<Page, String>>,
    ) -> Option<String> {
        // A form is on one of the pages searched for it.
        let mut has_field = false;
        let field = if finding.location == "MultipartBody" {
            crate::scanning::url_inject::multipart_slot_base(&finding.param)
        } else {
            &finding.param
        };
        for key in keys {
            if !answers.contains_key(key) {
                answers.insert(key, self.page(key).await);
            }
            match &answers[key] {
                Err(why) => return Some(why.clone()),
                Ok(page) => {
                    let shown = finding.in_body() && page.has_field(field);
                    if page.login && self.login_unknown && !shown {
                        return Some("the page has a login form: add --cookies or -H".to_string());
                    }
                    has_field |= page.posted || shown;
                }
            }
        }
        (finding.in_body() && !has_field).then(|| "the form is not on the page".to_string())
    }

    /// The answer to the target's own request, without a payload. An error when
    /// the page is not the one that was tested: it wants a login, blocks the
    /// scanner, or refuses the values. A page that is gone (404, 410) does not
    /// have the finding any more.
    async fn page(&self, key: &str) -> std::result::Result<Page, String> {
        let gone = "the page did not answer";
        let target = self
            .targets
            .iter()
            .find(|t| t.state_key() == key)
            .ok_or(gone)?;
        let client = target.build_client_or_default();
        let build = || {
            let method = target.method.parse().unwrap_or(reqwest::Method::GET);
            let body = target.request_body();
            let form = body.as_deref().is_some_and(|b| {
                !target.multipart && !matches!(b.trim_start().get(..1), Some("{" | "[" | "<"))
            });
            let request = crate::utils::http::build_request(
                &client,
                target,
                method,
                target.url.clone(),
                body.map(|b| b.to_string()),
            );
            let typed = target
                .headers
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"));
            match (typed, form) {
                (false, true) => request.header(
                    reqwest::header::CONTENT_TYPE,
                    "application/x-www-form-urlencoded",
                ),
                _ => request,
            }
        };
        let answer = crate::parameter_analysis::send_with_body(target, build)
            .await
            .map_err(|_| gone)?;
        if answer.url().path() != target.url.path() {
            return Err(format!("the page redirected to {}", answer.url().path()));
        }
        let status = answer.status();
        if !status.is_success() && !matches!(status.as_u16(), 404 | 410) {
            return Err(format!("the page answered {}", status.as_u16()));
        }
        let text = crate::utils::http::read_body_counted(answer)
            .await
            .map_err(|_| gone)?;
        Ok(Page {
            posted: target.data.is_some(),
            login: super::session::has_login_form(&text)
                && !super::session::is_login_endpoint_url(target.url.as_str()),
            text,
        })
    }

    /// Whether a saved finding is still there and counts for the exit code. An
    /// output filter such as `--only-poc` does not change that.
    pub(super) fn is_failing(&self, args: &ScanArgs) -> bool {
        self.verdict.get().is_some_and(|v| {
            v.rows
                .iter()
                .filter_map(|row| row.now.as_ref())
                .any(|now| args.fails_run(now) && !args.below_min_confidence(now))
        })
    }

    /// Whether the run left a finding of the report untested.
    pub(super) fn is_incomplete(&self) -> bool {
        self.verdict.get().is_some_and(|v| v.count(None) > 0)
    }

    pub(super) fn path(&self) -> &str {
        &self.path
    }
}

impl Verdict {
    fn count(&self, found: Option<bool>) -> usize {
        self.rows.iter().filter(|row| row.found == found).count()
    }

    /// The `meta.retest` block.
    pub(super) fn to_json(&self) -> serde_json::Value {
        let findings: Vec<serde_json::Value> = self
            .rows
            .iter()
            .map(|row| {
                let mut entry = serde_json::json!({
                    "status": match row.found {
                        Some(true) => "found",
                        Some(false) => "not_found",
                        None => "not_tested",
                    },
                    "type": row.was,
                    "method": row.method,
                    "data": row.url,
                    "param": row.param,
                });
                if !row.location.is_empty() {
                    entry["location"] = serde_json::json!(row.location);
                }
                if let Some(now) = &row.now {
                    entry["type_now"] = serde_json::json!(now.result_type.short());
                }
                if row.found.is_none() {
                    entry["reason"] = serde_json::json!(row.reason);
                }
                entry
            })
            .collect();
        serde_json::json!({
            "path": self.path,
            "found": self.count(Some(true)),
            "not_found": self.count(Some(false)),
            "not_tested": self.count(None),
            "findings": findings,
        })
    }

    /// The table `plain` output ends with.
    pub(super) fn to_plain(&self) -> String {
        let mut out = format!(
            "[RETEST] {}: {} found, {} not found, {} not tested\n",
            sanitize_display(&self.path),
            self.count(Some(true)),
            self.count(Some(false)),
            self.count(None),
        );
        for (index, row) in self.rows.iter().enumerate() {
            let bullet = if index + 1 == self.rows.len() {
                "└──"
            } else {
                "├──"
            };
            let (color, status) = match row.found {
                Some(true) => (31, "found"),
                Some(false) => (32, "not found"),
                None => (33, "not tested"),
            };
            let mut tier = row.was.clone();
            if let Some(now) = row.now.as_ref().map(|now| now.result_type.short())
                && now != tier
            {
                let _ = write!(tier, " -> {now}");
            }
            let _ = write!(
                out,
                "  {bullet} \x1b[{color}m{status:<10}\x1b[0m [{}] {} {}",
                sanitize_display(&tier),
                sanitize_display(&row.method),
                sanitize_display(row.url.split(['?', '#']).next().unwrap_or_default()),
            );
            if !row.param.is_empty() {
                let _ = write!(out, " {}", sanitize_display(&row.param));
            }
            if !row.location.is_empty() {
                let _ = write!(out, " ({})", sanitize_display(&row.location));
            }
            if row.found.is_none() {
                let _ = write!(out, ": {}", sanitize_display(&row.reason));
            }
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests;
