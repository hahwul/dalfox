//! `--baseline`: diff this run against a previous dalfox report so CI gates on
//! what is *new*, not on the whole backlog.
//!
//! Every run before this re-reported the same findings, which left no honest
//! failure threshold to set — `--limit` / `--only-poc` filter by *shape*, not by
//! *novelty*, so a pipeline gate was either permanently red or switched off.
//!
//! The baseline is an ordinary `--format json` / `--format jsonl` report: there
//! is no separate writer, and refreshing it is "accept the new findings, replace
//! the file".
//!
//! Failure is soft by design. An unreadable, malformed, or foreign-schema
//! baseline warns and disables the diff rather than failing the scan — a stale
//! path in a pipeline should not turn a working security scan into a red build
//! with no findings reported at all.

use crate::scanning::result::Result;
use serde::Deserialize;
use std::borrow::Cow;
use std::collections::HashSet;

use super::args::BASELINE_MODE_ANNOTATE;

/// Upper bound on a baseline report we will read into memory. Reports are
/// JSON/JSONL text; 64 MiB is far past any realistic backlog while still
/// failing fast on a path that resolves to something unbounded.
pub(crate) const MAX_BASELINE_BYTES: u64 = 64 << 20;

/// A loaded baseline, or a disabled one carrying the reason it was disabled.
///
/// Both cases are represented by the same type so the output path always has a
/// `baseline` block to report: an operator who passed `--baseline` and got no
/// suppression needs to see *why* in the same envelope as the findings.
pub(crate) struct Baseline {
    /// The `--baseline` path exactly as the operator typed it.
    pub(crate) path: String,
    /// `filter` or `annotate` (already validated by clap / config).
    pub(crate) mode: String,
    /// Identity keys of the findings recorded in the baseline report. Fewer
    /// than [`entries`] when the report holds several findings that share one
    /// identity (e.g. an `R` and a `V` for the same parameter and context).
    ///
    /// [`entries`]: Baseline::entries
    pub(crate) keys: HashSet<String>,
    /// How many finding entries the report actually contained. Reported as
    /// `meta.baseline.baseline_findings` so it lines up with the baseline
    /// file's own `findings_count` instead of the smaller deduplicated total.
    pub(crate) entries: usize,
    /// `Some` when the diff is disabled; the message is surfaced on stderr and
    /// in the structured `meta.baseline` block.
    pub(crate) warning: Option<String>,
}

impl Baseline {
    pub(crate) fn is_active(&self) -> bool {
        self.warning.is_none()
    }

    pub(crate) fn annotates(&self) -> bool {
        self.mode == BASELINE_MODE_ANNOTATE
    }

    /// True when this finding is absent from the baseline.
    pub(crate) fn is_new(&self, r: &Result) -> bool {
        !self.keys.contains(&key_for_result(r))
    }
}

/// The fields a finding's identity is derived from.
///
/// Named rather than positional: [`finding_key`] used to take consecutive
/// `&str` parameters, so any two could be swapped and still
/// compile. That is not a cosmetic risk here. The key is derived on two
/// independent paths — from a live [`Result`] and from a loaded
/// [`SavedFinding`], whose field declaration orders differ — and both must
/// produce byte-identical keys. Transpose one and every finding either reads
/// as new (noise) or, under `filter` mode, collides with an unrelated one and
/// is suppressed: the silent false-clean this module exists to avoid.
pub(super) struct FindingIdentity<'a> {
    data: &'a str,
    method: &'a str,
    param: &'a str,
    location: &'a str,
    inject_type: &'a str,
    cwe: &'a str,
    tier: &'a str,
    evidence: &'a str,
    detection_method: &'a str,
    payload: &'a str,
}

/// Stable cross-run identity of a finding.
///
/// Deliberately built from *what the finding is* and not *how this particular
/// run happened to surface it*: the payload (and therefore the query string of
/// `data`), the payload index, the AST line/column, request/response captures,
/// timings and ordering are all excluded, so cosmetic scan-to-scan variation
/// does not read as a new finding.
///
/// Included:
///   - **host + path** via [`identity_path`] and the **HTTP method**,
///   - **parameter name** and its **wire location** (a `q` in the query and a
///     `q` in a cookie are different findings),
///   - **injection context** (`inject_type`) and **CWE**,
///   - **tier**, so an `R` that becomes a `V` on a later run is reported as new
///     — an escalation is exactly the thing a gate should catch,
///   - **evidence family**: the `Source: … , Sink: …` pair for AST findings
///     (two distinct DOM flows through the same parameter are two findings),
///     falling back to the detection method for everything else. The raw
///     evidence string is *not* used — it carries line/column numbers and
///     payload text that shift for unrelated reasons.
fn finding_key(id: FindingIdentity<'_>) -> String {
    let path = identity_path(&id);
    let family = evidence_family(id.evidence, id.detection_method);
    join_fields(&[
        path.as_ref(),
        id.method,
        id.param,
        id.location,
        id.inject_type,
        id.cwe,
        id.tier,
        &family,
    ])
}

fn join_fields(fields: &[&str]) -> String {
    use std::fmt::Write as _;

    let mut key = String::new();
    // A field can contain a delimiter, so encode its byte length before its value.
    for field in fields {
        let _ = write!(key, "{}:{field}", field.len());
    }
    key
}

/// Where a finding is: its endpoint and parameter, its source and sink, or its
/// library. Unlike [`finding_key`], the same after the finding comes back with
/// another payload, context or tier.
pub(super) fn place_key(id: &FindingIdentity<'_>) -> String {
    let path = identity_path(id);
    if id.detection_method == "library" {
        // `jQuery 1.12.4 is known-vulnerable (…)`
        let library = id.evidence.split(" is known-vulnerable").next();
        let name = library
            .and_then(|l| l.rsplit_once(' '))
            .map(|(name, _)| name);
        return join_fields(&[path.as_ref(), "library", name.unwrap_or_default()]);
    }
    let family = evidence_family(id.evidence, id.detection_method);
    if family.starts_with("src=") {
        return join_fields(&[path.as_ref(), "ast", &family]);
    }
    join_fields(&[path.as_ref(), id.method, id.param, id.location])
}

pub(super) fn place_key_for_result(r: &Result) -> String {
    place_key(&identity_of(r))
}

pub(crate) fn key_for_result(r: &Result) -> String {
    finding_key(identity_of(r))
}

fn identity_of(r: &Result) -> FindingIdentity<'_> {
    FindingIdentity {
        data: &r.data,
        method: &r.method,
        param: &r.param,
        location: &r.location,
        inject_type: &r.inject_type,
        cwe: &r.cwe,
        tier: r.result_type.short(),
        evidence: &r.evidence,
        detection_method: r.detection_method.as_str(),
        payload: &r.payload,
    }
}

/// Keep the route and mask only the path segment that carried the captured value.
fn identity_path<'a>(id: &FindingIdentity<'a>) -> Cow<'a, str> {
    let endpoint = id.data.split(['?', '#']).next().unwrap_or_default();
    let path_index = if matches!(id.location, "Path" | "") {
        id.param
            .strip_prefix("path_segment_")
            .and_then(|index| index.parse::<usize>().ok())
    } else {
        None
    };
    let ast = id.detection_method == "ast";
    if (path_index.is_some() || id.location == "Path" || ast)
        && let Ok(url) = url::Url::parse(endpoint)
    {
        let path = url.path();
        let origin = &url[..url::Position::BeforePath];
        if let Some(index) = path_index
            && let Some(path) =
                crate::scanning::url_inject::replace_nonempty_path_segment(path, index, "*")
        {
            return Cow::Owned(format!("{origin}{path}"));
        }
        if let Some((parent, last)) = path.rsplit_once('/')
            && !last.is_empty()
        {
            // Older Path records may lack an index. DOM pathname records
            // identify their appended value using the saved capture.
            let legacy_path = id.location == "Path" && path_index.is_none();
            let ast_value = ast
                && !id.payload.is_empty()
                && urlencoding::decode(last).is_ok_and(|value| value == id.payload);
            if legacy_path || ast_value {
                return Cow::Owned(format!("{origin}{parent}/*"));
            }
        }
    }
    Cow::Borrowed(endpoint)
}

/// The file in `<file>:<line>:<col> - …`, or `None` when it is a URL.
fn evidence_file(evidence: &str) -> Option<&str> {
    let (position, _) = evidence.split_once(" - DOM-based XSS via ")?;
    let (rest, _column) = position.rsplit_once(':')?;
    let (file, _line) = rest.rsplit_once(':')?;
    (!file.contains("://")).then_some(file)
}

/// Reduce an evidence string to the part that is stable across runs.
///
/// AST evidence looks like `"<url>:<line>:<col> - <desc> (Source: <s>, Sink:
/// <k>)"`. The line/column and URL move whenever the page's JavaScript is
/// re-bundled; the source→sink pair is the actual identity of the flow, and it
/// is what distinguishes two AST findings that share a parameter label. Every
/// other producer gets its detection method, which is constant per finding.
fn evidence_family(evidence: &str, detection_method: &str) -> String {
    // Older reports may omit the method, so allow their existing evidence format.
    if matches!(detection_method, "ast" | "")
        && let Some((_, rest)) = evidence.split_once("(Source: ")
        && let Some((source, tail)) = rest.split_once(", Sink: ")
    {
        let sink = tail
            .strip_suffix(']')
            .and_then(|tail| tail.rsplit_once(") [script: "))
            .map(|(sink, _)| sink)
            .or_else(|| tail.strip_suffix(')'))
            .unwrap_or(tail);
        let flow = format!("src={};sink={}", source.trim(), sink.trim());
        // Evidence from `dalfox analyze` starts with a file, and with `--url`
        // every file has the same address.
        return match evidence_file(evidence) {
            Some(file) => format!("{flow};file={file}"),
            None => flow,
        };
    }
    detection_method.to_string()
}

/// The subset of a serialized finding needed to rebuild its identity key.
/// Every field defaults so an older report missing `location` or
/// `detection_method` still yields a usable key instead of being rejected.
#[derive(Deserialize)]
pub(super) struct SavedFinding {
    #[serde(rename = "type", default)]
    pub(super) tier: String,
    #[serde(default)]
    inject_type: String,
    #[serde(default)]
    pub(super) data: String,
    #[serde(default)]
    pub(super) method: String,
    #[serde(default)]
    pub(super) param: String,
    #[serde(default)]
    pub(super) evidence: String,
    #[serde(default)]
    cwe: String,
    #[serde(default)]
    pub(super) location: String,
    #[serde(default)]
    pub(super) detection_method: String,
    #[serde(default)]
    pub(super) payload: String,
    #[serde(default)]
    pub(super) request: Option<String>,
    #[serde(default)]
    pub(super) stored_on: Option<String>,
}

impl SavedFinding {
    pub(super) fn identity(&self) -> FindingIdentity<'_> {
        FindingIdentity {
            data: &self.data,
            method: &self.method,
            param: &self.param,
            location: &self.location,
            inject_type: &self.inject_type,
            cwe: &self.cwe,
            tier: &self.tier,
            evidence: &self.evidence,
            detection_method: &self.detection_method,
            payload: &self.payload,
        }
    }
}

/// Load `path`, returning a [`Baseline`] that is either active or carries the
/// reason the diff was disabled. Never fails the scan.
pub(crate) fn load(path: &str, mode: &str) -> Baseline {
    let disabled = |warning: String| Baseline {
        path: path.to_string(),
        mode: mode.to_string(),
        keys: HashSet::new(),
        entries: 0,
        warning: Some(warning),
    };

    let report = match read_report("--baseline", path) {
        Ok(report) => report,
        Err(warning) => return disabled(warning),
    };
    let keys = report
        .findings
        .iter()
        .map(|f| finding_key(f.identity()))
        .collect();

    Baseline {
        path: path.to_string(),
        mode: mode.to_string(),
        keys,
        entries: report.findings.len(),
        warning: None,
    }
}

/// A saved report, checked to be whole and of this version's schema.
pub(super) struct Report {
    pub(super) meta: Option<serde_json::Value>,
    pub(super) findings: Vec<SavedFinding>,
}

/// Read the report `flag` names. The error is a message that starts with the
/// flag and the path.
pub(super) fn read_report(flag: &str, path: &str) -> std::result::Result<Report, String> {
    let raw = crate::utils::fs::read_bounded(
        std::path::Path::new(path),
        MAX_BASELINE_BYTES,
        "saved report",
    )
    .map_err(|e| format!("{flag} '{path}' could not be read: {e}"))?;
    let (meta, findings) = parse_report(&raw)
        .map_err(|e| format!("{flag} '{path}' is not a dalfox JSON/JSONL report: {e}"))?;

    if meta.as_ref().is_some_and(|m| !m.is_object()) {
        return Err(format!("{flag} '{path}' metadata must be a JSON object"));
    }
    if meta.as_ref().and_then(|m| m["mode"].as_str()) == Some("only_discovery") {
        return Err(format!(
            "{flag} '{path}' is an only-discovery report, which contains parameter data instead of scan findings"
        ));
    }

    // Reject a report written by a different major version rather than diffing
    // against a schema whose field meanings we can't vouch for. Missing version
    // metadata is tolerated (hand-assembled baselines are a legitimate use).
    if let Some(v) = meta
        .as_ref()
        .and_then(|m| m.get("dalfox_version"))
        .and_then(|v| v.as_str())
    {
        let current = env!("CARGO_PKG_VERSION");
        if major_of(v) != major_of(current) {
            return Err(format!(
                "{flag} '{path}' was written by dalfox {v} but this is {current} (incompatible report schema)"
            ));
        }
    }

    let total = findings.len();
    // JSONL truncation at a line boundary still leaves valid JSON records.
    // Check the report's declared count when present, including meta-only files.
    if let Some(count) = meta.as_ref().and_then(|m| m.get("findings_count")) {
        let Some(declared) = count.as_u64().and_then(|n| usize::try_from(n).ok()) else {
            return Err(format!(
                "{flag} '{path}' has an invalid meta.findings_count (expected a nonnegative integer)"
            ));
        };
        if declared != total {
            return Err(format!(
                "{flag} '{path}' declares meta.findings_count={declared} but contains {total} finding entries"
            ));
        }
    }

    let findings = findings
        .into_iter()
        .enumerate()
        .map(|(index, value)| {
            value
                .is_object()
                .then(|| serde_json::from_value::<SavedFinding>(value).ok())
                .flatten()
                .filter(|f| !f.data.is_empty() || !f.param.is_empty())
                .ok_or_else(|| {
                    format!(
                        "{flag} '{path}' has an unrecognizable finding entry {}",
                        index + 1
                    )
                })
        })
        .collect::<std::result::Result<_, _>>()?;
    Ok(Report { meta, findings })
}

/// Major-version component of a semver-ish string (`"3.1.0"` → `"3"`).
pub(super) fn major_of(v: &str) -> &str {
    v.split('.').next().unwrap_or(v)
}

/// Accept both report shapes dalfox emits, plus a bare findings array:
///   - `--format json`  → `{ "meta": {...}, "findings": [...] }`
///   - `--format jsonl` → a `{"meta": {...}}` line followed by one finding/line
///   - bare `[ {...}, ... ]`
fn parse_report(
    raw: &str,
) -> std::result::Result<(Option<serde_json::Value>, Vec<serde_json::Value>), String> {
    let raw = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    if raw.trim().is_empty() {
        return Err("file is empty".to_string());
    }

    if let Ok(value) = serde_json::from_str::<serde_json::Value>(raw) {
        return match value {
            serde_json::Value::Object(mut map) => match map.remove("findings") {
                Some(serde_json::Value::Array(findings)) => Ok((map.remove("meta"), findings)),
                // A clean `--format jsonl` run writes exactly one line — the
                // meta envelope — which whole-file JSON parsing happily accepts
                // as an object with no `findings`. Rejecting it would break the
                // documented "record the backlog once, diff every run after"
                // flow for any repo whose first scan is clean: the baseline
                // would be permanently unreadable and every later run would
                // report its whole backlog as new.
                //
                // The whole-document dry-run envelope has additional fields.
                // Discovery JSONL uses the same shape as scan JSONL here and
                // is rejected by `load` using its metadata mode.
                None if map.len() == 1 && map.contains_key("meta") => {
                    Ok((map.remove("meta"), Vec::new()))
                }
                _ => Err("top-level object has no `findings` array".to_string()),
            },
            serde_json::Value::Array(findings) => Ok((None, findings)),
            _ => Err("top-level value is neither an object nor an array".to_string()),
        };
    }

    // JSONL. A single malformed line is a corrupt report, not a partial one —
    // silently diffing against half a baseline would suppress real findings.
    let mut meta = None;
    let mut findings = Vec::new();
    for (i, line) in raw.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let value: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("line {}: {}", i + 1, e))?;
        match value {
            serde_json::Value::Object(mut map) => {
                if let Some(m) = map.remove("meta") {
                    if meta.is_some() {
                        return Err(format!("line {}: duplicate metadata record", i + 1));
                    }
                    if !map.is_empty() {
                        return Err(format!(
                            "line {}: metadata record has unexpected fields",
                            i + 1
                        ));
                    }
                    meta = Some(m);
                } else {
                    findings.push(serde_json::Value::Object(map));
                }
            }
            _ => return Err(format!("line {}: not a JSON object", i + 1)),
        }
    }
    if meta.is_none() && findings.is_empty() {
        return Err("no JSON objects found".to_string());
    }
    Ok((meta, findings))
}

#[cfg(test)]
mod tests;

/// Load `--baseline` before any request goes out.
///
/// Up front on purpose: a stale or malformed baseline path is exactly what a
/// pipeline gets wrong, and finding out after a 20-minute scan is too late.
/// The warnings go to stderr for every format (stdout stays a clean machine
/// payload) rather than through `log_warn`, which only speaks in `plain`.
pub(crate) fn load_from_args(args: &super::args::ScanArgs) -> Option<Baseline> {
    use crate::utils::fs::paths_refer_to_same_file;
    use crate::utils::log::sanitize_log_message;
    use std::path::Path;

    args.baseline.as_ref().map(|path| {
        let display_path = sanitize_log_message(path);
        // `--output` pointed at the baseline overwrites it with this run's
        // report. Under the default `filter` mode that report holds only the
        // NEW findings, so the recorded backlog is destroyed and the next run
        // re-reports all of it. Refreshing a baseline means re-running WITHOUT
        // `--baseline`; warn rather than refuse, since `annotate` mode writes a
        // complete report and is a legitimate way to do it.
        if args.output.as_ref().is_some_and(|output| {
            paths_refer_to_same_file(Path::new(output), Path::new(path))
        }) {
            crate::ceprintln!(
                "Warning: --output and --baseline refer to the same file ('{display_path}'). In filter mode, the new report replaces the baseline with new findings only. Re-run without --baseline to refresh it."
            );
        }
        // `--limit` stops the scan once N findings accrue, and that count is
        // taken before the baseline diff runs. A target whose first N findings
        // are all already known therefore halts early and reports zero new
        // findings without having tested the rest of its parameters.
        if let Some(limit) = args.limit {
            crate::ceprintln!(
                "Warning: --limit counts findings before the --baseline diff, so a run whose first {limit} findings are all in the baseline stops early and reports 0 new. Drop --limit when gating on new findings."
            );
        }
        let loaded = load(path, args.baseline_mode());
        match &loaded.warning {
            Some(w) => crate::ceprintln!(
                "Warning: {} — baseline diff disabled",
                sanitize_log_message(w)
            ),
            None => super::logging::log_info(
                args,
                &format!(
                    "baseline loaded: {} known findings from {}",
                    loaded.entries, display_path
                ),
            ),
        }
        loaded
    })
}
