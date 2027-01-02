//! `--state-file`: an opt-in, append-only record of which targets reached a
//! terminal state, so an interrupted mass scan resumes instead of restarting.
//!
//! Ctrl-C already stops cleanly and still prints what was found, but nothing
//! recorded *which targets finished* — so on a 50k-URL list, stopping at 80%
//! and re-running redid the 80%. The same applies to a crash, a lost SSH
//! session, or an OOM on a shared box.
//!
//! Shape of the file (JSONL, one object per line):
//!
//! ```text
//! {"dalfox_state":2,"version":"3.1.0","config_hash":"…","created":"…"}
//! {"target":"https://x/?a=1","method":"GET","request_hash":"…","outcome":"completed","at":"…"}
//! ```
//!
//! Design notes:
//!
//! - **Append-only.** A line is written whenever a target reaches a terminal
//!   state. A late run-wide transport-loss check can append a retryable state
//!   after the per-target record. A hard kill can at worst tear the final line
//!   — which [`load`] skips. Nothing is rewritten in place, so there is no
//!   window where the file is invalid. Lines are flushed but not `fsync`ed:
//!   that survives `kill -9` (the page cache outlives the process), not a
//!   machine crash, which is the right trade for a progress log.
//! - **A target with findings is `completed` only once they are reported.**
//!   Findings live in memory until the end-of-scan render, so a target that
//!   produced any is held back ([`StateFile::defer_completed`]) and recorded
//!   after the report is written ([`StateFile::commit_deferred`]); a kill or a
//!   failed `-o` write in between leaves it to be re-scanned rather than
//!   skipped with its findings lost. Targets with no findings have nothing to
//!   lose and are recorded immediately, as is everything under
//!   `--stream-findings`, which prints them as they are found.
//! - **Only `completed` is skipped.** `cancelled` (SIGINT / `--scan-timeout`,
//!   dead session, severe transport loss, or a per-target parameter cap) and
//!   `error` (preflight skip) targets are retried on the next run, because how
//!   much of them was actually covered is unknown. During a graceful stop,
//!   targets not yet dispatched are recorded as `cancelled` too, so the journal
//!   reflects the full unfinished portion of the run.
//! - **A configuration change starts fresh.** The header carries a hash of the
//!   scan-affecting configuration; when it does not match, the prior results
//!   are not comparable, so the file is reset rather than silently skipping
//!   targets under settings that never tested them (see [`config_hash`]).

use super::args::ScanArgs;
use crate::target_parser::Target;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

/// Bumped only if the record schema changes incompatibly. A file written by a
/// newer format is treated like a mismatched config hash: reset, never
/// misread.
pub(crate) const STATE_FORMAT_VERSION: u32 = 2;

/// Upper bound on a state file we will read back. Typical records are a couple
/// hundred bytes, so 256 MiB holds around a million targets while still failing
/// fast on a path that resolves to something unbounded.
pub(crate) const MAX_STATE_FILE_BYTES: u64 = 256 << 20;

/// Terminal state of one target, as recorded in the state file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TargetOutcome {
    /// Scanned to the end. The only outcome a later run skips.
    Completed,
    /// Cut short — Ctrl-C, `--scan-timeout`, a dead session, severe transport
    /// loss, or a per-target parameter cap — so coverage is unknown and the
    /// target is retried.
    Cancelled,
    /// Never scanned: dropped during preflight (unreachable, content-type
    /// mismatch, per-host cap). Also retried.
    Error,
}

impl TargetOutcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            TargetOutcome::Completed => "completed",
            TargetOutcome::Cancelled => "cancelled",
            TargetOutcome::Error => "error",
        }
    }
}

/// Cross-run identity of a target. Raw HTTP and HAR inputs carry request data
/// that can change independently of `ScanArgs` (body, headers, cookies, and
/// user-agent), so the URL/method key alone can silently reuse a completion
/// for a different captured request. Store only its digest to keep credentials
/// and request bodies out of the state file.
///
/// Credential *values* supplied run-wide (see [`CliCredentials`]) are left
/// out; everything else — names, other values, user-agent, body, and the
/// credentials inside an imported capture — counts.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub(crate) struct TargetIdentity {
    pub(crate) target: String,
    pub(crate) method: String,
    pub(crate) request_hash: String,
}

/// Headers whose value is a credential that rotates on re-authentication.
/// A curated list plus a few anchored suffixes, not substring matching:
/// `X-Author`, `Oauth-Scope`, `X-Session-Lang` or `Tokenizer-Mode` carry
/// ordinary values that can change what the server renders.
pub(crate) fn is_credential_header(name: &str) -> bool {
    const EXACT: &[&str] = &[
        "authorization",
        "proxy-authorization",
        "cookie",
        "x-api-key",
        "x-auth-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "x-access-key",
        "x-jwt-assertion",
    ];
    const SUFFIXES: &[&str] = &["-api-key", "-token", "-session-id"];
    let name = name.trim().to_ascii_lowercase();
    EXACT.contains(&name.as_str()) || SUFFIXES.iter().any(|s| name.ends_with(s))
}

/// Credentials the operator supplied for the whole run: credential headers
/// from `-H`, every `--cookies` pair, and the cookies of the
/// `--cookie-from-raw` file. These apply to every target and rotate on
/// re-login — refreshing them before resuming tests the same requests with
/// the same payloads — so their *values* are left out of a target's identity.
///
/// Credentials inside an imported raw-HTTP / HAR capture are different: two
/// captures that differ only by `Authorization` (tenant A vs tenant B) are
/// distinct requests, and collapsing them would let one's completion skip the
/// other. Those values stay hashed. A value is dropped only when that exact
/// name/value pair came from a run-wide source.
#[derive(Debug, Default)]
pub(crate) struct CliCredentials {
    /// `(lowercased header name, value)`.
    headers: HashSet<(String, String)>,
    cookies: HashSet<(String, String)>,
}

impl CliCredentials {
    pub(crate) fn from_args(args: &ScanArgs) -> Self {
        let mut creds = CliCredentials::default();
        for h in &args.headers {
            if let Some((n, v)) = h.split_once(':')
                && is_credential_header(n)
            {
                creds
                    .headers
                    .insert((n.trim().to_ascii_lowercase(), v.trim().to_string()));
                // Target resolution lifts `-H 'Cookie: …'` into `target.cookies`
                // (`job::lift_cookie_headers`), where the pairs are hashed by
                // value unless they are listed here too.
                if n.trim().eq_ignore_ascii_case("cookie") {
                    creds.cookies.extend(crate::job::split_cookie_pairs(v));
                }
            }
        }
        for c in &args.cookies {
            creds.cookies.extend(crate::job::split_cookie_pairs(c));
        }
        // Already read (and validated) by target resolution; a read failure
        // here only means those values keep counting.
        if let Some(path) = &args.cookie_from_raw
            && let Ok(content) = crate::utils::fs::read_bounded(
                std::path::Path::new(path),
                crate::utils::fs::MAX_FILE_READ_BYTES,
                "raw cookie file",
            )
        {
            creds
                .cookies
                .extend(super::input::cookie_pairs_from_raw_http(&content));
        }
        creds
    }
}

pub(crate) fn target_identity(target: &Target, cli: &CliCredentials) -> TargetIdentity {
    use sha2::{Digest, Sha256};

    let headers: Vec<(&str, &str)> = target
        .headers
        .iter()
        .map(|(n, v)| {
            let run_wide = cli
                .headers
                .contains(&(n.trim().to_ascii_lowercase(), v.trim().to_string()));
            (n.as_str(), if run_wide { "" } else { v.as_str() })
        })
        .collect();
    let (url, cookies) = match target.session.origin() {
        Some(origin) => (&origin.url, &origin.cookies),
        None => (&target.url, &target.cookies),
    };
    let cookies: Vec<(&str, &str)> = cookies
        .iter()
        .map(|(n, v)| {
            let run_wide = cli.cookies.contains(&(n.clone(), v.clone()));
            (n.as_str(), if run_wide { "" } else { v.as_str() })
        })
        .collect();
    let request_shape = serde_json::to_vec(&(&target.data, &headers, &cookies, &target.user_agent))
        .expect("target request fields serialize");
    TargetIdentity {
        target: url.to_string(),
        method: target.method.clone(),
        request_hash: hex::encode(Sha256::digest(request_shape)),
    }
}

/// Hash of the configuration that decides *what a completed target was tested
/// with*. A run whose hash differs cannot reuse the prior file's completions.
///
/// Built as a denylist over the whole of [`ScanArgs`] — every field counts
/// unless it is explicitly neutralized below — so a flag added later is
/// included automatically. That direction matters: a forgotten *exclusion*
/// costs an over-cautious fresh start, while a forgotten *inclusion* would
/// silently skip targets that were never tested under the new settings.
///
/// Neutralized, with the reason each cannot change what a completed target
/// covered:
///
/// - **Input source** (`targets`, `input_type`) — the same campaign is
///   legitimately driven as `dalfox file list.txt`, as a pipe, or as a shell
///   loop of `dalfox url <one>` invocations sharing one state file. Hashing
///   the target list would reset the file on every iteration of that loop,
///   which is precisely the workflow resume exists for.
/// - **Reporting** (`format`, `output`, `poc_type`, `include_*`, `no_color`,
///   `silence`, `stream_findings`, `baseline*`, `fail_on`, `state_file`, `dry_run`,
///   `only_discovery`) — presentation and post-processing of findings already
///   made. The two preview modes never write records at all. `limit`,
///   `limit_result_type`, `only_poc` and `min_confidence` are deliberately
///   *not* here: `--limit` stops the scan early, so it decides coverage, and
///   the other three and `tier_model` decide which findings count toward that stop
///   ([`crate::engine_options::EngineOptions::counts_toward_limit`]).
/// - **Run-wide credential values** (values of credential `headers`, every
///   `cookies` value, `cookie_from_raw`'s path) — see [`CliCredentials`].
///   Names stay hashed.
/// - **Pacing** (`timeout`, `scan_timeout`, `delay`, `rate_limit`, `retries`,
///   `retry_delay`, `workers`, `max_concurrent_targets`) — how fast requests
///   go out and how long one is waited on, not which are sent. Raising these
///   after a timeout-heavy run is the normal reaction to an interrupted scan;
///   the targets that suffered are recorded `cancelled`/`error` and retried
///   regardless.
///
/// The major version is mixed in for the same reason `--baseline` refuses a
/// report from another major: payload sets and detection change between them,
/// so completions are not comparable even with identical flags.
pub(crate) fn config_hash(args: &ScanArgs) -> String {
    use sha2::{Digest, Sha256};

    let d = ScanArgs::default();
    let mut a = args.clone();

    // Input source.
    a.targets = d.targets.clone();
    a.input_type = d.input_type.clone();
    // Reporting / post-processing.
    a.format = d.format.clone();
    a.output = d.output.clone();
    a.poc_type = d.poc_type.clone();
    a.include_request = d.include_request;
    a.include_response = d.include_response;
    a.include_all = d.include_all;
    a.no_color = d.no_color;
    a.silence = d.silence;
    a.stream_findings = d.stream_findings;
    a.baseline = d.baseline.clone();
    a.baseline_mode_arg = d.baseline_mode_arg.clone();
    a.fail_on = d.fail_on.clone();
    a.state_file = d.state_file.clone();
    a.dry_run = d.dry_run;
    a.only_discovery = d.only_discovery;
    // Pacing.
    a.timeout = d.timeout;
    a.scan_timeout = d.scan_timeout;
    a.delay = d.delay;
    a.rate_limit = d.rate_limit;
    a.retries = d.retries;
    a.retry_delay = d.retry_delay;
    a.workers = d.workers;
    a.max_concurrent_targets = d.max_concurrent_targets;
    // Credentials — rotated on re-authentication, the normal step before
    // resuming (see [`is_credential_header`]). Names stay: adding or dropping
    // a header or cookie still starts fresh. `--cookie-from-raw` is a path to
    // a re-exported request; its cookie names reach every target's identity.
    a.headers = args
        .headers
        .iter()
        .map(|h| match h.split_once(':') {
            Some((n, _)) if is_credential_header(n) => format!("{}:", n.trim()),
            _ => h.clone(),
        })
        .collect();
    a.cookies = args
        .cookies
        .iter()
        .map(|c| {
            crate::job::split_cookie_pairs(c)
                .into_iter()
                .map(|(n, _)| n)
                .collect::<Vec<_>>()
                .join("; ")
        })
        .collect();
    a.cookie_from_raw = d.cookie_from_raw.clone();

    // Provenance, not configuration: `explicit` records *which* flags were
    // typed, and every value it could influence is already hashed on its own
    // above. Hashing it too would mean `dalfox scan --workers 50` and a config
    // file supplying the same 50 produce different hashes for an identical
    // scan, so the state file would reset whenever a setting moved between the
    // two — a difference that changes nothing about what a target was tested
    // with.
    //
    // Note this neutralization does not make the *upgrade* free: the field
    // still widens `ScanArgs: Debug`, so every state file written before it
    // existed hashes differently and resets once on first run after upgrading.
    // That is the direction this function deliberately errs in (see the
    // denylist rationale above) — a needless re-scan, never a silent skip.
    a.explicit = d.explicit.clone();
    // Job-only (REST/MCP never write a state file); always the default here.
    a.discard_below_min_confidence = d.discard_below_min_confidence;

    // `ScanArgs: Debug` is the whole struct by construction, which is what
    // makes the denylist above self-maintaining.
    let mut hasher = Sha256::new();
    hasher.update(super::baseline::major_of(env!("CARGO_PKG_VERSION")).as_bytes());
    hasher.update([0u8]);
    hasher.update(format!("{:?}", a).as_bytes());
    hex::encode(&hasher.finalize()[..8])
}

#[derive(Serialize, Deserialize)]
struct Header {
    dalfox_state: u32,
    version: String,
    config_hash: String,
    created: String,
}

#[derive(Serialize, Deserialize)]
struct Record {
    target: String,
    method: String,
    request_hash: String,
    outcome: String,
    at: String,
}

/// The current local time as RFC 3339 with its UTC offset, for the `created`
/// and `at` fields (`2026-12-03T14:05:09.5+05:30`).
fn now_rfc3339() -> String {
    let now = jiff::ZonedDateTime::now();
    now.timestamp()
        .display_with_offset(now.offset())
        .to_string()
}

/// What reading an existing state file produced.
struct Loaded {
    completed: HashSet<TargetIdentity>,
    /// Terminal state already on record per target identity, including the
    /// non-reusable ones. Used to suppress a re-record of an outcome the file
    /// already carries, which is what bounds the file's growth: without it a
    /// permanently unreachable host adds one `error` line per run until the
    /// file crosses the read cap and the campaign can no longer be resumed.
    prior: std::collections::HashMap<TargetIdentity, String>,
    /// Set when the file could not be resumed from and has to be started over;
    /// carries the operator-facing reason.
    reset: Option<String>,
    /// Lines that did not parse — a torn final line after a hard kill, in the
    /// normal case. Reported so a *systematically* unreadable file is visible
    /// rather than looking like an empty one.
    corrupt_lines: usize,
    /// The file exists but holds no header (whitespace-only, e.g. `echo > f`).
    /// Its length is non-zero, so the writer must be told to add one anyway.
    blank: bool,
}

/// Read `path` and decide whether its completions can be reused under `hash`.
///
/// Three outcomes, and which one applies is decided by how much we can vouch
/// for the file's contents:
///
/// - **Reusable** — a dalfox state file whose header matches this run.
/// - **Reset** — a dalfox state file we understand but cannot reuse (older
///   format version, foreign config hash). Its records are known to describe
///   scans under other settings, so [`StateFile::open`] moves it aside and
///   starts a new one.
/// - **`Err`** — anything else: a file we cannot read at all, or one whose
///   first line is not a dalfox header. Both are files whose contents we
///   cannot judge, and the reset path would destroy them. A single typo
///   (`--state-file urls.txt`) must not eat the target list, so the run stops
///   and says so instead.
fn load(path: &str, hash: &str) -> Result<Loaded, String> {
    let fresh = |reset: Option<String>| {
        Ok(Loaded {
            completed: HashSet::new(),
            prior: std::collections::HashMap::new(),
            reset,
            corrupt_lines: 0,
            blank: false,
        })
    };

    let raw = match crate::utils::fs::read_bounded_bytes(
        std::path::Path::new(path),
        MAX_STATE_FILE_BYTES,
        "state file",
    ) {
        Ok(raw) => raw,
        // No file yet is the ordinary first run, not a reset.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return fresh(None),
        Err(e) => {
            return Err(format!(
                "--state-file '{}' could not be read ({}); move it aside or point --state-file elsewhere",
                path, e
            ));
        }
    };

    // Decode each line independently so bad bytes in a record cannot hide
    // completed targets elsewhere in the journal.
    let mut lines = raw
        .split(|&b| b == b'\n')
        .map(std::str::from_utf8)
        .filter(|line| !matches!(line, Ok(line) if line.trim().is_empty()));
    let Some(header_line) = lines.next() else {
        return fresh(None).map(|l| Loaded { blank: true, ..l });
    };

    let Some(header) = header_line
        .ok()
        .and_then(|line| serde_json::from_str::<Header>(line).ok())
    else {
        return Err(format!(
            "--state-file '{}' is not a dalfox state file (no state header on its first line); move it aside or point --state-file elsewhere",
            path
        ));
    };
    if header.dalfox_state != STATE_FORMAT_VERSION {
        return fresh(Some(format!(
            "'{}' is state format v{} but this build writes v{}",
            path, header.dalfox_state, STATE_FORMAT_VERSION
        )));
    }
    if header.config_hash != hash {
        return fresh(Some(format!(
            "scan configuration changed since '{}' was written (recorded {}, now {})",
            path, header.config_hash, hash
        )));
    }

    let mut prior = std::collections::HashMap::new();
    let mut corrupt_lines = 0usize;
    for line in lines {
        match line
            .ok()
            .and_then(|line| serde_json::from_str::<Record>(line).ok())
        {
            Some(r) => {
                let key = TargetIdentity {
                    target: r.target,
                    method: r.method,
                    request_hash: r.request_hash,
                };
                // The last record wins. A target can be marked completed in
                // one run and cancelled/error in a later attempt; retaining
                // any earlier completion would make the next run skip it.
                prior.insert(key, r.outcome);
            }
            None => corrupt_lines += 1,
        }
    }

    let completed = prior
        .iter()
        .filter(|(_, outcome)| *outcome == TargetOutcome::Completed.as_str())
        .map(|(key, _)| key.clone())
        .collect();

    Ok(Loaded {
        completed,
        prior,
        reset: None,
        corrupt_lines,
        blank: false,
    })
}

/// Whether the (non-empty) file at `path` ends in '\n'. Unreadable counts as
/// terminated: the append that follows reports the real error.
fn ends_with_newline(path: &str) -> bool {
    use std::io::{Read, Seek, SeekFrom};
    let mut last = *b"\n";
    std::fs::File::open(path)
        .and_then(|mut f| {
            f.seek(SeekFrom::End(-1))?;
            f.read_exact(&mut last)
        })
        .map(|_| last[0] == b'\n')
        .unwrap_or(true)
}

/// An open state file: the completions carried over from previous runs, plus
/// the append handle this run records into.
pub(crate) struct StateFile {
    path: String,
    /// Run-wide credentials, left out of every target's identity.
    cli_credentials: CliCredentials,
    completed: HashSet<TargetIdentity>,
    /// Latest outcome on record per target: loaded from the file at open and
    /// updated on every append this run makes, so a dedup check or a later
    /// downgrade compares against what the file's *last* line says, not
    /// against what it said before this run started.
    prior: Mutex<std::collections::HashMap<TargetIdentity, String>>,
    /// `None` when this run must not write — a preview mode, or once a write
    /// has failed (the warning is emitted once and the scan continues, rather
    /// than repeating per target).
    handle: Mutex<Option<std::fs::File>>,
    write_failed: AtomicBool,
    /// Targets that finished with findings still only in memory. Their
    /// `completed` record waits for [`StateFile::commit_deferred`], called once
    /// the report is out: a kill, an OOM or a failed `-o` write before that
    /// would otherwise leave a target the next run skips and a report that
    /// never held its findings.
    deferred: Mutex<Vec<TargetIdentity>>,
    silence: bool,
    /// Why the prior file was set aside, if it was. Surfaced by the caller.
    pub(crate) reset_reason: Option<String>,
    /// Unparseable lines skipped while reading.
    pub(crate) corrupt_lines: usize,
    /// Where a reset moved the previous file, when one was moved.
    pub(crate) reset_backup: Option<String>,
}

/// Keep the old journal before creating a new one for the changed configuration.
fn backup_state_file(
    path: &str,
    args: &ScanArgs,
    target_files: &[PathBuf],
    config_path: Option<&Path>,
) -> Result<String, String> {
    use crate::utils::fs::paths_refer_to_same_file;

    const OUTPUT_CONFLICT: &str = "--output must use a different file from the --state-file backup";
    let mut index = 0;
    loop {
        let backup = if index == 0 {
            format!("{path}.bak")
        } else {
            format!("{path}.bak.{index}")
        };
        let backup_path = Path::new(&backup);
        let output_conflicts = || {
            args.output
                .as_deref()
                .is_some_and(|output| paths_refer_to_same_file(Path::new(output), backup_path))
        };
        if output_conflicts() {
            return Err(OUTPUT_CONFLICT.into());
        }
        if target_files
            .iter()
            .any(|input| paths_refer_to_same_file(input, backup_path))
        {
            return Err("--state-file backup and target input must use separate files".into());
        }
        if config_path.is_some_and(|config| paths_refer_to_same_file(config, backup_path)) {
            return Err("--state-file backup and the config file must use separate files".into());
        }
        if let Some(input) =
            super::startup::auxiliary_input_alias(args, backup_path, args.baseline.as_deref())
        {
            return Err(format!(
                "--state-file backup and {input} must use separate files"
            ));
        }

        // Reserve the candidate exclusively so concurrent resets cannot select
        // the same name. Only replace our own empty reservation.
        match std::fs::File::create_new(backup_path) {
            Ok(reservation) => drop(reservation),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                index += 1;
                continue;
            }
            Err(error) => {
                return Err(format!(
                    "--state-file backup '{backup}' could not be created: {error}"
                ));
            }
        }

        // Different spellings of a new path can start resolving to the same
        // file once it exists on a case-insensitive filesystem.
        if output_conflicts() {
            let _ = std::fs::remove_file(backup_path);
            return Err(OUTPUT_CONFLICT.into());
        }
        if let Err(error) = std::fs::rename(path, backup_path) {
            let _ = std::fs::remove_file(backup_path);
            return Err(format!(
                "--state-file '{path}' has to be started over but could not be moved to '{backup}': {error}"
            ));
        }
        return Ok(backup);
    }
}

impl StateFile {
    /// Open `path` for a scanning run: read what previous runs completed under
    /// the same configuration, then position the file for appends.
    ///
    /// Fails when the file cannot be written, or when it exists and cannot be
    /// read or recognized (see [`load`]). The operator asked for a resumable
    /// run; finding out after a two-hour scan that nothing was recorded is the
    /// failure this whole feature exists to prevent, so both are reported up
    /// front, before any request goes out.
    pub(crate) fn open_for_scan(
        path: &str,
        args: &ScanArgs,
        target_files: &[PathBuf],
        config_path: Option<&Path>,
    ) -> Result<Self, String> {
        Self::open_inner(path, args, false, target_files, config_path)
    }

    #[cfg(test)]
    pub(crate) fn open(path: &str, args: &ScanArgs) -> Result<Self, String> {
        Self::open_for_scan(path, args, &[], None)
    }

    /// Open `path` for a run that must not touch it: `--dry-run` and
    /// `--only-discovery` filter their plan through the recorded completions,
    /// but they send no attack traffic and complete nothing, so they have no
    /// business creating the file, writing a header, or setting it aside on a
    /// hash mismatch. Pricing out `--deep-scan` with a `--dry-run` must not
    /// disturb a campaign's recorded progress.
    pub(crate) fn open_read_only(path: &str, args: &ScanArgs) -> Result<Self, String> {
        Self::open_inner(path, args, true, &[], None)
    }

    fn open_inner(
        path: &str,
        args: &ScanArgs,
        read_only: bool,
        target_files: &[PathBuf],
        config_path: Option<&Path>,
    ) -> Result<Self, String> {
        let hash = config_hash(args);
        let loaded = load(path, &hash)?;
        let loaded_blank = loaded.blank;

        let mut state = StateFile {
            path: path.to_string(),
            cli_credentials: CliCredentials::from_args(args),
            completed: loaded.completed,
            prior: Mutex::new(loaded.prior),
            handle: Mutex::new(None),
            write_failed: AtomicBool::new(false),
            deferred: Mutex::new(Vec::new()),
            silence: args.silence,
            reset_reason: loaded.reset,
            corrupt_lines: loaded.corrupt_lines,
            reset_backup: None,
        };

        if read_only {
            // A reset is a *write* decision; with nothing to write there is
            // nothing to reset, and the completions were already dropped by
            // `load`. Keep the reason (the caller still warns) but do not
            // touch the file.
            return Ok(state);
        }

        if state.reset_reason.is_some() {
            state.reset_backup = Some(backup_state_file(path, args, target_files, config_path)?);
        }

        let mut options = OpenOptions::new();
        options
            .create(true)
            .create_new(state.reset_backup.is_some())
            .append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            // The journal stores full target URLs, including query values.
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .map_err(|e| format!("--state-file '{}' could not be opened: {}", path, e))?;

        // A hard kill can leave the last line without its '\n'. Appending right
        // after it would glue the next record onto the fragment and lose both,
        // so terminate it first; the fragment then stays its own skipped line.
        let len = file.metadata().map(|m| m.len()).unwrap_or(0);
        if len > 0 && !ends_with_newline(path) {
            file.write_all(b"\n")
                .map_err(|e| format!("--state-file '{}' could not be written: {}", path, e))?;
        }

        // Header goes in when the file is new or was just moved aside. Judged
        // by length so a zero-byte file left behind by an earlier failure gets
        // one too, and by `blank` so a whitespace-only file does (the loader
        // skips blank lines, so the header may follow them).
        let needs_header = len == 0 || loaded_blank;
        if needs_header {
            let header = Header {
                dalfox_state: STATE_FORMAT_VERSION,
                version: env!("CARGO_PKG_VERSION").to_string(),
                config_hash: hash,
                created: now_rfc3339(),
            };
            let line = serde_json::to_string(&header)
                .map_err(|e| format!("--state-file header could not be encoded: {}", e))?;
            writeln!(file, "{}", line)
                .and_then(|_| file.flush())
                .map_err(|e| format!("--state-file '{}' could not be written: {}", path, e))?;
        }

        *state.handle.get_mut().expect("fresh mutex") = Some(file);
        Ok(state)
    }

    pub(crate) fn path(&self) -> &str {
        &self.path
    }

    /// How many targets previous runs finished — the number this run will skip
    /// if the input list is unchanged.
    pub(crate) fn completed_count(&self) -> usize {
        self.completed.len()
    }

    /// This run's identity for `target` (see [`target_identity`]).
    pub(crate) fn identity(&self, target: &Target) -> TargetIdentity {
        target_identity(target, &self.cli_credentials)
    }

    pub(crate) fn is_completed(&self, target: &Target) -> bool {
        self.completed.contains(&self.identity(target))
    }

    /// Append one terminal-state record. Best-effort by design: a scan that is
    /// producing findings must not be aborted because the progress log hit a
    /// full disk, so the first failure warns and the rest are silent.
    pub(crate) fn record(&self, target: &Target, outcome: TargetOutcome) {
        self.record_identity(self.identity(target), outcome);
    }

    /// Record an interrupted target unless another copy already completed it
    /// during this run.
    pub(crate) fn record_cancelled_if_not_completed(&self, target: &Target) {
        self.append(
            self.identity(target),
            TargetOutcome::Cancelled,
            |latest| latest != Some(TargetOutcome::Completed.as_str()),
        );
    }

    pub(crate) fn record_identity(&self, identity: TargetIdentity, outcome: TargetOutcome) {
        self.append(identity, outcome, |_| true);
    }

    /// Hold back `target`'s `completed` record until [`commit_deferred`]. For
    /// a target whose findings exist only in memory: recorded now, a hard kill
    /// would make the next run skip it with those findings never reported.
    ///
    /// [`commit_deferred`]: StateFile::commit_deferred
    pub(crate) fn defer_completed(&self, target: &Target) {
        let identity = self.identity(target);
        match self.deferred.lock() {
            Ok(mut g) => g.push(identity),
            Err(poisoned) => poisoned.into_inner().push(identity),
        }
    }

    /// Write the held-back `completed` records. Call only after the report
    /// that carries those targets' findings has been written.
    pub(crate) fn commit_deferred(&self) {
        let held = match self.deferred.lock() {
            Ok(mut g) => std::mem::take(&mut *g),
            Err(poisoned) => std::mem::take(&mut *poisoned.into_inner()),
        };
        for identity in held {
            self.record_identity(identity, TargetOutcome::Completed);
        }
    }

    /// Downgrade a target to `cancelled` after a run-wide transport-loss check,
    /// but only when its latest recorded outcome is `completed` — the one a
    /// later run would skip. A target already on record as `error` or
    /// `cancelled` is retried anyway; re-labelling it would only alternate
    /// `error`/`cancelled` lines on every run of a permanently unreachable
    /// host and grow the file without bound.
    pub(crate) fn downgrade_completed(&self, identity: TargetIdentity) {
        self.append(identity, TargetOutcome::Cancelled, |latest| {
            latest == Some(TargetOutcome::Completed.as_str())
        });
    }

    /// Append `outcome` for `identity` when `should_write` accepts the latest
    /// recorded outcome and it differs from `outcome`.
    fn append(
        &self,
        identity: TargetIdentity,
        outcome: TargetOutcome,
        should_write: impl FnOnce(Option<&str>) -> bool,
    ) {
        // The handle lock is held for the whole check-then-append, so two
        // records for one target cannot both pass the check against a stale
        // latest outcome.
        let mut guard = match self.handle.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let Some(file) = guard.as_mut() else {
            return;
        };
        let mut prior = match self.prior.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let latest = prior.get(&identity).map(String::as_str);
        // Nothing to say when the file already ends on this exact outcome for
        // this target. Retried targets are the common case — a host that is
        // down stays down — and re-appending an identical `error` line every
        // run is what would eventually push the file past the read cap and
        // strand the campaign.
        if latest == Some(outcome.as_str()) || !should_write(latest) {
            return;
        }
        let record = Record {
            target: identity.target.clone(),
            method: identity.method.clone(),
            request_hash: identity.request_hash.clone(),
            outcome: outcome.as_str().to_string(),
            at: now_rfc3339(),
        };
        let Ok(mut line) = serde_json::to_vec(&record) else {
            return;
        };
        line.push(b'\n');

        // Append the encoded record and its terminator in the same write
        // where possible. The lock serializes all writers in this scan.
        match file.write_all(&line).and_then(|_| file.flush()) {
            Ok(()) => {
                prior.insert(identity, outcome.as_str().to_string());
            }
            Err(e) => {
                *guard = None;
                if !self.write_failed.swap(true, Ordering::Relaxed) && !self.silence {
                    let path = crate::utils::log::sanitize_log_message(&self.path);
                    crate::ceprintln!(
                        "Warning: --state-file '{}' stopped recording ({}); the scan continues but is no longer resumable from this point",
                        path,
                        e
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
