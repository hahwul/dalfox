//! Small server-wide helpers: structured logging, scan-id derivation, cookie
//! parsing, scan-option validation, and the job-retention purge wrapper.

use super::*;

/// Normalize and range-check scan options so callers get a precise 400 instead
/// of having the server silently substitute defaults — or, worse, run a scan
/// that quietly does the wrong thing. The shared checks live in
/// [`crate::job::ScanOptionChecks`]; only `callback_url` is REST-specific.
pub(crate) fn validate_scan_options(opts: &mut ScanOptions) -> Result<(), String> {
    crate::job::ScanOptionChecks {
        method: opts.method.as_mut(),
        encoders: opts.encoders.as_deref().unwrap_or_default(),
        remote_payloads: opts.remote_payloads.as_deref().unwrap_or_default(),
        remote_wordlists: opts.remote_wordlists.as_deref().unwrap_or_default(),
        timeout: opts.timeout,
        delay: opts.delay,
        workers: opts.worker.map(|w| (w, "worker")),
        max_payloads_per_param: opts.max_payloads_per_param,
        scan_timeout: opts.scan_timeout,
        waf_bypass: opts.waf_bypass.as_deref(),
        force_waf: opts.force_waf.as_mut(),
        waf_min_confidence: opts.waf_min_confidence,
        min_confidence: opts.min_confidence.as_deref(),
        tier_model: opts.tier_model.as_deref(),
        headers: opts.header.as_deref().unwrap_or_default(),
        user_agent: opts.user_agent.as_deref(),
        cookies: opts.cookie.as_slice(),
        data: opts.data.as_deref(),
        params: opts.param.as_deref().unwrap_or_default(),
        proxy: Some(&mut opts.proxy),
        blind: Some((&mut opts.blind, "blind")),
        blind_oob: Some(&mut opts.blind_oob),
        blind_oob_wait: opts.blind_oob_wait,
        session_check: Some(&mut opts.session_check),
        session_check_url: Some(&mut opts.session_check_url),
        sxss: opts.sxss.unwrap_or(false),
        sxss_url: opts.sxss_url.as_mut(),
        sxss_method: opts.sxss_method.as_mut(),
        sxss_retries: opts.sxss_retries,
        ignore_param: opts.ignore_param.as_mut(),
        ignore_return: opts.ignore_return.as_deref().unwrap_or_default(),
        retries: opts.retries,
        retry_delay: opts.retry_delay,
    }
    .validate()?;
    // `send_terminal_webhook` dials http(s) only and returns silently for
    // anything else, so a `callback_url` with another scheme was accepted with
    // `200 OK` and then never fired — leaving the subscriber waiting forever for
    // a callback that was discarded at submission time.
    //
    // Normalizing (trim) rather than only checking is load-bearing: the stored
    // `callback_url` is what the dispatcher later dials, so a value with
    // surrounding whitespace would pass a check on the trimmed form and then be
    // dropped by the dispatcher's scheme test on the untrimmed one.
    if let Some(cb) = &opts.callback_url {
        let cb = cb.trim();
        if cb.is_empty() {
            // Empty already meant "no webhook" and still does. Refusing it would
            // break the routine `?callback_url=` templated-query shape without
            // closing any silent-drop hole.
            opts.callback_url = None;
        } else {
            if !has_http_scheme(cb) {
                return Err(
                    "callback_url must start with http:// or https:// and be an absolute URL"
                        .to_string(),
                );
            }
            crate::cmd::scan::validate_http_url(cb, "callback_url")?;
            opts.callback_url = Some(cb.to_string());
        }
    }
    Ok(())
}

/// Thin wrapper over `crate::job::purge_expired_jobs` that acquires the jobs
/// lock for the caller. Throttled by [`crate::job::purge_due`] so the O(n)
/// retention sweep doesn't run (and serialize all handlers on the jobs lock)
/// on every request, including the high-frequency poll path.
pub(crate) async fn purge_expired_jobs(state: &AppState) {
    if state.retention_secs > 0 && crate::job::purge_due(&state.last_purge_ms) {
        purge_jobs_map(
            &mut *state.jobs.lock().await,
            i64::from(state.retention_secs),
        );
    }
}

/// Parse an optional numeric query parameter, distinguishing "absent" (→
/// `Ok(None)`, use the default) from "present but unparseable" (→ `Err`).
/// GET /scan used to swallow `?timeout=abc` / `?worker=-5` via
/// `.and_then(|s| s.parse().ok())`, silently dropping the caller's override
/// and running with the default — while `?timeout=0` was correctly rejected.
/// This makes the bad-input handling consistent: a malformed value is a 400,
/// not a silent fallback.
pub(crate) fn parse_num_query<T>(
    params: &HashMap<String, String>,
    key: &str,
) -> Result<Option<T>, String>
where
    T: std::str::FromStr,
{
    match params.get(key) {
        Some(raw) => raw
            .trim()
            .parse::<T>()
            .map(Some)
            // Type-neutral wording: this helper also parses `waf_min_confidence`
            // as an f32, where "must be a non-negative integer" was simply wrong
            // advice for a value like `0.5x`.
            .map_err(|_| format!("{} must be a valid number (got '{}')", key, raw)),
        None => Ok(None),
    }
}

/// Lenient boolean query-parameter parse shared by GET /scan and DELETE
/// /scan/{id}. `?flag=1` / `true` / `yes` / `on` (any case, trimmed) read as
/// true; absent or anything else reads as false. Previously GET /scan accepted
/// only the exact string `"true"` while DELETE's `?purge` accepted `"1"` and
/// `"true"`, so the same `?include_request=1` silently did nothing.
pub(crate) fn parse_bool_query(params: &HashMap<String, String>, key: &str) -> bool {
    parse_opt_bool_query(params, key).unwrap_or(false)
}

/// Like [`parse_bool_query`] but preserves the present/absent distinction:
/// returns `None` when the key is absent and `Some(bool)` when present. Used
/// for flags whose default is *not* `false` (e.g. `insecure`, which defaults
/// to true), so the caller can apply its own default only when the query
/// parameter was omitted.
pub(crate) fn parse_opt_bool_query(params: &HashMap<String, String>, key: &str) -> Option<bool> {
    params.get(key).map(|v| {
        let v = v.trim();
        v == "1"
            || v.eq_ignore_ascii_case("true")
            || v.eq_ignore_ascii_case("yes")
            || v.eq_ignore_ascii_case("on")
    })
}

/// Admit a new scan for `url` under the server's `max_concurrent_scans` /
/// `max_retained_scans` caps, or `None` when at capacity. Shared by POST and
/// GET /scan; see [`crate::job::admit_job`].
pub(crate) async fn try_admit_and_queue(
    state: &AppState,
    url: &str,
    origin: &str,
    callback_url: Option<String>,
) -> Option<(String, WorkerLease)> {
    let mut jobs = state.jobs.lock().await;
    // Checked under the jobs lock, which `begin_shutdown` takes after raising
    // the flag: a scan is either admitted before the cancel sweep sees it, or
    // refused — never queued behind the sweep to run with no one waiting.
    if *state.shutting_down.borrow() {
        return None;
    }
    crate::job::admit_job(
        &mut jobs,
        url,
        origin,
        callback_url,
        state.max_concurrent_scans,
        state.max_retained_scans,
    )
    .ok()
}

/// The 503 "at capacity" message for a rejected admission.
pub(crate) fn at_capacity_message(state: &AppState) -> String {
    format!(
        "server at capacity: {} concurrent scans already in flight (raise or disable with --max-concurrent-scans)",
        state.max_concurrent_scans
    )
}

/// Open (creating if needed) the `--log-file` for appending.
///
/// On Unix the file is created `0600` because diagnostics can contain
/// sensitive data. An existing file keeps the permissions the operator gave it.
pub(crate) fn open_log_file(path: &str) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A named pipe can lose its reader or fill up. Neither should block
        // the server at startup or while logging a request.
        opts.mode(0o600).custom_flags(libc::O_NONBLOCK);
    }
    opts.open(path)
}

/// Device and inode, to notice that a path names a different file than before.
#[cfg(unix)]
fn file_id(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    Some((meta.dev(), meta.ino()))
}

/// std has no stable file identity here, so the log is opened for every line.
#[cfg(not(unix))]
fn file_id(_: &std::fs::Metadata) -> Option<(u64, u64)> {
    None
}

/// The open `--log-file` and its [`file_id`], shared by every clone of the
/// state. Empty until the first append and after a failed one.
#[derive(Clone, Default)]
pub(crate) struct LogHandle(Arc<std::sync::Mutex<Option<OpenLog>>>);

type OpenLog = (std::fs::File, (u64, u64));

impl LogHandle {
    /// Append `bytes` to `path`, opening it unless the open file is still the
    /// one `path` names. Checking on every call is what lets the log be rotated
    /// by rename or delete without a signal; it costs one `stat`.
    pub(crate) fn append(&self, path: &str, bytes: &[u8]) -> std::io::Result<()> {
        use std::io::Write;
        use std::sync::TryLockError;
        let mut slot = match self.0.try_lock() {
            Ok(slot) => slot,
            Err(TryLockError::Poisoned(e)) => e.into_inner(),
            // Another thread is writing. Waiting for it is slower than opening
            // the file: on busy CPUs a preempted writer stalls every logger.
            Err(TryLockError::WouldBlock) => return open_log_file(path)?.write_all(bytes),
        };
        // Taken out, so any error below drops the handle and the next call
        // reopens: a pipe that lost its reader recovers this way.
        let open = slot.take().filter(|(_, id)| {
            std::fs::metadata(path).is_ok_and(|meta| file_id(&meta) == Some(*id))
        });
        let (mut file, id) = match open {
            Some((file, id)) => (file, Some(id)),
            None => {
                let file = open_log_file(path)?;
                let id = file_id(&file.metadata()?);
                (file, id)
            }
        };
        file.write_all(bytes)?;
        *slot = id.map(|id| (file, id));
        Ok(())
    }
}

/// Emit a structured server log line — gray `{ts}` + colored `{level}` token +
/// message — to stdout and, when `--log-file` is set, append it to that file.
/// The message is run through [`sanitize_log_message`](crate::utils::log::sanitize_log_message)
/// first because it embeds attacker-supplied bytes (target URLs, error strings).
pub(crate) fn log(state: &AppState, level: &str, message: &str) {
    let message = crate::utils::log::sanitize_log_message(message);
    let message = message.as_ref();
    let ts = jiff::ZonedDateTime::now()
        .strftime("%Y-%m-%d %H:%M:%S")
        .to_string();
    let (color, lvl) = match level {
        "INF" => ("\x1b[36m", "INF"),
        "WRN" => ("\x1b[33m", "WRN"),
        "ERR" => ("\x1b[31m", "ERR"),
        "JOB" => ("\x1b[32m", "JOB"),
        "AUTH" => ("\x1b[35m", "AUTH"),
        "RESULT" => ("\x1b[34m", "RESULT"),
        "SERVER" => ("\x1b[36m", "SERVER"),
        other => ("\x1b[37m", other),
    };
    crate::cprintln!("\x1b[90m{}\x1b[0m {}{}\x1b[0m {}", ts, color, lvl, message);

    if let Some(path) = &state.log_file {
        let line = format!("[{}] [{}] {}\n", ts, lvl, message);
        let _ = state.log_handle.append(path, line.as_bytes());
    }
}
