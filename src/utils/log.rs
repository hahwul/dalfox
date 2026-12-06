//! Crate-wide debug logging.
//!
//! [`dbg_log!`](crate::dbg_log) is the single entry point for `--debug`
//! diagnostics. It supersedes the ad-hoc
//! `if crate::DEBUG.load(..) { crate::ceprintln!("[DBG] ..") }` pattern that was
//! duplicated ~20 times across the scanner, each with a hand-written `[DBG]`
//! prefix and no timestamp.
//!
//! Three properties make it the right default over a plain `eprintln!`:
//! - **stderr only** — structured stdout (JSON / JSONL / SARIF) is never
//!   polluted, even under `--debug`. The old per-site `eprintln!`s already did
//!   this; the short-lived `log_dbg` helper (stdout via `cprintln!`) did not.
//! - **lazy** — the message is only formatted when `--debug` is active, so the
//!   macro is cheap to leave in hot per-request paths (reflection / scanning).
//! - **on-format** — renders in dalfox's `{ts} DBG <msg>` log style, matching
//!   the `INF` / `WRN` / `WAF` lines, with ANSI stripped under `--no-color`.

/// Emit a `{ts} DBG <msg>` line on stderr when `--debug` (`crate::DEBUG`) is
/// set. Takes the same arguments as [`format!`]; the message is only built when
/// debug is active. ANSI is stripped under `--no-color` / `NO_COLOR` because it
/// routes through [`ceprintln!`](crate::ceprintln).
///
/// ```ignore
/// dbg_log!("preflight unreachable: {} ({})", url, reason);
/// ```
#[macro_export]
macro_rules! dbg_log {
    ($($arg:tt)*) => {{
        if $crate::DEBUG.load(::std::sync::atomic::Ordering::Relaxed) {
            $crate::ceprintln!(
                "{} {}",
                $crate::utils::log::log_prefix("35", "DBG"),
                // Messages quote target-derived names; keep their control
                // bytes off the terminal.
                $crate::utils::term::sanitize_display(&::std::format!($($arg)*))
            );
        }
    }};
}

/// The `{ts} {LABEL}` head shared by every dalfox log line: a dim `%-I:%M%p`
/// timestamp and `label` painted with the ANSI SGR `color` (`"36"` cyan INF,
/// `"33"` yellow WRN, `"31"` red, `"35"` magenta DBG). Callers pick the stream
/// (`cprintln!` / `ceprintln!`), which strips the ANSI under `--no-color`.
pub fn log_prefix(color: &str, label: &str) -> String {
    format!(
        "\x1b[90m{}\x1b[0m \x1b[{color}m{label}\x1b[0m",
        jiff::ZonedDateTime::now().strftime("%-I:%M%p")
    )
}

/// Neutralize log-injection bytes before a message is written to a log sink
/// (terminal, stderr, or a log file). Both the HTTP server and the MCP server
/// embed attacker-supplied bytes in log lines — target URLs and error/panic
/// strings — and a raw `\n`/`\r` would otherwise let a submitter forge an
/// entire fabricated `[ts] [LVL] ...` line into the file or onto the operator's
/// console. CR/LF become `\n`/`\r`; other C0 controls and DEL become
/// `\xNN`, C1 becomes `\u{NN}`; tab is kept. Returns a borrowed string on the
/// common (clean) path so non-injecting logs allocate nothing.
#[doc(hidden)]
pub fn sanitize_log_message(msg: &str) -> std::borrow::Cow<'_, str> {
    crate::utils::term::escape_controls(msg, |b| b == b'\t')
}

/// A destination label for daemon logs. Paths, queries, fragments and userinfo
/// can all carry credentials, so keep only the scheme, host and port.
pub(crate) fn target_log_origin(target: &str) -> String {
    url::Url::parse(target)
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https"))
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or_else(|| "<invalid target URL>".to_string())
}

/// Print `msg` on stderr the first time this process sees it. For warnings
/// about a run-wide input (a file named by a flag) raised from code that runs
/// once per target and per injection surface, which would otherwise repeat
/// the same line for every target.
pub(crate) fn eprintln_once(msg: String) {
    use std::sync::{Mutex, OnceLock, PoisonError};
    static SEEN: OnceLock<Mutex<std::collections::HashSet<String>>> = OnceLock::new();
    let first = SEEN
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(msg.clone());
    if first {
        crate::ceprintln!("{msg}");
    }
}

#[cfg(test)]
mod target_log_tests {
    use super::target_log_origin;

    #[test]
    fn daemon_logs_use_only_the_target_origin() {
        assert_eq!(
            target_log_origin("https://user:secret@example.test:8443/private?a=token#session"),
            "https://example.test:8443"
        );
        assert_eq!(target_log_origin("user secret"), "<invalid target URL>");
    }
}
