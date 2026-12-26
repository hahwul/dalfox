pub mod analyze;
pub mod compat;
pub mod payload;
pub mod scan;

/// Application-level error codes shared across CLI, REST API, and MCP interfaces.
/// These codes appear in JSON output (`error.code`, `target_summary.error_code`,
/// `error_message`) and should be used consistently across all interfaces.
pub mod error_codes {
    // CLI startup diagnostics, emitted before there is a scan or daemon job.
    pub const CLI_ARGUMENT_ERROR: &str = "CLI_ARGUMENT_ERROR";
    pub const CONFIG_LOAD_FAILED: &str = "CONFIG_LOAD_FAILED";
    pub const CONFIG_CREATED: &str = "CONFIG_CREATED";
    pub const CONFIG_UNKNOWN_KEY: &str = "CONFIG_UNKNOWN_KEY";
    pub const CONFIG_INVALID_VALUE: &str = "CONFIG_INVALID_VALUE";

    // Input validation
    pub(crate) const NO_TARGETS: &str = "NO_TARGETS";
    pub(crate) const NO_FILE: &str = "NO_FILE";
    pub(crate) const INVALID_INPUT_TYPE: &str = "INVALID_INPUT_TYPE";

    // Parsing
    pub(crate) const PARSE_ERROR: &str = "PARSE_ERROR";

    // I/O
    pub(crate) const FILE_READ_ERROR: &str = "FILE_READ_ERROR";
    pub(crate) const STDIN_ERROR: &str = "STDIN_ERROR";
    /// Input source (target list file or stdin pipe) exceeded the
    /// configured byte cap. Distinct from generic FILE_READ_ERROR so
    /// users see *why* the read was refused — most often a non-regular
    /// file like `/dev/zero` or an unintended huge file.
    pub(crate) const INPUT_TOO_LARGE: &str = "INPUT_TOO_LARGE";
    /// `--input-type pipe` was set, but stdin is a terminal (no pipe
    /// attached). Reading would block forever waiting for Ctrl-D —
    /// fail fast with a clear message instead.
    pub(crate) const STDIN_NOT_PIPED: &str = "STDIN_NOT_PIPED";
    pub(crate) const CONNECTION_FAILED: &str = "CONNECTION_FAILED";
    pub(crate) const DNS_RESOLUTION_FAILED: &str = "DNS_RESOLUTION_FAILED";
    pub(crate) const TLS_HANDSHAKE_FAILED: &str = "TLS_HANDSHAKE_FAILED";
    pub(crate) const REQUEST_TIMEOUT: &str = "REQUEST_TIMEOUT";

    // Scan filtering
    pub(crate) const CONTENT_TYPE_MISMATCH: &str = "CONTENT_TYPE_MISMATCH";
    pub(crate) const TRUNCATED_PER_HOST_CAP: &str = "TRUNCATED_PER_HOST_CAP";
    /// The per-target parameter cap left some discovered parameters untested.
    /// Carried on CLI `target_summary` entries with `status: "incomplete"` (or
    /// `"findings"` when a finding was found before the report was built).
    pub(crate) const TRUNCATED_PARAM_CAP: &str = "TRUNCATED_PARAM_CAP";
    /// A form or the target's own request body answered every harmless
    /// submission with 401, 403 or 419 (an anti-CSRF token that could not be
    /// renewed, a login, a block rule), so none of its parameters were tested.
    /// Carried on CLI `target_summary` entries with `status: "incomplete"` (or
    /// `"findings"`), and as a REST / MCP job warning.
    pub(crate) const SUBMISSION_REJECTED: &str = "SUBMISSION_REJECTED";
    /// `--inject-marker` was set, but the marker is in no supported position
    /// of this target (a query, form or multipart body, a string in a JSON body,
    /// header or cookie value), so there was nothing to inject into. Carried on `target_summary` entries with
    /// `status: "skipped"`; the target is never requested. Without it the run
    /// read as `"clean"` (exit 0) after testing nothing.
    pub(crate) const INJECT_MARKER_NOT_FOUND: &str = "INJECT_MARKER_NOT_FOUND";
    /// The authenticated session died (or was already dead) while scanning
    /// this target, so its results cannot be trusted. Carried on
    /// `target_summary` entries with `status: "skipped"` (the target never
    /// ran, or was cut short under `--on-session-loss abort`) or
    /// `status: "incomplete"` (it ran, but the session was gone by the end).
    /// The distinction that matters to a consumer: neither is `"clean"`.
    pub(crate) const SESSION_LOST: &str = "SESSION_LOST";
    /// A dalfox task handling this target panicked, so the target was never
    /// analyzed. Carried on `target_summary` entries with `status: "skipped"`.
    /// Reporting the target as skipped rather than letting it fall through to
    /// `"clean"` is the whole point: a crash inside the scanner must never be
    /// indistinguishable from "we looked and found nothing".
    pub(crate) const INTERNAL_ERROR: &str = "INTERNAL_ERROR";
    /// The `--scan-timeout` cap cut this target short, so not every payload
    /// was sent. Carried on `target_summary` entries (`status: "incomplete"`,
    /// or `"findings"` when something was found before the cap fired) and
    /// in a REST / MCP job's `error_message` (`SCAN_TIMEOUT: …`).
    pub(crate) const SCAN_TIMEOUT: &str = "SCAN_TIMEOUT";
    /// `dalfox server` or `dalfox mcp` cancelled the scan during shutdown.
    /// Prefixes the job's `error_message` (`SERVER_SHUTDOWN: …`).
    pub(crate) const SERVER_SHUTDOWN: &str = "SERVER_SHUTDOWN";
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Error code string values are part of the wire contract (JSON
    /// output reaches CLI scripts, REST clients, and MCP). Lock the
    /// exact strings so an accidental rename causes a test failure
    /// rather than a silent break.
    #[test]
    fn error_code_constants_have_stable_string_values() {
        assert_eq!(error_codes::CLI_ARGUMENT_ERROR, "CLI_ARGUMENT_ERROR");
        assert_eq!(error_codes::CONFIG_LOAD_FAILED, "CONFIG_LOAD_FAILED");
        assert_eq!(error_codes::CONFIG_CREATED, "CONFIG_CREATED");
        assert_eq!(error_codes::CONFIG_UNKNOWN_KEY, "CONFIG_UNKNOWN_KEY");
        assert_eq!(error_codes::CONFIG_INVALID_VALUE, "CONFIG_INVALID_VALUE");
        assert_eq!(error_codes::NO_TARGETS, "NO_TARGETS");
        assert_eq!(error_codes::NO_FILE, "NO_FILE");
        assert_eq!(error_codes::INVALID_INPUT_TYPE, "INVALID_INPUT_TYPE");
        assert_eq!(error_codes::PARSE_ERROR, "PARSE_ERROR");
        assert_eq!(error_codes::FILE_READ_ERROR, "FILE_READ_ERROR");
        assert_eq!(error_codes::STDIN_ERROR, "STDIN_ERROR");
        assert_eq!(error_codes::INPUT_TOO_LARGE, "INPUT_TOO_LARGE");
        assert_eq!(error_codes::STDIN_NOT_PIPED, "STDIN_NOT_PIPED");
        assert_eq!(error_codes::CONNECTION_FAILED, "CONNECTION_FAILED");
        assert_eq!(error_codes::DNS_RESOLUTION_FAILED, "DNS_RESOLUTION_FAILED");
        assert_eq!(error_codes::TLS_HANDSHAKE_FAILED, "TLS_HANDSHAKE_FAILED");
        assert_eq!(error_codes::REQUEST_TIMEOUT, "REQUEST_TIMEOUT");
        assert_eq!(error_codes::CONTENT_TYPE_MISMATCH, "CONTENT_TYPE_MISMATCH");
        assert_eq!(
            error_codes::TRUNCATED_PER_HOST_CAP,
            "TRUNCATED_PER_HOST_CAP"
        );
        assert_eq!(error_codes::TRUNCATED_PARAM_CAP, "TRUNCATED_PARAM_CAP");
        assert_eq!(error_codes::SUBMISSION_REJECTED, "SUBMISSION_REJECTED");
        assert_eq!(
            error_codes::INJECT_MARKER_NOT_FOUND,
            "INJECT_MARKER_NOT_FOUND"
        );
        assert_eq!(error_codes::SESSION_LOST, "SESSION_LOST");
        assert_eq!(error_codes::INTERNAL_ERROR, "INTERNAL_ERROR");
        assert_eq!(error_codes::SCAN_TIMEOUT, "SCAN_TIMEOUT");
        assert_eq!(error_codes::SERVER_SHUTDOWN, "SERVER_SHUTDOWN");
    }
}
