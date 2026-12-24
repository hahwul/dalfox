//! Everything `run_scan` does before the first target is resolved: the
//! startup validation gate, and remote payload/wordlist provider setup.
//!
//! These share a deadline rather than a topic — each one has to happen before
//! any request goes out, because each failure it catches is otherwise
//! discovered mid-scan, where it reads as a *result* rather than a mistake.

use std::fs;
use std::path::Path;

#[cfg(test)]
use super::args::PARAM_TYPE_VALUES;
use super::args::ScanArgs;
use super::logging::log_warn;
use super::validation::{
    validate_http_url, validate_numeric_args, validate_proxy_url, validate_scope_regex,
};
use super::{ScanOutcome, emit_error, session};

/// Everything that must hold — and be installed — before the first request
/// goes out: numeric ranges, the session-check inputs, the `--session-check-url`
/// / `--sxss-url` / `--proxy` / `--blind` URL shapes, and the custom-payload
/// file, plus the process-wide rate limiter.
///
/// These are grouped because they share one property: each failure they catch
/// is otherwise discovered *mid-scan*, where it reads as a result rather than a
/// mistake. An unreadable `--custom-payload` under `--only-custom-payload`
/// sends zero attack payloads and prints `0 XSS`, which is exactly what a CI
/// gate treats as a clean target; a bad `--session-check` regex only fires when
/// a probe does, potentially an hour in; a `--proxy` reqwest can't route sends
/// the whole scan DIRECT with nothing said.
///
/// `Err` carries the outcome `run_scan` returns; the error text has already
/// been emitted. Warnings (additive-mode payload problems, an inert `--sxss-url`)
/// are emitted here and do not stop the scan. The order of the checks is
/// load-bearing for what reaches stderr first, so it is preserved exactly as it
/// ran inline.
/// Refuse `-H/--headers`, `--user-agent` and `--cookies` values that cannot do
/// what the operator asked. All three end up as HTTP header values, and both
/// ways they can be wrong used to be silent on the CLI:
///
/// * a spec with no `:` (`-H 'Authorization Bearer eyJ…'` — one missing
///   keystroke) or with an empty name is dropped by the `filter_map` in
///   [`super::input::resolve_targets`], so the scan runs *unauthenticated*
///   against a protected endpoint, finds nothing, and exits clean. That is the
///   same false all-clear `--proxy` and `--custom-payload` are already gated
///   against here.
/// * a byte reqwest cannot put in a header (a pasted CR/LF, a NUL) fails the
///   request *builder* for every request in the run, so the reachability probe
///   fails and a live target is reported `CONNECTION_FAILED` — the scanner
///   blaming the target for the operator's input.
///
/// REST and MCP have refused both at submission since #1404, through these
/// exact helpers (`server::util::validate_scan_options`, the MCP tools); the
/// CLI was the front end that never got the gate. Sharing the validators keeps
/// the three surfaces refusing the same inputs. The helpers build and sanitize
/// the message themselves, so a credential-bearing value cannot leak into a log
/// or forge a line in it; only the flag name is added here.
fn validate_header_inputs(args: &ScanArgs) -> Result<(), String> {
    crate::job::validate_header_list(&args.headers).map_err(|e| format!("--headers: {e}"))?;
    // An empty `--user-agent ""` means "no override" (see `resolve_targets`),
    // not an empty header — the same exemption the REST/MCP validator makes.
    if let Some(ua) = args.user_agent.as_deref().filter(|s| !s.is_empty()) {
        crate::job::validate_header_value("--user-agent", ua)?;
    }
    for cookie in args.cookies.iter().filter(|c| !c.is_empty()) {
        crate::job::validate_header_value("--cookies", cookie)?;
        // Pairs without `=` are dropped by `split_cookie_pairs`, so a value with
        // none would run the scan without the cookie. The value is not echoed.
        crate::job::validate_cookie_pairs("--cookies", cookie)?;
    }
    Ok(())
}

/// Refuse parameter specs with an unknown type (`-p name:type`).
///
/// An unknown type (e.g. `-p id:qurey` typo for `query`) causes `filter_params`
/// to match nothing and `ensure_explicit_params` to synthesize nothing,
/// silently testing zero params and falsely exiting clean (0).
fn validate_param_inputs(args: &ScanArgs) -> Result<(), String> {
    crate::job::validate_param_specs(&args.param)
}

/// Refuse an empty `--session-check` or `--inject-marker`. The empty string
/// matches everything: an empty regex reports every probe as a live session,
/// and an empty marker selects every value. `--session-check "$UNSET_VAR"` is
/// the usual way to get here.
///
/// Only the exact empty string is refused for `--session-check`. A
/// whitespace-only pattern is a real regex, and REST / MCP compile it as one
/// (`job::normalize_session_check`), so the CLI does the same. A marker is
/// trimmed first: a blank one cannot name anything.
fn validate_non_empty_inputs(args: &ScanArgs) -> Result<(), String> {
    let empty = "is empty (omit the flag to leave it unset)";
    if args.session_check.as_deref() == Some("") {
        return Err(format!("--session-check {empty}"));
    }
    if args
        .inject_marker
        .as_deref()
        .is_some_and(|v| v.trim().is_empty())
    {
        return Err(format!("--inject-marker {empty}"));
    }
    Ok(())
}

/// Refuse an `-o/--output` path that names a directory or whose parent is
/// missing or is not a directory. The file is written after the scan, and with `-o` the
/// results are not printed to stdout either, so this would otherwise lose them.
/// An empty parent (`out.json`) is the current directory. Permission and
/// disk-full errors are still left to the write itself.
fn validate_output_path(path: &str) -> Result<(), String> {
    let last_component = path
        .rsplit(std::path::is_separator)
        .next()
        .unwrap_or_default();
    let path = Path::new(path);
    if path.is_dir() {
        return Err(format!(
            "--output: '{}' is a directory; specify a file",
            path.display()
        ));
    }
    // Path::parent normalizes trailing separators and `.` before checking the
    // parent directory. Opening the original path still requires a file name.
    if matches!(last_component, "" | "." | "..") {
        return Err("--output: specify a file name".to_string());
    }
    let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) else {
        return Ok(());
    };
    if dir.is_dir() {
        Ok(())
    } else if dir.exists() {
        Err(format!("--output: '{}' is not a directory", dir.display()))
    } else {
        Err(format!(
            "--output: directory '{}' does not exist",
            dir.display()
        ))
    }
}

pub(super) const OUTPUT_STATE_CONFLICT: &str = "--output and --state-file must use separate files";

pub(super) fn output_conflicts_with_state(args: &ScanArgs) -> bool {
    let (Some(output), Some(state)) = (&args.output, &args.state_file) else {
        return false;
    };
    crate::utils::fs::paths_refer_to_same_file(Path::new(output), Path::new(state))
}

/// Identify a configured read-only input that a scan write would overwrite.
/// The report writer can intentionally replace a baseline after warning.
pub(super) fn auxiliary_input_alias(
    args: &ScanArgs,
    path: &Path,
    baseline: Option<&str>,
) -> Option<&'static str> {
    [
        ("--out-of-scope-file", args.out_of_scope_file.as_deref()),
        ("--cookie-from-raw", args.cookie_from_raw.as_deref()),
        ("--baseline", baseline),
        ("--custom-payload", args.custom_payload.as_deref()),
        (
            "--custom-blind-xss-payload",
            args.custom_blind_xss_payload.as_deref(),
        ),
        ("--mining-dict-word", args.mining_dict_word.as_deref()),
        // The new report leaves out what was not tested.
        ("--retest", args.retest.as_deref()),
    ]
    .into_iter()
    .find_map(|(flag, input)| {
        crate::utils::fs::paths_refer_to_same_file(Path::new(input?), path).then_some(flag)
    })
}

pub(super) fn validate_config_write_paths(
    args: &ScanArgs,
    config: &Path,
) -> Result<(), ScanOutcome> {
    let aliases_config =
        |path: &str| crate::utils::fs::paths_refer_to_same_file(config, Path::new(path));
    let flag = if args.output.as_deref().is_some_and(aliases_config) {
        "--output"
    } else if !args.dry_run
        && !args.only_discovery
        && args.state_file.as_deref().is_some_and(aliases_config)
    {
        "--state-file"
    } else {
        return Ok(());
    };
    emit_error(
        &args.format,
        crate::cmd::error_codes::INVALID_INPUT_TYPE,
        &format!("{flag} and the config file must use separate files"),
    );
    Err(ScanOutcome::Error)
}

pub(crate) fn prepare_and_validate(args: &ScanArgs) -> Result<(), super::ScanOutcome> {
    // Validate numeric args up front so misconfigurations (workers: 0,
    // max_targets_per_host: 0, absurd timeouts) fail fast with a clear
    // message instead of producing cryptic mid-scan failures.
    if let Err(msg) = validate_numeric_args(args) {
        emit_error(
            &args.format,
            crate::cmd::error_codes::INVALID_INPUT_TYPE,
            &msg,
        );
        return Err(ScanOutcome::Error);
    }

    // Header-shaped inputs, refused before the first request rather than
    // discovered as a scan result. See [`validate_header_inputs`].
    if let Err(msg) = validate_header_inputs(args) {
        emit_error(
            &args.format,
            crate::cmd::error_codes::INVALID_INPUT_TYPE,
            &msg,
        );
        return Err(ScanOutcome::Error);
    }

    // Parameter specs with an unknown type, refused before sending requests.
    // See [`validate_param_inputs`].
    if let Err(msg) = validate_param_inputs(args) {
        emit_error(
            &args.format,
            crate::cmd::error_codes::INVALID_INPUT_TYPE,
            &msg,
        );
        return Err(ScanOutcome::Error);
    }

    if let Some(Err(msg)) = args.output.as_deref().map(validate_output_path) {
        emit_error(&args.format, crate::cmd::error_codes::FILE_READ_ERROR, &msg);
        return Err(ScanOutcome::Error);
    }
    if output_conflicts_with_state(args) {
        emit_error(
            &args.format,
            crate::cmd::error_codes::INVALID_INPUT_TYPE,
            OUTPUT_STATE_CONFLICT,
        );
        return Err(ScanOutcome::Error);
    }
    // Preview modes open the state file read-only.
    let state = if args.dry_run || args.only_discovery {
        None
    } else {
        args.state_file.as_deref()
    };
    for (writer, path, baseline) in [
        ("--output", args.output.as_deref(), None),
        ("--state-file", state, args.baseline.as_deref()),
    ] {
        if let Some(input) =
            path.and_then(|path| auxiliary_input_alias(args, Path::new(path), baseline))
        {
            emit_error(
                &args.format,
                crate::cmd::error_codes::INVALID_INPUT_TYPE,
                &format!("{writer} and {input} must use separate files"),
            );
            return Err(ScanOutcome::Error);
        }
    }

    // The dry-run / only-discovery reports exist only as plain text and JSON
    // (`output::render_dry_run` / `render_only_discovery`). `markdown` keeps
    // printing the plain text, which a human reader takes as is; SARIF/TOML
    // consumers cannot parse it, so those two are refused.
    if (args.dry_run || args.only_discovery) && matches!(args.format.as_str(), "sarif" | "toml") {
        let mode = if args.dry_run {
            "--dry-run"
        } else {
            "--only-discovery"
        };
        emit_error(
            &args.format,
            crate::cmd::error_codes::INVALID_INPUT_TYPE,
            &format!(
                "{mode} does not support --format {}; use plain, markdown, json or jsonl",
                args.format
            ),
        );
        return Err(ScanOutcome::Error);
    }

    // Install the process-wide request rate limiter (`--rate-limit`, req/sec;
    // 0 = unlimited). Shared across every worker and target so the aggregate
    // outbound rate stays bounded regardless of fan-out. Done before any
    // requests go out (preflight included). Idempotent across CLI invocations.
    crate::install_rate_limiter(args.rate_limit);

    // `--limit-result-type` only affects which finding types count
    // toward `--limit`; without `--limit` it is a no-op. Dogfood
    // showed operators conflating it with `--only-poc`, which IS the
    // output filter, so emit a one-line nudge on stderr when used
    // alone. stderr stays out of the stdout payload that scripts
    // parse.
    if !args.limit_result_type.eq_ignore_ascii_case("all") && args.limit.is_none() {
        eprintln!(
            "Hint: --limit-result-type only affects counting toward --limit; for output filtering use --only-poc {}",
            args.limit_result_type.to_uppercase()
        );
    }

    // Validate the session-check inputs up front. Both are consulted only when
    // a probe fires — potentially an hour into the scan — so a bad regex or a
    // malformed probe URL must fail here, not there.
    if let Err(msg) = validate_non_empty_inputs(args) {
        emit_error(&args.format, crate::cmd::error_codes::PARSE_ERROR, &msg);
        return Err(ScanOutcome::Error);
    }
    if let Err(e) = session::compile_session_check(args) {
        emit_error(
            &args.format,
            crate::cmd::error_codes::PARSE_ERROR,
            &format!("--session-check is not a valid regex: {e}"),
        );
        return Err(ScanOutcome::Error);
    }

    // `--session-check-url` and `--sxss-url` are each consulted only when a
    // probe / stored-XSS re-check fires — potentially an hour in — and are
    // parsed there with `url::Url::parse(..).ok()`, so a relative, malformed,
    // or non-http value drops out silently: the check the operator asked for
    // never runs. `--proxy` is likewise resolved by the shared client builder
    // with `reqwest::Proxy::all(..).ok()`, so a value reqwest can't route (a
    // typo, or a scheme like `ftp://`/`socks6://` that parses but is silently
    // dropped) sends every request DIRECT to the target — for a pentester
    // routing through Burp/ZAP the attack traffic then leaks outside the
    // intended path and never appears in the intercepting proxy. Validate all
    // three up front with the same parsers the scan uses, so a mistake fails
    // fast with a clear message instead of quietly changing what the scan does.
    // The validators return self-contained messages (the operator-supplied
    // value is never echoed), so a proxy password can't leak and a value with
    // an embedded newline can't forge a log line.
    //
    // `--blind` goes through the same check REST and MCP use: a value that is
    // not an absolute http(s) URL still plants stored `<script src=…>` payloads
    // in every parameter, and they can never call back. Empty means no blind XSS.
    // Unlike the others, its message does echo the value, passed through
    // `sanitize_log_message` first, the same message REST and MCP return.
    for checked in [
        args.session_check_url
            .as_deref()
            .map(|u| validate_http_url(u, "--session-check-url")),
        args.proxy.as_deref().map(validate_proxy_url),
        args.blind_callback_url
            .as_deref()
            .map(|u| crate::job::normalize_blind_callback(u, "--blind").map(|_| ())),
    ]
    .into_iter()
    .chain(
        args.sxss_url
            .iter()
            .map(|u| Some(validate_http_url(u, "--sxss-url"))),
    ) {
        if let Some(Err(msg)) = checked {
            emit_error(&args.format, crate::cmd::error_codes::PARSE_ERROR, &msg);
            return Err(ScanOutcome::Error);
        }
    }

    // Scope regexes: an uncompilable one is dropped later, which turns
    // `--exclude-url` into "exclude nothing" and attacks the excluded URLs.
    for (flag, patterns) in [
        ("--include-url", &args.include_url),
        ("--exclude-url", &args.exclude_url),
    ] {
        if let Some(Err(msg)) = patterns
            .iter()
            .map(|p| validate_scope_regex(p, flag))
            .find(Result::is_err)
        {
            emit_error(&args.format, crate::cmd::error_codes::PARSE_ERROR, &msg);
            return Err(ScanOutcome::Error);
        }
    }

    // `--sxss-url` is read only when `--sxss` is set (see
    // `check_reflection`/`check_dom_verification`, both gated on `if args.sxss`).
    // Supplying the check URL without enabling stored-XSS mode — the single most
    // common way it's misconfigured, since the docs pair the two — otherwise
    // does nothing at all and reports a clean scan. Warn rather than error: it
    // may be a config template that toggles `--sxss` separately, but the
    // operator should hear that the URL is inert.
    if !args.sxss_url.is_empty() && !args.sxss {
        log_warn(
            args,
            "--sxss-url has no effect without --sxss (stored-XSS mode is off); add --sxss to use it",
        );
    }

    // `--only-custom-payload` with no `--custom-payload` at all is the same
    // catastrophe as an unreadable file — `get_dynamic_payloads` takes the
    // only-custom branch, finds no file to read, and returns an empty vec, so
    // the reflection phase sends *zero* attack payloads and the run prints
    // `0 XSS` and exits 0. That is indistinguishable from a clean target, which
    // is exactly what a CI gate keys on. The check below only runs inside
    // `if let Some(path)`, so this pairing has to be rejected before it.
    // Reachable from a config file too (`only_custom_payload = true`), which is
    // why `Config::normalize_and_validate` carries the same rule.
    if args.only_custom_payload && args.custom_payload.is_none() {
        emit_error(
            &args.format,
            crate::cmd::error_codes::INVALID_INPUT_TYPE,
            "--only-custom-payload requires --custom-payload <FILE>",
        );
        return Err(ScanOutcome::Error);
    }

    // Validate --custom-payload up front. Without this check, a missing or
    // unreadable file silently produces zero custom payloads mid-scan. With
    // --only-custom-payload that's catastrophic (no payloads at all, scan
    // reports clean), so fail fast. In additive mode it just degrades
    // detection, so warn and continue. Each problem carries its fatal message
    // and its additive-mode warning.
    if let Some(path) = &args.custom_payload {
        let problem = match fs::metadata(path) {
            Ok(m) if !m.is_file() => Some((
                format!("--custom-payload is not a regular file: {}", path),
                format!(
                    "--custom-payload is not a regular file ({}) — built-in payloads only",
                    path
                ),
            )),
            Err(e) => Some((
                format!("--custom-payload not readable ({}): {}", path, e),
                format!(
                    "--custom-payload not readable ({}: {}) — built-in payloads only",
                    path, e
                ),
            )),
            // The stat above only proves a regular file exists. An empty,
            // comment-only, non-UTF-8, or over-budget file passes it yet
            // yields zero usable payloads — load_custom_payloads rejects
            // those, but the scan driver swallows that error via
            // `.unwrap_or_else(|_| vec![])`, so --only-custom-payload would
            // "succeed" having scanned nothing. Validate the content here
            // (this also warms the shared cache the scan reuses).
            Ok(_) => crate::scanning::xss_common::load_custom_payloads(path)
                .err()
                .map(|e| (e.to_string(), format!("{} — built-in payloads only", e))),
        };
        if let Some((fatal, warning)) = problem {
            if args.only_custom_payload {
                emit_error(
                    &args.format,
                    crate::cmd::error_codes::FILE_READ_ERROR,
                    &fatal,
                );
                return Err(ScanOutcome::Error);
            }
            log_warn(args, &warning);
        }
    }
    Ok(())
}

/// Fetch the remote payload / wordlist providers named by `--remote-payloads`
/// and `--remote-wordlists`.
///
/// Unknown provider names are warned about *first*, separately: the init call
/// treats them as silent no-ops, so a typo like `payloadboxx` used to fetch
/// nothing and say nothing. A fetch failure is likewise only a warning — the
/// scan continues on built-in payloads.
pub(crate) async fn init_remote_providers(args: &ScanArgs) {
    // Warn loudly about unknown remote-provider names *before* the init
    // call swallows them as silent no-ops. Previously a typo like
    // `--remote-payloads payloadboxx` would just not fetch anything and
    // the user would never know.
    for (flag, names, list_known) in [
        (
            "--remote-payloads",
            &args.remote_payloads,
            crate::payload::list_payload_providers as fn() -> Vec<String>,
        ),
        (
            "--remote-wordlists",
            &args.remote_wordlists,
            crate::payload::list_wordlist_providers,
        ),
    ] {
        if names.is_empty() {
            continue;
        }
        let known = list_known();
        for p in names {
            if !known.contains(&p.to_ascii_lowercase()) {
                eprintln!(
                    "Warning: unknown {} provider '{}' (known: {})",
                    flag,
                    p,
                    known.join(", ")
                );
            }
        }
    }

    // Initialize remote payloads/wordlists if requested (honor timeout/proxy)
    if (!args.remote_payloads.is_empty() || !args.remote_wordlists_in_use().is_empty())
        && let Err(e) = crate::utils::init_remote_resources_with_options(
            &args.remote_payloads,
            args.remote_wordlists_in_use(),
            Some(args.timeout),
            args.proxy.clone(),
        )
        .await
        && !args.silence
    {
        eprintln!("Error initializing remote resources: {}", e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_validate_param_inputs() {
        let check = |param: &str| {
            let args = ScanArgs {
                param: vec![param.to_string()],
                ..Default::default()
            };
            validate_param_inputs(&args)
        };

        // Unknown param type returns Err naming the spec and listing valid types
        let err = check("id:qurey").unwrap_err();
        assert!(
            err.contains("id:qurey"),
            "error should contain the invalid spec: {err}"
        );
        assert!(
            err.contains("qurey"),
            "error should contain the unknown type: {err}"
        );
        for valid in PARAM_TYPE_VALUES {
            assert!(
                err.contains(valid),
                "error should list valid type '{valid}': {err}"
            );
        }

        // Valid specifications
        assert!(check("id").is_ok());
        assert!(check("id:query").is_ok());
        assert!(check("seg:path").is_ok());
        assert!(check("a:query:extra").is_ok());
        assert!(check("id:").is_ok());

        // Every defined type in PARAM_TYPE_VALUES must be accepted
        for valid in PARAM_TYPE_VALUES {
            assert!(
                check(&format!("x:{valid}")).is_ok(),
                "type '{valid}' should be valid"
            );
        }
    }

    #[test]
    fn test_validate_non_empty_inputs() {
        let session_check = |value: &str| {
            validate_non_empty_inputs(&ScanArgs {
                session_check: Some(value.to_string()),
                ..Default::default()
            })
        };
        let inject_marker = |value: &str| {
            validate_non_empty_inputs(&ScanArgs {
                inject_marker: Some(value.to_string()),
                ..Default::default()
            })
        };

        let err = session_check("").unwrap_err();
        assert!(err.contains("--session-check is empty"), "{err}");
        // Whitespace-only is a real pattern, as it is over REST / MCP.
        assert!(session_check("  ").is_ok());

        for empty in ["", "  "] {
            let err = inject_marker(empty).unwrap_err();
            assert!(err.contains("--inject-marker is empty"), "{err}");
        }

        assert!(session_check("Sign out").is_ok());
        assert!(inject_marker("FUZZ").is_ok());
        // Leaving both flags off is the default and stays valid.
        assert!(validate_non_empty_inputs(&ScanArgs::default()).is_ok());
    }

    #[test]
    fn test_prepare_and_validate_rejects_empty_session_check_and_inject_marker() {
        let args = ScanArgs {
            session_check: Some(String::new()),
            ..Default::default()
        };
        assert_eq!(prepare_and_validate(&args), Err(ScanOutcome::Error));

        let args = ScanArgs {
            inject_marker: Some("  ".to_string()),
            ..Default::default()
        };
        assert_eq!(prepare_and_validate(&args), Err(ScanOutcome::Error));
    }

    #[test]
    fn test_prepare_and_validate_rejects_unknown_param_type() {
        let args = ScanArgs {
            param: vec!["id:qurey".to_string()],
            ..Default::default()
        };
        assert_eq!(prepare_and_validate(&args), Err(ScanOutcome::Error));
    }

    #[test]
    fn test_validate_header_inputs_cookies_need_a_pair() {
        let check = |cookie: &str| {
            let args = ScanArgs {
                cookies: vec![cookie.to_string()],
                ..Default::default()
            };
            validate_header_inputs(&args)
        };
        for bad in ["sid", ";", "=orphan"] {
            let err = check(bad).expect_err(bad);
            assert!(err.starts_with("--cookies: expected"), "{err}");
        }
        let err = check("supersecrettoken").unwrap_err();
        assert!(!err.contains("supersecrettoken"), "value echoed: {err}");
        for ok in ["sid=abc", "a=1; b=2", ""] {
            assert!(check(ok).is_ok(), "{ok:?} must be accepted");
        }
    }

    #[test]
    fn test_validate_output_path() {
        let dir = std::env::temp_dir().join(format!("dalfox-output-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("not-a-dir");
        std::fs::write(&file, "").unwrap();
        let path = |p: &std::path::Path| p.to_string_lossy().to_string();

        let err = validate_output_path(&path(&dir.join("missing").join("out.json"))).unwrap_err();
        assert!(err.contains("does not exist"), "{err}");
        let err = validate_output_path(&path(&file.join("out.json"))).unwrap_err();
        assert!(err.contains("is not a directory"), "{err}");
        let err = validate_output_path(&path(&dir)).unwrap_err();
        assert!(err.contains("is a directory; specify a file"), "{err}");
        for invalid in ["", "report.json/", "report.json/.", "report.json/.."] {
            let err = validate_output_path(invalid).unwrap_err();
            assert!(err.contains("specify a file"), "{err}");
        }
        assert!(validate_output_path("out.json").is_ok());
        assert!(validate_output_path(&path(&dir.join("out.json"))).is_ok());

        let args = ScanArgs {
            output: Some(path(&dir)),
            silence: true,
            ..Default::default()
        };
        assert_eq!(prepare_and_validate(&args), Err(ScanOutcome::Error));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_prepare_and_validate_checks_blind_callback() {
        let check = |blind: &str| {
            let args = ScanArgs {
                blind_callback_url: Some(blind.to_string()),
                silence: true,
                ..Default::default()
            };
            prepare_and_validate(&args)
        };
        for bad in ["notaurl", "http://", "ftp://x", "xss.ht"] {
            assert_eq!(
                check(bad),
                Err(ScanOutcome::Error),
                "{bad} must be rejected"
            );
        }
        for ok in ["https://cb.example/x", "http://cb.example", ""] {
            assert_eq!(check(ok), Ok(()), "{ok:?} must be accepted");
        }
    }
}
