//! Target input resolution. Turns `--input-type` plus positional args / stdin
//! / target-list files / raw-HTTP into a parsed, deduplicated, scope- and
//! out-of-scope-filtered `Vec<Target>`, with `--cookie-from-raw` applied.
//! Returns `Err(ScanOutcome::Error)` — after emitting the structured error —
//! on any unrecoverable input problem.

use super::args::{DEFAULT_METHOD, ScanArgs};
use super::logging::log_info;
use super::validation::{
    domain_matches_pattern, looks_like_target_list_filename, looks_like_url_input,
};
use super::{ScanOutcome, emit_error};
use crate::target_parser::*;
use std::path::{Path, PathBuf};

/// How many dropped URLs the dedup log line quotes back. Enough to recognise
/// the collapsed family without turning one INF line into a wall of text.
const DEDUP_SAMPLE_LIMIT: usize = 3;

/// What the target-dedup pass collapsed. Surfaced both as an operator-facing
/// log line and in the scan-meta envelope, so a mode that *discards* targets
/// never reads as full coverage.
#[derive(Debug, Clone)]
pub(crate) struct DedupStats {
    /// Effective mode: `exact`, `signature`, or `off`.
    pub(crate) mode: &'static str,
    /// Targets dropped as duplicates.
    pub(crate) collapsed: usize,
    /// Up to [`DEDUP_SAMPLE_LIMIT`] of the dropped URLs.
    pub(crate) sample: Vec<String>,
}

/// "The default mode collapsed nothing" — the shape a run that never reached
/// target resolution should report.
impl Default for DedupStats {
    fn default() -> Self {
        Self {
            mode: super::args::DEFAULT_DEDUP_URLS,
            collapsed: 0,
            sample: Vec::new(),
        }
    }
}

/// The targets to scan plus what dedup dropped on the way there.
pub(crate) struct ResolvedTargets {
    pub(crate) targets: Vec<Target>,
    /// Local files that supplied targets, protected from state-file resets.
    pub(crate) target_files: Vec<PathBuf>,
    pub(crate) dedup: DedupStats,
    /// Lines from a target list (file, stdin pipe, `-i file`) that did not
    /// parse as a target and were skipped, plus OpenAPI / Postman operations
    /// skipped as unusable. Reported for the same reason as
    /// [`DedupStats::collapsed`]: a run that discarded part of its input list
    /// must never read as full coverage of that list.
    pub(crate) unparsable_lines: usize,
}

/// How many skipped list lines the warning quotes back before collapsing to a
/// count. A recon dump can contain thousands; three is enough to recognise the
/// shape of what was dropped.
const UNPARSABLE_SAMPLE_LIMIT: usize = 3;

/// Where a target string came from, which decides what a parse failure means.
///
/// A target typed on the command line is a direct instruction: if it does not
/// parse, the operator mistyped the one thing they asked for and the run must
/// stop. A line harvested from a target list is not — `gau`, `katana`,
/// `waybackurls` and friends routinely emit `mailto:`, `android-app://`,
/// `chrome-extension://` and truncated junk alongside the URLs. Aborting the
/// whole run on the first of those meant a single stray line in a 50k-URL list
/// scanned nothing at all, which is why list lines are skipped with a warning
/// instead.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum TargetOrigin {
    /// Typed on the command line — a parse failure is fatal.
    Argument,
    /// Read from a target-list file or a stdin pipe — a parse failure is skipped.
    List,
}

// Byte budget for any path that slurps a file or stdin into memory.
// 256 MiB lands well above realistic URL lists (≈5 M URLs at ~50 B
// each) while still cutting `/dev/zero`, runaway pipes, and
// gigabyte misclassified blobs to a fast, clear error instead of
// OOM-ing the process. The matching `read_bounded` / `read_stdin_
// bounded` enforce the cap during the read itself, so a pseudo-
// file that lies about its size (`/dev/zero` reports 0 bytes via
// metadata) is still stopped.
const MAX_TARGET_LIST_BYTES: u64 = crate::utils::fs::MAX_FILE_READ_BYTES;

/// How much of a file that cannot be read as text is looked at to tell what it
/// is. The request line of a capture with a binary body is at its start.
const SNIFF_PREFIX_BYTES: u64 = 8 * 1024;

/// The target lines of a URL list, in the shape every input path shares: a
/// leading UTF-8 BOM is dropped, each line is trimmed, and blank lines and `#`
/// comments are skipped (the nuclei / ffuf / httpx convention).
///
/// The BOM is why this is one helper rather than the four near-identical loops
/// it replaces. `str::trim` does not remove U+FEFF — it is not `White_Space` —
/// so a list written by Notepad, Excel, or PowerShell's `Out-File` (all of which
/// emit a BOM by default) handed its **first** line to the target parser as
/// `\u{feff}http://host/…`. That has no parseable scheme, the fallback
/// re-prefixed the whole string, and dalfox scanned `http://http//host/…`: a
/// bogus host, a DNS failure recorded as `skipped`, and — as long as any later
/// line resolved — exit code 0. The one target the operator put first was
/// silently never scanned.
fn target_list_lines(content: &str) -> impl Iterator<Item = &str> {
    content
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
}

/// True for a test binary where cargo puts it: `target/<profile>/deps/`, or
/// `target/<profile>/build/<package>/<hash>/out/<name>-<hash>` since cargo's
/// newer build layout.
fn is_test_harness_exe(exe: Option<&std::path::Path>) -> bool {
    let Some(exe) = exe else { return false };
    let dir = |up: usize| {
        exe.ancestors()
            .nth(up)
            .and_then(|d| d.file_name())
            .and_then(|n| n.to_str())
    };
    if dir(1) == Some("deps") {
        return true;
    }
    let (Some("out"), Some(hash), Some("build")) = (dir(1), dir(2), dir(4)) else {
        return false;
    };
    exe.file_stem()
        .and_then(|n| n.to_str())
        .and_then(|n| n.strip_suffix(hash))
        .is_some_and(|n| n.ends_with('-'))
}

/// Collects the targets of a run. Every argument, file and stream is judged by
/// itself, so a HAR next to a URL list, or a raw request on a pipe, is read as
/// what it is.
struct Collector<'a> {
    args: &'a ScanArgs,
    stdin_is_piped: bool,
    targets: Vec<Target>,
    /// Local files that supplied targets.
    files: Vec<PathBuf>,
    /// Target-list lines that failed to parse, with the first few to quote.
    unparsable_lines: usize,
    unparsable_sample: Vec<String>,
    /// Spec operations and collection requests that could not become a target.
    spec_skipped: usize,
    spec_unscanned_methods: usize,
    spec_skip_sample: Vec<String>,
    saw_spec: bool,
}

impl<'a> Collector<'a> {
    fn new(args: &'a ScanArgs, stdin_is_piped: bool) -> Self {
        Self {
            args,
            stdin_is_piped,
            targets: Vec::new(),
            files: Vec::new(),
            unparsable_lines: 0,
            unparsable_sample: Vec::new(),
            spec_skipped: 0,
            spec_unscanned_methods: 0,
            spec_skip_sample: Vec::new(),
            saw_spec: false,
        }
    }

    fn fail(&self, code: &str, message: &str) -> ScanOutcome {
        emit_error(&self.args.format, code, message);
        ScanOutcome::Error
    }

    fn read_failed(&self, what: &str, path: &str, e: &std::io::Error) -> ScanOutcome {
        self.fail(
            file_read_error_code(e),
            &format!("Error reading {what} {path}: {e}"),
        )
    }

    /// All of stdin, however long it takes. `asked_by` is what named it.
    fn read_stdin(&self, asked_by: &str) -> std::result::Result<String, ScanOutcome> {
        // On a terminal this would hang until Ctrl-D.
        if !self.stdin_is_piped {
            return Err(self.fail(
                crate::cmd::error_codes::STDIN_NOT_PIPED,
                &format!("`{asked_by}` requires data on stdin (no pipe detected)"),
            ));
        }
        crate::utils::fs::read_stdin_bounded(MAX_TARGET_LIST_BYTES, "stdin pipe")
            .map_err(|e| self.stdin_failed(&e))
    }

    fn stdin_failed(&self, e: &std::io::Error) -> ScanOutcome {
        self.fail(
            crate::cmd::error_codes::STDIN_ERROR,
            &format!("Error reading from stdin: {e}"),
        )
    }

    /// Stdin next to targets that were named already. Reading it to its end
    /// would hang `dalfox scan <URL>` whenever the parent process leaves an idle
    /// pipe there, which `is_terminal()` cannot tell from one that is about to
    /// deliver a list (#1239). So only its first byte is waited for, and not for
    /// long: a real producer has bytes in the pipe before we look. `-i pipe` and
    /// `-` say that stdin *is* the input.
    fn add_stdin_if_it_has_data(&mut self) -> std::result::Result<(), ScanOutcome> {
        let wait_ms = stdin_merge_wait_ms();
        match crate::utils::fs::read_stdin_bounded_within(
            MAX_TARGET_LIST_BYTES,
            "stdin pipe",
            std::time::Duration::from_millis(wait_ms),
        ) {
            Ok(crate::utils::fs::StdinRead::Data(text)) => self.add_stdin(&text),
            Ok(crate::utils::fs::StdinRead::Idle) => {
                // Say so: if the pipe was meant to carry targets, its producer
                // is just slow and the operator has to know they were skipped.
                if !self.args.silence {
                    crate::ceprintln!(
                        "[warn] stdin is an open pipe but sent no data within {}ms; \
                         scanning the {} target(s) from arguments only. Use `-i pipe` to \
                         wait for stdin, or set DALFOX_STDIN_WAIT_MS to adjust the wait.",
                        wait_ms,
                        self.args.targets.len()
                    );
                }
                Ok(())
            }
            Err(e) => Err(self.stdin_failed(&e)),
        }
    }

    fn add_stdin(&mut self, text: &str) -> std::result::Result<(), ScanOutcome> {
        let seen = |c: &Self| c.targets.len() + c.unparsable_lines + c.spec_skipped;
        let before = seen(self);
        self.add_text("stdin", text, document_kind(text))?;
        let added = seen(self) - before;
        let arguments = self.args.targets.iter().filter(|t| *t != STDIN_ARG).count();
        if added > 0 && arguments > 0 && !self.args.silence {
            crate::ceprintln!(
                "[info] Merged {added} target(s) from stdin and {arguments} target(s) from arguments"
            );
        }
        Ok(())
    }

    /// The text of a file or of stdin: a document, or a list of targets.
    fn add_text(
        &mut self,
        name: &str,
        text: &str,
        kind: Option<DocumentKind>,
    ) -> std::result::Result<(), ScanOutcome> {
        let Some(kind) = kind else {
            for line in target_list_lines(text) {
                self.add_target(line, TargetOrigin::List)?;
            }
            return Ok(());
        };
        if !self.args.silence {
            crate::ceprintln!(
                "[info] reading '{}' as `-i {}` (detected from its content)",
                crate::utils::log::sanitize_log_message(name),
                kind.input_type()
            );
        }
        self.add_document(name, text, kind)
    }

    /// A file named by `-i file`.
    fn add_file(&mut self, path: &str) -> std::result::Result<(), ScanOutcome> {
        let text =
            crate::utils::fs::read_bounded(Path::new(path), MAX_TARGET_LIST_BYTES, "target list")
                .map_err(|e| self.read_failed("target list", path, &e))?;
        register_target_input_file(self.args, Path::new(path), &mut self.files)?;
        self.add_text(path, &text, document_kind(&text))
    }

    /// An argument under `-i auto`: a target, a file, or a document itself.
    fn add_argument(&mut self, arg: &str) -> std::result::Result<(), ScanOutcome> {
        if let Some(kind) = document_kind(arg) {
            return self.add_document(arg, arg, kind);
        }
        let path = Path::new(arg);
        // A directory named like a host (`example.com/` from a recon dump or
        // `wget -r`) is not a target list: keep it a host literal. A
        // path-shaped one (`./out`, `/tmp`, `C:\out`) still reports "not a
        // regular file".
        let path_shaped = path.is_absolute() || names_a_missing_file(arg);
        if arg.contains("://") || !path.exists() || (path.is_dir() && !path_shaped) {
            // An argument that was clearly meant as a path must not become a
            // *hostname*. With another target next to it, the run would exit 0
            // and read as a clean scan of a list that was never opened.
            if !arg.contains("://") && path_shaped {
                return Err(self.fail(
                    crate::cmd::error_codes::FILE_READ_ERROR,
                    &format!(
                        "Target list '{arg}' does not exist (pass `-i url {arg}` to scan it as a URL instead)"
                    ),
                ));
            }
            return self.add_target(arg, TargetOrigin::Argument);
        }

        let text = crate::utils::fs::read_bounded(path, MAX_TARGET_LIST_BYTES, "target list");
        let kind = match &text {
            Ok(text) => document_kind(text),
            // A capture with a binary body is no text, but still no host.
            Err(_) => crate::utils::fs::read_prefix_lossy(path, SNIFF_PREFIX_BYTES)
                .ok()
                .and_then(|prefix| document_kind(&prefix)),
        };
        // Both a file and a host: `dalfox scan example.com` next to a file
        // `./example.com`. The host wins, or whatever is in the file would be
        // scanned instead of it, unless the extension is one of a list
        // (`urls.txt`) or the file holds requests.
        if looks_like_url_input(arg) && !looks_like_target_list_filename(arg) {
            if !self.args.silence {
                match kind {
                    None => crate::ceprintln!(
                        "[warn] '{arg}' matches both a URL and a local file; \
                         treating as URL. Use `-i file {arg}` to scan the file instead."
                    ),
                    Some(_) => crate::ceprintln!(
                        "[warn] '{arg}' matches both a URL and a local file; \
                         treating as a file, as it holds requests. Use `-i url {arg}` to scan the URL instead."
                    ),
                }
            }
            if kind.is_none() {
                return self.add_target(arg, TargetOrigin::Argument);
            }
        }
        let text = text.map_err(|e| self.read_failed("target list", arg, &e))?;
        register_target_input_file(self.args, path, &mut self.files)?;
        self.add_text(arg, &text, kind)
    }

    /// A HAR, a raw request or a spec. `source` is its path, or the document
    /// itself.
    fn add_document(
        &mut self,
        source: &str,
        text: &str,
        kind: DocumentKind,
    ) -> std::result::Result<(), ScanOutcome> {
        let base = self
            .args
            .base_url
            .as_deref()
            .and_then(|u| url::Url::parse(u).ok());
        let parsed = match kind {
            DocumentKind::RawHttp => parse_raw_http_request(text).map(|target| vec![target]),
            DocumentKind::Har => parse_har(text),
            DocumentKind::OpenApi => {
                parse_openapi(text, base.as_ref()).map(|import| self.take_import(import))
            }
            DocumentKind::Postman => {
                parse_postman(text, base.as_ref()).map(|import| self.take_import(import))
            }
        };
        let targets = parsed.map_err(|e| {
            self.fail(
                crate::cmd::error_codes::PARSE_ERROR,
                &crate::utils::log::sanitize_log_message(&format!(
                    "Error parsing {} '{}': {e}",
                    kind.label(),
                    source_name(source)
                )),
            )
        })?;
        // Even with `--silence`: what was left out is not covered by the scan.
        if kind == DocumentKind::RawHttp && targets.iter().any(|t| has_another_request(text, t)) {
            crate::ceprintln!(
                "[warn] '{}' seems to hold more than one raw HTTP request; only the first is \
                 scanned, with the rest as a part of it. Pass one file per request.",
                crate::utils::log::sanitize_log_message(source_name(source))
            );
        }
        for mut target in targets {
            apply_request_cli_overrides(&mut target, self.args);
            self.targets.push(target);
        }
        Ok(())
    }

    /// Count what a spec import skipped and return its targets.
    fn take_import(&mut self, import: SpecImport) -> Vec<Target> {
        self.saw_spec = true;
        self.spec_skipped += import.skipped_total;
        self.spec_unscanned_methods += import.unscanned_methods;
        let free = UNPARSABLE_SAMPLE_LIMIT.saturating_sub(self.spec_skip_sample.len());
        self.spec_skip_sample.extend(
            import
                .skipped
                .iter()
                .take(free)
                .map(|why| crate::utils::log::sanitize_log_message(why).into_owned()),
        );
        import.targets
    }

    /// One target: `URL` or `METHOD URL [BODY]`.
    fn add_target(
        &mut self,
        s: &str,
        origin: TargetOrigin,
    ) -> std::result::Result<(), ScanOutcome> {
        let mut target = match parse_target_with_method(s) {
            Ok(target) => target,
            // A line from a list is skipped; a target the operator typed is
            // fatal. See [`TargetOrigin`].
            Err(e) if origin == TargetOrigin::List => {
                self.unparsable_lines += 1;
                if self.unparsable_sample.len() < UNPARSABLE_SAMPLE_LIMIT {
                    self.unparsable_sample.push(format!(
                        "{} ({})",
                        crate::utils::log::sanitize_log_message(s),
                        e
                    ));
                }
                return Ok(());
            }
            Err(e) => {
                return Err(self.fail(
                    crate::cmd::error_codes::PARSE_ERROR,
                    &format!("Error parsing target '{s}': {e}"),
                ));
            }
        };
        let args = self.args;
        // Only override data if explicitly provided via CLI
        if let Some(d) = &args.data {
            target.data = Some(d.clone());
            target.multipart = crate::target_parser::is_raw_multipart(d);
        }
        target.headers = args
            .headers
            .iter()
            .filter_map(|h| {
                let mut parts = h.splitn(2, ':');
                let name = parts.next()?.trim();
                let value = parts.next()?.trim();
                if name.is_empty() {
                    return None;
                }
                Some((name.to_string(), value.to_string()))
            })
            .collect();
        // Only override the method the target carries when the
        // operator actually asked for one. See `method_override`.
        if let Some(m) = method_override(args) {
            target.method = m.to_string();
        }
        // An empty `--user-agent ""` must not become a literal
        // `User-Agent:` header on every request (the server/MCP path
        // already guards this); it means "no override".
        if let Some(ua) = args.user_agent.as_ref().filter(|ua| !ua.is_empty()) {
            target.headers.push(("User-Agent".to_string(), ua.clone()));
            target.user_agent = Some(ua.clone());
        } else {
            target.user_agent = Some("".to_string());
        }
        // `--cookies "a=1; b=2"` is one flag carrying a whole Cookie
        // header value, which a bare `split_once('=')` folded into
        // a single cookie named `a` with value `1; b=2`. Requests
        // still went out byte-identical, but cookie-parameter
        // coverage silently lost every cookie after the first: the
        // discovery stage iterates `target.cookies`, so `b` was
        // never enumerated or probed. Server and MCP have always
        // used this shared splitter.
        target.cookies = args
            .cookies
            .iter()
            .flat_map(|c| crate::job::split_cookie_pairs(c))
            .collect();
        // `-H 'Cookie: …'` is a credential too: lift it into
        // `target.cookies` so each cookie is probed.
        crate::job::lift_cookie_headers(&mut target.headers, &mut target.cookies);
        target.timeout = args.timeout;
        target.delay = args.delay;
        target.proxy = args.proxy.clone();
        target.insecure = args.insecure.unwrap_or(true);
        target.follow_redirects = args.follow_redirects;
        target.ignore_return = args.ignore_return.clone();
        target.workers = args.workers;
        self.targets.push(target);
        Ok(())
    }

    /// Tell what was left out. Always on stderr, for every format: a run that
    /// left out part of its input is not full coverage of it, and a `--silence`d
    /// JSON consumer has no other way to learn it. (The counts also ride in the
    /// scan-meta envelope as `targets_unparsable`.)
    fn report_skipped(&self) {
        if self.args.base_url.is_some() && !self.saw_spec {
            crate::ceprintln!(
                "[warn] base_url (--base-url or config `scan.base_url`) only applies to an OpenAPI spec or a Postman collection; ignoring it"
            );
        }
        if self.spec_skipped > 0 {
            crate::ceprintln!(
                "[warn] skipped {} API spec operation(s) — e.g. {}",
                self.spec_skipped,
                self.spec_skip_sample.join("; ")
            );
        }
        if self.spec_unscanned_methods > 0 {
            crate::ceprintln!(
                "[warn] not scanning {} DELETE/HEAD/OPTIONS API spec operation(s) (destructive or no body to reflect)",
                self.spec_unscanned_methods
            );
        }
        if self.unparsable_lines > 0 {
            crate::ceprintln!(
                "[warn] skipped {} unparsable target-list line(s) — e.g. {}",
                self.unparsable_lines,
                self.unparsable_sample.join("; ")
            );
        }
    }
}

/// The argument that names stdin.
const STDIN_ARG: &str = "-";

/// Read every input the arguments name. Only the type `auto` and the two that
/// say where a list comes from (`file`, `pipe`) look at the content; the others
/// are taken at their word.
fn collect_inputs(c: &mut Collector) -> std::result::Result<(), ScanOutcome> {
    let args = c.args;
    let names_stdin = args.targets.iter().any(|t| t == STDIN_ARG);
    let arguments = || args.targets.iter().filter(|t| *t != STDIN_ARG);
    let input_type = args.input_type.as_str();
    if let Some(kind) = DocumentKind::from_input_type(input_type) {
        if args.targets.is_empty() || names_stdin {
            if args.targets.is_empty() && !c.stdin_is_piped {
                return Err(c.fail(
                    crate::cmd::error_codes::NO_FILE,
                    &format!(
                        "No file specified for input-type={input_type} (pass the path of a {} or pipe it on stdin)",
                        kind.label()
                    ),
                ));
            }
            let text = c.read_stdin(STDIN_ARG)?;
            // A name for errors: stdin can be huge and hold credentials.
            c.add_document("stdin", &text, kind)?;
        }
        for source in arguments() {
            let text = load_request_source(source, args, &mut c.files, kind)?;
            c.add_document(source, &text, kind)?;
        }
        return Ok(());
    }
    match input_type {
        "auto" => {
            if names_stdin || (args.targets.is_empty() && c.stdin_is_piped) {
                let text = c.read_stdin(STDIN_ARG)?;
                c.add_stdin(&text)?;
            } else if c.stdin_is_piped {
                c.add_stdin_if_it_has_data()?;
            }
            arguments().try_for_each(|arg| c.add_argument(arg))
        }
        "url" => args
            .targets
            .iter()
            .try_for_each(|t| c.add_target(t, TargetOrigin::Argument)),
        "file" => {
            if args.targets.is_empty() {
                return Err(c.fail(
                    crate::cmd::error_codes::NO_FILE,
                    "No file specified for input-type=file",
                ));
            }
            if names_stdin {
                let text = c.read_stdin(STDIN_ARG)?;
                c.add_stdin(&text)?;
            }
            arguments().try_for_each(|path| c.add_file(path))
        }
        "pipe" => {
            let text = c.read_stdin("-i pipe")?;
            c.add_stdin(&text)?;
            arguments().try_for_each(|t| c.add_target(t, TargetOrigin::Argument))
        }
        _ => {
            let allowed = crate::cmd::scan::INPUT_TYPE_VALUES
                .iter()
                .map(|value| format!("'{value}'"))
                .collect::<Vec<_>>()
                .join(", ");
            Err(c.fail(
                crate::cmd::error_codes::INVALID_INPUT_TYPE,
                &format!("Invalid input-type '{input_type}'. Use one of: {allowed}"),
            ))
        }
    }
}

pub(crate) async fn resolve_targets(
    args: &ScanArgs,
) -> std::result::Result<ResolvedTargets, ScanOutcome> {
    // Skip stdin inside cargo's own test binaries: an idle inherited pipe
    // would block `-i pipe` / the no-target path forever. Keyed on the binary's
    // *location*, not its name, so a renamed or symlinked `dalfox` still reads
    // piped stdin.
    let stdin_is_piped = !is_test_harness_exe(std::env::current_exe().ok().as_deref())
        && !std::io::IsTerminal::is_terminal(&std::io::stdin());

    let mut collector = Collector::new(args, stdin_is_piped);
    collect_inputs(&mut collector)?;
    collector.report_skipped();
    let Collector {
        targets: mut parsed_targets,
        files: target_files,
        unparsable_lines,
        spec_skipped,
        ..
    } = collector;

    if parsed_targets.is_empty() {
        // Junk in every line is a malformed input list, not an empty one, and
        // `NO_TARGETS` would send the operator looking in the wrong place.
        // `--silence` does not hide this: it is no log noise, and `emit_error`
        // writes to stderr, so a payload piped from stdout stays clean.
        let (code, message) = if unparsable_lines > 0 {
            (
                crate::cmd::error_codes::PARSE_ERROR,
                format!("No target in the input list parsed ({unparsable_lines} line(s) skipped)"),
            )
        } else {
            (
                crate::cmd::error_codes::NO_TARGETS,
                "No targets specified".to_string(),
            )
        };
        emit_error(&args.format, code, &message);
        return Err(ScanOutcome::Error);
    }

    let before_scope = parsed_targets.len();
    apply_url_scope_filters(args, &mut parsed_targets);

    apply_out_of_scope_filter(args, &mut parsed_targets)?;

    // Deduplicate targets per `--dedup-urls` (exact / signature / off) to avoid
    // redundant scans (e.g. pipe input with duplicates, or a `gau`/`katana`
    // dump of the same endpoint with thousands of harvested values).
    //
    // Deliberately *after* the scope filters: in `signature` mode one member of
    // a collapsed family stands in for all of them, so the filters must get to
    // rule members out first. Filtering afterwards would let a representative
    // that `--include-url` excludes shadow the sibling the operator asked for,
    // and drop the whole family. For `exact` mode the order is immaterial —
    // the members are byte-identical, so any filter treats them alike.
    let dedup = dedup_targets(&mut parsed_targets, args.dedup_urls_mode());
    if dedup.collapsed > 0 {
        let sample = dedup
            .sample
            .iter()
            .map(|s| crate::utils::log::sanitize_log_message(s).into_owned())
            .collect::<Vec<_>>()
            .join(", ");
        log_info(
            args,
            &format!(
                "dedup ({}): {} duplicate target(s) collapsed, {} remaining{}",
                dedup.mode,
                dedup.collapsed,
                parsed_targets.len(),
                if sample.is_empty() {
                    String::new()
                } else {
                    format!(" — dropped e.g. {}", sample)
                }
            ),
        );
    }

    if args.hpp {
        log_info(
            args,
            "HPP (HTTP Parameter Pollution) enabled — duplicate query params will be tested for WAF bypass",
        );
    }

    if parsed_targets.is_empty() {
        // Always surface this — `--silence` should suppress scan log
        // noise, not swallow input-validation errors. emit_error writes
        // to stderr, so it doesn't pollute the stdout payload that
        // `--silence` callers are typically piping into another tool.
        // Targets were given, the scope filters removed every one: say so,
        // or the operator goes looking for a missing input.
        let msg = format!(
            "All {before_scope} target(s) were excluded by --include-url / --exclude-url / --out-of-scope"
        );
        emit_error(&args.format, crate::cmd::error_codes::NO_TARGETS, &msg);
        return Err(ScanOutcome::Error);
    }

    load_cookies_from_raw_http(args, &mut parsed_targets)?;

    Ok(ResolvedTargets {
        targets: parsed_targets,
        target_files,
        dedup,
        // Input entries that could not become a target: list lines and spec
        // operations alike (policy-skipped methods are not failures).
        unparsable_lines: unparsable_lines + spec_skipped,
    })
}

/// The targets of `--retest`, in place of [`resolve_targets`]. One that the
/// scope flags drop is reported as not tested.
pub(crate) fn retest_targets(
    args: &ScanArgs,
    retest: &super::retest::Retest,
) -> std::result::Result<ResolvedTargets, ScanOutcome> {
    let mut targets = retest.targets();
    apply_url_scope_filters(args, &mut targets);
    apply_out_of_scope_filter(args, &mut targets)?;
    load_cookies_from_raw_http(args, &mut targets)?;
    let dedup = dedup_targets(&mut targets, "off");
    Ok(ResolvedTargets {
        targets,
        target_files: Vec::new(),
        dedup,
        unparsable_lines: 0,
    })
}

/// Drop duplicate targets in place per `mode`, keeping one representative per
/// key.
///
/// - `exact` — the historical key: the full URL string (query and values
///   included) plus the method, plus the request body a HAR or raw-http entry
///   carries. Only byte-identical inputs collapse.
/// - `signature` — method + scheme + host + port + path + the *sorted set of
///   parameter names* (query and body alike). Parameter values are excluded, so
///   `?id=1`, `?id=2`, … `?id=9999` from a `gau`/`katana` dump collapse to one
///   scan of one endpoint. This is not value-safe for every endpoint (an
///   `action=` discriminator can select a different handler on the same path),
///   which is why it is opt-in and why the collapsed count is reported.
/// - `off` — no dedup; every input line is scanned.
///
/// The representative is the first member listed, with one exception: under
/// `signature`, a member whose parameters all carry a value beats an earlier
/// one that has an empty value somewhere. Recon dumps routinely list the
/// stale, valueless form of an endpoint first (`?id=`, `?q=`), and that URL
/// often 404s or renders an error page where nothing reflects — letting it
/// represent the family would report thousands of collapsed URLs clean off a
/// dud. It is a preference, not a guarantee: no value can be probed at input
/// time, so `signature` can still pick a member that happens to be dead.
///
/// An unrecognised mode is treated as `exact`; clap and the config validator
/// both reject other values before they reach here.
pub(crate) fn dedup_targets(targets: &mut Vec<Target>, mode: &str) -> DedupStats {
    let mode: &'static str = match mode {
        "off" => "off",
        "signature" => "signature",
        _ => "exact",
    };
    if mode == "off" {
        return DedupStats {
            mode,
            collapsed: 0,
            sample: Vec::new(),
        };
    }
    // Two passes: choose one index per key, then retain those. A single
    // `retain` can't express "a later member replaces the one already kept".
    let mut chosen: std::collections::HashMap<String, usize> =
        std::collections::HashMap::with_capacity(targets.len());
    let mut keep = vec![false; targets.len()];
    let mut sample: Vec<String> = Vec::new();
    let mut collapsed = 0usize;
    let note_dropped = |sample: &mut Vec<String>, t: &Target| {
        if sample.len() < DEDUP_SAMPLE_LIMIT {
            sample.push(t.url.to_string());
        }
    };
    for (i, t) in targets.iter().enumerate() {
        let key = if mode == "signature" {
            target_signature_key(t)
        } else {
            t.state_key()
        };
        match chosen.entry(key) {
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(i);
                keep[i] = true;
            }
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                collapsed += 1;
                let current = *slot.get();
                if mode == "signature"
                    && has_empty_param_value(&targets[current])
                    && !has_empty_param_value(t)
                {
                    // Promote this member and drop the placeholder we held.
                    keep[current] = false;
                    keep[i] = true;
                    slot.insert(i);
                    note_dropped(&mut sample, &targets[current]);
                } else {
                    note_dropped(&mut sample, t);
                }
            }
        }
    }
    let mut keep_iter = keep.into_iter();
    targets.retain(|_| keep_iter.next().unwrap_or(true));
    DedupStats {
        mode,
        collapsed,
        sample,
    }
}

/// Whether any query or form-body parameter of `t` is present but empty — the
/// `?id=` / `?q=` shape a recon dump leaves behind. Used only to pick between
/// members of a signature family; JSON and multipart bodies are not inspected
/// (their emptiness is not a single well-defined notion, and the query string
/// is what varies in the input lists this exists for).
fn has_empty_param_value(t: &Target) -> bool {
    if t.url.query_pairs().any(|(_, v)| v.is_empty()) {
        return true;
    }
    match t.data.as_deref().map(str::trim) {
        Some(data) if looks_like_form_urlencoded(data) => {
            url::form_urlencoded::parse(data.as_bytes()).any(|(_, v)| v.is_empty())
        }
        _ => false,
    }
}

/// Value-independent identity of a target: everything that decides *which
/// endpoint and which injection points* get scanned, and nothing that decides
/// what is sent into them. Port is normalized through the scheme default so
/// `https://a/p` and `https://a:443/p` share a signature.
///
/// The fragment is excluded on purpose: it never reaches the server, and
/// fragment-located params are not HTTP-scannable (see
/// `param_is_http_scannable`), so two URLs differing only after `#` produce
/// the exact same scan.
fn target_signature_key(t: &Target) -> String {
    let url = &t.url;
    let mut names: Vec<String> = url.query_pairs().map(|(k, _)| k.into_owned()).collect();
    names.extend(body_param_names(t));
    names.sort_unstable();
    names.dedup();
    format!(
        "{}|{}://{}:{}{}|{}",
        t.method.to_ascii_uppercase(),
        url.scheme(),
        url.host_str().unwrap_or(""),
        url.port_or_known_default().unwrap_or(0),
        url.path(),
        names.join("&")
    )
}

/// Parameter names carried by a target's request body, so POST/JSON/multipart
/// forms collapse on the same footing as query parameters. Mirrors what the
/// mining probes treat as body parameters: form-urlencoded pairs, the fields of
/// a JSON body with those below them, and `multipart/form-data` field names.
/// How many items an array has makes no difference.
///
/// A body matching none of those (raw XML, a protobuf blob) contributes no
/// names, so such targets collapse by endpoint alone — one more reason
/// `signature` is opt-in. In particular the form-urlencoded parser is only
/// reached for bodies that actually look like pairs: run on arbitrary bytes it
/// happily returns the whole body as one pseudo-name, which would both defeat
/// the collapse and paste a multi-MiB body into the dedup key.
fn body_param_names(t: &Target) -> Vec<String> {
    let Some(data) = t.data.as_deref().map(str::trim).filter(|d| !d.is_empty()) else {
        return Vec::new();
    };
    let content_type = t
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.to_ascii_lowercase())
        .unwrap_or_default();

    if content_type.contains("multipart/form-data") || data.contains("Content-Disposition:") {
        return multipart_field_names(data);
    }
    if let Some(body) = crate::utils::json::parse(data) {
        return crate::utils::json::shape(&body).into_iter().collect();
    }
    if looks_like_form_urlencoded(data) {
        return url::form_urlencoded::parse(data.as_bytes())
            .map(|(k, _)| k.into_owned())
            .collect();
    }
    Vec::new()
}

/// Whether `data` has the shape `a=1&b=2`: every `&`-separated segment carries
/// a non-empty name before an `=`, and there is no raw whitespace (a real
/// urlencoded body encodes it). Deliberately strict — misjudging XML or a
/// binary blob as a form is worse than contributing no names for an exotic
/// body, since the fallback silently turns the entire payload into a key.
fn looks_like_form_urlencoded(data: &str) -> bool {
    !data.is_empty()
        && !data.chars().any(char::is_whitespace)
        && data
            .split('&')
            .all(|pair| matches!(pair.split_once('='), Some((name, _)) if !name.is_empty()))
}

/// Field names from a raw `multipart/form-data` body: the `name` attribute of
/// each `Content-Disposition: form-data` part.
fn multipart_field_names(data: &str) -> Vec<String> {
    data.lines()
        .filter_map(crate::target_parser::content_disposition_name)
        .collect()
}

/// Default grace window for the `auto` stdin merge, in milliseconds.
///
/// Only spent when stdin is a pipe *and* targets were given on the command
/// line. A shell pipeline (`cat urls.txt | dalfox scan <URL>`) has its first
/// bytes in the pipe buffer within microseconds — orders of magnitude under
/// this — while an idle pipe pays the window once and then gets out of the
/// way. Half a second is long enough to absorb a heavily loaded machine
/// scheduling the producer late, short enough to read as instant.
const STDIN_MERGE_WAIT_MS: u64 = 500;

/// Upper bound on the configured wait: one hour. Past this the knob has
/// stopped meaning "grace window" and `-i pipe` is the honest way to say
/// "block until stdin is done". The clamp also keeps the knob from silently
/// re-creating #1239: a wait so large that `Instant::now() + wait` overflows
/// (e.g. `u64::MAX`) makes `recv_timeout` fall back to an unbounded `recv()`,
/// which is exactly the indefinite block this fix removed.
const MAX_STDIN_MERGE_WAIT_MS: u64 = 60 * 60 * 1000;

/// [`STDIN_MERGE_WAIT_MS`], overridable via `DALFOX_STDIN_WAIT_MS` for the two
/// tails this can't guess: a producer that takes seconds to emit its first URL
/// (raise it), and a wrapper that always leaves an idle pipe on stdin (`0`
/// skips the merge outright). A malformed value falls back to the default; an
/// oversized one is clamped to [`MAX_STDIN_MERGE_WAIT_MS`].
fn stdin_merge_wait_ms() -> u64 {
    std::env::var("DALFOX_STDIN_WAIT_MS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map(|ms| ms.min(MAX_STDIN_MERGE_WAIT_MS))
        .unwrap_or(STDIN_MERGE_WAIT_MS)
}

/// Wire error code for a failed bounded file read.
///
/// `read_bounded` folds three unrelated failures into one `io::Error` — the
/// byte cap fired, the path is missing / a directory / unreadable, or the
/// bytes are not UTF-8 — and the auto-detect path reported all of them as
/// `INPUT_TOO_LARGE` while the `-i file` path reported all of them as
/// `FILE_READ_ERROR`. Two codes for the same failure is a wire-contract bug
/// on its own; telling a Windows operator whose PowerShell-written UTF-16
/// list won't open that it is "too large" is the worse half of it. Only a
/// real cap hit keeps `INPUT_TOO_LARGE`.
pub(crate) fn file_read_error_code(e: &std::io::Error) -> &'static str {
    if crate::utils::fs::is_over_cap(e) {
        crate::cmd::error_codes::INPUT_TOO_LARGE
    } else {
        crate::cmd::error_codes::FILE_READ_ERROR
    }
}

/// Whether a positional argument that is *not* a file on disk was nevertheless
/// meant as one — a typo'd or moved target list, rather than a bare hostname.
///
/// Two signals that an ordinary target does not carry:
///
/// * an explicit path prefix the operator typed to mean "this is a file"
///   (`./`, `../`, `/`, `~`), which [`looks_like_url_input`] already treats as
///   disqualifying a URL reading;
/// * a *bare* file name (no path separator) ending in a known target-list
///   extension — `urls.txt`, `capture.har`, `targets.csv`. None of those
///   extensions is a real TLD, and this is the same rule that already decides
///   the ambiguity when the file *does* exist.
///
/// A name with a path separator but no prefix is a path only if there is a
/// directory `lists` for `lists/urls.txt` and no host looks like that:
/// `example.com/robots.txt` and `localhost/admin` are targets, not paths.
fn names_a_missing_file(s: &str) -> bool {
    if s.starts_with("./")
        || s.starts_with("../")
        || s.starts_with('/')
        || s.starts_with('~')
        || (cfg!(windows) && (s.starts_with(".\\") || s.starts_with("..\\")))
    {
        return true;
    }
    let has_separator = s.contains('/') || (cfg!(windows) && s.contains('\\'));
    if has_separator {
        let first = s.split(['/', '\\']).next().unwrap_or_default();
        return looks_like_target_list_filename(s)
            && !first.contains(['.', ':'])
            && Path::new(s).parent().is_some_and(Path::is_dir);
    }
    // `.log` is the one entry in that list that is also a delegated gTLD, so
    // `status.log` is a legitimate host. Erroring on it would be a behaviour
    // flip for a valid target shape; the rest of the list (`txt`, `csv`,
    // `har`, `jsonl`, …) has no TLD that could collide.
    let is_ambiguous_tld = s
        .rsplit('.')
        .next()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("log"));
    !is_ambiguous_tld && looks_like_target_list_filename(s)
}

/// How a parse error names a request-bearing source (raw-http, HAR, spec):
/// its path, or a stand-in when `s` is the document itself (the stdin buffer
/// or a literal), whose text can be huge and carry credentials or terminal
/// escapes. Callers still sanitize the message: the reason can quote it.
fn source_name(s: &str) -> &str {
    if s.contains(['\n', '\r']) || s.len() > 512 {
        "<inline document>"
    } else {
        s
    }
}

/// Record paths actually selected as target files, after auto mode resolves
/// any URL/file ambiguity, and protect them from report and journal writes.
fn register_target_input_file(
    args: &ScanArgs,
    path: &Path,
    target_files: &mut Vec<PathBuf>,
) -> Result<(), ScanOutcome> {
    let state_file = if args.dry_run || args.only_discovery {
        None
    } else {
        args.state_file.as_deref()
    };
    for (flag, writer) in [
        ("--output", args.output.as_deref()),
        ("--state-file", state_file),
    ] {
        if writer.is_some_and(|writer| {
            crate::utils::fs::paths_refer_to_same_file(path, Path::new(writer))
        }) {
            emit_error(
                &args.format,
                crate::cmd::error_codes::INVALID_INPUT_TYPE,
                &format!("{flag} and target input must use separate files"),
            );
            return Err(ScanOutcome::Error);
        }
    }
    target_files.push(path.to_path_buf());
    Ok(())
}

/// Load the source text for a request-bearing input: read and register the
/// file at `s` (bounded), else treat `s` itself as the document (a
/// CLI literal). Emits the structured error and returns `Err(ScanOutcome::Error)` when an existing file
/// can't be read within the byte cap.
fn load_request_source(
    s: &str,
    args: &ScanArgs,
    target_files: &mut Vec<PathBuf>,
    kind: DocumentKind,
) -> std::result::Result<String, ScanOutcome> {
    let label = kind.label();
    let is_literal = match kind {
        DocumentKind::RawHttp => is_raw_http_request(s),
        _ => s
            .trim_start_matches('\u{feff}')
            .trim_start()
            .starts_with('{'),
    };
    let p = Path::new(s);
    if p.exists() {
        match crate::utils::fs::read_bounded(p, crate::utils::fs::MAX_FILE_READ_BYTES, label) {
            Ok(c) => {
                register_target_input_file(args, p, target_files)?;
                Ok(c)
            }
            Err(e) => {
                emit_error(
                    &args.format,
                    file_read_error_code(&e),
                    &format!("Error reading {} {}: {}", label, s, e),
                );
                Err(ScanOutcome::Error)
            }
        }
    } else if is_literal || s.contains(['\n', '\r']) {
        // `is_literal` is the *detector* (`is_raw_http_request` demands a
        // `HTTP/x.y` token and one of eight known methods), while the parser
        // behind it is deliberately looser — `parse_raw_http_request`
        // documents the version as optional and accepts any method token. A
        // multi-line value is a document either way: no path carries a line
        // break, so accepting one here keeps `-i raw-http $'PURGE /x
        // HTTP/1.1\nHost: h'` working instead of reporting it as a missing
        // file.
        Ok(s.to_string())
    } else {
        // Neither a file on disk nor recognisable as the document itself. The
        // fall-through used to hand the *path* to the parser, so a typo'd
        // `-i har ./capture.har` came back as "invalid HAR JSON: expected
        // value at line 1 column 1" — a message that sends the operator to
        // inspect a capture they never opened. Say what actually went wrong.
        emit_error(
            &args.format,
            crate::cmd::error_codes::FILE_READ_ERROR,
            &format!("{} '{}' does not exist", label, s),
        );
        Err(ScanOutcome::Error)
    }
}

/// The HTTP method to force onto a target that already carries one of its own —
/// a `POST https://host/` target line, a raw-HTTP request file, a HAR entry —
/// or `None` to leave the imported method alone.
///
/// The guard used to be `args.method != DEFAULT_METHOD`, which is the
/// value-comparison anti-pattern `Config::apply_to_scan_args_if_default`
/// documents: it cannot tell "the operator said nothing" from "the operator
/// typed the value that happens to be the default". So `-X GET` — the one
/// method a `ScanArgs` also holds by default — was silently discarded, and
/// `dalfox scan -i raw-http captured.req -X GET` kept replaying the captured
/// `POST`. For a scanner that means writing to an endpoint the operator
/// explicitly asked to only read.
///
/// `was_explicit` answers it for the command line; the `!= DEFAULT_METHOD` half
/// is kept so a config-file `method` (which never passes through clap, so it is
/// never "explicit") and the server / MCP runners — which build `ScanArgs`
/// directly with an empty `ExplicitArgs` — behave exactly as before.
fn method_override(args: &ScanArgs) -> Option<&str> {
    (args.was_explicit("method") || args.method != DEFAULT_METHOD).then_some(args.method.as_str())
}

/// Apply CLI overrides to a Target parsed from a request-bearing source
/// (`raw-http`, `har`, `openapi`, `postman`). Request-content fields (method,
/// body, headers, cookies, User-Agent) are only touched when the user
/// explicitly set the matching flag, so each imported request keeps its own
/// shape by default. A CLI header or cookie *replaces* every imported one of
/// the same name (case-insensitive for headers) and is otherwise added:
/// appending would leave the stale imported value (a captured session, a
/// spec's placeholder `Authorization`) first on the wire, where servers read
/// it. Network/runtime fields are always taken from the args.
pub(super) fn apply_request_cli_overrides(target: &mut Target, args: &ScanArgs) {
    if let Some(m) = method_override(args) {
        target.method = m.to_string();
    }
    if let Some(d) = &args.data {
        target.data = Some(d.clone());
        // The imported multipart flag described the body `-d` replaced; the
        // new body is multipart only when it carries its own wire framing.
        target.multipart = crate::target_parser::is_raw_multipart(d);
    }
    let cli_headers: Vec<(String, String)> = args
        .headers
        .iter()
        .filter_map(|h| h.split_once(':'))
        .map(|(n, v)| (n.trim().to_string(), v.trim().to_string()))
        .collect();
    target
        .headers
        .retain(|(k, _)| !cli_headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(k)));
    target.headers.extend(cli_headers);
    // Empty `--user-agent ""` means "no override", not a literal empty header.
    if let Some(ua) = args.user_agent.as_ref().filter(|ua| !ua.is_empty()) {
        target.headers.push(("User-Agent".to_string(), ua.clone()));
        target.user_agent = Some(ua.clone());
    } else if let Some(ua) = args.headers.iter().rev().find_map(|header| {
        let (name, value) = header.split_once(':')?;
        name.trim()
            .eq_ignore_ascii_case("user-agent")
            .then(|| value.trim().to_string())
    }) {
        // `-H` is an explicit header override too. Imported raw-HTTP/HAR
        // requests carry their captured UA separately, so without updating
        // this field the common request builder replaces the CLI header with
        // the captured value. Keep the last CLI `-H User-Agent` and let an
        // explicit `--user-agent` take precedence above.
        target.user_agent = Some(ua);
    } else if target.user_agent.is_none() {
        target.user_agent = Some("".to_string());
    }
    // Shared splitter: a `--cookies "a=1; b=2"` value carries several cookies
    // and every one of them has to become its own probe-able parameter.
    let cli_cookies: Vec<(String, String)> = args
        .cookies
        .iter()
        .flat_map(|c| crate::job::split_cookie_pairs(c))
        .collect();
    target
        .cookies
        .retain(|(k, _)| !cli_cookies.iter().any(|(n, _)| k == n));
    target.cookies.extend(cli_cookies);
    // A CLI `-H 'Cookie: …'` replaces the captured cookies and `--cookies`
    // outright, as on every other input path; lift it into `cookies` so each
    // one is probed.
    crate::job::lift_cookie_headers(&mut target.headers, &mut target.cookies);
    target.timeout = args.timeout;
    target.delay = args.delay;
    target.proxy = args.proxy.clone();
    target.insecure = args.insecure.unwrap_or(true);
    target.follow_redirects = args.follow_redirects;
    target.ignore_return = args.ignore_return.clone();
    target.workers = args.workers;
}

#[cfg(test)]
mod tests;

/// Drop targets excluded by `--include-url` / `--exclude-url`.
///
/// Runs before the out-of-scope domain filter and before dedup, so a URL the
/// operator scoped out never reaches either.
pub(crate) fn apply_url_scope_filters(args: &ScanArgs, parsed_targets: &mut Vec<Target>) {
    // Apply URL scope filtering (--include-url / --exclude-url)
    {
        // Invalid scope patterns must always surface on stderr, even when
        // `--silence` is on: silently discarding the user's filter means
        // every target gets scanned anyway, which is exactly the opposite
        // of what the operator asked for. stderr stays out of the stdout
        // payload that scripts parse, so a noise-sensitive caller can
        // still redirect `2>/dev/null` if they really want it gone.
        let include_patterns: Vec<regex::Regex> = args
            .include_url
            .iter()
            .filter_map(|p| match regex::Regex::new(p) {
                Ok(r) => Some(r),
                Err(e) => {
                    eprintln!(
                        "Warning: invalid --include-url regex '{}': {} (hint: --include-url takes a regex like '.*/api/.*', not a shell glob)",
                        p, e
                    );
                    None
                }
            })
            .collect();
        let exclude_patterns: Vec<regex::Regex> = args
            .exclude_url
            .iter()
            .filter_map(|p| match regex::Regex::new(p) {
                Ok(r) => Some(r),
                Err(e) => {
                    eprintln!(
                        "Warning: invalid --exclude-url regex '{}': {} (hint: --exclude-url takes a regex like '.*/admin.*', not a shell glob)",
                        p, e
                    );
                    None
                }
            })
            .collect();

        if !include_patterns.is_empty() || !exclude_patterns.is_empty() {
            let before = parsed_targets.len();
            parsed_targets.retain(|t| {
                let url_str = t.url.as_str();
                // If include patterns are set, URL must match at least one
                if !include_patterns.is_empty()
                    && !include_patterns.iter().any(|r| r.is_match(url_str))
                {
                    return false;
                }
                // If exclude patterns are set, URL must not match any
                if exclude_patterns.iter().any(|r| r.is_match(url_str)) {
                    return false;
                }
                true
            });
            let filtered = before - parsed_targets.len();
            if filtered > 0 {
                log_info(
                    args,
                    &format!("scope filter: {} target(s) excluded", filtered),
                );
            }
        }
    }
}

/// Drop targets whose host matches `--out-of-scope` / `--out-of-scope-file`.
///
/// An unreadable `--out-of-scope-file` is fatal, for the same reason
/// `--cookie-from-raw` is: the operator named the hosts they are *not*
/// authorised to touch, and continuing means attacking every one of them. The
/// old behaviour warned through [`log_warn`], which is silent for every
/// machine-readable format and under `--silence` — so a typo'd path in a CI
/// job scanned the exclusion list with no trace at all.
pub(crate) fn apply_out_of_scope_filter(
    args: &ScanArgs,
    parsed_targets: &mut Vec<Target>,
) -> std::result::Result<(), ScanOutcome> {
    // Apply out-of-scope domain filtering (--out-of-scope / --out-of-scope-file)
    {
        let oos_domains = out_of_scope_domains(args).map_err(|e| {
            emit_error(
                &args.format,
                file_read_error_code(&e),
                &format!(
                    "--out-of-scope-file could not be read ({}): {} — refusing to scan without the exclusion list",
                    args.out_of_scope_file.as_deref().unwrap_or_default(),
                    e
                ),
            );
            ScanOutcome::Error
        })?;
        if !oos_domains.is_empty() {
            let before = parsed_targets.len();
            parsed_targets.retain(|t| {
                let host = match t.url.host_str() {
                    Some(h) => h,
                    None => return true,
                };
                !oos_domains
                    .iter()
                    .any(|pattern| domain_matches_pattern(host, pattern))
            });
            let filtered = before - parsed_targets.len();
            if filtered > 0 {
                log_info(
                    args,
                    &format!("out-of-scope filter: {} target(s) excluded", filtered),
                );
            }
        }
    }
    Ok(())
}

/// The patterns of `--out-of-scope` and `--out-of-scope-file`.
pub(super) fn out_of_scope_domains(args: &ScanArgs) -> std::io::Result<Vec<String>> {
    let mut domains = args.out_of_scope.clone();
    if let Some(path) = &args.out_of_scope_file {
        let contents = crate::utils::fs::read_bounded(
            std::path::Path::new(path),
            MAX_TARGET_LIST_BYTES,
            "out-of-scope domain file",
        )?;
        for line in contents.lines() {
            let trimmed = line.trim().trim_start_matches('\u{feff}').trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                domains.push(trimmed.to_string());
            }
        }
    }
    Ok(domains)
}

/// The cookies in every `Cookie:` header of a saved raw HTTP request, as
/// `--cookie-from-raw` applies them. Shared with the `--state-file` identity,
/// which has to recognise those same pairs.
pub(crate) fn cookie_pairs_from_raw_http(content: &str) -> Vec<(String, String)> {
    let mut cookies = Vec::new();
    for line in content.lines() {
        // HTTP header names are case-insensitive (RFC 7230 §3.2; HTTP/2
        // mandates lowercase), so match `Cookie`/`cookie`/`COOKIE` alike and
        // tolerate arbitrary spacing after the colon. Delegate value splitting
        // to the shared `split_cookie_pairs` so this parses identically to the
        // server / preflight cookie paths.
        if let Some((name, value)) = line.split_once(':')
            && name.trim().eq_ignore_ascii_case("cookie")
        {
            cookies.extend(crate::job::split_cookie_pairs(value));
        }
    }
    cookies
}

/// Apply `--cookie-from-raw`: lift the `Cookie` header out of a saved raw HTTP
/// request and attach it to every resolved target.
///
/// Both failure modes are fatal, because neither is recoverable in a way the
/// operator would want: continuing means scanning *logged out*, which reports
/// `0 XSS` and exits 0 — indistinguishable from a clean target to the CI gate
/// that asked for the credentials in the first place. Previously an unreadable
/// file only warned (and said nothing at all under `--silence`), while a file
/// carrying no `Cookie:` header was silent even at full verbosity.
fn load_cookies_from_raw_http(
    args: &ScanArgs,
    parsed_targets: &mut [Target],
) -> std::result::Result<(), ScanOutcome> {
    let Some(path) = &args.cookie_from_raw else {
        return Ok(());
    };

    let content = match crate::utils::fs::read_bounded(
        std::path::Path::new(path),
        MAX_TARGET_LIST_BYTES,
        "raw cookie file",
    ) {
        Ok(content) => content,
        Err(e) => {
            emit_error(
                &args.format,
                crate::cmd::error_codes::FILE_READ_ERROR,
                &format!("--cookie-from-raw could not be read ({}): {}", path, e),
            );
            return Err(ScanOutcome::Error);
        }
    };

    let cookies_from_raw = cookie_pairs_from_raw_http(&content);

    if cookies_from_raw.is_empty() {
        emit_error(
            &args.format,
            crate::cmd::error_codes::PARSE_ERROR,
            &format!("--cookie-from-raw found no `Cookie:` header in {}", path),
        );
        return Err(ScanOutcome::Error);
    }

    // Replace same-name cookies, like `--cookies` over a capture: appending
    // sent `sid=old; sid=new` and first-value servers kept the stale one.
    for target in parsed_targets.iter_mut() {
        target
            .cookies
            .retain(|(k, _)| !cookies_from_raw.iter().any(|(n, _)| k == n));
        target.cookies.extend(cookies_from_raw.iter().cloned());
    }
    Ok(())
}
