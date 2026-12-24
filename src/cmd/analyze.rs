//! `dalfox analyze`: DOM-XSS analysis of JavaScript and HTML files on disk.
//!
//! The same analyzer the scan runs on a page, pointed at files, so it sends no
//! request. The report goes through `scan`'s renderer ([`report_files`]): same
//! formats, same envelope, same exit codes.

use std::path::{Path, PathBuf};

use clap::Args;
use futures::StreamExt as _;

use crate::cmd::error_codes;
use crate::cmd::scan::{
    BASELINE_MODE_VALUES, FAIL_ON_VALUES, FORMAT_VALUES, FileReport, FileStatus,
    MIN_CONFIDENCE_VALUES, ScanArgs, ScanOutcome, TIER_MODEL_VALUES, emit_error,
    finalize_scan_args, report_files,
};
use crate::scanning::ast_dom_analysis::{ParseSkipReason, Unparsed};
use crate::scanning::ast_integration::{
    AstDomFinding, AstSkips, PageSecurityPosture, ScriptFinding, ScriptText,
    build_ast_dom_xss_result, page_finding_message, script_findings, walk_document_scripts,
};
use crate::scanning::result::{FileLocation, Result as Finding};
use crate::utils::http::MAX_RESPONSE_BODY_BYTES;

/// Find DOM XSS in JavaScript and HTML files without sending a request.
///
/// Reads .js, .mjs, .cjs, .html, .htm, .xhtml and .svg files. A directory is
/// searched for them, leaving out hidden directories and node_modules. Scripts
/// that a page only links to are not fetched: pass those files too.
#[derive(Args, Debug, Clone, Default)]
pub struct AnalyzeArgs {
    /// Files or directories to read; - reads stdin
    #[arg(value_name = "PATH")]
    pub paths: Vec<String>,

    /// URL of the page that runs these scripts, used to build the PoC links
    /// (default: the file's own file:// URL)
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,

    // The report options keep their `ScanArgs` field names: the config overlay
    // looks an explicit flag up by that id.
    /// Output format
    #[arg(short, long, default_value = "plain", value_parser = clap::builder::PossibleValuesParser::new(FORMAT_VALUES.iter().copied()))]
    pub format: String,

    /// Write output to a file
    #[arg(short = 'o', long)]
    pub output: Option<String>,

    /// Report only findings that are not in a previous dalfox JSON/JSONL report
    #[arg(long)]
    pub baseline: Option<String>,

    /// With --baseline: filter (drop known findings) or annotate (keep them, mark
    /// new ones) (default: filter)
    #[arg(long = "baseline-mode", value_name = "MODE", value_parser = clap::builder::PossibleValuesParser::new(BASELINE_MODE_VALUES.iter().copied()))]
    pub baseline_mode_arg: Option<String>,

    /// Drop findings below this confidence (default: low)
    #[arg(long, value_name = "LEVEL", value_parser = clap::builder::PossibleValuesParser::new(MIN_CONFIDENCE_VALUES.iter().copied()))]
    pub min_confidence: Option<String>,

    /// Finding tiers: legacy, or confidence (high to V, low to R)
    /// (default: legacy)
    #[arg(long, value_name = "MODEL", value_parser = clap::builder::PossibleValuesParser::new(TIER_MODEL_VALUES.iter().copied()))]
    pub tier_model: Option<String>,

    /// Which findings make the run exit 1: any, or only high-confidence ones
    /// (default: any)
    #[arg(long, value_name = "LEVEL", value_parser = clap::builder::PossibleValuesParser::new(FAIL_ON_VALUES.iter().copied()))]
    pub fail_on: Option<String>,
}

impl AnalyzeArgs {
    /// The `ScanArgs` the report is rendered with: this command's options over
    /// the config file's. Only options this command has are taken from the
    /// config, so a scan setting such as `only_poc = ["v"]` cannot empty a
    /// report whose findings are all `A`.
    pub fn report_args(
        &self,
        explicit: crate::cmd::scan::ExplicitArgs,
        cli_no_color: bool,
        cli_silence: bool,
        config: Option<&crate::config::Config>,
    ) -> ScanArgs {
        let merged = finalize_scan_args(
            ScanArgs {
                format: self.format.clone(),
                output: self.output.clone(),
                baseline: self.baseline.clone(),
                baseline_mode_arg: self.baseline_mode_arg.clone(),
                min_confidence: self.min_confidence.clone(),
                tier_model: self.tier_model.clone(),
                fail_on: self.fail_on.clone(),
                explicit,
                ..Default::default()
            },
            cli_no_color,
            cli_silence,
            config,
        );
        ScanArgs {
            targets: self.paths.clone(),
            format: merged.format,
            output: merged.output,
            baseline: merged.baseline,
            baseline_mode_arg: merged.baseline_mode_arg,
            min_confidence: merged.min_confidence,
            tier_model: merged.tier_model,
            fail_on: merged.fail_on,
            no_color: merged.no_color,
            silence: merged.silence,
            ..Default::default()
        }
    }
}

/// Something to analyze: a file, or the text piped in.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Input {
    /// How the report names it: the path as given, or as found under the
    /// directory given.
    label: String,
    source: Source,
    /// Named on the command line, not found in a directory.
    named: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Source {
    File(PathBuf),
    Stdin,
}

const STDIN_LABEL: &str = "stdin";

/// How a file is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Script,
    /// A document, by the content type a server would send.
    Document(&'static str),
}

impl Kind {
    fn of_extension(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        Some(match ext.as_str() {
            "js" | "mjs" | "cjs" => Self::Script,
            "html" | "htm" => Self::Document("text/html"),
            "xhtml" => Self::Document("application/xhtml+xml"),
            "svg" => Self::Document("image/svg+xml"),
            _ => return None,
        })
    }

    /// Markup starts with `<`; JavaScript never does.
    fn of_text(text: &str) -> Self {
        let text = text.trim_start();
        if text.starts_with("<?xml") {
            Self::Document("application/xml")
        // `<!--` also opens a line comment in a classic script.
        } else if text.starts_with('<') && (!text.starts_with("<!--") || text.contains("</")) {
            Self::Document("text/html")
        } else {
            Self::Script
        }
    }
}

pub async fn run_analyze(
    args: &AnalyzeArgs,
    report: &ScanArgs,
    config_path: Option<&Path>,
) -> ScanOutcome {
    let started = std::time::Instant::now();
    let fail = |code: &str, message: &str| {
        emit_error(&report.format, code, message);
        ScanOutcome::Error
    };
    if let Some(url) = &args.url
        && let Err(message) = crate::cmd::scan::validate_http_url(url, "--url")
    {
        return fail(error_codes::PARSE_ERROR, &message);
    }
    if let Err(outcome) = crate::cmd::scan::check_report_paths(report, config_path) {
        return outcome;
    }
    let inputs = match collect_inputs(&args.paths) {
        Ok(inputs) => inputs,
        Err((code, message)) => return fail(code, &message),
    };
    if let Some(output) = &report.output
        && inputs.iter().any(|input| {
            matches!(&input.source, Source::File(path)
                if crate::utils::fs::paths_refer_to_same_file(path, Path::new(output)))
        })
    {
        return fail(
            error_codes::INVALID_INPUT_TYPE,
            "--output and the analyzed files must use separate files",
        );
    }

    // `buffered` keeps the order of the inputs. The parser bounds the memory
    // its big stacks take across threads by itself.
    let workers = std::thread::available_parallelism().map_or(4, usize::from);
    let page = args.url.as_deref().map(str::trim).map(str::to_string);
    let files: Vec<FileReport> = futures::stream::iter(inputs)
        .map(|input| {
            let page = page.clone();
            async move {
                let (label, named) = (input.label.clone(), input.named);
                tokio::task::spawn_blocking(move || analyze_input(&input, page.as_deref()))
                    .await
                    .unwrap_or_else(|_| FileReport {
                        label,
                        named,
                        results: Vec::new(),
                        skips: AstSkips::default(),
                        status: FileStatus::Unread(
                            error_codes::INTERNAL_ERROR,
                            "the analyzer crashed on it".to_string(),
                        ),
                        script: false,
                        linked_scripts: 0,
                    })
            }
        })
        .buffered(workers)
        .collect()
        .await;

    report_files(report, files, started).await
}

type InputError = (&'static str, String);

/// Resolve the paths to the files to read. A path that is not there is an
/// error, as is a set of paths that comes to nothing.
fn collect_inputs(paths: &[String]) -> Result<Vec<Input>, InputError> {
    use std::io::IsTerminal as _;

    let stdin = || Input {
        label: STDIN_LABEL.to_string(),
        source: Source::Stdin,
        named: true,
    };
    if paths.is_empty() {
        if std::io::stdin().is_terminal() {
            return Err((
                error_codes::NO_FILE,
                "nothing to analyze: give a file or a directory, or pipe a script in".to_string(),
            ));
        }
        return Ok(vec![stdin()]);
    }

    let mut inputs: Vec<Input> = Vec::new();
    // The same file named twice, or named and found in a directory.
    let mut seen = std::collections::HashSet::new();
    let mut add = |path: PathBuf, named: bool| {
        if seen.insert(path.canonicalize().unwrap_or_else(|_| path.clone())) {
            inputs.push(Input {
                label: path.to_string_lossy().into_owned(),
                source: Source::File(path),
                named,
            });
        }
    };
    let mut wants_stdin = false;
    for given in paths {
        if given == "-" {
            wants_stdin = true;
            continue;
        }
        let path = PathBuf::from(given);
        let unreadable = |e: std::io::Error| {
            (
                error_codes::FILE_READ_ERROR,
                format!("cannot read '{given}': {e}"),
            )
        };
        if std::fs::metadata(&path).map_err(unreadable)?.is_dir() {
            let mut found = Vec::new();
            files_under(&path, &mut found).map_err(unreadable)?;
            found.into_iter().for_each(|file| add(file, false));
        } else {
            add(path, true);
        }
    }
    if wants_stdin {
        inputs.push(stdin());
    }
    if inputs.is_empty() {
        return Err((
            error_codes::NO_FILE,
            format!("no JavaScript or HTML file under {}", paths.join(", ")),
        ));
    }
    Ok(inputs)
}

/// The analyzable files under `dir`, by name so a report does not depend on
/// the order the file system lists them in. Directories are not entered
/// through a symlink, which could lead back up. One that cannot be listed is
/// in there itself, for [`read_input`] to say why.
fn files_under(dir: &Path, found: &mut Vec<PathBuf>) -> std::io::Result<()> {
    let mut entries = std::fs::read_dir(dir)?.collect::<std::io::Result<Vec<_>>>()?;
    entries.sort_by_key(std::fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let name = entry.file_name();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            let left_out = name == "node_modules" || name.to_string_lossy().starts_with('.');
            if !left_out && files_under(&path, found).is_err() {
                found.push(path);
            }
        } else if Kind::of_extension(&path).is_some() && path.is_file() {
            found.push(path);
        }
    }
    Ok(())
}

fn read_input(source: &Source) -> std::io::Result<String> {
    let cap = MAX_RESPONSE_BODY_BYTES as u64;
    let bytes = match source {
        Source::File(path) => {
            if path.is_dir() {
                std::fs::read_dir(path)?;
            }
            crate::utils::fs::read_bounded_bytes(path, cap, "file")?
        }
        Source::Stdin => crate::utils::fs::read_stdin_bytes(cap, "stdin")?,
    };
    let text = decode(bytes);
    // As the HTML parser reads it, so a script's text is found in the file's.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    Ok(text.replace("\r\n", "\n"))
}

/// Text in UTF-16 (what `>` writes in Windows PowerShell), UTF-8, or a legacy
/// encoding, whose scripts are ASCII but for the text in their strings.
fn decode(bytes: Vec<u8>) -> String {
    let unit: fn([u8; 2]) -> u16 = match bytes.as_slice() {
        [0xff, 0xfe, ..] | [1..=255, 0, 1..=255, 0, ..] => u16::from_le_bytes,
        [0xfe, 0xff, ..] | [0, 1..=255, 0, 1..=255, ..] => u16::from_be_bytes,
        _ => {
            return String::from_utf8(bytes)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
        }
    };
    let units: Vec<u16> = bytes.as_chunks().0.iter().map(|pair| unit(*pair)).collect();
    String::from_utf16_lossy(&units)
}

fn analyze_input(input: &Input, page: Option<&str>) -> FileReport {
    let mut report = FileReport {
        label: input.label.clone(),
        named: input.named,
        results: Vec::new(),
        skips: AstSkips::default(),
        status: FileStatus::Read,
        script: false,
        linked_scripts: 0,
    };
    let text = match read_input(&input.source) {
        Ok(text) => text,
        Err(e) => {
            let code = crate::cmd::scan::file_read_error_code(&e);
            report.status = FileStatus::Unread(code, e.to_string());
            return report;
        }
    };
    // `curl … | dalfox analyze` with a download that failed.
    if input.source == Source::Stdin && text.trim().is_empty() {
        report.status = FileStatus::Unread(error_codes::NO_FILE, "it is empty".to_string());
        return report;
    }
    let kind = match &input.source {
        Source::File(path) => Kind::of_extension(path),
        Source::Stdin => None,
    }
    .unwrap_or_else(|| Kind::of_text(&text));
    let page = page.map_or_else(|| own_url(&input.source), str::to_string);
    match kind {
        Kind::Script => analyze_script(&text, &page, &mut report),
        Kind::Document(content_type) => {
            analyze_document(&text, content_type, &page, &mut report);
        }
    }
    report
}

/// The address the PoC of a file is built on when `--url` names no page.
fn own_url(source: &Source) -> String {
    let own = match source {
        Source::File(path) => std::path::absolute(path)
            .ok()
            .and_then(|path| url::Url::from_file_path(path).ok()),
        Source::Stdin => None,
    };
    own.map_or_else(|| "file:///stdin".to_string(), String::from)
}

fn analyze_script(text: &str, page: &str, report: &mut FileReport) {
    report.script = true;
    let (found, unread) = script_findings(
        text,
        &Default::default(),
        &Default::default(),
        false,
        &mut Default::default(),
    );
    let script = ScriptText::new(0, text);
    for one in found {
        let at = (one.vuln.line, one.vuln.column);
        push_finding(report, page, &script, one, at, Default::default());
    }
    match unread {
        None => {}
        Some(Unparsed::Invalid(why)) => {
            let first = why.lines().next().unwrap_or_default();
            let why = format!("Parse errors: {first}");
            report.status = FileStatus::Unread(error_codes::PARSE_ERROR, why);
        }
        Some(Unparsed::Skipped(reason)) => {
            report.skips.count(reason);
            let (code, why) = match reason {
                ParseSkipReason::Size => {
                    (error_codes::INPUT_TOO_LARGE, "over the script size limit")
                }
                ParseSkipReason::Nesting => {
                    (error_codes::PARSE_ERROR, "nested too deeply to parse")
                }
                ParseSkipReason::Syntax => (error_codes::PARSE_ERROR, "in syntax not supported"),
                ParseSkipReason::Memory => {
                    (error_codes::INTERNAL_ERROR, "not enough memory to parse it")
                }
                ParseSkipReason::Work => {
                    report.status = FileStatus::Partial(None);
                    return;
                }
            };
            report.status = FileStatus::Unread(code, why.to_string());
        }
    }
}

fn analyze_document(text: &str, content_type: &str, page: &str, report: &mut FileReport) {
    let csp = crate::scanning::extract_meta_csp(text)
        .map(|(name, policy)| crate::payload::xss_csp_bypass::analyze_csp_from(&name, &policy));
    let posture = PageSecurityPosture::from_csp(csp.as_ref());
    report.linked_scripts = crate::scanning::ast_integration::linked_script_count(text);
    // Where each script with a finding starts in the file.
    let mut starts: std::collections::HashMap<usize, Option<usize>> = Default::default();
    let read = walk_document_scripts(
        text,
        content_type,
        posture.trusted_types_enforced,
        |script, one| {
            let start = *starts
                .entry(script.index)
                .or_insert_with(|| script_start(text, script.code));
            let at = position_in_file(text, start, one.vuln.line, one.vuln.column);
            push_finding(report, page, script, one, at, posture);
        },
    );
    report.skips = read.skips;
    if read.skips.total() > 0 {
        report.status = FileStatus::Partial(None);
    } else if read.unparsed > 0 {
        report.status = FileStatus::Partial(Some((
            error_codes::PARSE_ERROR,
            format!("{} script(s) are not valid JavaScript", read.unparsed),
        )));
    }
}

/// Where the text of a script is in the document: after its start tag, or for
/// an event handler and a `javascript:` URL after the quote or the scheme.
fn script_start(text: &str, code: &str) -> Option<usize> {
    let opens = |at: usize| text[..at].trim_end().chars().next_back();
    let places = |needle| text.match_indices(needle).map(|(at, _)| at);
    places(code)
        .find(|&at| matches!(opens(at), Some('>' | '"' | '\'' | '=' | ':' | '[')))
        .or_else(|| {
            // An attribute written with character references. Its text is the
            // same up to the first character that can be one.
            let plain = code.split(['"', '\'', '&', '<', '>']).next()?;
            if plain.is_empty() {
                return None;
            }
            places(plain).find(|&at| {
                let end = match opens(at) {
                    Some(quote @ ('"' | '\'')) => text[at..].find(quote),
                    // After `javascript:`, whose opening quote is further back.
                    Some(':') => text[at..].find(['"', '\'']),
                    _ => return false,
                };
                let raw = &text[at..end.map_or(text.len(), |end| at + end)];
                crate::scanning::decode_html_entities(raw).trim() == code
            })
        })
}

/// Turn a line and column of a script into those of the file it is in.
fn position_in_file(text: &str, start: Option<usize>, line: u32, column: u32) -> (u32, u32) {
    let Some(start) = start else {
        return (line, column);
    };
    let before = &text[..start];
    let lines = before.matches('\n').count() as u32;
    let first_column = (start - before.rfind('\n').map_or(0, |at| at + 1)) as u32;
    (
        lines + line,
        if line == 1 {
            first_column + column
        } else {
            column
        },
    )
}

fn push_finding(
    report: &mut FileReport,
    page: &str,
    script: &ScriptText<'_>,
    found: ScriptFinding,
    (line, column): (u32, u32),
    posture: PageSecurityPosture,
) {
    let evidence = format!(
        "{}:{line}:{column} - {} (Source: {}, Sink: {})",
        report.label, found.description, found.vuln.source, found.vuln.sink
    );
    let mut result: Finding = build_ast_dom_xss_result(AstDomFinding {
        target_url: page,
        target_method: "GET",
        message: page_finding_message(page, &found),
        self_bootstrap_verified: script.self_bootstraps(&found.vuln.source),
        vuln: &found.vuln,
        payload: found.payload,
        evidence,
        posture,
    });
    result.file = Some(FileLocation {
        path: report.label.clone(),
        line,
        column,
    });
    report.results.push(result);
}

#[cfg(test)]
mod tests;
