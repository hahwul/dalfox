//! The report of `dalfox analyze`: findings from files, rendered like those of
//! a scan.

use super::args::ScanArgs;
use super::logging::{log_info, log_warn};
use super::output::{RequestTally, derive_outcome, render_results};
use super::{ScanOutcome, ScanState, TargetRef, baseline, startup};
use crate::scanning::ast_integration::AstSkips;
use crate::scanning::result::Result;
use std::path::Path;

/// What `dalfox analyze` found in one file.
pub(crate) struct FileReport {
    /// The file as the report names it.
    pub label: String,
    /// Named on the command line, not found in a directory.
    pub named: bool,
    pub results: Vec<Result>,
    pub skips: AstSkips,
    pub status: FileStatus,
    /// A script file, not a document.
    pub script: bool,
    /// Scripts the document loads from elsewhere.
    pub linked_scripts: usize,
}

/// How much of a file was analyzed. A reason is an error code and its text.
pub(crate) enum FileStatus {
    Read,
    /// Some of a document's scripts were not.
    Partial(Option<(&'static str, String)>),
    Unread(&'static str, String),
}

/// The checks `scan` makes on its report options before it starts.
pub(crate) fn check_report_paths(
    args: &ScanArgs,
    config_path: Option<&Path>,
) -> std::result::Result<(), ScanOutcome> {
    if let Some(path) = config_path {
        startup::validate_config_write_paths(args, path)?;
    }
    startup::prepare_and_validate(args)
}

pub(crate) async fn report_files(
    args: &ScanArgs,
    files: Vec<FileReport>,
    started: std::time::Instant,
) -> ScanOutcome {
    let baseline = baseline::load_from_args(args);
    let rows: Vec<TargetRef> = files
        .iter()
        .map(|file| TargetRef {
            key: file.label.clone(),
            url: file.label.clone(),
            method: "GET".to_string(),
            credentials: false,
            custom_headers: Vec::new(),
        })
        .collect();
    let state = ScanState::with_results(Vec::new());
    let mut unread = 0;
    // A file named on the command line has to be read for the run to be clean,
    // like a target typed there. One found in a directory (a vendored bundle)
    // is reported and passed over.
    let mut named_missed = false;
    let has_script_files = files.iter().any(|file| file.script);
    for file in files {
        let label = &file.label;
        let shown = crate::utils::log::sanitize_log_message(label);
        match &file.status {
            FileStatus::Read => {}
            FileStatus::Partial(why) => {
                if let Some((_, why)) = why {
                    log_warn(args, &format!("{shown}: {why}"));
                }
                named_missed |= file.named;
                state
                    .interrupted_targets
                    .lock()
                    .await
                    .insert(label.clone(), why.as_ref().map(|(code, _)| *code));
            }
            FileStatus::Unread(code, why) => {
                let why = crate::utils::log::sanitize_log_message(why);
                log_warn(args, &format!("{shown}: not analyzed, {why}"));
                named_missed |= file.named;
                unread += 1;
                state
                    .skipped_targets
                    .lock()
                    .await
                    .insert(label.clone(), code);
            }
        }
        if file.linked_scripts > 0 && !has_script_files {
            log_warn(
                args,
                &format!(
                    "{shown}: loads {} script(s) that are not part of this analysis",
                    file.linked_scripts
                ),
            );
        }
        if file.skips.total() > 0 {
            state
                .ast_skipped
                .lock()
                .await
                .insert(label.clone(), file.skips);
        }
        let mut results = file.results;
        crate::scanning::result::stamp_origin(&mut results, &file.label);
        state.results.lock().await.extend(results);
    }

    let (results, delivery) = render_results(
        args,
        &state,
        &rows,
        started.elapsed(),
        RequestTally::default(),
        false,
        baseline.as_ref(),
    )
    .await;
    log_info(
        args,
        &format!(
            "analyzed {} file(s) in {:.3} seconds",
            rows.len() - unread,
            started.elapsed().as_secs_f64()
        ),
    );
    let outcome = derive_outcome(
        args,
        &rows,
        &state,
        &results,
        RequestTally::default(),
        delivery,
    )
    .await;
    if named_missed && outcome == ScanOutcome::Clean {
        return ScanOutcome::Error;
    }
    outcome
}
