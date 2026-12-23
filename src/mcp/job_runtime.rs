//! MCP job-runtime helpers: job runtime bridge and sync error marking.

use super::*;
use crate::job::runtime::JobRuntime;

/// Run `f` on a fresh [`JobRuntime`] and return its result. Returns `None` if
/// runtime construction fails — extremely rare; `tag` is logged to identify the
/// call site.
pub(super) fn run_on_scan_runtime<F, R>(tag: &str, f: F) -> Option<R>
where
    F: FnOnce(&JobRuntime) -> R,
{
    match JobRuntime::new() {
        Ok(rt) => Some(f(&rt)),
        Err(e) => {
            DalfoxMcp::log(
                "ERR",
                &format!("runtime build failed for tag={}: {}", tag, e),
            );
            None
        }
    }
}

/// Transition a non-terminal job into `Error` with the supplied message.
/// Safe to call after panic or runtime-build failure: gated on
/// `!is_terminal()` so it won't clobber a real outcome, and recovers from
/// mutex poisoning by taking the inner guard rather than re-panicking.
pub(super) fn mark_job_error_sync(
    jobs: &Arc<StdMutex<HashMap<String, Job>>>,
    job_id: &str,
    msg: String,
) {
    let discarded = jobs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_mut(job_id)
        .map(|job| {
            job.fail(msg);
            // Release the job's reference even if a reader still holds the buffer.
            std::mem::take(&mut job.progress.live_results)
        });
    drop(discarded);
}
