//! The tokio runtime a REST or MCP job runs on.

use std::future::Future;
use std::sync::{Arc, LazyLock, Mutex};

use tokio::runtime::{Builder, Runtime};

use crate::target_parser::PrivateClients;

/// Most worker threads one scan gets.
const MAX_SCAN_WORKERS: usize = 4;

/// Cloned by every live [`JobRuntime`], so its count says how many there are.
static LIVE: LazyLock<Arc<()>> = LazyLock::new(Arc::default);

/// Worker threads for a scan starting while `live` job runtimes, its own
/// included, share `cores`. A busy server gives each scan one: more threads
/// would only compete for the same cores.
fn scan_workers(cores: usize, live: usize) -> usize {
    (cores / live.max(1)).clamp(1, MAX_SCAN_WORKERS)
}

/// Whether the OS will start `n` more threads. Tokio cannot be asked: refused a
/// worker thread it panics, and if another worker had already started it hangs
/// while unwinding, which would leave the job queued for good.
fn can_start_threads(n: usize) -> bool {
    let gate = Mutex::new(());
    std::thread::scope(|scope| {
        // Keep every thread alive until the last one was asked for.
        let closed = gate.lock();
        let started = (0..n).all(|_| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || drop(gate.lock()))
                .is_ok()
        });
        drop(closed);
        started
    })
}

/// One job's own runtime, with HTTP clients no other job shares (see
/// [`PrivateClients`]). `block_on` also accepts the `!Send` futures that
/// parameter analysis and HTML inspection produce.
///
/// One runtime per job, because dropping it is what kills the probes a
/// cancelled job had already spawned.
///
/// It is a plain local, built and dropped inside the caller's `spawn_blocking`
/// closure, and it has to stay that way. Caching it in a `thread_local!` —
/// which MCP did, to save the ~ms of `Builder::build()` on the second scan
/// scheduled onto the same blocking-pool slot — deadlocks the whole process on
/// Windows. Windows runs TLS destructors from `ntdll!LdrShutdownThread`, with
/// the loader lock held; dropping a runtime there joins that runtime's own
/// blocking threads (hyper resolves DNS on `spawn_blocking`, so they exist),
/// and those threads cannot finish exiting without the same lock. Every thread
/// that tries to exit afterwards parks in `LdrpDrainWorkQueue` and the process
/// wedges — `cargo test` on the Windows CI leg stopped dead after 501 of 2308
/// tests and burned the 6-hour job limit.
pub(crate) struct JobRuntime {
    // Fields drop in this order. Dropping the runtime ends every task and joins
    // every thread on it, so nothing is left to ask for a client afterwards.
    runtime: Runtime,
    _clients: PrivateClients,
    _live: Arc<()>,
}

impl JobRuntime {
    /// A single-threaded runtime, for a preflight.
    pub(crate) fn new() -> std::io::Result<Self> {
        Self::build(|_| 1)
    }

    /// A runtime for a scan, with as many workers as the load leaves room for.
    pub(crate) fn for_scan() -> std::io::Result<Self> {
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        Self::build(|live| scan_workers(cores, live))
    }

    /// `workers` maps the number of live job runtimes to a worker count.
    fn build(workers: impl FnOnce(usize) -> usize) -> std::io::Result<Self> {
        let live = LIVE.clone();
        // Minus the reference `LIVE` itself holds.
        let workers = workers(Arc::strong_count(&live) - 1);
        let mut builder = if workers > 1 && can_start_threads(workers) {
            let mut builder = Builder::new_multi_thread();
            builder.worker_threads(workers);
            builder
        } else {
            Builder::new_current_thread()
        };
        let runtime = builder.enable_all().build()?;
        Ok(Self {
            _clients: PrivateClients::register(runtime.handle()),
            runtime,
            _live: live,
        })
    }

    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }
}

#[cfg(test)]
mod tests;
