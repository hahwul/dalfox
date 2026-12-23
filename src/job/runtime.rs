//! The tokio runtime a REST or MCP job runs on.

use std::future::Future;

use tokio::runtime::{Builder, Runtime};

use crate::target_parser::PrivateClients;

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
}

impl JobRuntime {
    /// A single-threaded job runtime.
    pub(crate) fn new() -> std::io::Result<Self> {
        let runtime = Builder::new_current_thread().enable_all().build()?;
        Ok(Self {
            _clients: PrivateClients::register(runtime.handle()),
            runtime,
        })
    }

    pub(crate) fn block_on<F: Future>(&self, future: F) -> F::Output {
        self.runtime.block_on(future)
    }
}

#[cfg(test)]
mod tests;
