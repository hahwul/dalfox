//! HTTP API server for dalfox. The module is split into focused submodules:
//!
//! - [`types`] — request/response payloads and [`ServerArgs`]/`AppState`.
//! - [`auth`] — API-key authentication.
//! - [`cors`] — CORS response-header construction.
//! - [`response`] — the shared `{code,msg,data}` envelope + JSONP wrapping.
//! - [`util`] — logging, scan-id, cookie parsing, option validation, purge.
//! - [`job_runner`] — background scan execution and completion webhooks.
//! - [`handlers`] — the axum route handlers.
//!
//! The imports below are re-exported (`pub(crate) use`) so every submodule can
//! pull a single consistent name set in via `use super::*`, and the test module
//! keeps resolving everything through `use super::*` unchanged.

use std::collections::HashMap;
use std::net::{AddrParseError, IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::{
    Router,
    routing::{get, options, post},
};

use tokio::sync::Mutex;

// Shared name surface re-exported for submodules (`use super::*`) and tests.
pub(crate) use axum::{
    Json,
    extract::{Path, Query, State, rejection::JsonRejection},
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
pub(crate) use clap::Args;
pub(crate) use serde::{Deserialize, Serialize};

pub(crate) use crate::cmd::scan::ScanArgs;
pub(crate) use crate::job::{
    Job, JobProgress, JobStatus, MAX_CONCURRENT_PREFLIGHT, ProgressPayload, WorkerLease,
    effective_rate_limit, effective_scan_timeout, has_http_scheme,
    purge_expired_jobs as purge_jobs_map, split_cookie_pairs,
};
pub(crate) use crate::scanning::result::SanitizedResult;
pub(crate) use crate::target_parser::parse_target;

mod auth;
mod cors;
mod handlers;
mod job_runner;
mod response;
mod serve;
pub(crate) mod types;
mod util;

pub use types::ServerArgs;

pub(crate) use auth::*;
pub(crate) use cors::*;
pub(crate) use handlers::*;
pub(crate) use job_runner::*;
pub(crate) use response::*;
pub(crate) use serve::*;
pub(crate) use types::*;
pub(crate) use util::*;

/// Shortest `--api-key` the server will not warn about. The API-key check has
/// no throttle or lockout, so key length is the entire cost of a brute-force
/// attempt; 24 random characters is comfortably past what an attacker can walk
/// over a network.
const MIN_RECOMMENDED_API_KEY_LEN: usize = 24;

fn parse_bind_addr(host: &str, port: u16) -> Result<SocketAddr, AddrParseError> {
    host.parse::<IpAddr>()
        .map(|ip| SocketAddr::new(ip, port))
        // Preserve bracketed IPv6 literals, including numeric scope IDs.
        .or_else(|_| format!("{host}:{port}").parse())
}

/// Run the REST API server until it shuts down gracefully.
///
/// Returns `Err` when startup fails, including configuration and bind errors.
/// A supervisor —
/// systemd, a container runtime, `dalfox server || alert` — reads the exit
/// status, not stderr, so a failed start that exits 0 is indistinguishable from
/// a clean shutdown.
pub async fn run_server(args: ServerArgs) -> Result<(), String> {
    let addr = match parse_bind_addr(&args.host, args.port) {
        Ok(a) => a,
        Err(e) => {
            let msg = format!("Invalid bind address {}:{}: {}", args.host, args.port, e);
            crate::ceprintln!("{}", msg);
            return Err(msg);
        }
    };

    let api_key = load_api_key(args.api_key).inspect_err(|error| crate::ceprintln!("{error}"))?;

    // Parse allowed origins into the exact list, the compiled (anchored)
    // patterns, and the `*` opt-in. See `cors::compile_allowed_origins`.
    let origin_rules = compile_allowed_origins(args.allowed_origins.as_deref());
    let origin_rejections = origin_rules.rejected;

    let allow_methods = args
        .cors_allow_methods
        .clone()
        .unwrap_or_else(|| "GET,POST,OPTIONS,PUT,PATCH,DELETE".to_string());
    let allow_headers = args
        .cors_allow_headers
        .clone()
        .unwrap_or_else(|| "Content-Type,X-API-KEY,Authorization".to_string());

    // Hostnames accepted in the `Host` header. `auth::check_host` also
    // accepts IP literals and `localhost`.
    let mut allowed_hosts: Vec<String> = args
        .allowed_hosts
        .as_deref()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let bind_host = args.host.trim().to_ascii_lowercase();
    if !bind_host.is_empty() && !allowed_hosts.contains(&bind_host) {
        allowed_hosts.push(bind_host);
    }

    // Prove `--log-file` is writable before serving anything. Every later write
    // is a best-effort `let _ =` inside the log helper (a logging failure must
    // not take a request down), so without this check a bad path — a typo, a
    // missing directory, a read-only mount — made the flag a silent no-op for
    // the whole process lifetime: logs still scrolled past on stdout, and the
    // operator only discovered the empty file after the incident they wanted it
    // for. Creating it up front also means the file exists immediately, so
    // `tail -F` works from before the first request. The handle stays open for
    // the log helper.
    let log_handle = LogHandle::default();
    if let Some(path) = &args.log_file
        && let Err(e) = log_handle.append(path, b"")
    {
        let msg = format!("Cannot open --log-file {}: {}", path, e);
        crate::ceprintln!("{}", msg);
        return Err(msg);
    }

    let state = AppState {
        api_key,
        jobs: Arc::new(Mutex::new(HashMap::new())),
        log_file: args.log_file.clone(),
        log_handle,
        allowed_origins: origin_rules.origins,
        allowed_origin_regexes: origin_rules.regexes,
        allow_all_origins: origin_rules.allow_all,
        allow_methods,
        allow_headers,
        jsonp_enabled: args.jsonp,
        callback_param_name: args.callback_param_name.clone(),
        rate_limit: args.rate_limit,
        scan_timeout: args.scan_timeout,
        max_concurrent_scans: args.max_concurrent_scans,
        allowed_hosts,
        max_retained_scans: args.max_retained_scans,
        retention_secs: args.retention_secs,
        last_purge_ms: Arc::new(std::sync::atomic::AtomicI64::new(0)),
        shutting_down: tokio::sync::watch::Sender::new(false),
        preflight_sem: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_PREFLIGHT)),
    };

    let app = build_router(state.clone(), args.max_body_bytes, CONNECTION_TIMEOUT);

    // Loud warning for the most dangerous misconfiguration: a network-reachable
    // bind with auth disabled. The API scans any submitted URL and POSTs results
    // to any callback_url, so an unauthenticated non-loopback instance is an open
    // SSRF / scan-launch relay into whatever network it can reach (cloud metadata
    // at 169.254.169.254, RFC1918 hosts, etc.). We warn rather than refuse so a
    // deployment that fronts the server with its own auth/egress controls still
    // starts. `auth_disabled` mirrors `check_api_key`: an empty key string is
    // treated as no auth, same as `--api-key` help ("Leave empty to disable").
    //
    // Note this warning is about *network* reach only. Binding to loopback is
    // not by itself a security boundary: a web page the operator visits can
    // drive a loopback API through their browser, which is what the
    // origin/Host gate in `auth.rs` exists to stop.
    let auth_disabled = state.api_key.as_deref().is_none_or(|s| s.is_empty());
    if auth_disabled && !addr.ip().is_loopback() {
        log(
            &state,
            "WRN",
            &format!(
                "bound to non-loopback address {} with NO API key — the API is an \
                 unauthenticated SSRF / scan-launch relay reachable by anyone on this \
                 network. Set --api-key (or DALFOX_API_KEY), or bind to 127.0.0.1.",
                addr
            ),
        );
    }

    // A short key is not a boundary. Nothing here throttles or locks out a
    // wrong `X-API-KEY`, so the only cost of a guess is one request — an
    // attacker who can reach the port walks a small keyspace at line rate.
    // Warn rather than refuse: the key may be a deployment-generated value the
    // operator cannot lengthen, and refusing to start would be worse than
    // running with a weak one they were told about.
    //
    // The exact length stays out of the message: `constant_time_eq` deliberately
    // confines key length to a timing difference, and this line is written to
    // stdout and to `--log-file`, where it would become a durable one.
    if !auth_disabled
        && let Some(key) = state.api_key.as_deref()
        && key.len() < MIN_RECOMMENDED_API_KEY_LEN
    {
        log(
            &state,
            "WRN",
            &format!(
                "--api-key is shorter than the recommended {} characters — nothing \
                 rate-limits a wrong key, so a short one is guessable at line rate.",
                MIN_RECOMMENDED_API_KEY_LEN
            ),
        );
    }

    // Two flags switch the cross-site gate off outright — `check_cross_site`
    // returns `Ok` for `jsonp_enabled || allow_all_origins` before it looks at
    // anything. JSONP is served to `<script src>` loads, which carry no Origin
    // to validate; `--allowed-origins '*'` says every origin is allowed, which
    // is the same statement spelled differently. Combined with no API key,
    // either one means any page the operator visits can launch scans through
    // this API and read the results.
    let gate_disabled_by = match (state.jsonp_enabled, state.allow_all_origins) {
        (true, true) => Some("--jsonp and --allowed-origins '*' are"),
        (true, false) => Some("--jsonp is"),
        (false, true) => Some("--allowed-origins '*' is"),
        (false, false) => None,
    };
    if let Some(flags) = gate_disabled_by
        && auth_disabled
    {
        log(
            &state,
            "WRN",
            &format!(
                "{} enabled with NO API key — the cross-site gate is off, so any website \
                 the operator visits can launch scans through this API and read the \
                 results. Set --api-key (or DALFOX_API_KEY), or name the specific web UI \
                 with --allowed-origins.",
                flags
            ),
        );
    }

    // Both bounds on finished scans are off, so nothing ever drops one.
    if state.retention_secs == 0 && state.max_retained_scans == 0 {
        log(
            &state,
            "WRN",
            "--retention-secs 0 with --max-retained-scans 0 keeps every finished scan \
             (and its results) in memory until the server exits.",
        );
    }

    // An origin pattern that could not be compiled is dropped, which fails
    // closed: the web UI it described starts getting 403s from the cross-site
    // gate. Reported here rather than at compile time so it lands in
    // `--log-file` alongside the other startup warnings — under systemd a bare
    // stderr line is exactly what nobody reads.
    for rejection in &origin_rejections {
        log(&state, "WRN", &format!("ignoring {}", rejection));
    }

    // `open_log_file` creates the file 0600, but the mode only applies at
    // creation — a server upgraded in place keeps the world-readable file the
    // previous version made, and every target URL in it (with whatever token
    // made the target worth scanning) stays readable by every local account.
    // Chmod-ing a file the operator may deliberately have opened up to a log
    // group would be worse than saying so.
    #[cfg(unix)]
    if let Some(path) = &state.log_file {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                log(
                    &state,
                    "WRN",
                    &format!(
                        "--log-file {} is mode {:o} — it records every submitted target \
                         URL, so any local account can read them. New log files are \
                         created 0600; run `chmod 600 {}` on this one.",
                        path, mode, path
                    ),
                );
            }
        }
    }

    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("Failed to bind {}: {}", addr, e);
            log(&state, "ERR", &msg);
            return Err(msg);
        }
    };
    let mut signals = ShutdownSignals::new().map_err(|error| {
        let message = format!("Failed to install shutdown signal handlers: {error}");
        log(&state, "ERR", &message);
        message
    })?;
    // Announce readiness once the listener and signal handlers are installed.
    match listener.local_addr() {
        Ok(bound) => log(&state, "SERVER", &format!("listening on http://{bound}")),
        Err(e) => log(
            &state,
            "WRN",
            &format!("listener is open but its address is unavailable: {e}"),
        ),
    }
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    // Move the owned future into the drain so its deadline also drops any
    // remaining connection tasks.
    let mut serve = Box::pin(serve_connections(
        listener,
        app,
        async {
            let _ = stopped.await;
        },
        CONNECTION_TIMEOUT,
        max_connections(),
    ));
    tokio::select! {
        _ = signals.recv() => {}
        _ = &mut serve => return Ok(()),
    }

    let drain = async {
        log(
            &state,
            "SERVER",
            "shutdown signal received — draining in-flight requests",
        );
        let cancelled = begin_shutdown(&state).await;
        if cancelled > 0 {
            log(
                &state,
                "SERVER",
                &format!("cancelling {cancelled} active scan(s)"),
            );
        }
        let _ = stop.send(());
        if tokio::time::timeout(Duration::from_secs(SHUTDOWN_DRAIN_GRACE_SECS), serve)
            .await
            .is_err()
        {
            log(
                &state,
                "SERVER",
                "HTTP drain grace elapsed — closed remaining connections",
            );
        }
        // Let cancelled workers persist partial results and send their webhooks.
        if !wait_for_workers(&state, Duration::from_secs(SHUTDOWN_SCAN_GRACE_SECS)).await {
            log(
                &state,
                "SERVER",
                "scan drain grace elapsed — exiting with scans still winding down",
            );
        }
    };
    // Keep the same signal subscriptions through both drains. A second
    // signal can interrupt the HTTP wait as well as the scan-worker wait.
    tokio::select! {
        biased;
        _ = drain => {}
        _ = signals.recv() => log(&state, "SERVER", "second signal — interrupting shutdown"),
    }
    Ok(())
}

/// The API's routes and request-body limits.
pub(crate) fn build_router(
    state: AppState,
    max_body_bytes: usize,
    body_read_timeout: Duration,
) -> Router {
    // Axum falls back from HEAD to GET, but this GET submits a job. Supply an
    // explicit HEAD handler and advertise only the accepted methods on 405s.
    let scan_method_not_allowed = || async {
        (
            StatusCode::METHOD_NOT_ALLOWED,
            [(axum::http::header::ALLOW, "GET,POST,OPTIONS")],
        )
    };
    let check_json_head = axum::middleware::from_fn_with_state(
        (state.clone(), max_body_bytes),
        check_json_request_head,
    );
    Router::new()
        .route(
            "/scan",
            post(start_scan_handler)
                .route_layer(check_json_head.clone())
                .get(get_scan_handler)
                .options(options_scan_handler)
                .head(scan_method_not_allowed)
                .fallback(scan_method_not_allowed),
        )
        .route("/scans", get(list_scans_handler))
        .route("/scans", options(options_scan_handler))
        .route(
            "/preflight",
            post(preflight_handler).route_layer(check_json_head),
        )
        .route("/preflight", options(options_scan_handler))
        .route("/result/{id}", get(get_result_handler))
        .route("/result/{id}", options(options_scan_handler))
        .route("/scan/{id}", get(get_result_handler))
        .route("/scan/{id}", axum::routing::delete(cancel_scan_handler))
        .route("/scan/{id}", options(options_scan_handler))
        .route("/health", get(health_handler))
        .route("/health", options(options_scan_handler))
        // Apply the same cap to streamed bodies with no declared length.
        .layer(axum::extract::DefaultBodyLimit::max(max_body_bytes))
        // A body that does not arrive in time fails the read (a 400) instead
        // of holding its connection open for good: the header timeout in
        // `serve_connections` ends once the head is in.
        .layer(axum::middleware::from_fn(move |request, next| {
            body_deadline(body_read_timeout, request, next)
        }))
        .layer(axum::middleware::from_fn(protect_router_errors))
        .with_state(state)
}

struct ShutdownSignals {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    interrupt: tokio::signal::windows::CtrlC,
}

impl ShutdownSignals {
    fn new() -> std::io::Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                interrupt: signal(SignalKind::interrupt())?,
                terminate: signal(SignalKind::terminate())?,
            })
        }
        #[cfg(windows)]
        {
            Ok(Self {
                interrupt: tokio::signal::windows::ctrl_c()?,
            })
        }
        #[cfg(not(any(unix, windows)))]
        Ok(Self {})
    }

    async fn recv(&mut self) {
        #[cfg(unix)]
        tokio::select! {
            _ = self.interrupt.recv() => {}
            _ = self.terminate.recv() => {}
        }
        #[cfg(windows)]
        let _ = self.interrupt.recv().await;
        #[cfg(not(any(unix, windows)))]
        let _ = tokio::signal::ctrl_c().await;
    }
}

/// How long shutdown waits for cancelled scans to wind down: one in-flight
/// request at the default `timeout` (10s), the completion webhook's own 10s
/// timeout, and slack. A scan with a longer `timeout`, stuck on a stalled
/// request, can still miss it — as can any scan under a supervisor that kills
/// sooner (`docker stop` waits 10s by default).
const SHUTDOWN_SCAN_GRACE_SECS: u64 = 30;

/// `error_message` of a scan the server cancelled on its way down, so a poller
/// or webhook subscriber can tell it from a client's `DELETE`.
pub(crate) fn shutdown_cancel_message() -> String {
    format!(
        "{}: server shutting down; scan cancelled, results are partial",
        crate::cmd::error_codes::SERVER_SHUTDOWN
    )
}

/// Stop admitting scans and cancel every one still queued or running; returns
/// how many there were.
pub(crate) async fn begin_shutdown(state: &AppState) -> usize {
    // Before the lock — see `try_admit_and_queue` for why the order matters.
    state.shutting_down.send_replace(true);
    let mut jobs = state.jobs.lock().await;
    jobs.values_mut()
        .filter_map(|job| {
            job.cancel().then(|| {
                job.error_message
                    .get_or_insert_with(shutdown_cancel_message);
            })
        })
        .count()
}

/// Wait until no scan worker is running, or `grace` runs out. `true` when
/// every worker finished.
pub(crate) async fn wait_for_workers(state: &AppState, grace: Duration) -> bool {
    // The grace covers acquiring the map as well as waiting for workers.
    // A handler holding the lock must not prevent shutdown from timing out.
    tokio::time::timeout(grace, async {
        loop {
            if !state.jobs.lock().await.values().any(Job::worker_alive) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .is_ok()
}

/// How long graceful shutdown waits for in-flight HTTP requests.
const SHUTDOWN_DRAIN_GRACE_SECS: u64 = 10;

#[cfg(test)]
mod tests;
