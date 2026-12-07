//! The accept loop, in place of `axum::serve`.
//!
//! `axum::serve` exposes no connection limits at all: it builds hyper without
//! a timer, so a connection that never finishes its request head — or one left
//! idle after a response — is held open forever. Each costs a file descriptor,
//! and nothing needs an API key to open one, so a client that died mid-request,
//! a laptop that went to sleep, or a few hundred deliberate half-open sockets
//! all end the same way: the process hits its fd limit, the API stops
//! answering, and the scans already running can no longer open sockets to
//! their targets.
//!
//! Here every state a connection can sit in has a deadline — reading a request
//! head (which is also the keep-alive idle wait), reading a body
//! ([`body_deadline`]), and writing to a peer that has stopped reading
//! ([`StallGuard`]) — and the number of connections is capped below the
//! process's fd limit.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use hyper_util::rt::{TokioIo, TokioTimer};

/// The one timeout a connection runs under: how long it may take to deliver a
/// request head (from connect, and again from the end of each response, so
/// this is the keep-alive idle timeout too), how long a whole request body may
/// take, and how long a write may make no progress. nginx's defaults for the
/// same three are 60s / 60s / 60s.
pub(crate) const CONNECTION_TIMEOUT: Duration = Duration::from_secs(60);

/// Connection cap where the process's fd limit cannot be read (anything but
/// Linux). macOS's default soft limit is 256.
const FALLBACK_MAX_CONNECTIONS: usize = 128;

/// Open API connections served at once: half the process's open-file limit,
/// so the other half stays free for the scans' own sockets. Past the cap, new
/// connections wait in the kernel backlog instead of each taking an fd.
pub(crate) fn max_connections() -> usize {
    let soft_limit = std::fs::read_to_string("/proc/self/limits")
        .ok()
        .and_then(|limits| nofile_soft_limit(&limits));
    connections_for(soft_limit)
}

fn connections_for(nofile_soft_limit: Option<usize>) -> usize {
    nofile_soft_limit.map_or(FALLBACK_MAX_CONNECTIONS, |limit| {
        (limit / 2).clamp(1, 65_536)
    })
}

/// The soft `Max open files` value out of `/proc/self/limits`.
fn nofile_soft_limit(limits: &str) -> Option<usize> {
    limits
        .lines()
        .find_map(|line| line.strip_prefix("Max open files"))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Request-body middleware: the whole body must arrive within `timeout` of the
/// request head. A deadline rather than a gap between chunks — one byte every
/// few seconds resets a gap forever. Past the deadline the body read fails
/// once and the input stream is released. The handlers answer with a 400.
pub(crate) async fn body_deadline(
    timeout: Duration,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    use futures::StreamExt;
    let deadline = tokio::time::Instant::now() + timeout;
    let request = request.map(|body| {
        let chunks =
            futures::stream::try_unfold(body.into_data_stream(), move |mut chunks| async move {
                let chunk = tokio::time::timeout_at(deadline, chunks.next())
                    .await
                    .map_err(|_| {
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            format!("request body not received within {}s", timeout.as_secs()),
                        )
                    })?
                    .transpose()
                    .map_err(std::io::Error::other)?;
                Ok::<_, std::io::Error>(chunk.map(|chunk| (chunk, chunks)))
            });
        axum::body::Body::from_stream(chunks)
    });
    next.run(request).await
}

/// A connection whose writes fail once the peer has taken nothing for
/// `timeout`. hyper bounds neither a response write nor the connection as a
/// whole, so a client that requests a large result and stops reading would
/// hold its slot until the process exits.
struct StallGuard {
    stream: tokio::net::TcpStream,
    timeout: Duration,
    stalled: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl tokio::io::AsyncRead for StallGuard {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for StallGuard {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        match Pin::new(&mut this.stream).poll_write(cx, buf) {
            Poll::Pending => {
                let timeout = this.timeout;
                let stalled = this
                    .stalled
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                stalled
                    .as_mut()
                    .poll(cx)
                    .map(|()| Err(std::io::ErrorKind::TimedOut.into()))
            }
            wrote => {
                this.stalled = None;
                wrote
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Serve `app` on `listener` until `shutdown` resolves, then stop accepting,
/// let in-flight requests finish, and close idle connections.
pub(crate) async fn serve_connections(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    shutdown: impl Future<Output = ()>,
    timeout: Duration,
    max_connections: usize,
) {
    let slots = Arc::new(tokio::sync::Semaphore::new(
        crate::utils::semaphore_permits(max_connections),
    ));
    // Own the connections so dropping this future at the drain deadline also
    // aborts any handlers that are still running.
    let mut connections = tokio::task::JoinSet::new();
    // Dropped on the way out, which wakes every connection task.
    let (closing_tx, closing_rx) = tokio::sync::watch::channel(());
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        // The slot comes first: at the cap nothing is accepted.
        let next = async {
            let slot = slots.clone().acquire_owned().await;
            (listener.accept().await, slot)
        };
        let (accepted, slot) = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            _ = connections.join_next(), if !connections.is_empty() => continue,
            next = next => next,
        };
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(e) => {
                // `axum::serve`'s policy: a connection that died in the
                // backlog is skipped; anything else (EMFILE above all) backs
                // off instead of spinning on the same error.
                use std::io::ErrorKind::{ConnectionAborted, ConnectionRefused, ConnectionReset};
                if !matches!(
                    e.kind(),
                    ConnectionAborted | ConnectionRefused | ConnectionReset
                ) {
                    tokio::select! {
                        _ = &mut shutdown => break,
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
                continue;
            }
        };
        let service = hyper_util::service::TowerToHyperService::new(app.clone());
        let mut closing = closing_rx.clone();
        connections.spawn(async move {
            let _slot = slot;
            let conn = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(timeout)
                .serve_connection(
                    TokioIo::new(StallGuard {
                        stream,
                        timeout,
                        stalled: None,
                    }),
                    service,
                );
            let mut conn = std::pin::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                _ = closing.changed() => {
                    conn.as_mut().graceful_shutdown();
                    let _ = conn.await;
                }
            }
        });
    }
    drop(listener);
    drop(closing_tx);
    while connections.join_next().await.is_some() {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    /// More than loopback socket buffers hold, so an unread response stalls.
    const BIG: usize = 64 * 1024 * 1024;

    #[tokio::test(start_paused = true)]
    async fn timed_out_request_body_stops_streaming_after_one_error() {
        use axum::{body::Body, extract::Request, http::StatusCode};
        use futures::StreamExt;
        use hyper::service::Service;
        use hyper_util::service::TowerToHyperService;

        let owner = Arc::new(());
        let input = Arc::downgrade(&owner);
        let body = Body::from_stream(futures::stream::poll_fn(move |_| {
            let _ = &owner;
            Poll::<Option<std::io::Result<axum::body::Bytes>>>::Pending
        }));
        let app = axum::Router::new()
            .route(
                "/",
                axum::routing::post(move |request: Request| {
                    let input = input.clone();
                    async move {
                        let mut body = request.into_body().into_data_stream();
                        let error = body.next().await.unwrap().unwrap_err();
                        assert!(
                            error
                                .to_string()
                                .contains("request body not received within")
                        );
                        assert!(body.next().await.is_none(), "the timeout ends the body");
                        assert!(input.upgrade().is_none(), "the input stream was released");
                        StatusCode::BAD_REQUEST
                    }
                }),
            )
            .layer(axum::middleware::from_fn(|request, next| {
                body_deadline(Duration::from_secs(1), request, next)
            }));
        let response = TowerToHyperService::new(app)
            .call(Request::post("/").body(body).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    /// Serve `/` (answers after 300ms) and `/big`; returns the address and the
    /// shutdown trigger.
    async fn spawn_server(
        timeout: Duration,
        max_connections: usize,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::oneshot::Sender<()>,
        tokio::task::JoinHandle<()>,
    ) {
        let app = axum::Router::new()
            .route(
                "/",
                axum::routing::get(|| async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    "ok"
                }),
            )
            .route("/big", axum::routing::get(|| async { vec![b'x'; BIG] }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(serve_connections(
            listener,
            app,
            async {
                let _ = rx.await;
            },
            timeout,
            max_connections,
        ));
        (addr, tx, served)
    }

    /// Read until the server closes the connection, or panic after 5s.
    async fn read_to_close(conn: &mut TcpStream) -> String {
        let mut buf = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), conn.read_to_end(&mut buf))
            .await
            .expect("the server must close the connection")
            .ok();
        String::from_utf8_lossy(&buf).into_owned()
    }

    /// Send a request and wait for the first byte of the reply.
    async fn first_byte_after(conn: &mut TcpStream, request: &[u8]) -> Duration {
        let started = tokio::time::Instant::now();
        conn.write_all(request).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), conn.read_u8())
            .await
            .expect("the server must answer")
            .expect("a reply, not a closed connection");
        started.elapsed()
    }

    #[tokio::test]
    async fn a_stalled_request_head_is_closed() {
        let (addr, _stop, _served) = spawn_server(Duration::from_millis(200), 8).await;
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(b"GET / HTTP/1.1\r\nHost: x\r\nX-Never: ")
            .await
            .unwrap();
        assert!(!read_to_close(&mut conn).await.contains("200 OK"));
    }

    #[tokio::test]
    async fn an_idle_keep_alive_connection_is_closed() {
        let (addr, _stop, _served) = spawn_server(Duration::from_millis(200), 8).await;
        let mut conn = TcpStream::connect(addr).await.unwrap();
        conn.write_all(GET).await.unwrap();
        // The response arrives, then the idle connection is reaped.
        assert!(read_to_close(&mut conn).await.contains("200 OK"));
    }

    #[tokio::test]
    async fn past_the_cap_a_connection_waits_for_a_slot() {
        let (addr, _stop, _served) = spawn_server(Duration::from_millis(600), 1).await;
        // Takes the only slot and never sends a request.
        let _hog = TcpStream::connect(addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let mut conn = TcpStream::connect(addr).await.unwrap();
        // Uncapped this is the handler's 300ms; capped, the hog's 600ms first.
        let waited = first_byte_after(&mut conn, GET).await;
        assert!(
            waited >= Duration::from_millis(700),
            "served after {waited:?}, before the hog's slot was reclaimed"
        );
    }

    #[tokio::test]
    async fn a_client_that_stops_reading_loses_its_connection() {
        let (addr, _stop, _served) = spawn_server(Duration::from_millis(300), 1).await;
        // Asks for a response far larger than the socket buffers and never
        // reads it, on the only slot.
        let mut stalled = TcpStream::connect(addr).await.unwrap();
        stalled
            .write_all(b"GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        // Served only once the stalled write has been given up on.
        let mut conn = TcpStream::connect(addr).await.unwrap();
        first_byte_after(&mut conn, GET).await;
    }

    #[tokio::test]
    async fn shutdown_finishes_the_request_in_flight_and_drops_idle_connections() {
        let (addr, stop, served) = spawn_server(Duration::from_secs(30), 8).await;
        let _idle = TcpStream::connect(addr).await.unwrap();
        let mut busy = TcpStream::connect(addr).await.unwrap();
        busy.write_all(GET).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        stop.send(()).unwrap();
        assert!(read_to_close(&mut busy).await.contains("200 OK"));
        tokio::time::timeout(Duration::from_secs(5), served)
            .await
            .expect("serve must return once its connections are done")
            .unwrap();
    }

    #[tokio::test]
    async fn shutdown_deadline_closes_a_connection_with_a_pending_handler() {
        use tokio::sync::oneshot;

        let (started_tx, started_rx) = oneshot::channel();
        let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
        let signals = Arc::new(std::sync::Mutex::new(Some((started_tx, dropped_tx))));
        let handler = move || async move {
            let (started_tx, _drop_with_handler) = signals.lock().unwrap().take().unwrap();
            started_tx.send(()).unwrap();
            std::future::pending::<()>().await;
        };
        let app = axum::Router::new().route("/", axum::routing::get(handler));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let (start_grace, grace_started) = oneshot::channel();
        let mut serve = Box::pin(serve_connections(
            listener,
            app,
            async {
                stop_rx.await.unwrap();
            },
            Duration::from_secs(30),
            1,
        ));
        let served = tokio::spawn(async move {
            tokio::select! {
                _ = &mut serve => panic!("the pending handler kept the server alive"),
                _ = grace_started => {}
            }
            tokio::time::timeout(Duration::from_millis(50), serve).await
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(GET).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), started_rx)
            .await
            .expect("the handler started")
            .unwrap();
        stop_tx.send(()).unwrap();
        start_grace.send(()).unwrap();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), served)
                .await
                .expect("the shutdown deadline elapsed")
                .unwrap()
                .is_err()
        );
        tokio::time::timeout(Duration::from_secs(2), dropped_rx)
            .await
            .expect("the pending handler was dropped")
            .expect_err("the handler never sends a result");
        assert!(read_to_close(&mut client).await.is_empty());
    }

    #[test]
    fn the_connection_cap_is_half_the_fd_limit() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units     \n\
                      Max processes             63204                63204                processes \n\
                      Max open files            1024                 524288               files     \n";
        assert_eq!(nofile_soft_limit(limits), Some(1024));
        assert_eq!(
            nofile_soft_limit("Max open files  unlimited  unlimited  files"),
            None
        );
        assert_eq!(nofile_soft_limit(""), None);

        assert_eq!(connections_for(Some(1024)), 512);
        // Never more than the limit itself, never an unbounded number of tasks.
        assert_eq!(connections_for(Some(128)), 64);
        assert_eq!(connections_for(Some(8)), 4);
        assert_eq!(connections_for(Some(1_048_576)), 65_536);
        assert_eq!(connections_for(None), FALLBACK_MAX_CONNECTIONS);
        assert!(max_connections() >= 1);
    }
}
