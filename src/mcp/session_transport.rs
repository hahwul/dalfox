use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use rmcp::RoleServer;
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::{Transport, async_rw::AsyncRwTransport};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::watch;
use tokio::time::Sleep;

use super::DalfoxMcp;

const OUTPUT_STALL_TIMEOUT: Duration = Duration::from_secs(10);
const OUTPUT_CLOSE_TIMEOUT: Duration = Duration::from_secs(10);
const DRAIN_DEADLINE_MESSAGE: &str = "MCP stdout did not close within the drain deadline";

pub(super) struct SessionTransport<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> {
    io: AsyncRwTransport<RoleServer, SessionInput<R>, SessionOutput<W>>,
    errors: watch::Sender<Option<Arc<io::Error>>>,
    failure: watch::Receiver<Option<Arc<io::Error>>>,
    unflushed_output: Arc<AtomicBool>,
    session: DalfoxMcp,
}

impl<R, W> SessionTransport<R, W>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    pub(super) fn new(read: R, write: W, session: DalfoxMcp) -> Self {
        let (errors, failure) = watch::channel(None);
        let unflushed_output = Arc::new(AtomicBool::new(false));
        Self {
            io: AsyncRwTransport::new(
                SessionInput {
                    read,
                    errors: errors.clone(),
                },
                SessionOutput {
                    write,
                    errors: errors.clone(),
                    stalled: None,
                    unflushed_output: unflushed_output.clone(),
                },
            ),
            errors,
            failure,
            unflushed_output,
            session,
        }
    }

    pub(super) fn errors(&self) -> watch::Receiver<Option<Arc<io::Error>>> {
        self.failure.clone()
    }
}

impl<R, W> Transport<RoleServer> for SessionTransport<R, W>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    type Error = io::Error;

    fn send(
        &mut self,
        message: TxJsonRpcMessage<RoleServer>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        // rmcp deliberately drops optional progress writes when their request
        // is cancelled. Required replies are guarded even before their first
        // poll. Any buffered progress is flushed by the next send or close.
        let progress = matches!(
            &message,
            rmcp::model::JsonRpcMessage::Notification(notification)
                if notification.notification.method() == "notifications/progress"
        );
        let unfinished = UnfinishedSend((!progress).then(|| self.errors.clone()));
        let errors = self.errors.clone();
        let send = self.io.send(message);
        async move {
            // Encoding and an already-closed transport can fail before the
            // writer is polled. They must stop the session just like I/O errors.
            let result = send
                .await
                .map_err(|error| record_transport_error(&errors, error));
            unfinished.finish();
            result
        }
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        let message = tokio::select! {
            biased;
            // rmcp logs failed reply writes and keeps listening. A client with
            // no reply channel can no longer use this session.
            _ = self.failure.wait_for(Option::is_some) => None,
            message = self.io.receive() => message,
        };
        if message.is_none() {
            // rmcp may spend several seconds draining replies after EOF or
            // an I/O failure. Stop active work before that drain.
            self.session.disconnect();
        }
        message
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.session.disconnect();
        // rmcp already gave responses time to drain, and aborts the sends
        // still running before it closes (`UnfinishedSend` reports those).
        // Closing the writer still waits for its lock, so keep a bound on it
        // in case anything else holds the lock past that drain.
        tokio::time::timeout(OUTPUT_CLOSE_TIMEOUT, self.io.close())
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    DRAIN_DEADLINE_MESSAGE,
                ))
            })
            .and_then(|()| {
                // The SDK also swallows immediate close-flush I/O errors.
                if let Some(error) = self.errors.borrow().clone() {
                    return Err(io::Error::new(error.kind(), error));
                }
                // The SDK's shorter best-effort close flush swallows its own
                // timeout. A write or flush still pending must remain visible.
                if self.unflushed_output.load(Ordering::Relaxed) {
                    Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        DRAIN_DEADLINE_MESSAGE,
                    ))
                } else {
                    Ok(())
                }
            })
            .map_err(|error| record_transport_error(&self.errors, error))
    }
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Drop for SessionTransport<R, W> {
    fn drop(&mut self) {
        // Initialization errors and an aborted service task can bypass close.
        self.session.disconnect();
    }
}

/// Reports a message whose send was dropped before it finished. Since rmcp
/// 3.12, a reply still being written when the shutdown drain times out is
/// aborted rather than left holding the writer, so `close` succeeds and the
/// cut-off reply would otherwise go unreported.
struct UnfinishedSend(Option<watch::Sender<Option<Arc<io::Error>>>>);

impl UnfinishedSend {
    fn finish(mut self) {
        self.0 = None;
    }
}

impl Drop for UnfinishedSend {
    fn drop(&mut self) {
        if let Some(errors) = self.0.take() {
            record_transport_error(
                &errors,
                io::Error::new(io::ErrorKind::TimedOut, DRAIN_DEADLINE_MESSAGE),
            );
        }
    }
}

fn record_transport_error(
    errors: &watch::Sender<Option<Arc<io::Error>>>,
    error: io::Error,
) -> io::Error {
    let mut error = Arc::new(error);
    errors.send_if_modified(|first_error| {
        if let Some(first_error) = first_error {
            error = first_error.clone();
            return false;
        }
        *first_error = Some(error.clone());
        true
    });
    io::Error::new(error.kind(), error)
}

// rmcp's receive API maps both read errors and EOF to None. Keep the error
// for the process exit status while letting the receive loop stop normally.
struct SessionInput<R> {
    read: R,
    errors: watch::Sender<Option<Arc<io::Error>>>,
}

impl<R: AsyncRead + Unpin> AsyncRead for SessionInput<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.read)
            .poll_read(cx, buf)
            .map(|result| result.map_err(|error| record_transport_error(&this.errors, error)))
    }
}

// Watch the writer itself so errors and stalls on replies generated inside
// AsyncRwTransport (e.g. protocol errors) also terminate the session.
struct SessionOutput<W> {
    write: W,
    errors: watch::Sender<Option<Arc<io::Error>>>,
    stalled: Option<Pin<Box<Sleep>>>,
    /// A cancelled progress send may leave a partial frame buffered in rmcp.
    /// Only a successful flush establishes that all output reached the writer.
    unflushed_output: Arc<AtomicBool>,
}

impl<W: AsyncWrite + Unpin> SessionOutput<W> {
    fn poll_output<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut W>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if let Some(error) = self.errors.borrow().as_ref() {
            return Poll::Ready(Err(io::Error::new(error.kind(), error.clone())));
        }
        let result = match poll(Pin::new(&mut self.write), cx) {
            Poll::Ready(result) => result,
            Poll::Pending => {
                let deadline = self
                    .stalled
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(OUTPUT_STALL_TIMEOUT)));
                if deadline.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "MCP stdout stopped making progress",
                ))
            }
        };
        self.stalled = None;
        Poll::Ready(result.map_err(|error| record_transport_error(&self.errors, error)))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for SessionOutput<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if !buf.is_empty() {
            this.unflushed_output.store(true, Ordering::Relaxed);
        }
        this.poll_output(cx, |write, cx| {
            match write.poll_write(cx, buf) {
                // The framed transport would report this as WriteZero above
                // this wrapper. Record it here so the shared failure signal
                // stops the session even if stdin stays open.
                Poll::Ready(Ok(0)) if !buf.is_empty() => {
                    Poll::Ready(Err(io::ErrorKind::WriteZero.into()))
                }
                result => result,
            }
        })
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let result = this.poll_output(cx, AsyncWrite::poll_flush);
        match &result {
            Poll::Ready(Ok(())) => this.unflushed_output.store(false, Ordering::Relaxed),
            Poll::Pending => this.unflushed_output.store(true, Ordering::Relaxed),
            Poll::Ready(Err(_)) => {}
        }
        result
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_output(cx, AsyncWrite::poll_shutdown)
    }
}

#[cfg(test)]
mod tests;
