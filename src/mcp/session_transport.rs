use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use rmcp::RoleServer;
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::{Transport, async_rw::AsyncRwTransport};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::watch;
use tokio::time::Sleep;

use super::DalfoxMcp;

const OUTPUT_STALL_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) struct SessionTransport<R: AsyncRead, W: AsyncWrite + Unpin> {
    io: AsyncRwTransport<RoleServer, R, SessionOutput<W>>,
    output_error: watch::Receiver<Option<Arc<io::Error>>>,
    session: DalfoxMcp,
}

impl<R, W> SessionTransport<R, W>
where
    R: AsyncRead + Send + Unpin + 'static,
    W: AsyncWrite + Send + Unpin + 'static,
{
    pub(super) fn new(read: R, write: W, session: DalfoxMcp) -> Self {
        let (error, output_error) = watch::channel(None);
        Self {
            io: AsyncRwTransport::new(
                read,
                SessionOutput {
                    write,
                    error,
                    stalled: None,
                },
            ),
            output_error,
            session,
        }
    }

    pub(super) fn output_errors(&self) -> watch::Receiver<Option<Arc<io::Error>>> {
        self.output_error.clone()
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
        self.io.send(message)
    }

    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleServer>> {
        let message = tokio::select! {
            biased;
            // rmcp logs failed reply writes and keeps listening. A client with
            // no reply channel can no longer use this session.
            _ = self.output_error.wait_for(Option::is_some) => None,
            message = self.io.receive() => message,
        };
        if message.is_none() {
            // rmcp may spend several seconds draining replies after input EOF
            // or an output failure. Stop active work before that drain.
            self.session.disconnect();
        }
        message
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        self.session.disconnect();
        self.io.close().await
    }
}

// Watch the writer itself so errors and stalls on replies generated inside
// AsyncRwTransport (e.g. protocol errors) also terminate the session.
struct SessionOutput<W> {
    write: W,
    error: watch::Sender<Option<Arc<io::Error>>>,
    stalled: Option<Pin<Box<Sleep>>>,
}

impl<W: AsyncWrite + Unpin> SessionOutput<W> {
    fn poll_output<T>(
        &mut self,
        cx: &mut Context<'_>,
        poll: impl FnOnce(Pin<&mut W>, &mut Context<'_>) -> Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if let Some(error) = self.error.borrow().as_ref() {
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
        Poll::Ready(result.map_err(|error| {
            let error = Arc::new(error);
            self.error.send_replace(Some(error.clone()));
            io::Error::new(error.kind(), error)
        }))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for SessionOutput<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.get_mut()
            .poll_output(cx, |write, cx| write.poll_write(cx, buf))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_output(cx, AsyncWrite::poll_flush)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_mut().poll_output(cx, AsyncWrite::poll_shutdown)
    }
}
