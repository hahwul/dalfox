use super::*;
use crate::job::{Job, JobStatus};
use rmcp::model::{
    CustomNotification, ErrorData, JsonRpcMessage, ProgressNotification, ProgressNotificationParam,
    ProgressToken, RequestId, ServerNotification,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

fn progress_notification() -> TxJsonRpcMessage<RoleServer> {
    let mut progress = ProgressNotificationParam::new(ProgressToken(RequestId::Number(1)), 0.0);
    progress.message = Some("x".repeat(1024));
    JsonRpcMessage::notification(ServerNotification::ProgressNotification(
        ProgressNotification::new(progress),
    ))
}

fn session_with_job() -> DalfoxMcp {
    let session = DalfoxMcp::new();
    session.lock_jobs().insert(
        "queued".into(),
        Job::new_queued("http://example.test/".into()),
    );
    session
}

#[tokio::test(start_paused = true)]
async fn encoding_failure_stops_receiving_with_input_open() {
    let session = session_with_job();
    let (input, read) = duplex(1024);
    let mut transport = SessionTransport::new(read, tokio::io::sink(), session.clone());
    let notification = ServerNotification::CustomNotification(CustomNotification::new(
        "notifications/test",
        Some(serde_json::json!([1, 2, 3])),
    ));

    // The codec rejects non-object params before polling SessionOutput.
    let error = transport
        .send(JsonRpcMessage::notification(notification))
        .await
        .expect_err("an invalid notification cannot be encoded");
    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    assert_eq!(
        transport.errors().borrow().as_ref().unwrap().kind(),
        error.kind()
    );
    assert!(
        tokio::time::timeout(Duration::from_secs(1), transport.receive())
            .await
            .expect("an unsent response must end the session with stdin open")
            .is_none()
    );
    assert_eq!(session.lock_jobs()["queued"].status, JobStatus::Cancelled);
    drop(input);
}

#[test]
fn dropping_transport_cancels_work_without_close() {
    let session = session_with_job();
    let mut finished = Job::new_queued("http://example.test/finished".into());
    finished.status = JobStatus::Done;
    session.lock_jobs().insert("finished".into(), finished);
    let disconnected = session.disconnected.subscribe();
    let transport = SessionTransport::new(tokio::io::empty(), tokio::io::sink(), session.clone());

    drop(transport);

    assert!(
        *disconnected.borrow(),
        "preflights must observe disconnection"
    );
    let jobs = session.lock_jobs();
    assert_eq!(jobs["queued"].status, JobStatus::Cancelled);
    assert_eq!(jobs["finished"].status, JobStatus::Done);
    assert!(
        jobs["queued"]
            .cancelled
            .load(std::sync::atomic::Ordering::Relaxed)
    );
    assert!(
        !jobs["finished"]
            .cancelled
            .load(std::sync::atomic::Ordering::Relaxed)
    );
}

#[tokio::test]
async fn a_completed_send_does_not_record_failure() {
    let mut transport =
        SessionTransport::new(tokio::io::empty(), tokio::io::sink(), DalfoxMcp::new());
    transport
        .send(JsonRpcMessage::error(
            ErrorData::internal_error("test response", None),
            None,
        ))
        .await
        .expect("the response is written");
    assert!(transport.errors().borrow().is_none());
}

#[tokio::test]
async fn dropping_an_unpolled_send_records_a_drain_failure() {
    let mut transport =
        SessionTransport::new(tokio::io::empty(), tokio::io::sink(), DalfoxMcp::new());
    let errors = transport.errors();
    let send = transport.send(JsonRpcMessage::error(
        ErrorData::internal_error("test response", None),
        None,
    ));
    drop(send);
    let failure = errors.borrow();
    let error = failure.as_ref().expect("the response was abandoned");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), DRAIN_DEADLINE_MESSAGE);
}

#[tokio::test]
async fn dropping_an_unpolled_progress_send_keeps_the_transport_clean() {
    let mut transport =
        SessionTransport::new(tokio::io::empty(), tokio::io::sink(), DalfoxMcp::new());
    drop(transport.send(progress_notification()));
    assert!(transport.errors().borrow().is_none());
    transport
        .close()
        .await
        .expect("no progress frame was buffered");
    assert!(transport.errors().borrow().is_none());
}

#[tokio::test(start_paused = true)]
async fn closing_with_a_cancelled_partial_progress_frame_reports_the_deadline() {
    let (write, mut output) = duplex(64);
    let mut transport = SessionTransport::new(tokio::io::empty(), write, DalfoxMcp::new());
    let mut send = Box::pin(transport.send(progress_notification()));
    assert!(futures::poll!(send.as_mut()).is_pending());
    output
        .read_u8()
        .await
        .expect("part of the frame was written");
    drop(send);
    assert!(
        transport.errors().borrow().is_none(),
        "the SDK may cancel a progress write while the session stays open"
    );

    let error = transport
        .close()
        .await
        .expect_err("the remaining frame never finished flushing");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), DRAIN_DEADLINE_MESSAGE);
    assert_eq!(
        transport.errors().borrow().as_ref().unwrap().to_string(),
        error.to_string()
    );
}

#[tokio::test(start_paused = true)]
async fn a_close_that_cannot_flush_is_reported_even_without_a_previous_write() {
    let mut transport = SessionTransport::new(tokio::io::empty(), PendingFlush, DalfoxMcp::new());
    let error = transport
        .close()
        .await
        .expect_err("the SDK's bounded close flush did not complete");
    assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    assert_eq!(error.to_string(), DRAIN_DEADLINE_MESSAGE);
}

struct BrokenFlush;

impl AsyncWrite for BrokenFlush {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "test stdout flush failed",
        )))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn close_propagates_an_immediate_flush_error_without_a_previous_write() {
    let mut transport = SessionTransport::new(tokio::io::empty(), BrokenFlush, DalfoxMcp::new());
    let error = transport
        .close()
        .await
        .expect_err("close must preserve the immediate flush failure");
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(error.to_string(), "test stdout flush failed");
    assert_eq!(
        transport.errors().borrow().as_ref().unwrap().to_string(),
        error.to_string()
    );
}

#[test]
fn later_errors_preserve_the_first_cause() {
    let (errors, failure) = watch::channel(None);
    let original = record_transport_error(
        &errors,
        io::Error::new(io::ErrorKind::BrokenPipe, "reader disconnected"),
    );
    let later = record_transport_error(
        &errors,
        io::Error::new(io::ErrorKind::TimedOut, "drain timed out"),
    );
    assert_eq!(later.kind(), original.kind());
    assert_eq!(later.to_string(), original.to_string());
    assert_eq!(
        failure.borrow().as_ref().unwrap().to_string(),
        original.to_string()
    );
}

struct PendingFlush;

impl AsyncWrite for PendingFlush {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

#[tokio::test(start_paused = true)]
async fn flushing_and_shutdown_each_have_a_stall_deadline() {
    for shutdown in [false, true] {
        let (errors, failure) = watch::channel(None);
        let mut output = SessionOutput {
            write: PendingFlush,
            errors,
            stalled: None,
            unflushed_output: Arc::new(AtomicBool::new(false)),
        };
        let started = tokio::time::Instant::now();
        let error = if shutdown {
            output.shutdown().await
        } else {
            output.flush().await
        }
        .expect_err("a writer that never becomes ready must time out");
        assert_eq!(started.elapsed(), OUTPUT_STALL_TIMEOUT);
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert_eq!(failure.borrow().as_ref().unwrap().kind(), error.kind());
    }
}
