use super::*;
use crate::job::{Job, JobStatus};
use rmcp::model::{CustomNotification, ErrorData, JsonRpcMessage, ServerNotification};
use tokio::io::{AsyncWriteExt, duplex};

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
