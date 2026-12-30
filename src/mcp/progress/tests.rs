use super::*;
use crate::mcp::DalfoxMcp;
use rmcp::model::{ProgressToken, RequestId, RequestMetaObject};
use rmcp::service::RequestContext;

#[test]
fn a_stale_initial_reporter_follows_a_competing_first_value() {
    let gate = MonotonicGate::default();
    let initial_snapshot = gate.next_milli.load(Ordering::Relaxed);

    // Resume the initial reporter after another reporter publishes first.
    // Its failed compare-exchange must adopt the newer value and advance it.
    assert_eq!(gate.next_value(7), 7.0);
    assert_eq!(gate.next_value_from(0, initial_snapshot), 7.001);
    assert_eq!(gate.next_value(0), 7.002);
}

#[tokio::test(start_paused = true)]
async fn a_completed_operation_interrupts_a_stalled_heartbeat() {
    let (started, writing) = tokio::sync::oneshot::channel();
    let sink = Box::pin(futures::sink::unfold(started, |started, _| async move {
        let _ = started.send(());
        std::future::pending::<std::io::Result<tokio::sync::oneshot::Sender<()>>>().await
    }));
    let running =
        rmcp::service::serve_directly(DalfoxMcp::new(), (sink, futures::stream::pending()), None);
    let mut context = RequestContext::new(RequestId::Number(1), running.peer().clone());
    context.meta = RequestMetaObject::with_progress_token(ProgressToken(RequestId::Number(2)));
    let started = tokio::time::Instant::now();
    let work = tick_while("working", async {
        writing.await.expect("the heartbeat has started writing");
        tokio::time::sleep(Duration::from_millis(10)).await;
        "completed"
    });

    assert_eq!(call_scope::bind(&context, work).await, "completed");
    assert_eq!(
        started.elapsed(),
        Duration::from_millis(2010),
        "a completed operation must not wait for the heartbeat's 250 ms timeout"
    );
}

#[tokio::test(start_paused = true)]
async fn a_ready_operation_never_waits_for_a_heartbeat() {
    let started = tokio::time::Instant::now();
    assert_eq!(tick_while("working", std::future::ready(7)).await, 7);
    assert_eq!(started.elapsed(), Duration::ZERO);
}
