use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, mpsc};
use std::time::Duration;

use axum::{Router, routing::get};
use tokio::runtime::Handle;
use tokio::sync::Semaphore;

use super::*;
use crate::target_parser::{Target, has_private_clients, parse_target};

const STALLED: Duration = Duration::from_secs(10);

/// A keep-alive server on its own thread. `/held` reports each arrival and
/// answers once `release` has a permit for it.
struct Server {
    addr: SocketAddr,
    arrived: mpsc::Receiver<()>,
    release: Arc<Semaphore>,
}

impl Server {
    fn start() -> Self {
        let (addr_tx, addr_rx) = mpsc::channel();
        let (arrived_tx, arrived) = mpsc::channel();
        let release = Arc::new(Semaphore::new(0));
        let gate = release.clone();
        std::thread::spawn(move || {
            let rt = Builder::new_current_thread().enable_all().build().unwrap();
            rt.block_on(async move {
                let held = move || async move {
                    arrived_tx.send(()).unwrap();
                    gate.acquire().await.unwrap().forget();
                    "held"
                };
                let app = Router::new()
                    .route("/", get(|| async { "ok" }))
                    .route("/held", get(held));
                let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                    .await
                    .unwrap();
                addr_tx.send(listener.local_addr().unwrap()).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        Self {
            addr: addr_rx.recv().unwrap(),
            arrived,
            release,
        }
    }

    fn target(&self) -> Target {
        let mut target = parse_target(&format!("http://{}/", self.addr)).unwrap();
        target.timeout = 60;
        target
    }
}

async fn fetch(target: &Target, path: &str) -> reqwest::Result<String> {
    let client = target.build_client().unwrap();
    let url = target.url.join(path).unwrap();
    client.get(url).send().await?.text().await
}

/// Leave one idle connection to `target` in the calling runtime's pool.
async fn pool_a_connection(target: &Target) {
    fetch(target, "/").await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[test]
fn an_ending_job_does_not_fail_another_jobs_request() {
    let server = Server::start();
    let (pooled_tx, pooled) = mpsc::channel();
    let (end, ended) = tokio::sync::oneshot::channel::<()>();
    let target = server.target();
    let first = std::thread::spawn(move || {
        JobRuntime::new().unwrap().block_on(async {
            pool_a_connection(&target).await;
            pooled_tx.send(()).unwrap();
            let _ = ended.await;
        });
    });
    pooled.recv().unwrap();

    let target = server.target();
    let second =
        std::thread::spawn(move || JobRuntime::new().unwrap().block_on(fetch(&target, "/held")));
    server.arrived.recv_timeout(STALLED).unwrap();
    // The first runtime goes away while the second one's request is in flight.
    end.send(()).unwrap();
    first.join().unwrap();
    server.release.add_permits(1);

    let body = second.join().unwrap();
    assert_eq!(body.expect("lost with the other runtime"), "held");
}

#[test]
fn a_blocked_job_does_not_stall_another_jobs_request() {
    let server = Server::start();
    let target = server.target();
    // Nothing drives `blocked` once its `block_on` returns, like a job busy
    // parsing a page.
    let blocked = JobRuntime::new().unwrap();
    blocked.block_on(pool_a_connection(&target));

    let body = JobRuntime::new()
        .unwrap()
        .block_on(async { tokio::time::timeout(STALLED, fetch(&target, "/")).await });
    assert_eq!(
        body.expect("stalled behind the other runtime").unwrap(),
        "ok"
    );
}

#[test]
fn private_clients_are_released_when_the_runtime_ends() {
    let target = parse_target("http://example.com").unwrap();
    let rt = JobRuntime::new().unwrap();
    let id = rt.runtime.handle().id();
    let (started_tx, started) = mpsc::channel();
    let (seen_tx, seen) = mpsc::channel();
    rt.block_on(async {
        target.build_client().unwrap();
        // Still running when the runtime is dropped.
        tokio::task::spawn_blocking(move || {
            started_tx.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(200));
            target.build_client().unwrap();
            seen_tx
                .send(has_private_clients(Handle::current().id()))
                .unwrap();
        });
    });
    started.recv().unwrap();
    assert!(has_private_clients(id));
    drop(rt);
    assert!(seen.try_recv().unwrap(), "released before the last task");
    assert!(!has_private_clients(id));
}

#[test]
fn private_clients_are_released_when_the_job_panics() {
    let mut id = None;
    catch_unwind(AssertUnwindSafe(|| {
        let rt = JobRuntime::new().unwrap();
        id = Some(rt.runtime.handle().id());
        rt.block_on(async {
            let target = parse_target("http://example.com").unwrap();
            target.build_client().unwrap();
            assert!(!has_private_clients(Handle::current().id()), "job panic");
        });
    }))
    .unwrap_err();
    assert!(!has_private_clients(id.unwrap()));
}
