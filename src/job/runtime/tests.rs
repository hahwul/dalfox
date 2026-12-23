use std::net::SocketAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use axum::{Router, routing::get};
use tokio::runtime::{Handle, RuntimeFlavor};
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

#[test]
fn scan_workers_shrink_as_jobs_share_the_cores() {
    for (cores, live, workers) in [
        (14, 1, 4),
        (14, 3, 4),
        (14, 4, 3),
        (14, 7, 2),
        (14, 8, 1),
        (14, 100, 1),
        (4, 1, 4),
        (2, 1, 2),
        (1, 1, 1),
        (4, 0, 4),
    ] {
        assert_eq!(
            scan_workers(cores, live),
            workers,
            "{cores} cores, {live} live"
        );
    }
}

#[test]
fn build_counts_live_runtimes_and_goes_multi_threaded_above_one_worker() {
    let flavor = |rt: &JobRuntime| rt.runtime.handle().runtime_flavor();
    let first = JobRuntime::new().unwrap();
    let mut live = 0;
    let second = JobRuntime::build(|n| {
        live = n;
        3
    })
    .unwrap();
    // Other tests run job runtimes too.
    assert!(live >= 2, "{live}");
    assert_eq!(flavor(&first), RuntimeFlavor::CurrentThread);
    assert_eq!(flavor(&second), RuntimeFlavor::MultiThread);
    assert_eq!(second.runtime.metrics().num_workers(), 3);
}

/// Discovery spawns its probes detached, so after a cancel only the end of the
/// runtime stops them, and here other threads are still driving them.
#[test]
fn a_cancelled_job_sends_nothing_once_its_multi_threaded_runtime_ends() {
    use crate::job::{JobProgress, runner::execute_scan};

    let hits = Arc::new(AtomicUsize::new(0));
    let (addr_tx, addr_rx) = mpsc::channel();
    let server_hits = hits.clone();
    std::thread::spawn(move || {
        let rt = Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async move {
            let app = Router::new().fallback(move || async move {
                server_hits.fetch_add(1, Ordering::Relaxed);
                tokio::time::sleep(Duration::from_millis(20)).await;
                "<html><body>ok</body></html>"
            });
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .unwrap();
            addr_tx.send(listener.local_addr().unwrap()).unwrap();
            axum::serve(listener, app).await.unwrap();
        });
    });
    let query: Vec<String> = (0..400).map(|i| format!("p{i}=v")).collect();
    let mut target = parse_target(&format!(
        "http://{}/?{}",
        addr_rx.recv().unwrap(),
        query.join("&")
    ))
    .unwrap();
    target.workers = 4;
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_waf_probe: true,
        silence: true,
        ..Default::default()
    });

    let cancel = Arc::new(AtomicBool::new(false));
    let trip = cancel.clone();
    let seen = hits.clone();
    std::thread::spawn(move || {
        while seen.load(Ordering::Relaxed) < 40 {
            std::thread::sleep(Duration::from_millis(5));
        }
        trip.store(true, Ordering::Relaxed);
    });
    let rt = JobRuntime::build(|_| 4).unwrap();
    let progress = JobProgress::default();
    let run = rt.block_on(execute_scan(
        &mut target,
        &args,
        &progress,
        &cancel,
        &|_| {},
    ));
    assert!(run.was_cancelled);
    drop(rt);

    // Let the server count what was already on the wire.
    std::thread::sleep(Duration::from_millis(200));
    let settled = hits.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(hits.load(Ordering::Relaxed), settled);
}
