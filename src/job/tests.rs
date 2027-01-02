use super::*;

#[test]
fn queued_job_caches_only_the_canonical_target_origin_for_descriptors() {
    for (target, expected) in [
        (
            "https://user:secret@example.test:8443/private?q=token#fragment",
            "https://example.test:8443",
        ),
        ("https://EXAMPLE.test:443/path", "https://example.test"),
        ("http://[::1]:6664/?q=value", "http://[::1]:6664"),
        ("invalid URL", "unknown origin"),
    ] {
        let job = Job::new_queued(target.to_string());
        assert_eq!(job.target_url, target);
        assert_eq!(job.target_origin(), expected);
        assert_eq!(job.clone().target_origin(), expected);
    }
    let target = format!("https://example.test/?q={}", "x".repeat(4 * 1024 * 1024));
    let job = Job::new_queued(target.clone());
    assert_eq!(job.target_origin(), "https://example.test");
    assert_eq!(job.target_url, target);
}

#[test]
fn counting_json_stops_visiting_fields_after_the_byte_budget_is_spent() {
    use serde::ser::SerializeSeq;
    use std::cell::Cell;

    struct LargeSequence<'a>(&'a Cell<usize>);

    impl Serialize for LargeSequence<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut sequence = serializer.serialize_seq(Some(10_000))?;
            let escaped = "\"".repeat(1024);
            for _ in 0..10_000 {
                self.0.set(self.0.get() + 1);
                sequence.serialize_element(&escaped)?;
            }
            sequence.end()
        }
    }

    let visited = Cell::new(0);
    let mut counter = JsonByteCount {
        bytes: 0,
        limit: 4096,
    };
    assert!(serde_json::to_writer(&mut counter, &LargeSequence(&visited)).is_err());
    assert!(
        visited.get() < 3,
        "oversized candidate was fully serialized"
    );
    assert!(counter.bytes <= counter.limit);
}

#[test]
fn scan_list_byte_budget_counts_escaped_text_before_materializing_a_row() {
    let mut large = Job::new_queued("\u{0001}".repeat(1024));
    large.queued_at_ms = 0;
    let mut small = Job::new_queued("https://example.test/".to_string());
    small.queued_at_ms = 1;
    let jobs = HashMap::from([("large".to_string(), large), ("small".to_string(), small)]);
    let listing = scan_list_json(&jobs, None, 0, 0, true, Some(1024), false);

    assert_eq!(listing["scans"][0]["scan_id"], "small");
    assert_eq!(listing["pagination"]["returned"], 1);
    assert_eq!(listing["pagination"]["has_more"], true);
    assert_eq!(listing["pagination"]["truncated_by_size"], true);
    assert!(serde_json::to_vec(&listing["scans"]).unwrap().len() <= 1024);
}

#[test]
fn page_results_counts_the_complete_json_array() {
    use crate::scanning::result::{FindingType, Result};

    let finding = Result::builder(FindingType::Informational)
        .evidence("quotes: \"a\"\nnon-ASCII: 한글")
        .build()
        .to_sanitized(false, false);
    let findings = vec![finding.clone(), finding];
    let exact_size = serde_json::to_vec(&findings).unwrap().len();

    let (page, pagination) = page_results(&findings, 0, 0, exact_size - 1);
    assert_eq!(page, 0..1);
    assert_eq!(pagination["truncated_by_size"], true);
    assert_eq!(pagination["returned"], 1);
    assert_eq!(pagination["has_more"], true);

    let (page, pagination) = page_results(&findings, 0, 0, exact_size);
    assert_eq!(page, 0..2);
    assert!(pagination.get("truncated_by_size").is_none());
}

#[test]
fn page_results_does_not_construct_candidates_after_the_budget_is_full() {
    use crate::scanning::result::{FindingType, Result};

    let finding = Result::builder(FindingType::Informational)
        .evidence("x".repeat(4096))
        .build()
        .to_sanitized(false, false);
    let exact_size = serde_json::to_vec(std::slice::from_ref(&finding))
        .unwrap()
        .len();
    for budget in [0, exact_size - 1, exact_size] {
        let mut constructed = 0;
        let (range, pagination) = page_results_from(
            10,
            0,
            0,
            budget,
            |_| {
                constructed += 1;
                finding.clone()
            },
            |_| {},
        );
        assert_eq!(range, 0..1);
        assert_eq!(constructed, 1, "budget {budget}");
        assert_eq!(pagination["has_more"], true);
        assert_eq!(pagination["truncated_by_size"], true);
    }
}

#[test]
fn scan_list_byte_budget_pages_forward_even_when_one_row_is_oversized() {
    let mut jobs = std::collections::HashMap::new();
    for i in 0..3 {
        let mut job = Job::new_queued(format!("https://example.test/?q={}", "x".repeat(1024)));
        job.queued_at_ms = i;
        jobs.insert(format!("scan{i}"), job);
    }
    let first = scan_list_json(&jobs, None, 0, 0, true, Some(600), true);
    assert_eq!(first["scans"][0]["scan_id"], "scan2");
    assert_eq!(first["pagination"]["returned"], 1);
    assert_eq!(first["pagination"]["truncated_by_size"], true);
    let second = scan_list_json(&jobs, None, 1, 0, true, Some(600), true);
    assert_eq!(second["scans"][0]["scan_id"], "scan1");
    // A resource index has no offset and keeps its strict byte budget.
    let index = scan_list_json(&jobs, None, 0, 0, true, Some(600), false);
    assert_eq!(index["pagination"]["returned"], 0);
}

#[test]
fn test_normalize_proxy_empty_is_absent_unroutable_is_error() {
    // REST/MCP treat empty as "no proxy" (templated `?proxy=`). The CLI's
    // `validate_proxy_url` rejects empty instead — that split is deliberate.
    assert_eq!(normalize_proxy("").unwrap(), None);
    assert_eq!(normalize_proxy("   ").unwrap(), None);

    assert_eq!(
        normalize_proxy("  http://127.0.0.1:8080  ")
            .unwrap()
            .as_deref(),
        Some("http://127.0.0.1:8080")
    );
    assert_eq!(
        normalize_proxy("\u{a0}socks5://127.0.0.1:1080")
            .unwrap()
            .as_deref(),
        Some("socks5://127.0.0.1:1080")
    );

    // `ftp://` parses and passes `Proxy::all` but is not routed — must not
    // survive as a stored proxy, or the scan goes DIRECT.
    let err = normalize_proxy("ftp://127.0.0.1:8080").unwrap_err();
    assert!(
        err.contains("not routable"),
        "unroutable scheme must be named, got: {err}"
    );
    assert!(
        !err.contains("S3cr3t"),
        "must not echo a proxy that could carry credentials"
    );
    let secret_err = normalize_proxy("ftp://user:S3cr3t@host:8080").unwrap_err();
    assert!(
        !secret_err.contains("S3cr3t"),
        "error leaked credentials: {secret_err}"
    );
}

#[test]
fn test_has_http_scheme() {
    // Accepts http/https, case-insensitively, after trimming.
    for ok in [
        "http://example.com",
        "https://example.com/p?q=1",
        "HTTP://EXAMPLE.COM",
        "HtTpS://x",
        "  http://x  ",
    ] {
        assert!(has_http_scheme(ok), "should accept {:?}", ok);
    }
    // Rejects other schemes, bare hosts, and empties.
    for bad in [
        "ftp://x",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "example.com",
        "",
        "   ",
        "httpx://x",
    ] {
        assert!(!has_http_scheme(bad), "should reject {:?}", bad);
    }
}

#[test]
fn test_parse_job_status_round_trip() {
    for status in [
        JobStatus::Queued,
        JobStatus::Running,
        JobStatus::Done,
        JobStatus::Error,
        JobStatus::Cancelled,
    ] {
        let s = status.to_string();
        assert_eq!(parse_job_status(&s), Some(status));
    }
    assert_eq!(parse_job_status("unknown"), None);
}

#[test]
fn test_new_queued_initializes_timestamps() {
    let before = now_ms();
    let job = Job::new_queued("https://example.com".to_string());
    let after = now_ms();
    assert_eq!(job.status, JobStatus::Queued);
    assert!(job.queued_at_ms >= before && job.queued_at_ms <= after);
    assert!(job.started_at_ms.is_none());
    assert!(job.finished_at_ms.is_none());
    assert!(!job.is_terminal());
}

#[test]
fn test_duration_ms_computed_from_timestamps() {
    let mut job = Job::new_queued("https://example.com".to_string());
    assert_eq!(job.duration_ms(), None);
    job.started_at_ms = Some(1000);
    job.finished_at_ms = Some(1250);
    assert_eq!(job.duration_ms(), Some(250));
}

#[test]
fn test_duration_ms_clamps_clock_stepback_to_zero() {
    // A wall-clock step-back (NTP/VM) between started_at and finished_at must
    // not surface a negative duration in the serialized API output.
    let mut job = Job::new_queued("https://example.com".to_string());
    job.started_at_ms = Some(5_000);
    job.finished_at_ms = Some(4_000);
    assert_eq!(job.duration_ms(), Some(0));
}

#[test]
fn wall_clock_step_forward_does_not_expire_a_recently_cancelled_job() {
    let mut job = Job::new_queued("https://example.test/".to_string());
    let lease = job.issue_worker_lease();
    assert!(job.cancel());
    // Simulate the system clock jumping an hour between cancellation and the
    // next capacity or retention check.
    job.finished_at_ms = Some(now_ms() - 3_600_000);
    assert!(job.occupies_capacity());
    assert!(!job.is_evictable());

    let mut jobs = HashMap::from([("cancelled".to_string(), job)]);
    purge_expired_jobs(&mut jobs, 60);
    assert!(jobs.contains_key("cancelled"));

    drop(lease);
    assert!(jobs["cancelled"].is_evictable());
    purge_expired_jobs(&mut jobs, 60);
    assert!(jobs.contains_key("cancelled"));
}

#[test]
fn retention_cap_uses_completion_order_across_a_wall_clock_step() {
    let mut older = Job::new_queued("https://example.test/older".to_string());
    let mut newer = Job::new_queued("https://example.test/newer".to_string());
    assert!(older.cancel());
    assert!(newer.cancel());
    // The clock stepped backward between the two completions.
    older.finished_at_ms = Some(now_ms() + 60_000);
    newer.finished_at_ms = Some(now_ms());
    let mut jobs = HashMap::from([
        ("a-older".to_string(), older),
        ("b-newer".to_string(), newer),
    ]);

    enforce_retention_cap(&mut jobs, 1);

    assert!(jobs.contains_key("b-newer"));
}

#[test]
fn finished_job_age_ignores_a_backward_wall_clock_step() {
    let mut job = Job::new_queued("https://example.test/".to_string());
    assert!(job.fail("test job".to_string()));
    job.finished_at_ms = Some(now_ms() + 60_000);
    let elapsed = Duration::from_secs(120);
    let later = job.finished_at.unwrap() + elapsed;
    assert_eq!(job.finished_age_at(later, now_ms()), Some(elapsed));
}

#[test]
fn test_purge_expired_jobs_removes_old_terminal_jobs() {
    let mut jobs = HashMap::new();
    let mut old = Job::new_queued("old".to_string());
    old.status = JobStatus::Done;
    old.finished_at_ms = Some(now_ms() - (JOB_RETENTION_SECS + 10) * 1000);
    jobs.insert("old".to_string(), old);

    let mut fresh = Job::new_queued("fresh".to_string());
    fresh.status = JobStatus::Done;
    fresh.finished_at_ms = Some(now_ms());
    jobs.insert("fresh".to_string(), fresh);

    jobs.insert("active".to_string(), Job::new_queued("active".to_string()));

    purge_expired_jobs(&mut jobs, JOB_RETENTION_SECS);

    assert!(
        !jobs.contains_key("old"),
        "old terminal job should be purged"
    );
    assert!(jobs.contains_key("fresh"), "fresh terminal job must remain");
    assert!(
        jobs.contains_key("active"),
        "active job must never be purged"
    );
}

#[test]
fn job_status_display_matches_lowercase_variant_name() {
    assert_eq!(JobStatus::Queued.to_string(), "queued");
    assert_eq!(JobStatus::Running.to_string(), "running");
    assert_eq!(JobStatus::Done.to_string(), "done");
    assert_eq!(JobStatus::Error.to_string(), "error");
    assert_eq!(JobStatus::Cancelled.to_string(), "cancelled");
}

/// The Display impl and the `#[serde(rename_all = "lowercase")]`
/// representation must agree — REST and MCP clients parse the JSON
/// form, and CLI logs print the Display form. Drift between them
/// would silently break consumers that compare the two strings.
#[test]
fn job_status_serde_matches_display() {
    let variants = [
        JobStatus::Queued,
        JobStatus::Running,
        JobStatus::Done,
        JobStatus::Error,
        JobStatus::Cancelled,
    ];
    for v in variants {
        let json = serde_json::to_string(&v).unwrap();
        // serde_json wraps the variant name in quotes.
        assert_eq!(json, format!("\"{}\"", v));
        let round: JobStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(round, v);
    }
}

#[test]
fn job_status_deserializes_from_lowercase_string() {
    let s: JobStatus = serde_json::from_str("\"queued\"").unwrap();
    assert_eq!(s, JobStatus::Queued);
    let s: JobStatus = serde_json::from_str("\"cancelled\"").unwrap();
    assert_eq!(s, JobStatus::Cancelled);
}

#[test]
fn effective_rate_limit_resolves_request_and_cap() {
    // No request, no cap → unlimited.
    assert_eq!(effective_rate_limit(None, None), 0);
    // No request, cap set → the cap applies to everyone.
    assert_eq!(effective_rate_limit(None, Some(20)), 20);
    // Cap explicitly 0 → still unlimited.
    assert_eq!(effective_rate_limit(None, Some(0)), 0);
    // Request only → used as-is (including an explicit unlimited).
    assert_eq!(effective_rate_limit(Some(50), None), 50);
    assert_eq!(effective_rate_limit(Some(0), None), 0);
    // Request below the cap → request wins (a client may ask for less).
    assert_eq!(effective_rate_limit(Some(5), Some(20)), 5);
    // Request above the cap → clamped down to the cap.
    assert_eq!(effective_rate_limit(Some(100), Some(20)), 20);
    // Request tries to go unlimited while a cap is set → clamped to the cap.
    assert_eq!(effective_rate_limit(Some(0), Some(20)), 20);
}

#[test]
fn split_cookie_pairs_splits_and_trims_multi_cookie_value() {
    // The bug F4 fixes: a bare split_once('=') would fold "; lang=en" into the
    // first value and keep the surrounding whitespace.
    let pairs = split_cookie_pairs("session = abc ; lang=en");
    assert_eq!(
        pairs,
        vec![
            ("session".to_string(), "abc".to_string()),
            ("lang".to_string(), "en".to_string()),
        ]
    );
}

#[test]
fn lift_cookie_headers_moves_pairs_and_keeps_unparseable_headers() {
    let mut headers = vec![
        ("X-A".to_string(), "1".to_string()),
        ("COOKIE".to_string(), "a=1; sid=x".to_string()),
        ("Cookie".to_string(), "junk".to_string()),
    ];
    let mut cookies = vec![("sid".to_string(), "dropped".to_string())];
    lift_cookie_headers(&mut headers, &mut cookies);
    // The header replaces `--cookies`, as it always did on the wire; the
    // header with no pair is left alone.
    assert_eq!(
        cookies,
        vec![
            ("a".to_string(), "1".to_string()),
            ("sid".to_string(), "x".to_string())
        ]
    );
    assert_eq!(
        headers,
        vec![
            ("X-A".to_string(), "1".to_string()),
            ("Cookie".to_string(), "junk".to_string())
        ]
    );
}

/// One 1 MiB request can carry 150,000 cookie pairs. Checking each against all
/// earlier ones held a core for ~12 s, before the first await, where neither a
/// cancel nor `scan_timeout` could stop it.
#[test]
fn lift_cookie_headers_stays_linear_and_keeps_the_first_of_a_name() {
    let pairs: String = (0..60_000).map(|i| format!("{i:x}=a;")).collect();
    let mut headers = vec![("Cookie".to_string(), format!("{pairs}0=b"))];
    let mut cookies = Vec::new();
    let start = crate::utils::thread_time();
    lift_cookie_headers(&mut headers, &mut cookies);
    let elapsed = crate::utils::thread_time() - start;
    assert_eq!(cookies.len(), 60_000);
    assert_eq!(cookies[0], ("0".to_string(), "a".to_string()));
    assert!(
        elapsed < std::time::Duration::from_secs(2),
        "took {elapsed:?}"
    );
}

#[test]
fn hydrate_target_lifts_cookie_header_for_server_and_mcp() {
    let args = crate::cmd::scan::ScanArgs {
        headers: vec!["Cookie: other=1; sid=abc".to_string()],
        ..Default::default()
    };
    let t = runner::hydrate_target("http://127.0.0.1:1/", &args).expect("hydrate");
    assert_eq!(
        t.cookies,
        vec![
            ("other".to_string(), "1".to_string()),
            ("sid".to_string(), "abc".to_string())
        ]
    );
    assert!(t.headers.is_empty());
}

#[test]
fn hydrate_target_marks_a_raw_multipart_body_like_the_cli() {
    let args = crate::cmd::scan::ScanArgs {
        data: Some(
            "--X\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\nv\r\n--X--\r\n".to_string(),
        ),
        ..Default::default()
    };
    let t = runner::hydrate_target("http://127.0.0.1:1/", &args).expect("hydrate");
    assert!(t.multipart);
    let args = crate::cmd::scan::ScanArgs {
        data: Some("q=v".to_string()),
        ..Default::default()
    };
    let t = runner::hydrate_target("http://127.0.0.1:1/", &args).expect("hydrate");
    assert!(!t.multipart);
}

#[test]
fn job_status_rejects_unknown_variant() {
    assert!(serde_json::from_str::<JobStatus>("\"finished\"").is_err());
}

#[test]
fn effective_scan_timeout_resolves_request_and_cap() {
    // No request, no cap → unbounded.
    assert_eq!(effective_scan_timeout(None, None), 0);
    // No request, cap set → the cap applies to everyone.
    assert_eq!(effective_scan_timeout(None, Some(30)), 30);
    // No request, cap explicitly 0 → still unbounded (a 0 cap is "no cap").
    assert_eq!(effective_scan_timeout(None, Some(0)), 0);
    // Request only → used as-is, including an explicit disable.
    assert_eq!(effective_scan_timeout(Some(45), None), 45);
    assert_eq!(effective_scan_timeout(Some(0), None), 0);
    // Request under the cap → request wins (a client may ask for less).
    assert_eq!(effective_scan_timeout(Some(10), Some(30)), 10);
    // Request over the cap → clamped down to the cap (can't exceed it).
    assert_eq!(effective_scan_timeout(Some(120), Some(30)), 30);
    // Request tries to disable while a cap is set → clamped up to the cap
    // (a client cannot opt out of a server-enforced budget).
    assert_eq!(effective_scan_timeout(Some(0), Some(30)), 30);
    // Equal values → that value.
    assert_eq!(effective_scan_timeout(Some(30), Some(30)), 30);
}

#[tokio::test]
async fn run_within_scan_budget_trips_and_sets_cancel_on_expiry() {
    let cancel = Arc::new(AtomicBool::new(false));
    // Budget of 1s against a future that would take 3s → must abort at the
    // budget (~1s), set the cancel flag, and report that it timed out.
    let timed_out = run_within_scan_budget(1, &cancel, async {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    })
    .await;
    assert!(timed_out, "an over-budget scan must report timed_out");
    assert!(
        cancel.load(std::sync::atomic::Ordering::Relaxed),
        "expiry must trip the shared cancel flag so workers wind down"
    );
}

#[tokio::test]
async fn run_within_scan_budget_does_not_relabel_a_user_cancel_as_timeout() {
    // Cancelled before the budget, still draining when it expires.
    let cancel = Arc::new(AtomicBool::new(true));
    let timed_out = run_within_scan_budget(1, &cancel, async {
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    })
    .await;
    assert!(!timed_out, "a user cancel must not settle as SCAN_TIMEOUT");
}

#[tokio::test]
async fn run_within_scan_budget_passes_through_when_under_budget() {
    let cancel = Arc::new(AtomicBool::new(false));
    // Completes well inside the budget → no timeout, cancel flag untouched.
    let timed_out = run_within_scan_budget(5, &cancel, async {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    })
    .await;
    assert!(!timed_out, "a scan that finishes in time must not time out");
    assert!(!cancel.load(std::sync::atomic::Ordering::Relaxed));
}

#[tokio::test]
async fn run_within_scan_budget_zero_disables_the_cap() {
    let cancel = Arc::new(AtomicBool::new(false));
    // budget_secs == 0 takes the no-cap branch: it just awaits the future and
    // returns false without ever arming a timer or touching the cancel flag.
    let timed_out = run_within_scan_budget(0, &cancel, async {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    })
    .await;
    assert!(!timed_out, "a 0 budget must never report a timeout");
    assert!(!cancel.load(std::sync::atomic::Ordering::Relaxed));
}

#[test]
fn enforce_retention_cap_evicts_oldest_finished_first() {
    let mut jobs: HashMap<String, Job> = HashMap::new();
    for i in 0..5i64 {
        let mut job = Job::new_queued(format!("http://example.com/{}", i));
        job.status = JobStatus::Done;
        job.finished_at_ms = Some(1_000 + i);
        jobs.insert(format!("job{}", i), job);
    }

    enforce_retention_cap(&mut jobs, 3);

    assert_eq!(jobs.len(), 3);
    assert!(!jobs.contains_key("job0"), "oldest evicted first");
    assert!(!jobs.contains_key("job1"));
    assert!(jobs.contains_key("job4"), "newest retained");
}

#[test]
fn enforce_retention_cap_never_evicts_active_jobs() {
    let mut jobs: HashMap<String, Job> = HashMap::new();
    // Two active jobs with no finished_at, plus one finished job.
    jobs.insert(
        "queued".to_string(),
        Job::new_queued("http://a".to_string()),
    );
    let mut running = Job::new_queued("http://b".to_string());
    running.status = JobStatus::Running;
    jobs.insert("running".to_string(), running);
    let mut done = Job::new_queued("http://c".to_string());
    done.status = JobStatus::Done;
    done.finished_at_ms = Some(now_ms());
    jobs.insert("done".to_string(), done);

    enforce_retention_cap(&mut jobs, 1);

    // Only the finished one can go; the map stays over cap rather than
    // stranding a worker that is still writing to its entry.
    assert_eq!(jobs.len(), 2);
    assert!(jobs.contains_key("queued"));
    assert!(jobs.contains_key("running"));
    assert!(!jobs.contains_key("done"));
}

// Worker leases: a cancelled job is stamped terminal while its worker drains
//
// `cancel_scan_handler` sets `status = Cancelled` and `finished_at_ms` the
// moment the user asks, so `is_terminal()` is true while the worker is still
// running — it has partial results to store, a status to reconcile and (REST) a
// terminal webhook to fire. Retention used to evict on `is_terminal()` alone,
// so a burst of new submissions could collect that entry out from under the
// worker: `jobs.get_mut(&id)` then returns None, the results are dropped, the
// webhook never fires, and a GET on the caller's scan_id 404s.

#[test]
fn cancelled_job_with_a_live_worker_is_not_evictable() {
    let mut job = Job::new_queued("http://a".to_string());
    let lease = job.issue_worker_lease();

    // What DELETE /scan/{id} does to a running job.
    job.status = JobStatus::Cancelled;
    job.finished_at_ms = Some(now_ms());

    assert!(
        job.is_terminal(),
        "cancel stamps the terminal state at once"
    );
    assert!(job.worker_alive(), "but the worker is still draining");
    assert!(
        !job.is_evictable(),
        "retention must not collect a job a worker is still writing to"
    );
    assert!(
        !job.is_settled(),
        "explicit deletion must wait for the lease"
    );

    // Worker finishes (or panics): the lease drops and the entry is collectable.
    drop(lease);
    assert!(!job.worker_alive());
    assert!(job.is_settled());
    assert!(job.is_evictable());
}

/// Whether `act` completes a `lifecycle` future that was created before it and
/// first polled after it — a waiter caught between its read and its await.
fn notifies(job: &mut Job, act: impl FnOnce(&mut Job)) -> bool {
    use futures::FutureExt;
    let lifecycle = job.lifecycle.clone();
    let changed = lifecycle.notified();
    act(job);
    changed.now_or_never().is_some()
}

#[test]
fn every_terminal_transition_notifies_a_waiter_that_has_not_awaited_yet() {
    let queued = || Job::new_queued("http://a".to_string());
    let run = runner::ScanRun {
        params: Vec::new(),
        results: Default::default(),
        reachability_failed: false,
        timed_out: false,
        was_cancelled: false,
        panicked: false,
        worker_panics: 0,
        session_lost: None,
        findings_capped: false,
        warnings: Vec::new(),
        min_confidence: None,
        tier_model: None,
    };

    assert!(notifies(&mut queued(), |job| {
        run.settle(job, Arc::default(), 0, false);
    }));
    assert!(notifies(&mut queued(), |job| {
        job.fail("boom".to_string());
    }));
    assert!(notifies(&mut queued(), |job| {
        job.cancel();
    }));
    // Starting is not an outcome: nobody waiting for one should wake for it.
    assert!(!notifies(&mut queued(), |job| {
        job.start();
    }));
}

#[test]
fn a_waiter_woken_by_the_lease_sees_the_job_settled() {
    use std::task::{Context, Wake, Waker};

    // Reads the job from inside the wake, the earliest a waiter could.
    struct ReadsOnWake {
        job: Job,
        settled: OnceLock<bool>,
    }
    impl Wake for ReadsOnWake {
        fn wake(self: Arc<Self>) {
            let _ = self.settled.set(self.job.is_settled());
        }
    }

    let mut job = Job::new_queued("http://a".to_string());
    let lease = job.issue_worker_lease();
    let second = lease.clone();
    job.cancel();
    let waiter = Arc::new(ReadsOnWake {
        job: job.clone(),
        settled: OnceLock::new(),
    });
    let waker = Waker::from(waiter.clone());
    let mut changed = std::pin::pin!(job.lifecycle.notified());
    assert!(
        changed
            .as_mut()
            .poll(&mut Context::from_waker(&waker))
            .is_pending()
    );

    drop(lease);
    assert_eq!(waiter.settled.get(), None, "one holder is still running");
    drop(second);
    assert_eq!(waiter.settled.get(), Some(&true));
}

#[test]
fn enforce_retention_cap_never_evicts_a_draining_job() {
    let mut jobs: HashMap<String, Job> = HashMap::new();

    let mut draining = Job::new_queued("http://draining".to_string());
    let _lease = draining.issue_worker_lease();
    draining.status = JobStatus::Cancelled;
    // Oldest by finished_at, so it is the *first* candidate the cap would take.
    // Still inside the drain grace, so the worker genuinely owns it.
    draining.finished_at_ms = Some(now_ms() - 2_000);
    jobs.insert("draining".to_string(), draining);

    let mut settled = Job::new_queued("http://settled".to_string());
    settled.status = JobStatus::Done;
    settled.finished_at_ms = Some(now_ms() - 1_000);
    jobs.insert("settled".to_string(), settled);

    enforce_retention_cap(&mut jobs, 1);

    assert!(
        jobs.contains_key("draining"),
        "a cancelled-but-draining job must survive the retention cap"
    );
    assert!(
        !jobs.contains_key("settled"),
        "the settled job is the one that should have been evicted"
    );
}

#[test]
fn purge_expired_jobs_keeps_a_draining_job_past_its_ttl() {
    // A short TTL so the entry is past retention while the worker is still
    // inside its drain grace — the window the lease guard exists for.
    const SHORT_TTL: i64 = 1;
    let mut jobs: HashMap<String, Job> = HashMap::new();
    let mut draining = Job::new_queued("http://draining".to_string());
    let _lease = draining.issue_worker_lease();
    draining.status = JobStatus::Cancelled;
    draining.finished_at_ms = Some(now_ms() - (SHORT_TTL + 10) * 1000);
    jobs.insert("draining".to_string(), draining);

    purge_expired_jobs(&mut jobs, SHORT_TTL);

    assert!(
        jobs.contains_key("draining"),
        "the retention TTL must not collect an entry a worker still owns"
    );

    // Same job once the worker is gone: now it is past its TTL and collectable.
    jobs.get_mut("draining")
        .expect("still present")
        .worker_lease = None;
    purge_expired_jobs(&mut jobs, SHORT_TTL);
    assert!(jobs.is_empty(), "an expired settled job is still purged");
}

// A live lease is what keeps a terminal job's slot and entry alive, but "until
// the lease drops" is not a bound: `effective_scan_timeout` is 0 (unbounded)
// unless the request or `--scan-timeout` sets one, so a worker wedged past its
// cancellation checkpoints would otherwise pin one of `--max-concurrent-scans`
// and one map entry forever — repeat that and /scan returns 503 for good.
// `WORKER_DRAIN_GRACE_SECS` is the outer bound on that window.

#[test]
fn a_wedged_worker_stops_holding_its_slot_after_the_drain_grace() {
    let mut job = Job::new_queued("http://wedged".to_string());
    let _lease = job.issue_worker_lease();
    job.status = JobStatus::Cancelled;
    job.finished_at_ms = Some(now_ms() - 1_000);

    assert!(
        job.occupies_capacity(),
        "a freshly cancelled job still holds its slot while the worker drains"
    );
    assert!(!job.is_evictable());
    assert!(!job.drain_window_expired());

    // Same job, same live lease, long past any healthy drain.
    job.finished_at_ms = Some(now_ms() - (WORKER_DRAIN_GRACE_SECS + 10) * 1000);
    assert!(job.worker_alive(), "the worker never let go");
    assert!(job.drain_window_expired());
    assert!(
        !job.occupies_capacity(),
        "a wedged worker must not pin a concurrency slot forever"
    );
    assert!(
        job.is_evictable(),
        "and its map entry must become collectable"
    );
    assert!(
        !job.is_settled(),
        "retention grace must not make explicit deletion unsafe"
    );
}

#[test]
fn a_running_job_never_expires_its_drain_window() {
    // The grace only bounds the *terminal* drain. A job that is legitimately
    // still running holds its slot for as long as it runs, however long that is.
    let mut job = Job::new_queued("http://running".to_string());
    let _lease = job.issue_worker_lease();
    job.status = JobStatus::Running;
    job.started_at_ms = Some(now_ms() - (WORKER_DRAIN_GRACE_SECS + 600) * 1000);

    assert!(!job.drain_window_expired());
    assert!(job.occupies_capacity());
    assert!(!job.is_evictable());
}

#[test]
fn purge_expired_jobs_collects_a_wedged_worker_past_the_grace() {
    let mut jobs: HashMap<String, Job> = HashMap::new();
    let mut wedged = Job::new_queued("http://wedged".to_string());
    let _lease = wedged.issue_worker_lease();
    wedged.status = JobStatus::Cancelled;
    wedged.finished_at_ms = Some(now_ms() - (JOB_RETENTION_SECS + 10) * 1000);
    jobs.insert("wedged".to_string(), wedged);

    purge_expired_jobs(&mut jobs, JOB_RETENTION_SECS);

    assert!(
        jobs.is_empty(),
        "an entry whose worker wedged an hour ago is not still draining"
    );
}

#[test]
fn a_job_with_no_worker_is_evictable_as_soon_as_it_is_terminal() {
    // Jobs staged by hand (tests, and any future path that records a terminal
    // job without spawning a worker) carry no lease, so the lease check must
    // not turn into "never evict anything".
    let mut job = Job::new_queued("http://a".to_string());
    job.status = JobStatus::Done;
    job.finished_at_ms = Some(now_ms());
    assert!(!job.worker_alive());
    assert!(job.is_evictable());
}

#[test]
fn enforce_retention_cap_zero_disables_the_cap() {
    let mut jobs: HashMap<String, Job> = HashMap::new();
    for i in 0..4 {
        let mut job = Job::new_queued(format!("http://example.com/{}", i));
        job.status = JobStatus::Done;
        job.finished_at_ms = Some(now_ms());
        jobs.insert(format!("job{}", i), job);
    }

    enforce_retention_cap(&mut jobs, 0);

    assert_eq!(jobs.len(), 4);
}

// job::spec — the shared REST/MCP request → ScanArgs mapping

use crate::job::spec::ScanRequestSpec;

/// The surface policy every agent-facing scan gets regardless of what the
/// caller asked for. Previously written out twice (once in `job_runner`, once
/// in the MCP tool) and drifted; pin it once.
#[test]
fn into_scan_args_applies_the_fixed_surface_policy() {
    let args = ScanRequestSpec {
        target: "http://example.com/?q=1".to_string(),
        skip_mining: true,
        ..Default::default()
    }
    .into_scan_args();

    assert_eq!(args.input_type, "url");
    assert_eq!(args.targets, vec!["http://example.com/?q=1".to_string()]);
    assert_eq!(args.format, "json");
    assert!(args.silence, "job output is serialized, never printed");
    assert!(args.no_color, "diagnostics must not carry ANSI into JSON");
    // One request-level switch drives all three mining stages.
    assert!(args.skip_mining && args.skip_mining_dict && args.skip_mining_dom);
    assert!(
        args.oob.blind_oob.is_none(),
        "OOB/OAST blind XSS stays CLI-only on these surfaces"
    );
}

/// A REST request that names nothing must land on the CLI's own defaults. The
/// REST path used to spell them as literals (`50`, `"GET"`, `["url", "html"]`),
/// so changing a `DEFAULT_*` moved the CLI and MCP but silently left the server
/// behind.
#[test]
fn rest_defaults_track_the_cli_constants() {
    let opts = crate::server::types::ScanOptions::default();
    let spec =
        ScanRequestSpec::from_rest_options("http://example.com".to_string(), &opts, 0, 0, None);

    assert_eq!(spec.workers, crate::cmd::scan::DEFAULT_WORKERS);
    assert_eq!(spec.method, crate::cmd::scan::DEFAULT_METHOD);
    assert_eq!(spec.timeout, crate::cmd::scan::DEFAULT_TIMEOUT_SECS);
    assert_eq!(spec.waf_bypass, crate::cmd::scan::DEFAULT_WAF_BYPASS);
    assert_eq!(
        spec.waf_min_confidence,
        crate::cmd::scan::DEFAULT_WAF_MIN_CONFIDENCE
    );
    assert_eq!(spec.encoders, crate::cmd::scan::DEFAULT_ENCODERS);
    assert_eq!(
        spec.insecure, None,
        "an unspecified `insecure` stays unspecified; the Target decides"
    );
}

/// The two front-ends describe the same scan in two request shapes. Given
/// equivalent input they must produce byte-identical `ScanArgs` — that equality
/// is the whole reason the mapping was pulled into one place.
#[test]
fn rest_and_mcp_requests_agree_on_scan_args() {
    let mcp_params: crate::mcp::ScanWithDalfoxParams =
        serde_json::from_str(r#"{"target":"http://example.com/?q=1"}"#)
            .expect("minimal MCP scan request deserializes");

    // The MCP tool schema fills its own defaults via serde; the REST body
    // leaves everything `None` and resolves defaults on the way into the spec.
    let rest = ScanRequestSpec::from_rest_options(
        "http://example.com/?q=1".to_string(),
        &crate::server::types::ScanOptions::default(),
        0,
        0,
        None,
    )
    .into_scan_args();

    let mcp = ScanRequestSpec {
        target: "http://example.com/?q=1".to_string(),
        param: mcp_params.param,
        data: mcp_params.data,
        headers: mcp_params.headers,
        cookies: mcp_params.cookies,
        method: mcp_params.method,
        user_agent: mcp_params.user_agent,
        encoders: mcp_params.encoders,
        timeout: mcp_params.timeout,
        scan_timeout: mcp_params.scan_timeout,
        delay: mcp_params.delay,
        follow_redirects: mcp_params.follow_redirects,
        // The only deliberate divergence: MCP's schema always yields a concrete
        // bool, and its default (`true`) is the same posture the REST path
        // reaches by leaving the choice to the Target. Normalize it here so the
        // rest of the comparison is meaningful.
        insecure: None,
        proxy: mcp_params.proxy,
        include_request: mcp_params.include_request,
        include_response: mcp_params.include_response,
        skip_mining: mcp_params.skip_mining,
        skip_discovery: mcp_params.skip_discovery,
        deep_scan: mcp_params.deep_scan,
        skip_ast_analysis: mcp_params.skip_ast_analysis,
        analyze_external_js: mcp_params.analyze_external_js,
        detect_outdated_libs: mcp_params.detect_outdated_libs,
        blind_callback_url: mcp_params.blind_callback_url,
        workers: mcp_params.workers,
        rate_limit: mcp_params.rate_limit,
        waf_bypass: mcp_params.waf_bypass,
        skip_waf_probe: mcp_params.skip_waf_probe,
        force_waf: mcp_params.force_waf,
        waf_evasion: mcp_params.waf_evasion,
        waf_min_confidence: mcp_params.waf_min_confidence as f32,
        remote_payloads: mcp_params.remote_payloads,
        remote_wordlists: mcp_params.remote_wordlists,
        max_payloads_per_param: mcp_params.max_payloads_per_param,
        blind_oob: mcp_params.blind_oob.as_ref().and_then(|b| b.servers()),
        blind_oob_wait: mcp_params.blind_oob_wait,
        session_check: mcp_params.session_check,
        session_check_url: mcp_params.session_check_url,
        min_confidence: mcp_params.min_confidence,
        tier_model: mcp_params.tier_model,
        sxss: mcp_params.sxss,
        sxss_url: mcp_params.sxss_url,
        sxss_method: mcp_params.sxss_method,
        sxss_retries: mcp_params.sxss_retries,
        ignore_param: mcp_params.ignore_param,
        ignore_return: mcp_params.ignore_return,
        retries: mcp_params.retries,
        retry_delay: mcp_params.retry_delay,
    }
    .into_scan_args();

    assert_eq!(
        rest, mcp,
        "a default REST scan and a default MCP scan must run identically"
    );
}

/// The value-plumbing seam. `into_scan_args` fills `ScanArgs` with
/// `..Default::default()`, so a field accepted by `ScanOptions` but not wired
/// through `from_rest_options` + `into_scan_args` is silently dropped: it still
/// passes `surface_parity` (which only checks a field *name* maps to a flag)
/// and `rest_and_mcp_requests_agree_on_scan_args` (which only exercises
/// defaults). This asserts a *non-default* value on every mapped REST option
/// actually reaches `ScanArgs` — the #1388 drop class, one layer in.
#[test]
fn rest_non_default_options_reach_scan_args() {
    use crate::server::types::ScanOptions;
    let opts = ScanOptions {
        param: Some(vec!["myparam:query".to_string()]),
        data: Some("a=b".to_string()),
        header: Some(vec!["X-Test: 1".to_string()]),
        cookie: Some("sid=abc".to_string()),
        method: Some("PUT".to_string()),
        user_agent: Some("UA/1".to_string()),
        encoders: Some(vec!["base64".to_string()]),
        timeout: Some(7),
        delay: Some(50),
        follow_redirects: Some(true),
        insecure: Some(false),
        proxy: Some("http://127.0.0.1:9".to_string()),
        skip_mining: Some(true),
        skip_discovery: Some(true),
        deep_scan: Some(true),
        skip_ast_analysis: Some(true),
        analyze_external_js: Some(true),
        detect_outdated_libs: Some(true),
        blind: Some("http://cb".to_string()),
        worker: Some(9),
        waf_bypass: Some("off".to_string()),
        skip_waf_probe: Some(true),
        waf_evasion: Some(true),
        waf_min_confidence: Some(0.7),
        remote_payloads: Some(vec!["portswigger".to_string()]),
        remote_wordlists: Some(vec!["burp".to_string()]),
        max_payloads_per_param: Some(11),
        blind_oob: Some(crate::job::spec::BlindOobRequest::Servers(vec![
            "oast.fun".to_string(),
        ])),
        blind_oob_wait: Some(12),
        session_check: Some("Sign out".to_string()),
        session_check_url: Some("https://app/me".to_string()),
        min_confidence: Some("high".to_string()),
        tier_model: None,
        include_request: Some(true),
        include_response: Some(true),
        sxss: Some(true),
        sxss_url: Some(vec!["https://app/list".to_string()]),
        sxss_method: Some("POST".to_string()),
        sxss_retries: Some(5),
        ignore_param: Some(vec!["csrf".to_string()]),
        ignore_return: Some(vec![302, 404]),
        retries: Some(2),
        retry_delay: Some(250),
        ..Default::default()
    };

    let args = ScanRequestSpec::from_rest_options(
        "http://example.com/?q=1".to_string(),
        &opts,
        1234,                           // scan_timeout (already capped by the handler)
        42,                             // rate_limit (already capped)
        Some("cloudflare".to_string()), // force_waf (already normalized)
    )
    .into_scan_args();

    assert_eq!(args.param, vec!["myparam:query".to_string()]);
    assert_eq!(args.data.as_deref(), Some("a=b"));
    assert_eq!(args.headers, vec!["X-Test: 1".to_string()]);
    assert_eq!(args.cookies, vec!["sid=abc".to_string()]);
    assert_eq!(args.method, "PUT");
    assert_eq!(args.user_agent.as_deref(), Some("UA/1"));
    assert_eq!(args.encoders, vec!["base64".to_string()]);
    assert_eq!(args.timeout, 7);
    assert_eq!(args.scan_timeout, 1234);
    assert_eq!(args.delay, 50);
    assert!(args.follow_redirects);
    assert_eq!(args.insecure, Some(false));
    assert_eq!(args.proxy.as_deref(), Some("http://127.0.0.1:9"));
    // One request switch drives all three mining stages.
    assert!(args.skip_mining);
    assert!(args.skip_mining_dict);
    assert!(args.skip_mining_dom);
    assert!(args.skip_discovery);
    assert!(args.deep_scan);
    assert!(args.skip_ast_analysis);
    assert!(args.analyze_external_js);
    assert!(args.detect_outdated_libs);
    assert_eq!(args.blind_callback_url.as_deref(), Some("http://cb"));
    assert_eq!(args.workers, 9);
    assert_eq!(args.rate_limit, 42);
    assert_eq!(args.waf_bypass, "off");
    assert!(args.skip_waf_probe);
    assert_eq!(args.force_waf.as_deref(), Some("cloudflare"));
    assert!(args.waf_evasion);
    assert_eq!(args.waf_min_confidence, 0.7_f32);
    assert_eq!(args.remote_payloads, vec!["portswigger".to_string()]);
    assert_eq!(args.remote_wordlists, vec!["burp".to_string()]);
    assert_eq!(args.max_payloads_per_param, 11);
    assert_eq!(args.min_confidence.as_deref(), Some("high"));
    assert!(args.include_request);
    assert!(args.include_response);
    assert_eq!(args.oob.blind_oob, Some(vec!["oast.fun".to_string()]));
    assert!(args.blind_oob_enabled());
    assert_eq!(args.oob.blind_oob_wait, Some(12));
    assert_eq!(args.session_check.as_deref(), Some("Sign out"));
    assert_eq!(args.session_check_url.as_deref(), Some("https://app/me"));
    assert!(args.sxss);
    assert_eq!(args.sxss_url, vec!["https://app/list".to_string()]);
    assert_eq!(args.sxss_method, "POST");
    assert_eq!(args.sxss_retries, 5);
    assert_eq!(args.ignore_param, vec!["csrf".to_string()]);
    assert_eq!(args.ignore_return, vec![302, 404]);
    assert_eq!(args.retries, 2);
    assert_eq!(args.retry_delay, 250);
}

/// The same bounds the CLI enforces at startup, for the options REST and MCP
/// now share with it.
#[test]
fn scan_option_checks_cover_the_stored_xss_and_retry_options() {
    let check = |f: &dyn Fn(&mut ScanOptionChecks)| {
        let mut c = ScanOptionChecks::<f32>::default();
        f(&mut c);
        c.validate()
    };

    // Trimmed, blanks dropped, method uppercased.
    let mut urls = vec!["  https://app/list ".to_string(), " ".to_string()];
    let mut method = "post".to_string();
    ScanOptionChecks::<f32> {
        sxss: true,
        sxss_url: Some(&mut urls),
        sxss_method: Some(&mut method),
        ..Default::default()
    }
    .validate()
    .expect("a valid stored-XSS request");
    assert_eq!(urls, vec!["https://app/list".to_string()]);
    assert_eq!(method, "POST");

    // A check URL with the mode off would be dropped, and the scan reported
    // as an ordinary clean one.
    let mut urls = vec!["https://app/list".to_string()];
    let err = ScanOptionChecks::<f32> {
        sxss_url: Some(&mut urls),
        ..Default::default()
    }
    .validate()
    .expect_err("sxss_url without sxss");
    assert!(err.contains("sxss: true"), "{err}");

    let mut urls = vec!["/list".to_string()];
    assert!(
        ScanOptionChecks::<f32> {
            sxss: true,
            sxss_url: Some(&mut urls),
            ..Default::default()
        }
        .validate()
        .is_err(),
        "a relative sxss_url can never be fetched"
    );

    assert!(check(&|c| c.sxss_retries = Some(20)).is_ok());
    assert!(check(&|c| c.sxss_retries = Some(21)).is_err());
    assert!(check(&|c| c.retries = Some(MAX_RETRIES)).is_ok());
    assert!(check(&|c| c.retries = Some(MAX_RETRIES + 1)).is_err());
    assert!(check(&|c| c.retry_delay = Some(MAX_RETRY_DELAY_MS)).is_ok());
    assert!(check(&|c| c.retry_delay = Some(MAX_RETRY_DELAY_MS + 1)).is_err());

    // The ignore filter matches names exactly, so they are trimmed here.
    let mut names = vec![" csrf_token ".to_string(), " ".to_string()];
    ScanOptionChecks::<f32> {
        ignore_param: Some(&mut names),
        ..Default::default()
    }
    .validate()
    .unwrap();
    assert_eq!(names, vec!["csrf_token".to_string()]);
    assert!(check(&|c| c.ignore_return = &[302, 404]).is_ok());
    assert!(check(&|c| c.ignore_return = &[99]).is_err());
    assert!(check(&|c| c.ignore_return = &[4040]).is_err());
}

#[test]
fn normalize_blind_oob_validates_and_cleans_servers() {
    use crate::job::spec::BlindOobRequest;
    // A bare bool is passed through untouched.
    let mut enabled = Some(BlindOobRequest::Enabled(true));
    normalize_blind_oob(&mut enabled).unwrap();
    assert_eq!(enabled, Some(BlindOobRequest::Enabled(true)));

    // Blanks are dropped, good hosts kept (bare + scheme forms both valid).
    let mut servers = Some(BlindOobRequest::Servers(vec![
        "  oast.fun ".to_string(),
        "".to_string(),
        "https://oob.example.com".to_string(),
    ]));
    normalize_blind_oob(&mut servers).unwrap();
    assert_eq!(
        servers,
        Some(BlindOobRequest::Servers(vec![
            "oast.fun".to_string(),
            "https://oob.example.com".to_string(),
        ]))
    );

    // A comma-separated string (parity with the GET query form) canonicalizes
    // to a validated server list.
    let mut csv = Some(BlindOobRequest::Csv(" oast.fun , oast.me ".to_string()));
    normalize_blind_oob(&mut csv).unwrap();
    assert_eq!(
        csv,
        Some(BlindOobRequest::Servers(vec![
            "oast.fun".to_string(),
            "oast.me".to_string(),
        ]))
    );
    // A blank CSV string is "off", not the mesh.
    let mut blank = Some(BlindOobRequest::Csv("  , ".to_string()));
    normalize_blind_oob(&mut blank).unwrap();
    assert_eq!(blank, Some(BlindOobRequest::Enabled(false)));

    // A host-allowlist bypass (parsed, not pattern-matched), a junk value, and
    // a single-label boolean typo (`ture`) are all refused, naming the field.
    for bad in [
        "oast.pro:0443:x",
        "ht!tp://x",
        "http://",
        "not a host",
        "ture",
        "localhost",
    ] {
        let mut r = Some(BlindOobRequest::Servers(vec![bad.to_string()]));
        let err = normalize_blind_oob(&mut r).expect_err(&format!("{bad} must be rejected"));
        assert!(err.contains("blind_oob"), "field must be named: {err}");
    }
    // An IP literal, a port or a scheme makes a dotless host deliberate (a
    // local or docker-compose interactsh), not a typo.
    for ok in [
        "127.0.0.1:8080",
        "https://[::1]:9000",
        "localhost:8080",
        "http://interactsh",
    ] {
        let mut r = Some(BlindOobRequest::Servers(vec![ok.to_string()]));
        normalize_blind_oob(&mut r).unwrap_or_else(|e| panic!("{ok} must pass: {e}"));
    }

    // Too many servers is a typo guard, not a feature.
    let mut many = Some(BlindOobRequest::Servers(
        (0..MAX_BLIND_OOB_SERVERS + 1)
            .map(|i| format!("oob{i}.example.com"))
            .collect(),
    ));
    assert!(normalize_blind_oob(&mut many).is_err());
}

#[test]
fn normalize_session_check_blanks_are_unset_and_bad_inputs_rejected() {
    // A templated `?session_check=` (empty string) is "unset".
    let (mut p, mut u) = (Some("".to_string()), Some("".to_string()));
    normalize_session_check(&mut p, &mut u).unwrap();
    assert_eq!(p, None);
    assert_eq!(u, None);
    // Whitespace-only is a real regex, compiled like the CLI — kept, not dropped.
    let (mut p, mut u) = (Some("  ".to_string()), None);
    normalize_session_check(&mut p, &mut u).unwrap();
    assert_eq!(p.as_deref(), Some("  "));

    // A good pair survives, trimmed.
    let (mut p, mut u) = (
        Some("Sign out".to_string()),
        Some(" https://app/me ".to_string()),
    );
    normalize_session_check(&mut p, &mut u).unwrap();
    assert_eq!(p.as_deref(), Some("Sign out"));
    assert_eq!(u.as_deref(), Some("https://app/me"));

    // A bad regex fails up front (and its CRLF cannot forge a log line).
    let (mut p, mut u) = (Some("(".to_string()), None);
    let err = normalize_session_check(&mut p, &mut u).unwrap_err();
    assert!(err.contains("session_check") && !err.contains('\n'));

    // A non-http probe URL is refused.
    let (mut p, mut u) = (None, Some("ftp://app/me".to_string()));
    assert!(normalize_session_check(&mut p, &mut u).is_err());
}

/// The real MCP mapping of the new OOB/session fields, exercised from a
/// deserialized `ScanWithDalfoxParams` with non-default values (not the
/// all-`None` defaults the parity test uses): `blind_oob` as a JSON list,
/// `session_check*` set, validated then mapped into `ScanArgs` exactly as the
/// `scan_with_dalfox` handler does.
#[test]
fn mcp_oob_and_session_fields_reach_scan_args() {
    use crate::job::spec::BlindOobRequest;
    let mut p: crate::mcp::ScanWithDalfoxParams = serde_json::from_value(serde_json::json!({
        "target": "http://example.com/?q=1",
        "blind_oob": ["oast.fun", "oast.me"],
        "blind_oob_wait": 12,
        "session_check": "Sign out",
        "session_check_url": "https://app/me",
    }))
    .expect("MCP params with OOB/session fields deserialize");

    // The shared validation canonicalizes/validates in place, as the handler runs it.
    normalize_blind_oob(&mut p.blind_oob).expect("servers valid");
    normalize_session_check(&mut p.session_check, &mut p.session_check_url).expect("session valid");

    let args = ScanRequestSpec {
        target: p.target.clone(),
        blind_oob: p.blind_oob.as_ref().and_then(BlindOobRequest::servers),
        blind_oob_wait: p.blind_oob_wait,
        session_check: p.session_check.clone(),
        session_check_url: p.session_check_url.clone(),
        ..Default::default()
    }
    .into_scan_args();

    assert!(args.blind_oob_enabled());
    assert_eq!(
        args.oob.blind_oob,
        Some(vec!["oast.fun".to_string(), "oast.me".to_string()])
    );
    assert_eq!(args.oob.blind_oob_wait, Some(12));
    assert_eq!(args.session_check.as_deref(), Some("Sign out"));
    assert_eq!(args.session_check_url.as_deref(), Some("https://app/me"));

    // A JSON boolean `true` maps to the public mesh (empty server list).
    let b: crate::mcp::ScanWithDalfoxParams = serde_json::from_value(serde_json::json!({
        "target": "http://example.com/?q=1",
        "blind_oob": true,
    }))
    .expect("bool blind_oob deserializes");
    assert_eq!(
        b.blind_oob.as_ref().and_then(BlindOobRequest::servers),
        Some(Vec::new())
    );
}

#[test]
fn validate_header_value_matches_reqwest_builder_semantics() {
    // What reqwest's `.header()` accepts for a &str value, this must accept —
    // and reject the control bytes that fail the builder. Obs-text (a UTF-8
    // User-Agent) is legal; CR/LF/NUL are not.
    assert!(validate_header_value("user_agent", "Mozilla/5.0 (caf\u{e9})").is_ok());
    assert!(validate_header_value("cookie", "sid=abc; theme=dark").is_ok());
    assert!(validate_header_value("user_agent", "Mozilla\r\nX: 1").is_err());
    assert!(validate_header_value("user_agent", "Mozilla\nX: 1").is_err());
    assert!(validate_header_value("cookie", "sid=a\0b").is_err());
}

#[test]
fn a_cancelled_job_keeps_its_capacity_slot_until_the_worker_stops() {
    // `!is_terminal()` is not the same question as "is a worker running".
    // Cancel stamps the terminal status immediately, but the worker keeps a
    // blocking-pool thread and keeps sending requests until it notices. If the
    // slot is released at that moment, a submit-then-cancel loop keeps an
    // unbounded number of workers alive against a cap of 1.
    let mut job = Job::new_queued("http://a".to_string());
    let lease = job.issue_worker_lease();
    assert!(job.occupies_capacity(), "a queued job holds a slot");

    job.status = JobStatus::Cancelled;
    job.finished_at_ms = Some(now_ms());
    assert!(
        job.is_terminal(),
        "cancel stamps the terminal state at once"
    );
    assert!(
        job.occupies_capacity(),
        "the worker is still running — the slot is not free yet"
    );

    drop(lease);
    assert!(
        !job.occupies_capacity(),
        "once the worker's lease drops the slot is free"
    );
}

#[test]
fn a_finished_job_without_a_worker_holds_no_slot() {
    // The control: ordinary completion must still free the slot, or the cap
    // would never let anything through after the first N scans.
    let mut job = Job::new_queued("http://a".to_string());
    let lease = job.issue_worker_lease();
    job.status = JobStatus::Done;
    job.finished_at_ms = Some(now_ms());
    drop(lease);
    assert!(!job.occupies_capacity());
    assert!(job.is_evictable());
}

#[test]
fn a_job_that_never_got_a_worker_holds_no_slot_once_terminal() {
    // A job rejected or errored before any task was spawned has no lease at
    // all; `occupies_capacity` must not treat the absent lease as "alive".
    let mut job = Job::new_queued("http://a".to_string());
    assert!(job.occupies_capacity(), "queued and not yet terminal");
    job.status = JobStatus::Error;
    job.finished_at_ms = Some(now_ms());
    assert!(!job.occupies_capacity());
}

#[test]
fn test_normalize_blind_callback_empty_is_absent_scheme_is_required() {
    // Empty already meant "no blind XSS" on REST/MCP (templated `?blind=`),
    // and refusing it would break that shape without closing any hole.
    assert_eq!(normalize_blind_callback("", "blind").unwrap(), None);
    assert_eq!(normalize_blind_callback("   ", "blind").unwrap(), None);

    // Trimmed, because the stored string is interpolated straight into
    // `<script src={}>` — storing the raw form would emit `src= https://cb/ `.
    assert_eq!(
        normalize_blind_callback("  https://cb.example/x  ", "blind")
            .unwrap()
            .as_deref(),
        Some("https://cb.example/x")
    );
    // URI schemes are case-insensitive, same as `has_http_scheme` accepts.
    assert_eq!(
        normalize_blind_callback("HTTP://cb.example/x", "blind")
            .unwrap()
            .as_deref(),
        Some("HTTP://cb.example/x")
    );

    // A value that renders as `<script src=...>` but can never call back: the
    // stored payloads permanently modify the target and buy nothing. A prefix
    // test on `http://` would let the hostless forms through, which is why this
    // parses the URL instead.
    for bad in [
        "cb.example/x",
        "//cb.example/x",
        "ftp://cb.example/x",
        "http://",
        "https://",
        "https://a b",
        "javascript:alert(1)",
    ] {
        let err =
            normalize_blind_callback(bad, "blind").expect_err(&format!("{bad} must be rejected"));
        assert!(
            err.contains("blind") && err.contains("http"),
            "error must name the field and the accepted shape, got: {err}"
        );
    }

    // Shapes that *can* receive a callback stay accepted — including
    // `http:///x`, which the URL parser reads as host `x`, not as a hostless
    // URL.
    for ok in [
        "http:///x",
        "http://[::1]:8080/x",
        "https://user:p@cb.example/x",
        "http://127.0.0.1:9000/cb?id=1",
    ] {
        assert_eq!(
            normalize_blind_callback(ok, "blind").unwrap().as_deref(),
            Some(ok),
            "{ok} must survive verbatim"
        );
    }

    // The field name is the caller's, because REST spells it `blind` and MCP
    // spells it `blind_callback_url`.
    let err = normalize_blind_callback("nope", "blind_callback_url").unwrap_err();
    assert!(err.contains("blind_callback_url"), "got: {err}");
}

#[test]
fn test_normalize_blind_callback_error_cannot_forge_a_log_line() {
    // The rejected value is echoed back and lands in server/MCP logs, so a
    // CR/LF in it must not be able to forge a `[ts] [LVL] ...` line.
    let err = normalize_blind_callback("cb\r\n[2020-01-01] [ERR] forged", "blind").unwrap_err();
    assert!(
        !err.contains('\n') && !err.contains('\r'),
        "raw CRLF in: {err}"
    );
}

#[test]
fn test_validate_remote_providers_accepts_known_and_rejects_unknown() {
    // Known names pass, case-insensitively (the registry lowercases on insert,
    // which is the same normalization `collect_*_provider_urls` applies).
    validate_remote_providers(&["portswigger".to_string()], &["burp".to_string()])
        .expect("built-in providers must be accepted");
    validate_remote_providers(&["PortSwigger".to_string()], &["BURP".to_string()])
        .expect("provider names are case-insensitive");
    // Empty lists are the common case and must not error.
    validate_remote_providers(&[], &[]).expect("no providers requested");

    // A typo used to cache an empty list and let the scan settle `done` with
    // silently reduced payload coverage.
    let err = validate_remote_providers(&["payloadboxx".to_string()], &[])
        .expect_err("unknown payload provider must be rejected");
    assert!(
        err.contains("remote_payloads"),
        "field must be named: {err}"
    );
    assert!(err.contains("payloadboxx"), "offender must be named: {err}");
    assert!(
        err.contains("payloadbox"),
        "the known set must be listed so the caller can fix the typo: {err}"
    );

    let err = validate_remote_providers(&[], &["assetnotes".to_string()])
        .expect_err("unknown wordlist provider must be rejected");
    assert!(
        err.contains("remote_wordlists"),
        "field must be named: {err}"
    );
}

#[test]
fn test_validate_remote_providers_error_cannot_forge_a_log_line() {
    let err = validate_remote_providers(&["a\r\n[2020-01-01] [ERR] forged".to_string()], &[])
        .expect_err("unknown provider must be rejected");
    assert!(
        !err.contains('\n') && !err.contains('\r'),
        "raw CRLF in: {err}"
    );
}

// REST ↔ MCP accepted-option parity

/// Every spelling a `deny_unknown_fields` struct accepts, recovered from the
/// error serde raises for an unknown key ("unknown field `x`, expected one of
/// `a`, `b`, …"). Reading it back out of serde is what makes this a real drift
/// guard: it sees the `#[serde(alias)]`es too, which no hand-written list or
/// JSON-schema dump would, and it cannot go stale when a field is added.
fn accepted_field_names<T: serde::de::DeserializeOwned>() -> std::collections::BTreeSet<String> {
    // A key no surface will ever define, so the error is always the unknown-field one.
    let probe = serde_json::json!({ "zzz_not_a_real_field_zzz": null });
    let err = serde_json::from_value::<T>(probe)
        .err()
        .expect("the struct must carry #[serde(deny_unknown_fields)]")
        .to_string();
    let list = err
        .split_once("expected one of ")
        .unwrap_or_else(|| panic!("unexpected serde unknown-field error shape: {err}"))
        .1;
    list.split(", ")
        .map(|f| f.trim().trim_matches('`').to_string())
        .filter(|f| !f.is_empty())
        .collect()
}

/// The silent-false-clean guard, at the surface level. An agent that read one
/// front-end's docs and called the other used to have the mismatched options
/// dropped on the floor — a scan with no cookies and no headers, reported as a
/// clean `done`. Both surfaces now refuse unknown keys, which only stays usable
/// because each accepts the other's spellings; this pins that neither half can
/// drift away on its own.
///
/// A new option on one side must either be added to the other or listed here
/// with the reason it is deliberately one-sided.
#[test]
fn rest_and_mcp_accept_the_same_scan_option_names() {
    use std::collections::BTreeSet;

    // The REST surface is split across the envelope (`target`/`url`) and the
    // nested option dict; the MCP surface is one flat object.
    let mut rest = accepted_field_names::<crate::server::types::ScanRequest>();
    rest.extend(accepted_field_names::<crate::server::types::ScanOptions>());
    // Structural, not an option: REST nests options, MCP does not.
    rest.remove("options");

    let mcp = accepted_field_names::<crate::mcp::ScanWithDalfoxParams>();

    /// Result-delivery webhook. Kept off the agent-facing surface on purpose:
    /// it would hand a model a channel to ship scan output (target URLs,
    /// reflected payloads, response excerpts) to a host of its choosing.
    const REST_ONLY: &[&str] = &["callback_url"];
    /// Call-transport knobs for a single tool invocation. REST has no
    /// equivalent because a REST client polls `GET /scan/{id}` instead.
    const MCP_ONLY: &[&str] = &["wait", "wait_timeout_sec"];

    let rest_only: BTreeSet<_> = REST_ONLY.iter().map(ToString::to_string).collect();
    let mcp_only: BTreeSet<_> = MCP_ONLY.iter().map(ToString::to_string).collect();

    let missing_on_mcp: Vec<_> = rest
        .difference(&mcp)
        .filter(|f| !rest_only.contains(*f))
        .collect();
    assert!(
        missing_on_mcp.is_empty(),
        "REST accepts these scan options but MCP refuses them, so an agent \
         reusing its REST arguments gets a hard error (or, worse, a scan \
         missing them): {missing_on_mcp:?}. Add them to ScanWithDalfoxParams, \
         or document them in REST_ONLY."
    );

    let missing_on_rest: Vec<_> = mcp
        .difference(&rest)
        .filter(|f| !mcp_only.contains(*f))
        .collect();
    assert!(
        missing_on_rest.is_empty(),
        "MCP accepts these scan options but REST refuses them: \
         {missing_on_rest:?}. Add them to ScanOptions, or document them in MCP_ONLY."
    );

    // The exclusion lists must stay honest: an entry that is actually accepted
    // on both sides is a stale exemption hiding a real divergence later.
    for f in &rest_only {
        assert!(
            rest.contains(f),
            "REST_ONLY names `{f}`, which REST does not accept"
        );
        assert!(
            !mcp.contains(f),
            "REST_ONLY names `{f}`, but MCP accepts it"
        );
    }
    for f in &mcp_only {
        assert!(
            mcp.contains(f),
            "MCP_ONLY names `{f}`, which MCP does not accept"
        );
        assert!(
            !rest.contains(f),
            "MCP_ONLY names `{f}`, but REST accepts it"
        );
    }
}

/// `GET /scan` refuses a query key it does not read, so its key list has to
/// track `ScanOptions`: an option added to the struct and not to the list
/// would be accepted on POST and a 400 on GET.
#[test]
fn get_scan_query_keys_cover_every_scan_option() {
    use std::collections::BTreeSet;

    /// The MCP spellings the JSON body takes as serde aliases. The query form
    /// reads only the REST names.
    const BODY_ONLY_ALIASES: &[&str] = &["cookies", "workers", "headers", "blind_callback_url"];

    let mut body = accepted_field_names::<crate::server::types::ScanRequest>();
    body.extend(accepted_field_names::<crate::server::types::ScanOptions>());
    body.remove("options");
    for alias in BODY_ONLY_ALIASES {
        assert!(body.remove(*alias), "`{alias}` is no longer a body alias");
    }

    let query: BTreeSet<String> = crate::server::SCAN_QUERY_KEYS
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(query, body);
}

/// Parity of *names* is only half of it: the REST-spelled values have to reach
/// `ScanArgs`. The whole point is that an agent using `cookie`/`header`/
/// `worker`/`blind` on the MCP tool gets an authenticated scan, not a
/// zero-finding one.
#[test]
fn mcp_rest_spellings_reach_scan_args() {
    let p: crate::mcp::ScanWithDalfoxParams = serde_json::from_value(serde_json::json!({
        "url": "http://example.com/?q=1",
        "cookie": "sid=abc; lang=en",
        "header": ["Authorization: Bearer t"],
        "worker": 9,
        "blind": "http://cb.example/x",
    }))
    .expect("REST-spelled MCP arguments deserialize");

    let args = ScanRequestSpec {
        target: p.target.clone(),
        headers: p.headers.clone(),
        cookies: p.cookies.clone(),
        blind_callback_url: p.blind_callback_url.clone(),
        workers: p.workers,
        ..Default::default()
    }
    .into_scan_args();

    assert_eq!(args.targets, vec!["http://example.com/?q=1".to_string()]);
    assert_eq!(args.cookies, vec!["sid=abc; lang=en".to_string()]);
    assert_eq!(args.headers, vec!["Authorization: Bearer t".to_string()]);
    assert_eq!(args.workers, 9);
    assert_eq!(
        args.blind_callback_url.as_deref(),
        Some("http://cb.example/x")
    );

    // Same request in REST's own shape lands on exactly the same values — the
    // two spellings are one option, not two behaviours.
    let rest = ScanRequestSpec::from_rest_options(
        "http://example.com/?q=1".to_string(),
        &serde_json::from_value::<crate::server::types::ScanOptions>(serde_json::json!({
            "cookie": "sid=abc; lang=en",
            "header": ["Authorization: Bearer t"],
            "worker": 9,
            "blind": "http://cb.example/x",
        }))
        .expect("REST options deserialize"),
        0,
        0,
        None,
    )
    .into_scan_args();
    assert_eq!(rest.cookies, args.cookies);
    assert_eq!(rest.headers, args.headers);
    assert_eq!(rest.workers, args.workers);
    assert_eq!(rest.blind_callback_url, args.blind_callback_url);
}

/// A REST/MCP `deep_scan` carries the findings ceiling — against an
/// echo-everything target it otherwise held gigabytes of results — and a job
/// that hit it says so instead of reading as a complete `done`. Normal scans
/// stay uncapped.
#[test]
fn async_jobs_cap_findings_and_say_so() {
    let deep = ScanRequestSpec {
        deep_scan: true,
        ..Default::default()
    };
    assert_eq!(
        deep.into_scan_args().limit,
        Some(super::MAX_FINDINGS_PER_JOB)
    );
    assert_eq!(ScanRequestSpec::default().into_scan_args().limit, None);
    // Only stored findings are bounded by the cap, so jobs drop what
    // `min_confidence` rejects instead of storing it uncounted.
    assert!(
        ScanRequestSpec::default()
            .into_scan_args()
            .discard_below_min_confidence
    );
    assert!(!crate::cmd::scan::ScanArgs::default().discard_below_min_confidence);

    let run = runner::ScanRun {
        params: Vec::new(),
        results: Default::default(),
        reachability_failed: false,
        timed_out: false,
        was_cancelled: false,
        panicked: false,
        worker_panics: 0,
        session_lost: None,
        findings_capped: true,
        warnings: Vec::new(),
        min_confidence: None,
        tier_model: None,
    };
    let mut job = Job::new_queued("http://t/".into());
    assert_eq!(
        run.settle(&mut job, Arc::new(Vec::new()), 0, false),
        JobStatus::Done
    );
    assert!(
        job.error_message
            .as_deref()
            .is_some_and(|m| m.contains("per-scan cap")),
        "{:?}",
        job.error_message
    );
}

#[test]
fn parameter_cap_warning_uses_the_shared_error_code() {
    use crate::parameter_analysis::{Location, MAX_DISCOVERED_PARAMS, Param};
    let mut target = crate::target_parser::parse_target("http://example.test/").unwrap();
    let messages = std::sync::Mutex::new(Vec::<String>::new());
    let warn = |message: &str| {
        messages
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(message.to_string());
    };

    super::runner::warn_if_param_cap_reached(&target, 0, &warn);
    assert!(messages.lock().unwrap().is_empty());

    super::runner::warn_if_param_cap_reached(&target, 7, &warn);
    target.reflection_params = (0..MAX_DISCOVERED_PARAMS)
        .map(|i| Param::new(format!("p{i}"), "", Location::Query))
        .collect();
    super::runner::warn_if_param_cap_reached(&target, 7, &warn);
    assert_eq!(
        messages.lock().unwrap().as_slice(),
        [
            "TRUNCATED_PARAM_CAP: 7 fields of the JSON body are left out (-p tests the ones named)",
            "TRUNCATED_PARAM_CAP: discovered params capped to 512 (dropped 7)",
        ]
    );
}

#[test]
fn settle_reachability_failure_respects_a_concurrent_cancel() {
    let run = runner::ScanRun {
        params: Vec::new(),
        results: Default::default(),
        reachability_failed: true,
        timed_out: false,
        was_cancelled: false,
        panicked: false,
        worker_panics: 0,
        session_lost: None,
        findings_capped: false,
        warnings: Vec::new(),
        min_confidence: None,
        tier_model: None,
    };

    let mut unreachable = Job::new_queued("http://t/".into());
    unreachable.status = JobStatus::Running;
    assert_eq!(
        run.settle(&mut unreachable, Arc::new(Vec::new()), 0, false),
        JobStatus::Error
    );
    let message = unreachable_error_message();
    assert_eq!(unreachable.error_message.as_deref(), Some(message.as_str()));

    // Cancellation can land after execute_scan returns but before the runner
    // settles the outcome. The terminal state already stored on the job wins.
    let mut cancelled = Job::new_queued("http://t/".into());
    cancelled.status = JobStatus::Running;
    assert!(cancelled.cancel());
    assert_eq!(
        run.settle(&mut cancelled, Arc::new(Vec::new()), 0, false),
        JobStatus::Cancelled
    );
    assert!(cancelled.results.is_some());
    assert!(cancelled.finished_at_ms.is_some());
}

/// `preflight_dalfox` deliberately accepts a *subset* of the scan options: it
/// sends no payloads, so most of them describe nothing it does. REST has no
/// such tool — `POST /preflight` deserializes the same `ScanRequest` as
/// `POST /scan` and ignores what it cannot use — so `deny_unknown_fields` on
/// the MCP side makes this the one place the two surfaces genuinely diverge.
///
/// That divergence is a deliberate trade, not an oversight. An option refused
/// here costs one retry against an error that names it, and preflight returns
/// an *estimate*: a wrong one is visibly wrong. The scan tool's silent drop
/// cost an unauthenticated scan reported as clean, which is not recoverable at
/// all — which is why that surface takes the aliases and this one does not
/// grow fields it would only ignore.
///
/// The list below is the whole of it. A field added to the scan tool lands
/// here until it is either mirrored onto preflight or written down as
/// something preflight has no use for.
#[test]
fn preflight_accepts_a_documented_subset_of_the_scan_options() {
    use std::collections::BTreeSet;

    let scan = accepted_field_names::<crate::mcp::ScanWithDalfoxParams>();
    let preflight = accepted_field_names::<crate::mcp::PreflightDalfoxParams>();

    /// Scan options preflight does not accept, each because it describes
    /// behaviour preflight has not got: it sends no payloads, spawns no
    /// workers, runs no WAF probe, and always returns inline.
    const NOT_ON_PREFLIGHT: &[&str] = &[
        // No payloads are sent, so nothing to pace, bound, or parallelize.
        "delay",
        "scan_timeout",
        "rate_limit",
        "worker",
        "workers",
        // No payloads means no blind injection and no WAF interaction.
        "blind",
        "blind_callback_url",
        // Blind OOB arms a payload channel and polls for callbacks — there is
        // nothing to call back when preflight sends no payloads.
        "blind_oob",
        "blind_oob_wait",
        // Session-loss detection watches a running scan's auth; preflight sends
        // no scan traffic a session could expire during.
        "session_check",
        "session_check_url",
        "waf_bypass",
        "skip_waf_probe",
        "force_waf",
        "waf_evasion",
        "waf_min_confidence",
        // No findings to grade or map into tiers.
        "min_confidence",
        "tier_model",
        // Nothing is fetched to fuel an attack the caller has not run yet.
        "remote_payloads",
        "remote_wordlists",
        // There are no findings to attach raw traffic to.
        "include_request",
        "include_response",
        // Analysis switches for a scan, not for discovery.
        "skip_ast_analysis",
        "analyze_external_js",
        "detect_outdated_libs",
        // The MCP preflight has no stored-XSS mode, a response filter and a
        // retry policy apply to scan requests, and preflight reports the full
        // discovered set rather than a filtered one.
        "sxss",
        "sxss_url",
        "sxss_method",
        "sxss_retries",
        "ignore_return",
        "retries",
        "retry_delay",
        "ignore_param",
        // Preflight is already blocking; it has nothing to wait on.
        "wait",
        "wait_timeout_sec",
    ];

    let exempt: BTreeSet<_> = NOT_ON_PREFLIGHT.iter().map(ToString::to_string).collect();

    let unexplained: Vec<_> = scan
        .difference(&preflight)
        .filter(|f| !exempt.contains(*f))
        .collect();
    assert!(
        unexplained.is_empty(),
        "these scan options are refused by preflight with no reason recorded: \
         {unexplained:?}. Either mirror them onto PreflightDalfoxParams, or add \
         them to NOT_ON_PREFLIGHT with why preflight cannot use them."
    );

    // Preflight must not accept something the scan tool refuses: its whole job
    // is to describe the scan that follows.
    let preflight_only: Vec<_> = preflight.difference(&scan).collect();
    assert!(
        preflight_only.is_empty(),
        "preflight accepts options the scan tool does not: {preflight_only:?}"
    );

    // Keep the exemption list honest — a stale entry would silently widen it.
    for f in &exempt {
        assert!(
            scan.contains(f),
            "NOT_ON_PREFLIGHT names `{f}`, which the scan tool does not accept either"
        );
        assert!(
            !preflight.contains(f),
            "NOT_ON_PREFLIGHT names `{f}`, but preflight accepts it"
        );
    }

    // The cross-surface spellings that carry credentials or name the target do
    // reach preflight: sending it without cookies would under-report the
    // parameters an authenticated scan would find.
    for aliased in ["url", "cookie", "cookies", "header", "headers"] {
        assert!(
            preflight.contains(aliased),
            "preflight must accept `{aliased}` — it shapes what discovery sees"
        );
    }
}

/// The server / MCP runner derives the same target state from its preflight
/// GET that the CLI preflight does. It used to use that response for the
/// initial AST pass only, so a REST/MCP job never fingerprinted a WAF (and
/// `force_waf` / `waf_bypass` were silent no-ops), never analysed the page's
/// CSP (no CSP-bypass payloads, no Trusted Types posture for the scan-phase
/// AST), never fingerprinted the stack, and ignored `detect_outdated_libs`.
#[tokio::test]
async fn execute_scan_derives_waf_csp_tech_and_outdated_libs_like_the_cli() {
    use axum::{Router, http::HeaderMap, response::IntoResponse, routing::get};

    async fn page() -> impl IntoResponse {
        let mut h = HeaderMap::new();
        h.insert("cf-ray", "8a1b2c3d4e5f-ICN".parse().unwrap());
        h.insert("server", "cloudflare".parse().unwrap());
        h.insert(
            "content-security-policy",
            "script-src 'self'".parse().unwrap(),
        );
        h.insert("content-type", "text/html".parse().unwrap());
        (
            h,
            r#"<html><head><script src="/static/jquery-1.7.2.min.js"></script></head><body>ok</body></html>"#,
        )
    }

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, Router::new().route("/", get(page))).await;
    });

    let mut target =
        crate::target_parser::parse_target(&format!("http://{addr}/")).expect("valid target");
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_discovery: true,
        skip_mining: true,
        skip_waf_probe: true,
        detect_outdated_libs: true,
        silence: true,
        ..Default::default()
    });
    let progress = JobProgress::default();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let run =
        crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}).await;

    let waf = target.waf_info.as_ref().expect("passive WAF fingerprint");
    assert!(
        waf.waf_types()
            .iter()
            .any(|t| matches!(t, crate::waf::WafType::Cloudflare)),
        "cf-ray/server headers must fingerprint Cloudflare: {waf:?}"
    );
    assert!(
        target.mutation_stats.is_some(),
        "bypass is on by default, so mutation stats are tracked"
    );
    let csp = target.csp_analysis.as_ref().expect("CSP analysed");
    assert!(!csp.report_only && !csp.missing_script_src);
    let results = run.results.lock().await;
    assert!(
        results.iter().any(|r| r.cwe == "CWE-1104"),
        "detect_outdated_libs must report jQuery 1.7.2"
    );
}

/// A server / MCP job holds bypass back for a WAF that blocks nothing, and
/// switches it on when one blocks, exactly like the CLI (both go through
/// `finish_waf_detection` and `run_scanning`).
#[tokio::test]
async fn a_job_bypasses_a_waf_only_once_it_blocks() {
    use axum::{Router, extract::Query, http::StatusCode, response::IntoResponse, routing::get};
    use std::sync::atomic::{AtomicUsize, Ordering};

    // (WAF header, keyword blocked) -> requests served, bypass requests
    let mut runs = Vec::new();
    for (waf, blocked) in [(false, "\0"), (true, "\0"), (true, "svg")] {
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        let page = move |Query(query): Query<HashMap<String, String>>| {
            counter.fetch_add(1, Ordering::Relaxed);
            let mut q = query.get("q").cloned().unwrap_or_default();
            let status = if q.to_lowercase().contains(blocked) {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::OK
            };
            // Not letters and digits only: a value like that gets a sample of the
            // payloads, WAF or not.
            q.retain(|c| c.is_alphanumeric() || c == '=');
            let server = if waf { "cloudflare" } else { "nginx" };
            let headers = [("server", server), ("content-type", "text/html")];
            let body = format!("<html><body><p>{q}</p></body></html>");
            async move { (status, headers, body).into_response() }
        };
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, Router::new().route("/", get(page))).await;
        });
        let mut target = crate::target_parser::parse_target(&format!("http://{addr}/?q=1"))
            .expect("valid target");
        let args = Arc::new(crate::cmd::scan::ScanArgs {
            skip_mining: true,
            skip_mining_dict: true,
            skip_mining_dom: true,
            max_payloads_per_param: 20,
            silence: true,
            ..Default::default()
        });
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::job::runner::execute_scan(
            &mut target,
            &args,
            &JobProgress::default(),
            &cancel,
            &|_| {},
        )
        .await;
        server.abort();
        assert_eq!(target.waf_info.is_some(), waf);
        let bypassed = target
            .mutation_stats
            .map_or(0, |s| s.bypass_requests.load(Ordering::Relaxed));
        runs.push((hits.load(Ordering::Relaxed), bypassed));
    }
    let [plain, passive, blocking] = runs[..] else {
        unreachable!()
    };
    assert!(plain.0 > 20, "payloads were sent: {plain:?}");
    assert_eq!(passive, (plain.0, 0));
    assert!(blocking.0 > passive.0 && blocking.1 > 0, "{blocking:?}");
}

/// Session-loss parity with the CLI (#1273): a server/MCP job whose
/// `--session-check` marker vanishes mid-scan must surface `SESSION_LOST`, not
/// settle `done` with zero findings. The marker is present on the preflight
/// baseline GET and absent on the post-scan probe, so `execute_scan` must
/// report the loss and `settle` must stamp `Error` with a `SESSION_LOST:`
/// error_message.
#[tokio::test]
async fn execute_scan_surfaces_session_loss_like_the_cli() {
    use axum::{Router, routing::get};
    use std::sync::atomic::AtomicUsize;

    // First GET (preflight baseline) shows the logged-in marker; every GET
    // after it (the post-scan session probe) shows a login page instead. HEAD
    // (the reachability probe) never touches the GET counter.
    let gets = Arc::new(AtomicUsize::new(0));
    let gets_h = gets.clone();
    let app = Router::new().route(
        "/",
        get(move || {
            let gets = gets_h.clone();
            async move {
                if gets.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
                    "<html><body>Welcome LOGGED_IN</body></html>"
                } else {
                    "<html><body>Please sign in</body></html>"
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    crate::spawn_test_server(listener, app);

    let mut target =
        crate::target_parser::parse_target(&format!("http://{addr}/")).expect("valid target");
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_discovery: true,
        skip_mining: true,
        skip_waf_probe: true,
        skip_ast_analysis: true,
        session_check: Some("LOGGED_IN".to_string()),
        silence: true,
        ..Default::default()
    });
    let progress = JobProgress::default();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));

    let run =
        crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}).await;
    assert!(
        run.lost_session(),
        "a disappearing session marker must be detected as a lost session"
    );

    let mut job = Job::new_queued(format!("http://{addr}/"));
    job.status = JobStatus::Running;
    let status = run.settle(&mut job, Arc::new(Vec::new()), 0, false);
    assert_eq!(
        status,
        JobStatus::Error,
        "a lost session is not a clean done"
    );
    assert!(
        job.error_message
            .as_deref()
            .is_some_and(|m| m.starts_with(crate::cmd::error_codes::SESSION_LOST)),
        "the error_message must carry the SESSION_LOST code: {:?}",
        job.error_message
    );
}

/// A page that moved is scanned where it is now, and the job says so. A blind payload for
/// its form goes there as well: the old address answers with a redirect only.
#[tokio::test]
async fn execute_scan_goes_where_the_target_moved_to() {
    use axum::extract::{OriginalUri, Query};
    use axum::response::{Html, IntoResponse, Redirect};
    use axum::{Router, routing::get};

    let submitted: Arc<std::sync::Mutex<Vec<String>>> = Arc::default();
    let log = submitted.clone();
    let app = Router::new()
        .route(
            "/old",
            get(|OriginalUri(uri): OriginalUri| async move {
                Redirect::permanent(&format!("/new?{}", uri.query().unwrap_or_default()))
            }),
        )
        .route(
            "/new",
            get(
                |Query(q): Query<std::collections::HashMap<String, String>>| async move {
                    let q = q.get("q").cloned().unwrap_or_default();
                    Html(format!(
                        "<p>{q}</p><form method=post action=/send><input name=note></form>"
                    ))
                    .into_response()
                },
            ),
        )
        .route(
            "/send",
            axum::routing::post(move |body: String| {
                log.lock().unwrap().push(body);
                async { "thanks" }
            }),
        );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    crate::spawn_test_server(listener, app);

    let mut target = crate::target_parser::parse_target(&format!("http://{addr}/old?q=abc"))
        .expect("valid target");
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_mining: true,
        skip_waf_probe: true,
        blind_callback_url: Some("http://127.0.0.1:9/callback".to_string()),
        silence: true,
        ..Default::default()
    });
    let progress = JobProgress::default();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let run =
        crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}).await;

    let mut job = Job::new_queued(format!("http://{addr}/old?q=abc"));
    job.status = JobStatus::Running;
    run.settle(&mut job, Arc::new(Vec::new()), 0, false);
    let redirect = format!("the target redirects to http://{addr}/new?q=abc");
    assert!(
        job.warnings.iter().any(|w| w.starts_with(&redirect)),
        "{:?}",
        job.warnings
    );
    assert_eq!(target.url.path(), "/new");
    let submitted = submitted.lock().unwrap();
    assert!(
        submitted.iter().any(|body| body.contains("callback")),
        "{submitted:?}"
    );
}

/// The silent-clean guard for the two new soft failures: an OOB server that
/// refuses registration and a `session_check_url` whose baseline cannot be
/// captured must each leave a warning on the job record (not only in the
/// operator log), and the REST result payload must expose them — while a job
/// with no warnings carries no `warnings` key at all.
#[tokio::test]
async fn soft_failures_surface_as_job_warnings() {
    use axum::{Router, routing::get};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, Router::new().route("/", get(|| async { "ok" }))).await;
    });

    let mut target =
        crate::target_parser::parse_target(&format!("http://{addr}/")).expect("valid target");
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_discovery: true,
        skip_mining: true,
        skip_waf_probe: true,
        silence: true,
        timeout: 2,
        // Nothing listens on port 1: registration and the baseline probe fail.
        session_check_url: Some("http://127.0.0.1:1/me".to_string()),
        oob: crate::cmd::scan::BlindOobArgs {
            blind_oob: Some(vec!["http://127.0.0.1:1".to_string()]),
            blind_oob_secret: None,
            blind_oob_wait: Some(0),
        },
        ..Default::default()
    });
    let progress = JobProgress::default();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let run =
        crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}).await;

    let mut job = Job::new_queued(format!("http://{addr}/"));
    job.status = JobStatus::Running;
    run.settle(&mut job, Arc::new(Vec::new()), 0, false);
    assert!(
        job.warnings
            .iter()
            .any(|w| w.contains("blind_oob disabled")),
        "OOB registration failure must be on the job: {:?}",
        job.warnings
    );
    assert!(
        job.warnings
            .iter()
            .any(|w| w.contains("session-loss monitoring is INACTIVE")),
        "an unusable session baseline must be on the job: {:?}",
        job.warnings
    );

    let payload = |j: &Job| {
        serde_json::to_value(crate::server::types::ResultPayload {
            target: j.target_url.clone(),
            status: j.status.clone(),
            settled: j.is_settled(),
            partial: false,
            results: None,
            pagination: None,
            error_message: None,
            warnings: &j.warnings,
            params: None,
            params_omitted: None,
            progress: None,
            queued_at_ms: 0,
            started_at_ms: None,
            finished_at_ms: None,
            duration_ms: None,
        })
        .expect("serialize")
    };
    assert!(
        payload(&job)["warnings"]
            .as_array()
            .is_some_and(|a| a.len() >= 2)
    );
    let clean = Job::new_queued("http://t/".into());
    assert!(payload(&clean).get("warnings").is_none());
}

#[test]
fn push_job_warning_dedups_caps_and_sanitizes() {
    let mut w = Vec::new();
    push_job_warning(&mut w, "same");
    push_job_warning(&mut w, "same");
    assert_eq!(w.len(), 1, "identical messages are deduplicated");
    push_job_warning(&mut w, "x\r\n[ERR] forged");
    assert!(
        !w[1].contains('\n') && !w[1].contains('\r'),
        "sanitized: {:?}",
        w[1]
    );
    for i in 0..100 {
        push_job_warning(&mut w, &format!("w{i}"));
    }
    assert_eq!(w.len(), MAX_JOB_WARNINGS, "bounded");
}

/// `force_waf` needs no fingerprint at all; `waf_bypass=off` keeps detection
/// but must not arm the bypass state.
#[tokio::test]
async fn execute_scan_honours_force_waf_and_waf_bypass_off() {
    use axum::{Router, routing::get};

    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            Router::new().route("/", get(|| async { "plain" })),
        )
        .await;
    });

    for (bypass, armed) in [("auto", true), ("off", false)] {
        let mut target =
            crate::target_parser::parse_target(&format!("http://{addr}/")).expect("valid target");
        let args = Arc::new(crate::cmd::scan::ScanArgs {
            skip_discovery: true,
            skip_mining: true,
            skip_waf_probe: true,
            force_waf: Some("akamai".to_string()),
            waf_bypass: bypass.to_string(),
            silence: true,
            ..Default::default()
        });
        let progress = JobProgress::default();
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}).await;

        let waf = target.waf_info.as_ref().expect("forced WAF recorded");
        assert!(
            waf.waf_types()
                .iter()
                .any(|t| matches!(t, crate::waf::WafType::Akamai)),
            "force_waf must be honoured (waf_bypass={bypass})"
        );
        assert_eq!(
            target.mutation_stats.is_some(),
            armed,
            "bypass state armed only when waf_bypass != off (waf_bypass={bypass})"
        );
        assert_eq!(
            crate::scanning::compute_waf_strategy(
                &target,
                &crate::engine_options::EngineOptions::from(args.as_ref())
            )
            .is_some(),
            armed
        );
    }
}

/// The reachability probe goes out like any other scan request: one
/// `User-Agent` (a job's UA is in both `target.headers` and
/// `target.user_agent`) and one `Cookie` (a caller's `Cookie` header wins over
/// the composed jar, as everywhere else).
#[tokio::test]
async fn reachability_probe_sends_each_header_once() {
    use axum::{Router, http::HeaderMap, routing::get};
    use std::sync::Mutex as StdMutex;

    let seen: Arc<StdMutex<Vec<(usize, usize)>>> = Arc::new(StdMutex::new(Vec::new()));
    let seen_handler = seen.clone();
    let app = Router::new().route(
        "/",
        get(move |headers: HeaderMap| {
            let seen = seen_handler.clone();
            async move {
                seen.lock().unwrap().push((
                    headers.get_all("user-agent").iter().count(),
                    headers.get_all("cookie").iter().count(),
                ));
                "ok"
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = crate::spawn_test_server(listener, app);

    let mut target =
        crate::target_parser::parse_target(&format!("http://{addr}/")).expect("valid target");
    target.headers = vec![
        ("User-Agent".to_string(), "job-agent".to_string()),
        ("Cookie".to_string(), "sid=hdr".to_string()),
    ];
    target.user_agent = Some("job-agent".to_string());
    target.cookies = vec![("theme".to_string(), "dark".to_string())];

    assert!(send_reachability_probe(&target).await);
    server.abort();
    assert_eq!(*seen.lock().unwrap(), vec![(1, 1)]);
}

/// REST only fills an empty `error_message`; MCP appends to an earlier reason.
#[test]
fn settle_note_fills_empty_message_and_appends_only_when_asked() {
    let run = runner::ScanRun {
        params: Vec::new(),
        results: Default::default(),
        reachability_failed: false,
        timed_out: true,
        was_cancelled: true,
        panicked: false,
        worker_panics: 0,
        session_lost: None,
        findings_capped: false,
        warnings: Vec::new(),
        min_confidence: None,
        tier_model: None,
    };
    let note = "SCAN_TIMEOUT: scan exceeded scan_timeout (5s); returning partial results";
    for (prior, append, want) in [
        (None, false, note.to_string()),
        (Some("client gone"), false, "client gone".to_string()),
        (Some("client gone"), true, format!("client gone; {note}")),
    ] {
        let mut job = Job::new_queued("http://t/".into());
        job.error_message = prior.map(String::from);
        let status = run.settle(&mut job, Arc::new(Vec::new()), 5, append);
        assert_eq!(status, JobStatus::Cancelled);
        assert_eq!(job.error_message.as_deref(), Some(want.as_str()));
        assert!(job.finished_at_ms.is_some() && job.results.is_some());
    }
}

/// "No response showed a value" is what an empty list says, so a scan that stopped before it
/// had looked must not have one.
#[test]
fn settle_lists_no_parameters_only_for_a_scan_that_is_done() {
    for (stopped, expected) in [(false, Some(0)), (true, None)] {
        let run = runner::ScanRun {
            params: Vec::new(),
            results: Default::default(),
            reachability_failed: false,
            timed_out: stopped,
            was_cancelled: stopped,
            panicked: false,
            worker_panics: 0,
            session_lost: None,
            findings_capped: false,
            warnings: Vec::new(),
            min_confidence: None,
            tier_model: None,
        };
        let mut job = Job::new_queued("http://t/".into());
        assert!(job.params_page().is_none());
        run.settle(&mut job, Arc::new(Vec::new()), 5, false);
        let listed = job
            .params_page()
            .map(|(params, omitted)| params.len() + omitted);
        assert_eq!(listed, expected, "stopped: {stopped}");
    }
}

/// On a multi-threaded runtime an aborted worker can push once more after the
/// job settled. That raw finding must not stay on the job record.
#[tokio::test]
async fn settle_detaches_the_raw_findings_from_the_job_record() {
    let mut job = Job::new_queued("http://t/".into());
    let live = job.progress.live_results.clone();
    let run = runner::ScanRun {
        params: Vec::new(),
        results: live.clone(),
        reachability_failed: false,
        timed_out: true,
        was_cancelled: true,
        panicked: false,
        worker_panics: 0,
        session_lost: None,
        findings_capped: false,
        warnings: Vec::new(),
        min_confidence: None,
        tier_model: None,
    };
    run.settle(&mut job, Arc::new(Vec::new()), 5, false);
    live.lock().await.push(
        crate::scanning::result::Result::builder(crate::scanning::result::FindingType::Reflected)
            .build(),
    );
    assert!(job.progress.live_results.lock().await.is_empty());
}

/// A session found dead before a cancel / `scan_timeout` keeps the
/// `cancelled` status but must not vanish: it was the reason nothing reflected.
#[test]
fn settle_keeps_session_lost_on_a_cancelled_job() {
    let run = runner::ScanRun {
        params: Vec::new(),
        results: Default::default(),
        reachability_failed: false,
        timed_out: true,
        was_cancelled: true,
        panicked: false,
        worker_panics: 0,
        session_lost: Some("login form".to_string()),
        findings_capped: false,
        warnings: Vec::new(),
        min_confidence: None,
        tier_model: None,
    };
    let mut job = Job::new_queued("http://t/".into());
    assert_eq!(
        run.settle(&mut job, Arc::new(Vec::new()), 5, false),
        JobStatus::Cancelled
    );
    assert!(
        job.warnings
            .iter()
            .any(|w| w == &format!("{}: login form", crate::cmd::error_codes::SESSION_LOST)),
        "{:?}",
        job.warnings
    );
    // A poller matches the stop reason by prefix; the loss does not displace it.
    assert!(
        job.error_message
            .as_deref()
            .is_some_and(|m| m.starts_with(crate::cmd::error_codes::SCAN_TIMEOUT)),
        "{:?}",
        job.error_message
    );
    // The scan list is where an agent sees the job next to the others: a
    // cancelled zero-finding row without the warning reads as nothing found.
    let row = &crate::job::scan_list_json(
        &std::iter::once(("id".to_string(), job)).collect(),
        None,
        0,
        10,
        false,
        None,
        false,
    )["scans"][0];
    assert_eq!(row["status"], "cancelled");
    assert_eq!(row["result_count"], 0);
    assert_eq!(
        row["warnings"],
        serde_json::json!(["SESSION_LOST: login form"])
    );
}

/// A cancel that lands after the run read its cancel flag (`was_cancelled`
/// false) still leaves the stored job `cancelled`; the loss must still be in
/// `warnings` — ahead of the run's own warnings, so a full list cannot cap it
/// out. `error_message` carries it too here (the run saw no cancel).
#[test]
fn settle_keeps_session_lost_when_the_cancel_lands_after_the_run() {
    let run = runner::ScanRun {
        params: Vec::new(),
        results: Default::default(),
        reachability_failed: false,
        timed_out: false,
        was_cancelled: false,
        panicked: false,
        worker_panics: 0,
        session_lost: Some("login form".to_string()),
        findings_capped: false,
        warnings: (0..MAX_JOB_WARNINGS + 8).map(|i| format!("w{i}")).collect(),
        min_confidence: None,
        tier_model: None,
    };
    let mut job = Job::new_queued("http://t/".into());
    assert!(job.cancel());
    assert_eq!(
        run.settle(&mut job, Arc::new(Vec::new()), 5, false),
        JobStatus::Cancelled
    );
    assert_eq!(job.warnings.len(), MAX_JOB_WARNINGS);
    assert_eq!(job.warnings[0], "SESSION_LOST: login form");
    assert_eq!(
        job.error_message.as_deref(),
        Some("SESSION_LOST: login form")
    );
}

/// One DOM sink is found by the preflight pass and again per parameter. The
/// CLI folds those (`dedupe_ast_results`); the stored job results and the
/// `findings_so_far` tally must match, not list the sink once per stage.
#[tokio::test]
async fn sanitized_results_folds_duplicate_ast_findings() {
    use crate::scanning::result::{FindingType, Result as ScanResult};
    let ast = |param: &str| {
        ScanResult::builder(FindingType::AstDetected)
            .inject_type("DOM-XSS")
            .method("GET")
            .data("http://t/")
            .param(param)
            .payload("")
            .evidence("http://t/:1:1 - (Source: location.hash, Sink: innerHTML)")
            .severity("Medium")
            .message_id(0)
            .build()
    };
    let reflected = ScanResult::builder(FindingType::Reflected)
        .inject_type("inHTML")
        .method("GET")
        .data("http://t/?a=1")
        .param("a")
        .payload("x")
        .evidence("e")
        .severity("Low")
        .message_id(7)
        .build();
    let run = runner::ScanRun {
        params: Vec::new(),
        results: Arc::new(tokio::sync::Mutex::new(vec![
            ast("-"),
            ast("a"),
            reflected,
            ast("b"),
        ])),
        reachability_failed: false,
        timed_out: false,
        was_cancelled: false,
        panicked: false,
        worker_panics: 0,
        session_lost: None,
        findings_capped: false,
        warnings: Vec::new(),
        min_confidence: None,
        tier_model: None,
    };
    let progress = JobProgress::default();
    let out = run.sanitized_results(&progress, false, false).await;
    assert_eq!(out.len(), 2, "three AST copies fold into one, R kept");
    assert_eq!(
        progress
            .findings_so_far
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
}

/// `min_confidence = "high"` on a REST/MCP job drops low-graded findings from
/// the stored results and the settled tally — the same predicate the CLI
/// applies at render — while ungraded informational findings stay. Without
/// the flag every finding is kept.
#[tokio::test]
async fn sanitized_results_honor_min_confidence() {
    use crate::scanning::result::{Confidence, FindingType, Result as ScanResult};
    let graded = |t: FindingType, c: Option<Confidence>, param: &str| {
        // Non-zero `message_id`: 0 marks an AST finding, which the result
        // fold collapses by evidence.
        let mut r = ScanResult::builder(t).param(param).message_id(1).build();
        r.confidence = c;
        r
    };
    let results = vec![
        graded(FindingType::Verified, Some(Confidence::High), "high"),
        graded(FindingType::Reflected, Some(Confidence::Low), "low"),
        graded(FindingType::Informational, None, "info"),
    ];
    for (min, want) in [
        (None, vec!["high", "low", "info"]),
        (Some("low"), vec!["high", "low", "info"]),
        (Some("high"), vec!["high", "info"]),
    ] {
        let run = runner::ScanRun {
            params: Vec::new(),
            results: Arc::new(tokio::sync::Mutex::new(results.clone())),
            reachability_failed: false,
            timed_out: false,
            was_cancelled: false,
            panicked: false,
            worker_panics: 0,
            session_lost: None,
            findings_capped: false,
            warnings: Vec::new(),
            min_confidence: min.map(String::from),
            tier_model: None,
        };
        let progress = JobProgress::default();
        let kept = run.sanitized_results(&progress, false, false).await;
        let params: Vec<&str> = kept.iter().map(|r| r.param.as_str()).collect();
        assert_eq!(params, want, "min_confidence = {min:?}");
        assert_eq!(
            progress
                .findings_so_far
                .load(std::sync::atomic::Ordering::Relaxed),
            want.len() as u64
        );
    }
}

/// The job filters before it folds AST duplicates, as the CLI render does
/// (`min_confidence_filters_before_ast_dedup`): a `V`/low duplicate must not
/// win the fold and then take the `A`/high flow down with it.
#[tokio::test]
async fn sanitized_results_filter_min_confidence_before_ast_dedup() {
    use crate::scanning::result::{Confidence, FindingType, Result as ScanResult};
    let mut a_high = ScanResult::builder(FindingType::AstDetected)
        .inject_type("DOM-XSS")
        .data("http://t/")
        .param("q")
        .evidence("http://t/:1:1 - d (Source: location.hash, Sink: innerHTML)")
        .severity("Medium")
        .build();
    a_high.confidence = Some(Confidence::High);
    let mut v_low = a_high.clone();
    v_low.result_type = FindingType::Verified;
    v_low.severity = "High".to_string();
    v_low.confidence = Some(Confidence::Low);
    let run = runner::ScanRun {
        params: Vec::new(),
        results: Arc::new(tokio::sync::Mutex::new(vec![a_high, v_low])),
        reachability_failed: false,
        timed_out: false,
        was_cancelled: false,
        panicked: false,
        worker_panics: 0,
        session_lost: None,
        findings_capped: false,
        warnings: Vec::new(),
        min_confidence: Some("high".to_string()),
        tier_model: None,
    };
    let progress = JobProgress::default();
    let kept = run.sanitized_results(&progress, false, false).await;
    assert_eq!(kept.len(), 1, "the high-graded A flow survives");
    assert_eq!(kept[0].result_type, FindingType::AstDetected);
    assert_eq!(kept[0].confidence, Some(Confidence::High));
}

#[test]
fn scan_option_checks_reject_unknown_param_type_and_pairless_cookie() {
    let params = ["q:qurey".to_string()];
    let err = ScanOptionChecks::<f32> {
        params: &params,
        ..Default::default()
    }
    .validate()
    .unwrap_err();
    assert!(err.contains("qurey"), "{err}");
    let cookies = ["sid".to_string()];
    let err = ScanOptionChecks::<f32> {
        cookies: &cookies,
        ..Default::default()
    }
    .validate()
    .unwrap_err();
    assert!(err.starts_with("cookie: expected"), "{err}");
    let params = ["q:query".to_string(), "id".to_string()];
    let cookies = ["a=1; b=2".to_string(), String::new(), " ".to_string()];
    assert!(
        ScanOptionChecks::<f32> {
            params: &params,
            cookies: &cookies,
            ..Default::default()
        }
        .validate()
        .is_ok()
    );
}

#[test]
fn scan_option_checks_cap_the_fields_a_request_carries() {
    let list = |item: &str, n: usize, sep: &str| vec![item; n].join(sep);
    let check = |data: Option<&str>, headers: &[&str], cookies: &[&str], params: &[&str]| {
        let owned = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        ScanOptionChecks::<f32> {
            data,
            headers: &owned(headers),
            cookies: &owned(cookies),
            params: &owned(params),
            ..Default::default()
        }
        .validate()
    };
    let max = MAX_REQUEST_FIELDS;
    let form = |n| list("a=", n, "&");
    let cookies = |n| list("a=1", n, ";");
    let json = |n| {
        let keys = (0..n).map(|i| (format!("k{i}"), i.into()));
        serde_json::Value::Object(keys.collect()).to_string()
    };
    let multipart = |n| {
        let part = "--b\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n1\r\n";
        part.repeat(n) + "--b--\r\n"
    };

    for body in [form(max), json(max), multipart(max)] {
        assert_eq!(check(Some(&body), &[], &[], &[]), Ok(()));
    }
    for body in [form(max + 1), json(max + 1), multipart(max + 1)] {
        let err = check(Some(&body), &[], &[], &[]).unwrap_err();
        assert!(err.contains("body fields: 10001;"), "{err}");
    }

    assert_eq!(check(None, &[], &[&cookies(max)], &[]), Ok(()));
    let header = format!("Cookie: {}", cookies(max));
    assert_eq!(check(None, &[&header], &[], &[]), Ok(()));
    let err = check(None, &[&header], &["b=1"], &[]).unwrap_err();
    assert!(err.contains("cookies: 10001;"), "{err}");

    assert_eq!(check(None, &vec!["X-A: 1"; max], &[], &[]), Ok(()));
    let err = check(None, &vec!["X-A: 1"; max + 1], &[], &[]).unwrap_err();
    assert!(err.contains("headers: 10001;"), "{err}");
}

/// An HTML fragment inside a JSON or XML document is full of `&` and still one
/// field, until a spec asks for the body to be read as a form.
#[test]
fn text_inside_a_json_or_xml_body_is_not_counted_as_fields() {
    let text = "&nbsp;x=1".repeat(MAX_REQUEST_FIELDS + 1);
    let xml_type = ["Content-Type: application/soap+xml".to_string()];
    for (data, headers) in [
        (format!(r#"{{"html":"{text}"}}"#), &[][..]),
        (format!(r#"["{text}"]"#), &[][..]),
        (format!("<?xml version='1.0'?><a>{text}</a>"), &[][..]),
        (format!("<a>{text}</a>"), &xml_type[..]),
    ] {
        let check = |params: &[String]| {
            ScanOptionChecks::<f32> {
                data: Some(&data),
                headers,
                params,
                ..Default::default()
            }
            .validate()
        };
        assert_eq!(check(&["html:json".to_string()]), Ok(()));
        let err = check(&["f:multipart".to_string()]).unwrap_err();
        assert!(err.contains("body fields"), "{err}");
    }
}

#[test]
fn scan_option_checks_reject_an_unknown_min_confidence() {
    for ok in ["low", "high"] {
        assert!(
            ScanOptionChecks::<f32> {
                min_confidence: Some(ok),
                tier_model: None,
                ..Default::default()
            }
            .validate()
            .is_ok()
        );
    }
    let err = ScanOptionChecks::<f32> {
        min_confidence: Some("medium"),
        tier_model: None,
        ..Default::default()
    }
    .validate()
    .unwrap_err();
    assert!(err.contains("min_confidence"), "{err}");
}

/// The CLI's `SESSION?` advisory (a baseline that redirects to an auth-shaped
/// URL — maybe an expired SSO session, maybe not) must reach a silenced job's
/// warnings too, or the caller reads `done` as "session was fine".
#[tokio::test]
async fn ambiguous_session_baseline_surfaces_as_job_warning() {
    use axum::{Router, http::StatusCode, http::header::LOCATION, routing::get};

    let app = Router::new().route(
        "/",
        get(|| async { (StatusCode::FOUND, [(LOCATION, "/oauth2/authorize")], "") }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    crate::spawn_test_server(listener, app);

    let mut target =
        crate::target_parser::parse_target(&format!("http://{addr}/")).expect("valid target");
    target.cookies = vec![("sid".to_string(), "x".to_string())];
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_discovery: true,
        skip_mining: true,
        skip_waf_probe: true,
        skip_ast_analysis: true,
        silence: true,
        ..Default::default()
    });
    let progress = JobProgress::default();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let run =
        crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}).await;
    assert!(!run.lost_session(), "ambiguous is not a verdict");
    assert!(
        run.warnings.iter().any(|w| w.contains("auth-shaped URL")),
        "the session advisory must reach the job: {:?}",
        run.warnings
    );
}

/// Blind injection writes stored payloads into the target (params × templates
/// × channels, each paced by `delay`); a cancel landing mid-pass must stop it
/// rather than keep firing at a target nobody is waiting on.
#[tokio::test]
async fn cancel_stops_blind_injection_mid_pass() {
    use axum::{Router, routing::any};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let hits = Arc::new(AtomicUsize::new(0));
    let hits_h = hits.clone();
    let app = Router::new().fallback(any(move || {
        let hits = hits_h.clone();
        async move {
            hits.fetch_add(1, Ordering::Relaxed);
            "ok"
        }
    }));
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("bind");
    let addr = listener.local_addr().expect("addr");
    crate::spawn_test_server(listener, app);

    // 8 query params × 3 blind templates = 24 requests, 200ms apart (~5s).
    let mut target = crate::target_parser::parse_target(&format!(
        "http://{addr}/?a=1&b=1&c=1&d=1&e=1&f=1&g=1&h=1"
    ))
    .expect("valid target");
    target.delay = 200;
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_discovery: true,
        skip_mining: true,
        skip_waf_probe: true,
        silence: true,
        blind_callback_url: Some("https://cb.example/x".to_string()),
        ..Default::default()
    });
    let progress = JobProgress::default();
    let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let trip = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;
        trip.store(true, Ordering::Relaxed);
    });
    let start = std::time::Instant::now();
    let run =
        crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}).await;
    assert!(run.was_cancelled);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(3),
        "cancel must stop blind injection (took {:?}, {} requests)",
        start.elapsed(),
        hits.load(Ordering::Relaxed)
    );
}

/// #1664: a cancel during the pre-scan phases (preflight GET, discovery,
/// mining) used to wait out every in-flight and queued probe — nothing there
/// polled the flag, and with `scan_timeout = 0` the budget is a plain `.await`.
/// Runs the job on its own runtime, like `spawn_scan_task`, so
/// "the runner returned" is "the worker lease dropped", and dropping that
/// runtime is what kills the probes discovery had already spawned.
#[test]
fn execute_scan_cancel_during_analysis_stops_the_worker() {
    use axum::{Router, http::Method, routing::any};
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    const LATENCY: Duration = Duration::from_secs(3);
    let hits = Arc::new(AtomicU64::new(0));
    let (addr_tx, addr_rx) = std::sync::mpsc::channel();
    let server_hits = hits.clone();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().expect("mock runtime");
        rt.block_on(async move {
            let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
                .await
                .expect("bind");
            addr_tx.send(listener.local_addr().expect("addr")).unwrap();
            // HEAD (reachability) answers at once; every GET is slow.
            let app = Router::new().fallback(any(move |method: Method| {
                let hits = server_hits.clone();
                async move {
                    if method != Method::HEAD {
                        hits.fetch_add(1, Ordering::Relaxed);
                        tokio::time::sleep(LATENCY).await;
                    }
                    "<html><body>ok</body></html>"
                }
            }));
            let _ = axum::serve(listener, app).await;
        });
    });
    let addr = addr_rx.recv().expect("mock addr");

    let query: Vec<String> = (0..20).map(|i| format!("p{i}=v")).collect();
    let mut target =
        crate::target_parser::parse_target(&format!("http://{addr}/?{}", query.join("&")))
            .expect("valid target");
    let args = Arc::new(crate::cmd::scan::ScanArgs {
        skip_waf_probe: true,
        timeout: 30,
        silence: true,
        ..Default::default()
    });
    let progress = JobProgress::default();
    let cancel = Arc::new(AtomicBool::new(false));

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("job runtime");
    // Preflight GET ends at ~LATENCY, so this lands mid-discovery.
    let cancel_at = LATENCY + Duration::from_millis(500);
    let trip = cancel.clone();
    let tripped_at = Arc::new(std::sync::Mutex::new(None::<Instant>));
    let tripped_at_w = tripped_at.clone();
    std::thread::spawn(move || {
        std::thread::sleep(cancel_at);
        *tripped_at_w.lock().unwrap() = Some(Instant::now());
        trip.store(true, Ordering::Relaxed);
    });
    let run = rt.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(20),
            crate::job::runner::execute_scan(&mut target, &args, &progress, &cancel, &|_| {}),
        )
        .await
    });
    let returned_at = Instant::now();
    drop(rt);

    let run = run.expect("cancelled job must not run on through discovery/mining");
    assert!(run.was_cancelled);
    let tripped_at = tripped_at.lock().unwrap().expect("cancel was tripped");
    let settle = returned_at.saturating_duration_since(tripped_at);
    assert!(
        settle < Duration::from_millis(1500),
        "worker must settle well inside one request latency after cancel (took {settle:?})"
    );
    let after = hits.load(Ordering::Relaxed);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        hits.load(Ordering::Relaxed),
        after,
        "no request may reach the target once the worker is gone"
    );
}

#[test]
fn test_parse_status_filter_empty_means_no_filter() {
    assert_eq!(parse_status_filter(None), Ok(None));
    assert_eq!(parse_status_filter(Some("")), Ok(None));
    assert_eq!(parse_status_filter(Some("   ")), Ok(None));
}

#[test]
fn test_parse_status_filter_is_trimmed_and_case_insensitive() {
    assert_eq!(
        parse_status_filter(Some(" DONE ")),
        Ok(Some(JobStatus::Done))
    );
    assert_eq!(
        parse_status_filter(Some("Cancelled")),
        Ok(Some(JobStatus::Cancelled))
    );
}

#[test]
fn test_parse_status_filter_rejects_unknown_with_normalized_value() {
    let err = parse_status_filter(Some(" BoGus ")).unwrap_err();
    assert!(err.contains("'bogus'"), "got: {err}");
}

#[test]
fn validate_cookie_pairs_allows_blank_on_every_surface() {
    // The CLI calls this directly; REST/MCP through ScanOptionChecks.
    assert!(validate_cookie_pairs("--cookies", " ").is_ok());
    assert!(validate_cookie_pairs("--cookies", "sid").is_err());
}

mod confidence_model;

#[test]
fn validate_param_specs_rejects_an_empty_parameter_name() {
    let check = |spec: &str| validate_param_specs(&[spec.to_string()]);

    for spec in ["", "  ", ":query", " :query"] {
        let err = check(spec).expect_err("an empty name is rejected");
        assert!(
            err.contains("empty parameter name"),
            "{spec:?} should report the empty name: {err}"
        );
    }

    // A name is all a spec needs; the type stays optional.
    for spec in ["q", "q:query", "q:"] {
        assert!(check(spec).is_ok(), "{spec:?} should be accepted");
    }

    // The unknown-type error is unchanged.
    let err = check("id:qurey").expect_err("an unknown type is rejected");
    assert!(err.contains("invalid param type in 'id:qurey'"), "{err}");

    // One bad spec fails the list, wherever it sits.
    assert!(validate_param_specs(&["q".to_string(), String::new()]).is_err());
}
