//! Discovery surface: header. See the module docs in `mod.rs`.

use super::*;

/// Common HTTP headers to proactively test for reflection, even when they are
/// not explicitly provided by the user. One request carries a whole group (see
/// [`sweep_common_headers`]), so a header must not hide the echo of another
/// one in its group:
///
/// - A server that acts on the second group refuses or redirects with a status
///   of its own (401, a CORS 403, 400/404 for an unknown host), which the
///   sweep notices. It is kept apart so that this does not cost the first
///   group its shared request.
/// - The last three can swap the page under the same status, unnoticed: a
///   bot or "unsupported browser" page, JSON instead of HTML, the logged-out
///   page (the probe replaces the session cookies). Each goes alone.
pub(super) const COMMON_PROBE_HEADERS: &[&[&str]] = &[
    &[
        "Referer",
        "Accept-Language",
        "X-Forwarded-For",
        "X-Custom-Header",
        "X-Debug",
    ],
    &["Authorization", "X-Forwarded-Host", "Origin"],
    &["User-Agent"],
    &["Accept"],
    &["Cookie"],
];

/// Differential probe to detect "blanket header echo" sites — printenv /
/// phpinfo-style endpoints (e.g. xss-quiz.int21h.jp) that render every
/// incoming header value back into the response. Without this guard,
/// each entry in [`COMMON_PROBE_HEADERS`] turns into an independent
/// reflection finding with identical payloads, drowning out actual
/// signal. We send one request with a header whose name is
/// guaranteed-unused (so no legitimate code path looks for it): if the
/// value still reflects, the site echoes everything header-shaped,
/// and we should skip the default probe list. Only sent once the sweep has
/// found something to attribute. The value is one that nothing else sends: a
/// page may show the last search, and other probes are sent at the same time.
///
/// User-supplied headers (`target.headers`) are NOT suppressed — the
/// user explicitly opted into testing those, and their findings remain
/// useful for narrowing a stored-XSS / cookie-injection vector.
async fn detect_blanket_header_echo(target: &Target, semaphore: &Semaphore) -> bool {
    let client = target.build_client_or_default();
    let arc_target = Arc::new(target.clone());
    let id = crate::utils::make_scan_id(crate::scanning::markers::bracketed_marker());
    let guard_name = format!("X-Dalfox-Probe-{}", crate::utils::short_scan_id(&id));
    let test_value: String = "dlx".chars().chain(id.chars().rev().take(16)).collect();
    let parsed_method = target.parse_method();
    let build = || {
        let base = crate::utils::build_request(
            &client,
            &arc_target,
            parsed_method.clone(),
            target.url.clone(),
            target.request_body(),
        );
        crate::utils::apply_header_overrides(base, &[(guard_name.clone(), test_value.clone())])
    };
    let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let text = crate::parameter_analysis::fetch_text_with_body(target, build).await;
    if target.delay > 0 {
        sleep(Duration::from_millis(target.delay)).await;
    }
    text.is_some_and(|text| text.to_ascii_lowercase().contains(&test_value))
}

/// Send each group of [`COMMON_PROBE_HEADERS`] in one request, leaving out the
/// `supplied` (lower-case) names, and return the headers that still need a
/// request of their own: every member of a group whose marker came back, or
/// whose response may not be the plain page's.
///
/// Accepted miss: a header echoed only when it arrives without the others of
/// its group, on a page that answers the group with a 2xx or the plain page's
/// own status (`X-Forwarded-Host` selecting a default site that answers 200,
/// a page that prints `Origin` only for an anonymous request).
async fn sweep_common_headers(
    target: &Arc<Target>,
    client: &reqwest::Client,
    supplied: &std::collections::HashSet<String>,
    semaphore: &Arc<Semaphore>,
) -> Vec<&'static str> {
    let test_value = crate::scanning::markers::bracketed_marker();
    let mut probes = Vec::new();
    for group in COMMON_PROBE_HEADERS {
        let names: Vec<&'static str> = group
            .iter()
            .copied()
            .filter(|name| !supplied.contains(&name.to_ascii_lowercase()))
            .collect();
        if names.is_empty() {
            continue;
        }
        let overrides: Vec<(String, String)> = names
            .iter()
            .map(|name| (name.to_string(), test_value.to_string()))
            .collect();
        let semaphore = semaphore.clone();
        let delay = target.delay;
        let target = target.clone();
        let client = client.clone();
        let probe = tokio::spawn(crate::with_job_scopes(
            crate::JobScopes::capture(),
            async move {
                let permit = semaphore.acquire().await.expect("acquire semaphore permit");
                let build = || {
                    let base = crate::utils::build_request(
                        &client,
                        &target,
                        target.parse_method(),
                        target.url.clone(),
                        target.request_body(),
                    );
                    crate::utils::apply_header_overrides(base, &overrides)
                };
                let mut answer = None;
                if let Ok(resp) = crate::parameter_analysis::send_with_body(&target, build).await {
                    let status = resp.status();
                    if let Ok(text) = crate::utils::http::read_body_counted(resp).await {
                        answer = Some((status, crate::scanning::markers::probe_reflected(&text)));
                    }
                }
                if delay > 0 {
                    sleep(Duration::from_millis(delay)).await;
                }
                drop(permit);
                answer
            },
        ));
        probes.push((names, probe));
    }

    let mut suspects = Vec::new();
    let mut unexplained = Vec::new();
    for (names, probe) in probes {
        match probe.await.ok().flatten() {
            Some((_, true)) => suspects.extend(names),
            // On its own a header has had its full probe, whatever came back.
            _ if names.len() == 1 => {}
            Some((status, false)) if status.is_success() => {}
            Some((status, false)) => unexplained.push((names, status.as_u16())),
            None => suspects.extend(names),
        }
    }
    // Not a 2xx: either the page's own status (a 404 page, a login redirect)
    // or one of the group's headers was refused and took the rest with it.
    if !unexplained.is_empty() {
        let plain = paced_base_response(target, semaphore)
            .await
            .map(|base| base.status);
        for (names, status) in unexplained {
            if plain != Some(status) {
                suspects.extend(names);
            }
        }
    }
    suspects
}

pub async fn check_header_discovery(
    target: &Target,
    args: &EngineOptions,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    let arc_target = Arc::new(target.clone());
    let client = target.build_client_or_default();
    let test_value = crate::scanning::markers::bracketed_marker();

    let mut handles = vec![];

    // Headers to test, in priority order of "explicitness":
    //   1. `-H` headers the user supplied (always)
    //   2. headers the user named via `-p name:header` (always — explicit
    //      injection points, honored even under --skip-reflection-header)
    //   3. the common-probe sweep (only when reflection-header discovery is on)
    let mut headers_to_test: Vec<(String, String)> = target
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let mut existing_names: std::collections::HashSet<String> = headers_to_test
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();

    for name in explicit_param_names(&args.param, "header") {
        if existing_names.insert(name.to_ascii_lowercase()) {
            headers_to_test.push((name, String::new()));
        }
    }

    // The blanket common-header sweep is the only part gated by
    // `--skip-reflection-header`. Explicitly-named headers above are not.
    if !args.skip_reflection_header {
        let suspects =
            sweep_common_headers(&arc_target, &client, &existing_names, &semaphore).await;
        // Differential check: skip the default probe list when the target
        // echoes any header name. User-supplied headers still get probed
        // because the operator explicitly asked for them.
        if !suspects.is_empty() {
            if detect_blanket_header_echo(target, &semaphore).await {
                crate::dbg_log!(
                    "blanket header echo detected (guard reflected); skipping {} common header probes",
                    suspects.len()
                );
            } else {
                headers_to_test
                    .extend(suspects.into_iter().map(|h| (h.to_string(), String::new())));
            }
        }
    }

    if headers_to_test.is_empty() {
        return;
    }

    for (header_name, header_value) in &headers_to_test {
        let client_clone = client.clone();
        let url = target.url.clone();
        let parsed_method = target.parse_method();
        let header_name = header_name.clone();
        let header_value = header_value.clone();
        let override_name = header_name.clone();
        let target_clone = arc_target.clone();

        let handle = crate::parameter_analysis::spawn_reflection_probe(
            arc_target.clone(),
            semaphore.clone(),
            target.delay,
            None,
            None,
            move || {
                let base = crate::utils::build_request(
                    &client_clone,
                    &target_clone,
                    parsed_method.clone(),
                    url.clone(),
                    target_clone.request_body(),
                );
                let overrides = vec![(override_name.clone(), test_value.to_string())];
                crate::utils::apply_header_overrides(base, &overrides)
            },
            move |text| {
                Param::new(
                    header_name,
                    header_value,
                    crate::parameter_analysis::Location::Header,
                )
                .with_cookie_identity(false)
                .with_reflection_analysis(text)
                .with_framework_sink(text)
            },
        );
        handles.push(handle);
        join_full_chunk(&reflection_params, &mut handles).await;
    }

    extend_with_joined(&reflection_params, handles).await;
}
