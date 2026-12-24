//! Mining: dictionary. See module docs in `mod.rs`.

use super::*;

pub async fn probe_dictionary_params(
    target: &Target,
    args: &EngineOptions,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
    pb: Option<ShimmerSpinner>,
) {
    let client = target.build_client_or_default();
    // Taken before this stage pushes anything, so a later collapse can drop
    // only what the wordlist mined without touching Stage 1 discovery.
    let preexisting = snapshot_param_slots(&reflection_params).await;

    // Resolve candidate parameter names (remote, file, or the expanded
    // built-in list). Remote fetches are cached by provider set and proxy.
    let mut params: Vec<String> = Vec::new();
    let mut loaded = false;

    if !args.remote_wordlists.is_empty() {
        // A no-op when startup already cached this set; otherwise this is a
        // real fetch and must use the scan's proxy/timeout, not go direct.
        if let Err(e) = crate::payload::init_remote_wordlists_with(
            &args.remote_wordlists,
            crate::payload::RemoteFetchOptions {
                timeout_secs: Some(args.timeout),
                proxy: args.proxy.clone(),
            },
        )
        .await
            && !args.silence
        {
            crate::ceprintln!("Error initializing remote wordlists: {}", e);
        }
        // The cache is process-global; use this scan's provider set and proxy.
        if let Some(words) = crate::payload::get_remote_words_for_with_proxy(
            &args.remote_wordlists,
            args.proxy.as_deref(),
        ) && !words.is_empty()
        {
            params = words.as_ref().clone();
            loaded = true;
        }
    }

    if !loaded && let Some(wordlist_path) = &args.mining_dict_word {
        match crate::utils::fs::read_bounded(
            std::path::Path::new(wordlist_path),
            crate::utils::fs::MAX_FILE_READ_BYTES,
            "parameter wordlist",
        ) {
            Ok(content) => {
                params = content
                    .trim_start_matches('\u{feff}')
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty() && !s.starts_with('#'))
                    .map(ToString::to_string)
                    .collect();
                loaded = true;
            }
            Err(e) => {
                // Always surface an unreadable user-supplied wordlist on
                // stderr; machine-readable stdout remains clean.
                crate::utils::log::eprintln_once(format!(
                    "Error reading wordlist file {}: {}",
                    wordlist_path, e
                ));
                return;
            }
        }
    }

    if !loaded {
        params = crate::payload::mining::built_in_mining_params();
    }

    let query_ctx = QueryMiningContext {
        target,
        args,
        reflection_params,
        semaphore,
        pb,
        client,
    };
    // Form discovery runs just before this and usually fetched the base page
    // already: seed the baseline with it instead of paying for an identical
    // first sample. The copy is dropped once form discovery sends a probe, so
    // it is only reused when nothing could have changed the page since.
    // Nothing cached (POST target, --skip-discovery, a page with forms) keeps
    // the miner's own paced sample, sent only if calibration is reached. The
    // second, stability sample is always sent.
    let seed = crate::parameter_analysis::cached_base_response()
        .filter(|base| !base.is_server_error())
        .map(|base| {
            QueryBaseline::from_response(base.status, &base.body, base.location.as_deref())
        });
    probe_query_candidates(&query_ctx, params.into(), preexisting, "dictionary", seed).await;
}
