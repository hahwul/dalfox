//! Mining: probe response ids/names. See module docs in `mod.rs`.

use super::*;
use std::sync::OnceLock;

/// A plausible parameter name: ASCII identifier start, then the characters
/// real query keys use (`user.name`, `items[]`, `utm-source`). Capped at 64 so
/// a minified blob cannot hand the miner a kilobyte "name".
const JS_PARAM_NAME: &str = r"[A-Za-z_][A-Za-z0-9_.\-\[\]]{0,63}";

/// Most bundle-derived names DOM mining probes for one target. A bundle
/// carries other servers' URLs and minifier noise along with the app's own
/// keys: on a 142-site corpus of real homepages, the same-origin bundles gave
/// a median of 11 distinct names per site, p90 53, max 280. This holds what
/// `--analyze-external-js` adds to mining to one canary bucket.
pub(super) const MAX_BUNDLE_MINING_PARAMS: usize = 64;
/// How many distinct bundle names the external-JS pass keeps on the target.
/// Room for the 64 that reach mining after the page's own names are removed,
/// without holding every name a hostile multi-megabyte bundle can spell.
pub(crate) const MAX_STORED_BUNDLE_NAMES: usize = MAX_BUNDLE_MINING_PARAMS * 4;

/// `?name=` / `&name=`. The caller keeps a match only when the byte after it
/// is not another `=` (`a&&b==c`, checked without consuming it, so `?a=&b=`
/// keeps `b`) and when [`UrlStringScan`] places the `?`/`&` inside a string.
fn js_query_key_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(&format!(r"[?&]({JS_PARAM_NAME})="))
            .expect("js_query_key_regex is a valid pattern")
    })
}

/// The string argument of a `URLSearchParams` read: `.get('q')`,
/// `.getAll("q")`, `.has(`q`)`. A template literal with `${` cannot match.
fn js_param_getter_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(&format!(
            r#"\.(?:get|getAll|has)\(\s*["'`]({JS_PARAM_NAME})["'`]\s*\)"#
        ))
        .expect("js_param_getter_regex is a valid pattern")
    })
}

/// Bytes that can sit between the start of a URL string and one of its
/// `?` / `&` separators.
fn is_url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"_-./:%~=&?#@".contains(&b)
}

/// Whether the `?`/`&` at a match sits inside a string literal: walking back
/// over URL bytes (at most 256) reaches a quote, or the `}` closing a template
/// `${…}`. Minified code is full of ternary assignments (`c?t=1:2`,
/// `(e?n.x=…`) that the query-key regex also matches. Walking back from those
/// reaches code instead, and a string comparison in front of one (`"x"==e?t=`)
/// is caught by its `==`.
///
/// Matches arrive in increasing order, so the URL run and the last `==` are
/// carried forward instead of re-walked: one pass over the script, even when
/// it is a megabyte of `&a=&a=…`.
struct UrlStringScan<'a> {
    js: &'a [u8],
    /// Every byte before this has been scanned.
    scanned_to: usize,
    /// Start of the URL-byte run that ends at `scanned_to`.
    run_start: usize,
    /// Index of the first `=` of the latest `==` before `scanned_to`.
    last_eq: Option<usize>,
}

impl<'a> UrlStringScan<'a> {
    fn new(js: &'a [u8]) -> Self {
        Self {
            js,
            scanned_to: 0,
            run_start: 0,
            last_eq: None,
        }
    }

    fn in_url_string(&mut self, at: usize) -> bool {
        let at = at.min(self.js.len());
        for i in self.scanned_to..at {
            if !is_url_byte(self.js[i]) {
                self.run_start = i + 1;
            } else if i > 0 && self.js[i] == b'=' && self.js[i - 1] == b'=' {
                self.last_eq = Some(i - 1);
            }
        }
        self.scanned_to = self.scanned_to.max(at);
        let start = self.run_start;
        start > 0
            && start >= at.saturating_sub(256)
            && matches!(self.js[start - 1], b'"' | b'\'' | b'`' | b'}')
            && !self.last_eq.is_some_and(|e| e >= start && e + 1 < at)
    }
}

/// Query-parameter names a page's own JavaScript references: URL query keys,
/// then getter arguments, each in source order (deterministic, so the
/// `cap_dom_params` cut is stable across runs). May repeat; the caller dedups.
///
/// Text-level on purpose, not an oxc parse: every name here is only a mining
/// candidate, confirmed by a reflection probe, so a stray match costs one
/// bucket slot and never a finding. A text scan also keeps working on the
/// minified or unparseable bundles an AST parse would drop, and the `regex`
/// crate runs in linear time, so hostile page JS cannot stall it.
pub(crate) fn js_param_candidates(js: &str) -> Vec<String> {
    let bytes = js.as_bytes();
    let mut scan = UrlStringScan::new(bytes);
    let query_keys = js_query_key_regex().captures_iter(js).filter(move |caps| {
        caps.get(0)
            .is_some_and(|m| bytes.get(m.end()) != Some(&b'=') && scan.in_url_string(m.start()))
    });
    let getters = js_param_getter_regex().captures_iter(js);
    query_keys
        .chain(getters)
        .filter_map(|caps| caps.get(1).map(|m| m.as_str().to_string()))
        .collect()
}

/// A name shaped like a real query key (`page`, `utm-source`, `items[]`), as
/// opposed to the dotted or indexed expressions minified bundles leak
/// (`r.src`, `t[e]`).
fn is_plain_param_name(name: &str) -> bool {
    name.trim_end_matches("[]")
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Append the bundle names (recorded on the target by the external-JS pass)
/// that `names` does not hold yet: plain names first, then the rest, cut at
/// [`MAX_BUNDLE_MINING_PARAMS`]. The sort is stable, so the cut is the same
/// on every run. Appending after the page's own names keeps `cap_dom_params`
/// from ever evicting an input or inline-script name for a bundle one.
pub(super) fn append_bundle_names(names: &mut Vec<String>, bundle: &[String]) {
    let existing: HashSet<&str> = names.iter().map(String::as_str).collect();
    let mut seen = HashSet::new();
    let mut fresh: Vec<&String> = bundle
        .iter()
        .filter(|n| !existing.contains(n.as_str()) && seen.insert(n.as_str()))
        .collect();
    fresh.sort_by_key(|n| !is_plain_param_name(n));
    let add: Vec<String> = fresh
        .into_iter()
        .take(MAX_BUNDLE_MINING_PARAMS)
        .cloned()
        .collect();
    names.extend(add);
}

/// The names a script gives a string, as a variable or a key: `tab = "home"`,
/// `{"tab":"home"}`. A server that writes a parameter there often uses its name.
/// Texts of the page are given the same way, so `{"logout":"Sign out"}` is not
/// tried: it may do that.
fn assigned_names(js: &str) -> impl Iterator<Item = String> {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"\b([A-Za-z_][A-Za-z0-9_\-]{0,63})["']?\s*[:=]\s*["']"#)
            .expect("assigned_names is a valid pattern")
    });
    re.captures_iter(js)
        .map(|found| found[1].to_string())
        .filter(|name| !crate::scanning::stored_pages::names_an_action(name))
}

/// Most links of one page that are read for parameter names, and most names.
const MAX_NAMED_LINKS: usize = 2_000;
const MAX_LINK_NAMES: usize = 64;

/// The parameters of links to `page` itself, those in comments included.
pub(super) fn link_param_names(text: &str, page: &url::Url) -> Vec<String> {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r#"(?i)\bhref\s*=\s*["']?([^"'\s<>?]*\?[^"'\s<>]{1,2048})"#)
            .expect("link_param_names is a valid pattern")
    });
    let mut names: Vec<String> = Vec::new();
    let mut read = HashSet::new();
    let links = re.captures_iter(text).filter_map(|found| found.get(1));
    for link in links.take(MAX_NAMED_LINKS) {
        if !read.insert(link.as_str()) {
            continue;
        }
        let href = crate::scanning::check_reflection::decode_html_entities(link.as_str());
        let Ok(url) = page.join(&href) else {
            continue;
        };
        if url.origin() != page.origin() || url.path() != page.path() {
            continue;
        }
        let mut fresh: Vec<String> = Vec::new();
        for (name, _) in url.query_pairs().take(MAX_LINK_NAMES) {
            let known = names.iter().chain(&fresh).any(|known| *known == name);
            if !known && (1..=64).contains(&name.len()) {
                fresh.push(name.into_owned());
            }
        }
        if fresh.is_empty() || crate::scanning::stored_pages::acts_when_loaded(&url) {
            continue;
        }
        names.append(&mut fresh);
        if names.len() >= MAX_LINK_NAMES {
            names.truncate(MAX_LINK_NAMES);
            break;
        }
    }
    names
}

/// Candidate names of a page.
pub(super) struct DomNames {
    /// `<input>` id/name values first, then names the page's JavaScript
    /// references (see [`js_param_candidates`]), in document order. Order
    /// matters: the result is truncated by `cap_dom_params`, which keeps the
    /// front, so a JS-heavy page can never evict an input name; and a hash-order
    /// set made the kept subset differ from run to run.
    pub(super) stated: Vec<String>,
    /// Those of links to the page and of strings in its scripts.
    pub(super) guessed: Vec<String>,
}

/// The names in `text`, which `page` answered with. The `scraper::Html` (which is
/// `!Send`) stays inside this function.
pub(super) fn dom_candidate_names(text: &str, page: &url::Url) -> DomNames {
    let document = crate::utils::html::parse_document_bounded(text);
    let selector = selectors::input_with_id_or_name();
    let mut seen: HashSet<String> = HashSet::new();
    let mut stated = Vec::new();
    for element in document.select(selector) {
        for attr in [element.value().attr("id"), element.value().attr("name")]
            .into_iter()
            .flatten()
        {
            if seen.insert(attr.to_string()) {
                stated.push(attr.to_string());
            }
        }
    }
    let scripts = crate::scanning::ast_integration::js_blocks_from_document(&document);
    for name in scripts.iter().flat_map(|js| js_param_candidates(js)) {
        if seen.insert(name.clone()) {
            stated.push(name);
        }
    }
    let mut guessed = link_param_names(text, page);
    guessed.retain(|name| seen.insert(name.clone()));
    let assigned = scripts.iter().flat_map(|js| assigned_names(js));
    // As noisy as a bundle.
    guessed.extend(
        assigned
            .filter(|name| seen.insert(name.clone()))
            .take(MAX_BUNDLE_MINING_PARAMS),
    );
    DomNames { stated, guessed }
}

pub async fn probe_response_id_params(
    target: &Target,
    args: &EngineOptions,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
    pb: Option<ShimmerSpinner>,
) {
    let client = target.build_client_or_default();
    let preexisting = snapshot_param_slots(&reflection_params).await;

    // The base HTML. The copy form discovery shared is fine for candidate
    // names, but it predates the dictionary miner's whole bucket run, so it is
    // not used as this miner's baseline sample: calibration takes fresh ones.
    // Without a usable shared copy, fetch it here and keep the old shortcut —
    // that response is a free first baseline sample for the bucket engine.
    let (base, fresh) = match crate::parameter_analysis::cached_base_response() {
        Some(base) if !base.is_server_error() => (base, false),
        _ => match crate::parameter_analysis::fetch_base_response(target).await {
            Some(base) => (base, true),
            None => return,
        },
    };
    if base.is_server_error() {
        return;
    }
    let status = base.status;
    let location = base.location.clone();
    let text = base.body.as_str();

    // Scope the scraper::Html (which is !Send) strictly to this block so the
    // owned candidate list is all that crosses the subsequent async engine.
    let DomNames {
        stated: mut params_to_check,
        mut guessed,
    } = dom_candidate_names(text, &target.url);
    append_bundle_names(&mut params_to_check, &target.bundle_param_names);

    // Cap the DOM candidate set so a hostile/huge response body cannot fan
    // out into one task/request per attribute. Bucketing then bounds the live
    // task count again while retaining the full capped candidate surface.
    let (params_to_check, capped_from) = cap_dom_params(params_to_check);
    if let Some(original) = capped_from
        && !args.silence
    {
        crate::ceprintln!(
            "[mining] DOM candidate params capped to {} (from {}); reduce reflected fields or use --skip-mining",
            MAX_DOM_MINING_PARAMS,
            original
        );
    }

    guessed.truncate(MAX_DOM_MINING_PARAMS.saturating_sub(params_to_check.len()));

    let baseline = fresh.then(|| QueryBaseline::from_response(status, text, location.as_deref()));
    let query_ctx = QueryMiningContext {
        target,
        args,
        reflection_params,
        semaphore,
        pb,
        client,
    };
    let candidates = QueryCandidates {
        names: params_to_check,
        guessed,
    };
    probe_query_candidates(&query_ctx, candidates, preexisting, "DOM", baseline).await;
}
