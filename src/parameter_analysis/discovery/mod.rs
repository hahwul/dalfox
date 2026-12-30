//! # Stage 1: Discovery
//!
//! Identifies which parameters reflect user input in the HTTP response.
//!
//! **Input:** `Target` (URL, method, headers, cookies) + `EngineOptions` flags.
//!
//! **Output:** Appends `Param` entries to the shared `reflection_params` list.
//! Each `Param` carries:
//! - `name`, `value`, `location` (Query/Body/Header/Path/Fragment)
//! - `valid_specials` / `invalid_specials` — **naive** classification based on
//!   whether the character already appears in the response body (not yet
//!   actively probed).
//! - `injection_context` — **naive** guess from surrounding HTML/JS context.
//! - `pre_encoding` — `None` at this stage (set later in Stage 3).
//!
//! **Side effects:** HTTP requests (one per parameter per location type; the
//! common-header sweep shares requests).
//! Respects `--skip-discovery`, `--skip-reflection-header`, etc.

use crate::engine_options::EngineOptions;
use crate::parameter_analysis::{
    Location, PROBE_CHUNK, Param, ReflectionAnalysis, extend_with_joined, join_full_chunk,
};
use crate::scanning::url_inject::build_injected_url;
use crate::target_parser::Target;
use futures::StreamExt;
use std::sync::{Arc, OnceLock};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::{Duration, sleep};

use crate::scanning::selectors;

/// Cached regex for detecting JSON.stringify patterns in JavaScript source.
fn json_stringify_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"JSON\.stringify\(\s*\{([^}]+)\}\s*\)"#)
            .expect("json_stringify_regex is a valid pattern")
    })
}

/// Cached regex for extracting key names from JSON-like object literals.
fn json_key_regex() -> &'static regex::Regex {
    static RE: OnceLock<regex::Regex> = OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"["']?(\w+)["']?\s*:"#).expect("json_key_regex is a valid pattern")
    })
}

/// Names the operator explicitly targeted with `-p name:<wanted>` (e.g.
/// `-p Referer:header`, `-p sid:cookie`, `-p file:multipart`). These are
/// explicit injection points, so callers probe them even when the matching
/// `--skip-reflection-*` sweep (or the mining phase) is disabled — mirroring
/// how `-d` body params are honored under `--skip-mining`.
pub(crate) fn explicit_param_names(param_specs: &[String], wanted: &str) -> Vec<String> {
    param_specs
        .iter()
        .filter_map(|spec| {
            // Parse "name:type" the same way `filter_params` does (parts[0] /
            // parts[1]) so the two never disagree on what was targeted.
            let parts: Vec<&str> = spec.split(':').collect();
            match parts.as_slice() {
                [name, ty, ..] if *ty == wanted && !name.is_empty() => Some(name.to_string()),
                _ => None,
            }
        })
        .collect()
}

pub async fn check_discovery(
    target: &mut Target,
    args: &EngineOptions,
    reflection_params: Arc<Mutex<Vec<Param>>>,
    semaphore: Arc<Semaphore>,
) {
    if !args.skip_discovery {
        // These look at places that have nothing to do with each other, so none waits for the
        // answers of another. What they find is put together in this order.
        let found: [Arc<Mutex<Vec<Param>>>; 5] = Default::default();
        let [query, names, headers, cookies, segments] = found.each_ref().map(Arc::clone);
        let path = async {
            // Path discovery (respects --skip-reflection-path)
            if !args.skip_reflection_path {
                check_path_discovery(target, segments, semaphore.clone()).await;
            }
        };
        // The header/cookie reflection *sweeps* are gated by
        // `--skip-reflection-header` / `--skip-reflection-cookie`, but a
        // header/cookie named explicitly via `-p name:header` / `:cookie` is an
        // explicit injection point and is probed regardless. That gating now
        // lives inside each function (see `explicit_param_names`).
        tokio::join!(
            Box::pin(check_query_discovery(target, query, semaphore.clone())),
            Box::pin(query::check_query_names(target, names, semaphore.clone())),
            Box::pin(check_header_discovery(
                target,
                args,
                headers,
                semaphore.clone()
            )),
            Box::pin(check_cookie_discovery(
                target,
                args,
                cookies,
                semaphore.clone()
            )),
            Box::pin(path),
        );
        for found in found {
            let mut found = found.lock().await;
            reflection_params.lock().await.append(&mut found);
        }
        // Form discovery: parse HTML forms and test POST parameters
        check_form_discovery_with(target, args, reflection_params.clone(), semaphore.clone()).await;
        // Fragment discovery: extract params from URL hash fragments (client-side only)
        check_fragment_discovery(target, reflection_params.clone()).await;
    }
    // Each `check_*_discovery` extends `reflection_params` independently,
    // so a URL like `/search.jsp?query=…` whose response also embeds
    // `<form><input name="query">` lands the same (name, location) twice
    // — once from `check_query_discovery`, once from
    // `check_form_discovery_with`. Without dedup we'd double the scan cost
    // and double every POC line. Collapse here before handing the list
    // to the scanner.
    {
        let mut guard = reflection_params.lock().await;
        dedupe_reflection_params(&mut guard, &target.url);
        Box::pin(keep_what_shows_itself(target, args, &mut guard, &semaphore)).await;
    }
    target.reflection_params = reflection_params.lock().await.clone();
}

/// The page of the target's own request, under a permit of `semaphore`.
async fn paced_base_response(
    target: &Target,
    semaphore: &Semaphore,
) -> Option<Arc<crate::parameter_analysis::BaseResponse>> {
    let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let base = crate::parameter_analysis::fetch_base_response(target).await;
    if target.delay > 0 {
        sleep(Duration::from_millis(target.delay)).await;
    }
    base
}

/// Leave out of `params` what only another one of them shows. A page with the last `Referer`
/// on it, or with the latest searches, has the marker in the answer to every request, and all
/// probes seem to come back. Costs nothing on another page, as the mining needs the page of
/// the plain request as well. On such a page it costs one for each, with a value that nothing
/// else sends.
async fn keep_what_shows_itself(
    target: &Target,
    args: &EngineOptions,
    params: &mut Vec<Param>,
    semaphore: &Arc<Semaphore>,
) {
    use crate::encoding::pre_encoding::apply_param_encoding;
    const AT_ONCE: usize = 8;

    if params.len() < 2 {
        return;
    }
    let shows = |base: &crate::parameter_analysis::BaseResponse, value: &str| {
        let has = |text: &str| text.to_ascii_lowercase().contains(value);
        has(&base.body) || base.location.as_deref().is_some_and(has)
    };
    let marker = crate::scanning::markers::open_marker();
    let plain = match crate::parameter_analysis::cached_base_response() {
        Some(plain) => Some(plain),
        None => {
            let plain = paced_base_response(target, semaphore).await;
            plain.inspect(crate::parameter_analysis::keep_base_response)
        }
    };
    let Some(plain) = plain.filter(|plain| shows(plain, marker)) else {
        return;
    };
    target.session.set_shows_others();
    let status = plain.status;
    let client = target.build_client_or_default();
    let ask = |param: Param| {
        let client = client.clone();
        async move {
            let id = crate::utils::make_scan_id(&format!("{}{:?}", param.name, param.location));
            let value: String = "dlx".chars().chain(id.chars().rev().take(16)).collect();
            let sent = apply_param_encoding(&value, &param);
            let has_trouble = |answer: u16| matches!(answer, 0 | 429 | 500..) && answer != status;
            let mut tries = 0;
            let answer = loop {
                let permit = semaphore.acquire().await.expect("acquire semaphore permit");
                let answer = crate::parameter_analysis::send_probe_request_detailed(
                    &client, target, &param, &sent,
                );
                let answer = answer.await;
                drop(permit);
                tries += 1;
                if tries > 2 || !has_trouble(answer.status) {
                    break answer;
                }
                tokio::time::sleep(std::time::Duration::from_millis(300 * tries)).await;
            };
            // The server had trouble with something else.
            let has_trouble = has_trouble(answer.status);
            let text = answer.text.unwrap_or_default();
            let mut is_shown = text.to_ascii_lowercase().contains(&value);
            // A page that stores it may show it in the next answer only.
            if !is_shown && args.sxss {
                let next = paced_base_response(target, semaphore).await;
                is_shown = next.is_some_and(|next| shows(&next, &value));
            }
            if !is_shown && !has_trouble {
                crate::dbg_log!("param {}: shows what another one sent", param.name);
            }
            (is_shown || has_trouble).then_some(param)
        }
    };
    let at_once = if args.sxss { 1 } else { AT_ONCE };
    let asked = futures::stream::iter(std::mem::take(params)).map(ask);
    let kept: Vec<Option<Param>> = asked.buffered(at_once).collect().await;
    params.extend(kept.into_iter().flatten());
    crate::parameter_analysis::forget_base_response();
}

/// Collapse duplicate `Param` entries that share the same identity
/// (name, location, effective wire name, pre-encoding pipeline, and
/// header-versus-cookie identity). When two entries describe the same wire
/// slot, merge their metadata in place: keep the entry with the richer
/// `injection_context` / `valid_specials` / `invalid_specials` /
/// `framework_sink`, and union
/// the special-character sets so later payload generation sees the
/// widest valid surface either probe observed.
///
/// These fields are the smallest set that meaningfully distinguishes one
/// injection point from another at scan time — same name in a query vs body
/// slot, in a header vs cookie, or at two different form-action paths, is two
/// different sinks, but two pushes of `?query=` from the URL and from a
/// `<form>` that sends the same request are not. Where a form sends another one,
/// [`fold_alike`] decides once both are probed.
pub(crate) fn dedupe_reflection_params(params: &mut Vec<Param>, target_url: &url::Url) {
    use std::collections::HashMap;

    if params.len() <= 1 {
        return;
    }

    // What the page's own URL or body already shows to be reflected: a form that
    // posts the same name back there is the same slot.
    let own: std::collections::HashSet<(String, String)> = params
        .iter()
        .filter(|p| p.form_action_url.is_none())
        .map(|p| (format!("{:?}", p.location), p.effective_wire_name().into()))
        .collect();

    let key_of = |p: &Param| -> String {
        let pipe = p
            .pre_encoding_pipeline
            .as_ref()
            .map(|p| format!("{:?}", p))
            .unwrap_or_default();
        // Probed endpoint: a field found through a form is sent to the form's
        // action, not the page. Same name at two endpoints is two sinks; a bare
        // query param and a form that posts back to the same path are one.
        // A form action's own query counts too (`/index.php?page=search` vs
        // `?page=profile` route to different handlers). The page URL's query
        // does not: there it is sibling params, not routing.
        let endpoint = crate::scanning::url_inject::effective_query_base(target_url, p);
        // The other fields of the form are told apart as when the page is read, see
        // `SeenForms`: their values differ in a token at least.
        let mut fields = form_fields(p);
        let mut route: Vec<(String, String)> = if p.form_action_url.is_some() {
            endpoint
                .query_pairs()
                .filter(|(k, _)| *k != p.effective_wire_name() && !fields.contains_key(&**k))
                .map(|(k, v)| (k.into_owned(), v.into_owned()))
                .collect()
        } else {
            Vec::new()
        };
        let is_query = p.location == Location::Query;
        let is_own = endpoint.path() == target_url.path()
            && own.contains(&(format!("{:?}", p.location), p.effective_wire_name().into()))
            && (!is_query || query_beside(&endpoint, p) == query_beside(target_url, p));
        if is_own {
            fields.clear();
            if is_query {
                route.clear();
            }
        }
        route.sort();
        format!(
            "{}|{:?}|{}|{}|{:?}|{}|{:?}|{fields:?}|{is_own}",
            p.name,
            p.location,
            p.effective_wire_name(),
            pipe,
            p.is_cookie,
            endpoint.path(),
            route
        )
    };

    // First pass: collect indexes per key so we can merge metadata into
    // the canonical entry (the first occurrence) before discarding the
    // rest. Using stable ordering by index keeps deterministic output.
    // Key -> slot in `keep`. A map rather than a set plus a linear search for
    // the slot, which rebuilt the key of every kept entry for each duplicate
    // (O(unique × duplicates)).
    let mut slot_of: HashMap<String, usize> = HashMap::with_capacity(params.len());
    let mut keep: Vec<usize> = Vec::with_capacity(params.len());
    let mut merge_into: Vec<Vec<usize>> = Vec::with_capacity(params.len());

    for (idx, p) in params.iter().enumerate() {
        match slot_of.entry(key_of(p)) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(keep.len());
                keep.push(idx);
                merge_into.push(Vec::new());
            }
            std::collections::hash_map::Entry::Occupied(entry) => {
                merge_into[*entry.get()].push(idx);
            }
        }
    }

    if keep.len() == params.len() {
        return; // no duplicates
    }

    // Materialise the merged set out-of-place to keep borrow scopes
    // simple while we touch multiple indexes.
    let mut merged: Vec<Param> = Vec::with_capacity(keep.len());
    for (slot, &canonical_idx) in keep.iter().enumerate() {
        let mut base = params[canonical_idx].clone();
        for &dup_idx in &merge_into[slot] {
            let other = &params[dup_idx];
            if base.injection_context.is_none() && other.injection_context.is_some() {
                base.injection_context = other.injection_context.clone();
            }
            // Keep the observed-prefix JS breakout (#1073) when only one probe
            // landed inside a `<script>`, mirroring the injection_context merge
            // above so the per-parameter carrier survives dedup.
            if base.js_breakout.is_none() && other.js_breakout.is_some() {
                base.js_breakout = other.js_breakout.clone();
            }
            if base.script_uses.is_empty() {
                base.script_uses = other.script_uses.clone();
                // It is for a value of which no use is known.
                let page = base.plain_page.take().or(other.plain_page.clone());
                base.plain_page = page.filter(|_| base.script_uses.is_empty());
            }
            if other.in_js_exec_sink {
                base.in_js_exec_sink = true;
            }
            if base.framework_sink.is_none() && other.framework_sink.is_some() {
                base.framework_sink = other.framework_sink.clone();
            }
            if base.pre_encoding.is_none() && other.pre_encoding.is_some() {
                base.pre_encoding = other.pre_encoding.clone();
            }
            if base.form_action_url.is_none() && other.form_action_url.is_some() {
                base.form_action_url = other.form_action_url.clone();
                base.form_fields = other.form_fields.clone();
                base.form = other.form.clone();
            }
            if base.form_origin_url.is_none() && other.form_origin_url.is_some() {
                base.form_origin_url = other.form_origin_url.clone();
            }
            // Union the special-char sets: a char marked valid by
            // either probe should stay valid; a char marked invalid by
            // both stays invalid. The discovery probes are noisy so
            // taking the wider valid set lets the payload generator
            // exercise everything either run could land.
            base.valid_specials =
                merge_char_sets(base.valid_specials.take(), other.valid_specials.clone());
            base.invalid_specials =
                intersect_char_sets(base.invalid_specials.take(), other.invalid_specials.clone());
        }
        merged.push(base);
    }
    *params = merged;
}

/// What `url` asks for besides `param`.
fn query_beside(url: &url::Url, param: &Param) -> std::collections::BTreeSet<(String, String)> {
    url.query_pairs()
        .filter(|(name, _)| *name != param.effective_wire_name())
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect()
}

/// Drop the query parameters of a form where the probe shows no difference to the
/// page's own parameter or to an earlier form with the same address, nor its page a
/// place or a script that the other one has not.
///
/// A browser replaces the page's query with the form's: `?q=1&page=2` and the form's
/// `?q=1` may show the value in different places, so each is probed. There can be a
/// form per filter of a shop, so those alike must not each get a scan.
pub(crate) fn fold_alike(params: &mut Vec<Param>, target_url: &url::Url) {
    use std::collections::{BTreeSet, HashMap};

    let address_of = |p: &Param| {
        let mut url = crate::scanning::url_inject::effective_query_base(target_url, p);
        // The page's own may have been found through a form that sends the same.
        let is_own =
            url.path() == target_url.path() && query_beside(&url, p) == query_beside(target_url, p);
        url.set_query(None);
        (is_own, url)
    };
    let mut seen: HashMap<(url::Url, String), Vec<Arc<BTreeSet<u64>>>> = HashMap::new();
    for p in params.iter().filter(|p| p.location == Location::Query) {
        if let (true, url) = address_of(p) {
            let alike = seen.entry((url, probed_as(p))).or_default();
            alike.push(p.page_traits.clone().unwrap_or_default());
        }
    }
    params.retain(|p| {
        if p.location != Location::Query || !p.marker_echoed {
            return true;
        }
        let (is_own, url) = address_of(p);
        if is_own {
            return true;
        }
        let page = p.page_traits.clone().unwrap_or_default();
        let alike = seen.entry((url, probed_as(p))).or_default();
        let is_new = !alike.iter().any(|other| page.is_subset(other));
        if is_new {
            alike.push(page);
        }
        is_new
    });
}

/// Leave only one of the `params` that are the same field of several items in the JSON `body`,
/// if they stand in the same place of the page: a list of any length has one template.
pub(crate) fn fold_items(params: &mut Vec<Param>, body: &serde_json::Value) {
    let mut seen = std::collections::HashSet::new();
    params.retain(|param| {
        let of_all_items = (param.location == Location::JsonBody)
            .then(|| crate::utils::json::name_in_all_items(body, &param.name))
            .flatten();
        of_all_items.is_none_or(|name| {
            let named = Param {
                name,
                ..param.clone()
            };
            let is_new = seen.insert((probed_as(&named), param.page_traits.clone()));
            if !is_new {
                crate::dbg_log!("param {}: another item is shown alike", param.name);
            }
            is_new
        })
    });
}

/// All that the probes found out about `param` and that decides what is sent for it.
fn probed_as(param: &Param) -> String {
    let mut sealed = param.sealed;
    // How often the page shows the value makes no difference.
    sealed.copies = sealed.copies.min(1);
    let probed = Param {
        sealed,
        value: String::new(),
        form_action_url: None,
        form_origin_url: None,
        form: None,
        form_fields: None,
        cookies: None,
        page_traits: None,
        reflected_markup: None,
        free_text: false,
        ..param.clone()
    };
    format!("{probed:?}")
}

/// The names in [`Param::form_fields`], with the value where it can say what the
/// form is for, and else with whether there is one: an empty field may be why a
/// form is not taken. That of `param` itself is replaced by the payload.
fn form_fields(param: &Param) -> std::collections::BTreeMap<String, String> {
    let Some(fields) = param.form_fields.as_deref() else {
        return Default::default();
    };
    let purpose = |(name, value): (String, String)| {
        let value = match value {
            _ if name == param.name => String::new(),
            value if value.is_empty() || is_purpose(&value) => value,
            _ => "*".to_string(),
        };
        (name, value)
    };
    if param.location == Location::JsonBody {
        let object: Option<serde_json::Map<_, _>> = serde_json::from_str(fields).ok();
        let fields = object.into_iter().flatten();
        return fields
            .map(|(name, value)| purpose((name, value.as_str().unwrap_or("").to_string())))
            .collect();
    }
    url::form_urlencoded::parse(fields.as_bytes())
        .into_owned()
        .map(purpose)
        .collect()
}

fn merge_char_sets(a: Option<Vec<char>>, b: Option<Vec<char>>) -> Option<Vec<char>> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(mut a), Some(b)) => {
            for c in b {
                if !a.contains(&c) {
                    a.push(c);
                }
            }
            Some(a)
        }
    }
}

fn intersect_char_sets(a: Option<Vec<char>>, b: Option<Vec<char>>) -> Option<Vec<char>> {
    match (a, b) {
        (None, x) | (x, None) => x,
        (Some(a), Some(b)) => Some(a.into_iter().filter(|c| b.contains(c)).collect()),
    }
}

mod cookie;
mod form;
mod fragment;
mod header;
mod path;
mod query;

use cookie::*;
use form::*;
pub(crate) use form::{
    SeenForms, control_value, encode_pairs, is_left_out, logs_out, submit_button,
};
use fragment::*;
use header::*;
use path::*;
use query::*;

#[cfg(test)]
mod tests;
