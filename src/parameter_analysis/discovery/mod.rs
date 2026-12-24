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
        check_query_discovery(target, reflection_params.clone(), semaphore.clone()).await;
        // The header/cookie reflection *sweeps* are gated by
        // `--skip-reflection-header` / `--skip-reflection-cookie`, but a
        // header/cookie named explicitly via `-p name:header` / `:cookie` is an
        // explicit injection point and is probed regardless. That gating now
        // lives inside each function (see `explicit_param_names`).
        check_header_discovery(target, args, reflection_params.clone(), semaphore.clone()).await;
        check_cookie_discovery(target, args, reflection_params.clone(), semaphore.clone()).await;
        // Path discovery (respects --skip-reflection-path)
        if !args.skip_reflection_path {
            check_path_discovery(target, reflection_params.clone(), semaphore.clone()).await;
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
    }
    target.reflection_params = reflection_params.lock().await.clone();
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
/// `<form>` echo posting back to the same path are not. That one is sent as the page
/// was asked for, with the fields the form adds.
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

    // What the first form with such a slot adds to the page's query. One slot takes
    // the fields of one form.
    let mut added: HashMap<String, std::collections::BTreeMap<String, String>> = HashMap::new();
    let mut key_of = |p: &Param| -> String {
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
        if endpoint.path() == target_url.path()
            && own.contains(&(format!("{:?}", p.location), p.effective_wire_name().into()))
            && (p.location != Location::Query
                || added_fields(&fields, p, target_url).is_some_and(|new| {
                    let name = p.effective_wire_name().to_string();
                    new.is_empty() || *added.entry(name).or_insert_with(|| new.clone()) == new
                }))
        {
            fields.clear();
        }
        route.sort();
        format!(
            "{}|{:?}|{}|{}|{:?}|{}|{:?}|{fields:?}",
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
        let same = || std::iter::once(&canonical_idx).chain(&merge_into[slot]);
        if base.location == Location::Query && same().any(|&i| params[i].form_action_url.is_none())
        {
            // A browser drops the page's query for the form's, but `view=list` may be
            // what makes the page show the value.
            let added = same().find_map(|&i| query_to_add(&params[i], target_url));
            base.form_action_url = added.as_ref().map(|_| target_url.to_string());
            base.form_fields = added;
        }
        merged.push(base);
    }
    *params = merged;
}

/// Those of the `fields` of a form that the page's own query has not. `None` if the
/// form asks the page for something else than that query does.
fn added_fields(
    fields: &std::collections::BTreeMap<String, String>,
    param: &Param,
    target_url: &url::Url,
) -> Option<std::collections::BTreeMap<String, String>> {
    let own: std::collections::HashMap<_, _> = target_url.query_pairs().collect();
    let mut added = fields.clone();
    added.remove(param.effective_wire_name());
    for (name, value) in own {
        let same = |new: String| !is_purpose(&new) || new == value;
        if !added.remove(&*name).is_none_or(same) {
            return None;
        }
    }
    Some(added)
}

/// What the form of `param` adds to the page's own query, encoded.
fn query_to_add(param: &Param, target_url: &url::Url) -> Option<Arc<str>> {
    let own: std::collections::HashSet<_> = target_url.query_pairs().map(|(n, _)| n).collect();
    let fields: Vec<(String, String)> =
        url::form_urlencoded::parse(param.form_fields.as_deref()?.as_bytes())
            .filter(|(name, _)| *name != param.effective_wire_name() && !own.contains(name))
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
    let pairs = fields.iter().map(|(n, v)| (n.as_str(), v.as_str()));
    Some(encode_pairs(pairs))
        .filter(|query| !query.is_empty())
        .map(Arc::from)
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
pub(crate) use form::{SeenForms, control_value, encode_pairs, logs_out};
use fragment::*;
use header::*;
use path::*;
use query::*;

#[cfg(test)]
mod tests;
