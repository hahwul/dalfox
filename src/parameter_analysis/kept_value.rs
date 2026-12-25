//! Parameters that are reflected only while their value looks right.
//!
//! Discovery replaces the whole value with a marker. A page that checks the
//! value first (`preg_match('/^\d+/', $id)`, "starts with http", "contains an
//! `@`") answers that with an error page, and the parameter never enters the
//! scan. Such a check seldom looks at the whole value, so the marker is sent
//! once more next to the value the request came with. If it comes back then,
//! every payload is sent with that value beside it.

use super::*;
use crate::encoding::pipeline::{EncodingPipeline, EncodingStep};
use crate::encoding::pre_encoding::apply_param_encoding;
use std::collections::{HashMap, HashSet};

/// Longer values are tokens and documents, not something a page checks by shape.
const MAX_VALUE_LEN: usize = 256;

/// Most parameters looked at per target.
const MAX_PARAMS: usize = 100;

/// Add the parameters of the request whose value the page checks to `params`.
///
/// Costs two requests (an address: three) for each parameter that discovery did
/// not find although the page shows its value, and one for a form body.
pub(super) async fn probe_checked_params(
    target: &Target,
    args: &EngineOptions,
    params: &Mutex<Vec<Param>>,
    semaphore: &Arc<Semaphore>,
) {
    // A stored value shows up on another page than the one that checks it.
    if args.skip_discovery || args.sxss {
        return;
    }
    let candidates = candidates(target, args, &params.lock().await);
    if candidates.is_empty() {
        return;
    }
    let asks = |location: Location| {
        candidates
            .iter()
            .find(move |c| c.must_show && c.param.location == location)
    };
    let page = match cached_base_response() {
        Some(page) => Some(page),
        None if asks(Location::Query).is_some() => base_response(target).await,
        None => None,
    };
    // The answer to the form as it came. The base page may be the answer to a
    // GET without it.
    let answer = match asks(Location::Body) {
        Some(Candidate { param, .. }) => {
            let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
            let client = target.build_client_or_default();
            send_probe_request_detailed(&client, target, param, &param.value)
                .await
                .text
        }
        None => None,
    };
    let shown = |param: &Param| {
        let page = match param.location {
            Location::Body => answer.as_deref(),
            _ => page.as_ref().map(|page| &*page.body),
        };
        page.is_some_and(|page| shows(page, &param.value))
    };
    let shared = Arc::new(target.clone());
    let mut handles = Vec::new();
    for Candidate { param, must_show } in candidates {
        if must_show {
            // Reads the whole page. The request sets how many values there are
            // and the target how long the page is, so let a cancel or the scan
            // budget in between two of them.
            tokio::task::yield_now().await;
            if !shown(&param) {
                continue;
            }
        }
        let (target, semaphore) = (shared.clone(), semaphore.clone());
        handles.push(tokio::spawn(crate::with_job_scopes(
            crate::JobScopes::capture(),
            async move { find_wrapping(&target, param, &semaphore).await },
        )));
        if handles.len() == MAX_PARAMS {
            break;
        }
    }
    for handle in handles {
        if let Ok(Some(found)) = handle.await {
            crate::dbg_log!("param {}: reflected only next to a valid value", found.name);
            let mut params = params.lock().await;
            params.retain(|p| {
                !((only_digits_came_back(p) || never_came_back(p))
                    && p.name == found.name
                    && p.location == found.location
                    && asks_the_page(&shared, p))
            });
            params.push(found);
        }
    }
}

struct Candidate {
    /// `value` is what the page is assumed to accept.
    param: Param,
    /// Ask only if the untouched page shows the value.
    must_show: bool,
}

/// Discovery found this query parameter with its digits-only marker: either
/// letters are removed, or the value has to start with a number.
pub(super) fn only_digits_came_back(p: &Param) -> bool {
    p.location == Location::Query
        && matches!(&p.injection_context, Some(ctx) if *ctx != InjectionContext::AttributeUrl(None))
        && p.valid_specials.is_none()
        && p.invalid_specials.is_none()
        && p.pre_encoding.is_none()
        && p.pre_encoding_pipeline.is_none()
}

/// Mining kept this query parameter because the page changed with its marker,
/// which did not come back: what a page that checks the value does too.
fn never_came_back(p: &Param) -> bool {
    p.location == Location::Query
        && p.injection_context.is_none()
        && p.valid_specials.is_none()
        && p.invalid_specials.is_none()
        && p.pre_encoding.is_none()
        && p.pre_encoding_pipeline.is_none()
}

/// A field of the same name may be in a form that leads to another page.
fn asks_the_page(target: &Target, p: &Param) -> bool {
    p.location != Location::Query
        || crate::scanning::url_inject::effective_query_base(&target.url, p).path()
            == target.url.path()
}

fn candidates(target: &Target, args: &EngineOptions, found: &[Param]) -> Vec<Candidate> {
    let query = target
        .url
        .query_pairs()
        .map(|(name, value)| (name.into_owned(), value.into_owned(), Location::Query));
    let form = target.data.as_deref().filter(|data| {
        !target.multipart && data.contains('=') && !data.trim_start().starts_with(['{', '[', '<'])
    });
    let body = form
        .into_iter()
        .flat_map(|data| url::form_urlencoded::parse(data.as_bytes()))
        .map(|(name, value)| (name.into_owned(), value.into_owned(), Location::Body));
    // Sets and a map: a request can carry 100,000 names, and nothing here awaits.
    let names = |specs: &[String]| -> HashSet<String> {
        specs
            .iter()
            .flat_map(|spec| [spec.as_str(), spec.split(':').next().unwrap_or(spec)])
            .map(str::to_string)
            .collect()
    };
    let (wanted, ignored) = (names(&args.param), names(&args.ignore_param));
    // Whether every parameter found in a slot had only its digits come back.
    let mut known: HashMap<(&str, &Location), bool> = HashMap::new();
    for p in found
        .iter()
        .filter(|p| !never_came_back(p) && asks_the_page(target, p))
    {
        *known
            .entry((p.effective_wire_name(), &p.location))
            .or_insert(true) &= only_digits_came_back(p);
    }

    let data_form = target.session.data_form();
    // The value it came with is spent.
    let is_token = |name: &str| data_form.is_some_and(|form| form.is_token(name));

    let mut seen = HashSet::new();
    let mut out: Vec<Candidate> = Vec::new();
    for (name, value, location) in query.chain(body) {
        if (!wanted.is_empty() && !wanted.contains(&name))
            || ignored.contains(&name)
            || value.len() > MAX_VALUE_LEN
            || location == Location::Body && is_token(&name)
            || seen.contains(&(name.clone(), location.clone()))
        {
            continue;
        }
        let digits = match known.get(&(name.as_str(), &location)) {
            Some(false) => continue,
            digits => digits.is_some(),
        };
        let (value, must_show) = if digits {
            let number = value.starts_with(|c: char| c.is_ascii_digit());
            (if number { value } else { "1".to_string() }, false)
        } else if value.is_empty() {
            match sample_for(&name) {
                Some(sample) => (sample.to_string(), false),
                None => continue,
            }
        } else {
            (value, true)
        };
        seen.insert((name.clone(), location.clone()));
        out.push(Candidate {
            // For the token and session that go with the operator's body.
            param: Param {
                form: data_form.cloned(),
                ..Param::new(name, value, location)
            },
            must_show,
        });
    }
    out
}

/// A value for an empty form field, by its `type` or its name.
pub(super) fn sample_for_field(input_type: &str, name: &str) -> Option<&'static str> {
    match input_type.to_ascii_lowercase().as_str() {
        "email" => Some("a@example.com"),
        "url" => Some("http://example.com/"),
        "number" | "range" | "tel" => Some("1"),
        "date" => Some("2024-01-01"),
        _ => sample_for(name),
    }
}

/// A value for an empty parameter whose name says what belongs in it.
fn sample_for(name: &str) -> Option<&'static str> {
    let name = name.to_ascii_lowercase();
    if name.contains("mail") {
        Some("a@example.com")
    } else if ["url", "uri", "link", "website"]
        .iter()
        .any(|word| name.contains(word))
    {
        Some("http://example.com/")
    } else {
        None
    }
}

/// Whether `page` holds `value`, `&` possibly written as `&amp;`, and not as a part of a
/// longer word: `1` is somewhere in every page.
fn shows(page: &str, value: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let holds = |value: &str| {
        page.match_indices(value).any(|(at, _)| {
            !word(page[..at].chars().next_back()) && !word(page[at + value.len()..].chars().next())
        })
    };
    if holds(value) {
        return true;
    }
    value.contains('&') && holds(&value.replace('&', "&amp;"))
}

/// `param` with every payload sent between `prefix` and `suffix`.
fn wrapped(param: &Param, prefix: &str, suffix: &str) -> Param {
    Param {
        pre_encoding_pipeline: Some(EncodingPipeline::new(vec![EncodingStep::Splice {
            prefix: prefix.to_string(),
            suffix: suffix.to_string(),
        }])),
        ..param.clone()
    }
}

/// The start of a `javascript:` URL on `host`, after which a line of script
/// starts: `//host/` is a comment, and the browser decodes the `%0a` that ends it.
/// A line feed as such would be dropped from the URL, so the server has to be
/// given `%0a`, and in a query that is `%250a`.
fn script_line_of_host(param: &Param, host: &str) -> String {
    let line_feed = match param.location {
        Location::Query => "%250a",
        _ => "%0a",
    };
    format!("javascript://{host}/{line_feed}")
}

/// The least that has to stay next to the marker for `param` to reflect it.
pub(super) async fn find_wrapping(
    target: &Target,
    param: Param,
    semaphore: &Arc<Semaphore>,
) -> Option<Param> {
    use crate::scanning::markers;
    let client = target.build_client_or_default();
    let echo = async |param: &Param, marker: &str| {
        let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
        let value = apply_param_encoding(marker, param);
        let resp = send_probe_request_detailed(&client, target, param, &value).await;
        // In `Location:` only the start of a URL matters, and that is kept.
        resp.text
            .filter(|text| !resp.redirect && markers::probe_reflected(text))
    };
    let marker = markers::bracketed_marker();

    let value = &*param.value;
    let both = wrapped(&param, value, value);
    let Some(text) = echo(&both, marker).await else {
        // The quoted local part of an address may hold any character
        // (`"<svg onload=…>"@example.com`), and PHP's own check accepts it.
        if let Some((_, domain)) = value.rsplit_once('@') {
            let quoted = wrapped(&param, "\"", &format!("\"@{domain}"));
            if let Some(text) = echo(&quoted, marker).await {
                return Some(quoted.with_reflection_analysis(&text));
            }
        }
        // Not the look of the value but its length: the whole marker is longer
        // than the shortest payloads.
        let text = echo(&param, markers::inner_marker()).await?;
        return Some(param.with_reflection_analysis(&text));
    };
    // A `javascript:` URL has to come first in the attribute.
    let context = detect_injection_context(&text);
    let ends = match context {
        InjectionContext::AttributeUrl(_) => {
            // The check may read the scheme or want a host.
            let script = format!("javascript:{marker}//");
            let host = url::Url::parse(value)
                .ok()
                .and_then(|url| Some(script_line_of_host(&param, url.host_str()?)));
            for prefix in std::iter::once(String::new()).chain(host) {
                let (probe, suffix) = if prefix.is_empty() {
                    (&*script, value)
                } else {
                    (marker, "")
                };
                let url = wrapped(&param, &prefix, suffix);
                // Every payload is sent this way from here on, so it has to be
                // where a script URL runs: not in `<img src>` or `/go?u=`.
                if let Some(text) = echo(&url, probe).await
                    && crate::scanning::live_code::starts_script_in_url(&text, marker)
                {
                    // The probe made it script; it is the whole URL.
                    return Some(Param {
                        injection_context: Some(context),
                        ..url.with_reflection_analysis(&text)
                    });
                }
            }
            [("", value), (value, "")]
        }
        _ => [(value, ""), ("", value)],
    };
    // No payload is a word, which alone would pass for the end of a host name.
    let marker = format!("{marker})");
    for (prefix, suffix) in ends {
        let one = wrapped(&param, prefix, suffix);
        if let Some(text) = echo(&one, &marker).await {
            return Some(one.with_reflection_analysis(&text));
        }
    }
    Some(both.with_reflection_analysis(&text))
}

#[cfg(test)]
mod tests;
