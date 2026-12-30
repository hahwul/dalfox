//! Targets that moved. The server answers them with a redirect to the same page at another
//! address: `/search?q=a` to `/search/?q=a`, `http:` to `https:`, `example.com` to
//! `www.example.com`, `/` to `/en/`. It answers every payload so, and none of these answers
//! shows anything, so the scan goes on at the new address.
//!
//! A redirect to another page is not followed: to the login, to another site, or to one that
//! does not get the parameters. Nor is one that only the value of the target gets: a payload
//! has a page of its own then (`?id=5` to `/shoes?id=5`, and "Unknown product" for the others).

use super::args::ScanArgs;
use super::preflight::PREFLIGHT_BODY_BYTES;
use super::session::{is_login_endpoint_url, is_login_url};
use crate::scanning::stored_pages::acts_when_loaded;
use crate::target_parser::Target;
use crate::target_parser::session::CookieJar;
use crate::utils::http::{LandingPage, fetch_landing_page};
use reqwest::header::{HeaderMap, LOCATION, SET_COOKIE};
use reqwest::{Client, StatusCode};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, MutexGuard};
use url::Url;

/// `http:` to `https:`, then to `www.`, then to `/en/`, and one more.
const MAX_MOVES: usize = 4;

/// The redirects that the targets of a run answer with.
#[derive(Debug, Default)]
pub(crate) struct Moves {
    /// The keys of all that is scanned, so that no page is scanned for two targets.
    claimed: Mutex<HashSet<String>>,
    /// By the key of the target.
    redirects: Mutex<HashMap<String, Redirect>>,
}

/// Where a target sends its visitors.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Redirect {
    pub(crate) to: Url,
    /// The page there is the one that is scanned.
    pub(crate) is_followed: bool,
}

impl Redirect {
    pub(crate) fn note(&self) -> String {
        let to = crate::utils::term::sanitize_display(self.to.as_str());
        match self.is_followed {
            true => format!("the target redirects to {to}: scanning it there"),
            false => format!(
                "the target redirects to {to}, which is not scanned; \
                 to test that page, scan its address"
            ),
        }
    }

    pub(crate) fn to_json(&self) -> serde_json::Value {
        serde_json::json!({ "location": self.to.as_str(), "followed": self.is_followed })
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Moves {
    /// For a run that scans the targets with these keys.
    pub(crate) fn of(keys: impl IntoIterator<Item = String>) -> Self {
        Self {
            claimed: Mutex::new(keys.into_iter().collect()),
            ..Self::default()
        }
    }

    pub(crate) fn redirect_of(&self, key: &str) -> Option<Redirect> {
        lock(&self.redirects).get(key).cloned()
    }

    /// Go on at the address where `page`, the answer to `target`, redirects to, and return
    /// the page there.
    pub(crate) async fn follow(
        &self,
        client: &Client,
        target: &mut Target,
        page: LandingPage,
        args: &ScanArgs,
    ) -> LandingPage {
        let first = location(&target.url, page.status, &page.headers);
        let Some(first) = first.filter(|_| !target.follow_redirects) else {
            return page;
        };
        let key = target.state_key();
        let (there, to) = chase(client, target, &page, first, args).await;
        let there = there.filter(|(there, _)| {
            there.url == target.url || lock(&self.claimed).insert(there.own_key())
        });
        let is_followed = there.is_some();
        // A form or an API may send away a visitor who only looks.
        if is_followed || is_read(target) {
            lock(&self.redirects).insert(key, Redirect { to, is_followed });
        }
        let Some((there, page)) = there else {
            return page;
        };
        target.session.keep_origin(target);
        *target = there;
        page
    }
}

/// What a redirect means for the scan.
enum Step {
    /// The page is at the address of this target.
    Moved(Box<Target>),
    /// The address is the value of a parameter, which is lost there.
    Value,
    Elsewhere,
}

/// Where the redirects end that start with the one from `target` to `to`, if the page there is
/// the same, and the last address.
async fn chase(
    client: &Client,
    target: &Target,
    page: &LandingPage,
    mut to: Url,
    args: &ScanArgs,
) -> (Option<(Target, LandingPage)>, Url) {
    let mut there: Option<(Target, LandingPage)> = None;
    for _ in 0..MAX_MOVES {
        let (from, answer) = match &there {
            Some((target, page)) => (target, page),
            None => (target, page),
        };
        if there.is_some() && to == target.url {
            break;
        }
        let next = match step(client, from, answer, &to, args).await {
            Step::Moved(next) => *next,
            Step::Value => {
                let last = there.as_ref().map_or(to, |(target, _)| target.url.clone());
                return (there, last);
            }
            Step::Elsewhere => break,
        };
        let Ok(page) = fetch_landing_page(client, &next, PREFLIGHT_BODY_BYTES, 1).await else {
            break;
        };
        match location(&next.url, page.status, &page.headers) {
            Some(further) => to = further,
            None => return (Some((next, page)), to),
        }
        there = Some((next, page));
    }
    (None, to)
}

/// Go from `from`, whose answer is `page`, to `to`.
async fn step(
    client: &Client,
    from: &Target,
    page: &LandingPage,
    to: &Url,
    args: &ScanArgs,
) -> Step {
    let mut next = from.clone();
    if *to == from.url {
        // It goes on once the cookie that it sets comes back.
        let jar = CookieJar::default();
        jar.absorb(to, to, page.headers.get_all(SET_COOKIE));
        let own = crate::utils::compose_cookie_header_excluding(&from.cookies, None);
        let Some(new) = jar.cookies_for(to, to, &own.unwrap_or_default()) else {
            return Step::Elsewhere;
        };
        let new = new.split("; ").filter_map(|cookie| cookie.split_once('='));
        next.cookies
            .extend(new.map(|(name, value)| (name.to_string(), value.to_string())));
        return Step::Moved(Box::new(next));
    }
    let becomes = |is_one: fn(&Url) -> bool| is_one(to) && !is_one(&from.url);
    if !is_in_scope(args, &from.url, to)
        || becomes(acts_when_loaded)
        || becomes(|url| is_login_endpoint_url(url.as_str()))
    {
        return Step::Elsewhere;
    }
    next.url = to.clone();
    let path = |url: &Url| url.path().trim_end_matches('/').to_string();
    let is_canonical = path(&from.url) == path(to) && from.url.query() == to.query();
    if !is_read(from) {
        // The page was read, but it is the submission that is scanned. An address for
        // one is an address for the other only if no more than its form changed.
        let is_repeated = matches!(page.status.as_u16(), 307 | 308);
        return match is_canonical && (is_repeated || from.url.origin() != to.origin()) {
            true => Step::Moved(Box::new(next)),
            false => Step::Elsewhere,
        };
    }
    if is_canonical {
        return Step::Moved(Box::new(next));
    }
    ask(client, from, next, args).await
}

/// Whether all that is sent for `target` only asks for the page.
fn is_read(target: &Target) -> bool {
    target.data.is_none() && matches!(target.method.as_str(), "GET" | "HEAD")
}

/// Where a redirect from `from` leads.
fn location(from: &Url, status: StatusCode, headers: &HeaderMap) -> Option<Url> {
    if !matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = String::from_utf8_lossy(headers.get(LOCATION)?.as_bytes());
    let mut to = from.join(&location).ok()?;
    if to.fragment().is_none() {
        to.set_fragment(from.fragment());
    }
    // A browser goes on with the login of the address it was given.
    if to.username().is_empty() && to.password().is_none() {
        let _ = to.set_username(from.username());
        let _ = to.set_password(from.password());
    }
    Some(to)
}

/// Whether `to` is on the site that the operator named, and in the scope.
fn is_in_scope(args: &ScanArgs, from: &Url, to: &Url) -> bool {
    let bare = |url: &Url| {
        let mut url = url.clone();
        let host = url.host_str().and_then(|host| host.strip_prefix("www."));
        if let Some(host) = host.map(str::to_string) {
            let _ = url.set_host(Some(&host));
        }
        url
    };
    crate::utils::http::same_origin_or_tls_upgrade(&bare(from), &bare(to))
        && super::args::url_in_scope(&args.include_url, &args.exclude_url, to.as_str())
        && (from.host_str() == to.host_str()
            || super::input::out_of_scope_domains(args).is_ok_and(|domains| {
                let host = to.host_str().unwrap_or_default();
                (domains.iter())
                    .all(|domain| !super::validation::domain_matches_pattern(host, domain))
            }))
}

/// Names that a page is likely to read, for a target without parameters.
const LIKELY: [&str; 7] = ["q", "s", "search", "query", "id", "name", "keyword"];

/// Whether what is sent to `from` instead of its own values goes on to `next` as well.
async fn ask(client: &Client, from: &Target, next: Target, args: &ScanArgs) -> Step {
    let marker = crate::utils::make_scan_id(from.url.as_str());
    let marker = &marker[..marker.len().min(12)];
    let given = from.url.query_pairs().map(|(name, _)| name.into_owned());
    let named = args.param.iter().filter_map(|spec| {
        let (name, place) = spec.split_once(':').unwrap_or((spec, "query"));
        (place == "query").then(|| name.to_string())
    });
    let mut names: Vec<String> = given.chain(named).collect();
    let is_guess = names.is_empty();
    if is_guess {
        if is_login_url(next.url.as_str()) {
            return Step::Elsewhere;
        }
        names.extend(LIKELY.map(str::to_string));
    }
    let mut probe = from.clone();
    probe
        .url
        .query_pairs_mut()
        .clear()
        .extend_pairs(names.iter().map(|name| (name, marker)));
    let Ok(page) = fetch_landing_page(client, &probe, PREFLIGHT_BODY_BYTES, 1).await else {
        return Step::Elsewhere;
    };
    let Some(to) = location(&probe.url, page.status, &page.headers) else {
        return Step::Elsewhere;
    };
    let is_address =
        |to: &reqwest::header::HeaderValue| to.as_bytes().starts_with(marker.as_bytes());
    if page.headers.get(LOCATION).is_some_and(is_address) {
        return Step::Value;
    }
    // The values may go on under other names, or in the path.
    let mut segments = to.path_segments().into_iter().flatten();
    let gets_values = to.query_pairs().any(|(_, value)| value == marker)
        || segments.any(|segment| segment == marker);
    match is_guess || gets_values {
        true => Step::Moved(Box::new(next)),
        false => Step::Elsewhere,
    }
}

#[cfg(test)]
mod tests;
