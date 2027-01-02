//! State a server ties to its visitor: the cookies it sets, and what the scan
//! learned about submitting to it.
//!
//! The HTTP clients are shared by every target with the same transport options,
//! so cookies cannot live there. Nor can they be shared by a target's
//! parameters. A profile name kept in the session is printed on every page, and a
//! payload stored through one parameter would then be found in the answer to all
//! the others. So a [`CookieJar`] belongs to one form or one parameter, each
//! being a visitor of its own.

use super::Target;
use crate::parameter_analysis::form_context::FormContext;
use crate::parameter_analysis::{Location, MAX_DISCOVERED_PARAMS};
use crate::scanning::page_files::PageFiles;
use reqwest::header::{
    CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HeaderMap, HeaderValue, REFERER, SET_COOKIE,
};
use reqwest::{Method, Request, RequestBuilder, Response, StatusCode};
use std::collections::{BTreeMap, HashMap};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock, Weak};
use tokio::sync::{RwLock, RwLockReadGuard};
use url::Url;

/// Most cookies kept per jar, and the longest one. The server chooses both.
const MAX_COOKIES: usize = 64;
const MAX_COOKIE_BYTES: usize = 4096;

/// Redirect hops followed, as [`super::same_host_redirect_policy`] is given.
const MAX_HOPS: usize = 10;

#[derive(Debug, Clone, PartialEq)]
struct StoredCookie {
    name: String,
    value: String,
    path: String,
    /// Set over TLS with `Secure`: never sent over plain HTTP.
    tls_only: bool,
}

/// Harmless submissions one endpoint got, and how it answered.
#[derive(Debug, Default, Clone, Copy)]
struct Submissions {
    refused: u32,
    other: u32,
    /// Status of the last refusal.
    status: u16,
}

/// The cookies one visitor of the target holds.
#[derive(Debug, Default)]
pub struct CookieJar(Mutex<Vec<StoredCookie>>);

/// Why no response showed the value of a parameter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Unshown {
    /// The status of the answer without it, if there was one.
    Answered(Option<u16>),
    NotAsked,
}

/// What every clone of a [`Target`] shares during a scan.
#[derive(Debug, Default)]
pub struct TargetSession {
    /// The operator's own body, when it carries an anti-CSRF token and the page
    /// that issues it was found.
    data_form: tokio::sync::OnceCell<Option<Arc<FormContext>>>,
    /// See [`Self::visit`].
    visit: OnceLock<Arc<RwLock<()>>>,
    /// Set when the scan is to stop.
    cancel: OnceLock<Arc<AtomicBool>>,
    submissions: Mutex<BTreeMap<String, Submissions>>,
    /// See [`Self::store_unseen`].
    store_unseen: AtomicBool,
    /// See [`Self::note_fields_left_out`].
    fields_left_out: AtomicUsize,
    /// See [`Self::set_shows_others`].
    shows_others: AtomicBool,
    /// See [`Self::keep_origin`].
    origin: OnceLock<Origin>,
    /// See [`Self::files`].
    files: OnceLock<Arc<PageFiles>>,
    /// See [`Self::note_unshown`].
    unshown: Mutex<Vec<(String, Location, Unshown)>>,
}

/// See [`TargetSession::keep_origin`].
#[derive(Debug)]
pub(crate) struct Origin {
    pub(crate) key: String,
    pub(crate) url: Url,
    /// The rest are those that the page wants to have back.
    pub(crate) cookies: Vec<(String, String)>,
}

/// The lock of each login in use, see [`TargetSession::visit`].
static LOGINS: LazyLock<Mutex<HashMap<u64, Weak<RwLock<()>>>>> = LazyLock::new(Mutex::default);

/// The script files of each site in use, see [`TargetSession::files`].
static FILES: LazyLock<Mutex<HashMap<u64, Weak<PageFiles>>>> = LazyLock::new(Mutex::default);

/// The files shared by all targets of this site that are read with the same headers.
fn files_of_site(target: &Target) -> Arc<PageFiles> {
    let mut site = DefaultHasher::new();
    target.url.origin().ascii_serialization().hash(&mut site);
    (&target.headers, &target.cookies, &target.proxy).hash(&mut site);
    (&target.user_agent, target.insecure).hash(&mut site);
    of_key(&FILES, site.finish())
}

/// What all that have `key` share, as long as one of them is there.
fn of_key<T: Default>(shared: &Mutex<HashMap<u64, Weak<T>>>, key: u64) -> Arc<T> {
    let mut shared = lock(shared);
    shared.retain(|_, one| one.strong_count() > 0);
    let known = shared.entry(key).or_default();
    known.upgrade().unwrap_or_else(|| {
        let new = Arc::default();
        *known = Arc::downgrade(&new);
        new
    })
}

fn operator_cookies(target: &Target) -> impl Iterator<Item = &(String, String)> {
    let is_cookie = |(name, _): &&(String, String)| name.eq_ignore_ascii_case("cookie");
    let headers = target.headers.iter().filter(is_cookie);
    target.cookies.iter().chain(headers)
}

/// The lock shared by all targets on this host that send these cookies.
fn login_lock(target: &Target) -> Arc<RwLock<()>> {
    let mut login = DefaultHasher::new();
    target.url.host_str().hash(&mut login);
    operator_cookies(target).for_each(|cookie| cookie.hash(&mut login));
    of_key(&LOGINS, login.finish())
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

/// The cookie-path of a request URL (RFC 6265, 5.1.4).
fn default_path(url: &Url) -> &str {
    match url.path().rfind('/') {
        Some(0) | None => "/",
        Some(end) => &url.path()[..end],
    }
}

fn path_matches(cookie_path: &str, request_path: &str) -> bool {
    request_path
        .strip_prefix(cookie_path)
        .is_some_and(|rest| rest.is_empty() || cookie_path.ends_with('/') || rest.starts_with('/'))
}

/// Parse one `Set-Cookie` value. The flag says the server is deleting it.
fn parse_set_cookie(line: &str, from: &Url) -> Option<(StoredCookie, bool)> {
    let mut parts = line.split(';').map(str::trim);
    let (name, value) = parts.next()?.split_once('=')?;
    let (name, value) = (name.trim(), value.trim());
    if name.is_empty() || line.len() > MAX_COOKIE_BYTES {
        return None;
    }
    let mut cookie = StoredCookie {
        name: name.to_string(),
        value: value.to_string(),
        path: default_path(from).to_string(),
        tls_only: false,
    };
    let mut expired = false;
    let mut max_age = false;
    for attribute in parts {
        let (key, value) = attribute.split_once('=').unwrap_or((attribute, ""));
        let value = value.trim();
        match key.trim() {
            key if key.eq_ignore_ascii_case("path") && value.starts_with('/') => {
                cookie.path = value.to_string()
            }
            key if key.eq_ignore_ascii_case("secure") => cookie.tls_only = from.scheme() == "https",
            key if key.eq_ignore_ascii_case("max-age") => {
                if let Ok(seconds) = value.parse::<i64>() {
                    max_age = true;
                    expired = seconds <= 0;
                }
            }
            // Frameworks delete with `Max-Age=0`, the epoch, or both. Any other
            // past date leaves a stale cookie behind, which costs nothing.
            key if key.eq_ignore_ascii_case("expires") && !max_age => {
                expired = value.contains("1970")
            }
            _ => {}
        }
    }
    Some((cookie, expired))
}

impl CookieJar {
    /// Keep the cookies `from` set, if it is somewhere the scan may send them
    /// back to.
    pub(crate) fn absorb<'a>(
        &self,
        target: &Url,
        from: &Url,
        set_cookies: impl IntoIterator<Item = &'a HeaderValue>,
    ) {
        if !crate::utils::http::same_origin_or_tls_upgrade(target, from) {
            return;
        }
        let mut cookies = lock(&self.0);
        for (cookie, expired) in set_cookies
            .into_iter()
            .filter_map(|v| parse_set_cookie(v.to_str().ok()?, from))
        {
            let known = cookies
                .iter()
                .position(|c| c.name == cookie.name && c.path == cookie.path);
            match (known, expired) {
                (Some(i), true) => {
                    cookies.remove(i);
                }
                (Some(i), false) => cookies[i] = cookie,
                (None, false) if cookies.len() < MAX_COOKIES => cookies.push(cookie),
                (None, _) => {}
            }
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        lock(&self.0).is_empty()
    }

    /// Go on as the visitor `other` belongs to.
    pub(crate) fn take_over(&self, other: &CookieJar) {
        let cookies = lock(&other.0).clone();
        *lock(&self.0) = cookies;
    }

    /// The kept cookies to add to a request for `url` that already sends the
    /// `own` Cookie header. A name in `own` wins: it is the operator's value, or
    /// the payload.
    pub(crate) fn cookies_for(&self, target: &Url, url: &Url, own: &str) -> Option<String> {
        if !crate::utils::http::same_origin_or_tls_upgrade(target, url) {
            return None;
        }
        let taken: Vec<&str> = own
            .split(';')
            .map(|pair| pair.split('=').next().unwrap_or("").trim())
            .collect();
        let cookies = lock(&self.0);
        let mut extra: Vec<&StoredCookie> = cookies
            .iter()
            .filter(|c| !taken.contains(&c.name.as_str()))
            .filter(|c| path_matches(&c.path, url.path()))
            .filter(|c| !c.tls_only || url.scheme() == "https")
            .collect();
        // RFC 6265, 5.4: the longer path first.
        extra.sort_by_key(|c| std::cmp::Reverse(c.path.len()));
        if extra.is_empty() {
            return None;
        }
        let capacity = extra
            .iter()
            .map(|c| c.name.len() + c.value.len() + 3)
            .sum::<usize>()
            - 2;
        let mut header = String::with_capacity(capacity);
        for (index, cookie) in extra.iter().enumerate() {
            if index > 0 {
                header.push_str("; ");
            }
            header.push_str(&cookie.name);
            header.push('=');
            header.push_str(&cookie.value);
        }
        Some(header)
    }

    fn attach(&self, target: &Url, request: &mut Request) {
        let own: Vec<&[u8]> = request
            .headers()
            .get_all(COOKIE)
            .iter()
            .map(HeaderValue::as_bytes)
            .collect();
        let own = own.join(&b"; "[..]);
        let Some(extra) = self.cookies_for(target, request.url(), &String::from_utf8_lossy(&own))
        else {
            return;
        };
        let mut merged = own;
        if !merged.is_empty() {
            merged.extend_from_slice(b"; ");
        }
        merged.extend_from_slice(extra.as_bytes());
        if let Ok(value) = HeaderValue::from_bytes(&merged) {
            request.headers_mut().insert(COOKIE, value);
        }
    }
}

impl TargetSession {
    /// Note what `target` is before its address changes. All that a run and its state file
    /// know of a target goes by it.
    pub(crate) fn keep_origin(&self, target: &Target) {
        let _ = self.origin.set(Origin {
            key: target.own_key(),
            url: target.url.clone(),
            cookies: target.cookies.clone(),
        });
    }

    /// The target as the operator gave it, if it moved.
    pub(crate) fn origin(&self) -> Option<&Origin> {
        self.origin.get()
    }

    /// The lock for a form that is submitted in a session of its own. A session
    /// cookie from the operator makes everything sent the same visitor, also for
    /// other targets on the host, so there is one lock for all then. Whatever is
    /// not a form holds that one shared.
    pub(crate) fn visit(&self, target: &Target) -> Arc<RwLock<()>> {
        if operator_cookies(target).next().is_none() {
            return Arc::default();
        }
        self.visit.get_or_init(|| login_lock(target)).clone()
    }

    /// Wait until no form is between its token and the submission of it, and keep
    /// it so. Anything that loads a page with the operator's cookies has to: the
    /// page may issue a new token that voids the one in use.
    pub(crate) async fn stand_aside(&self, target: &Target) -> RwLockReadGuard<'_, ()> {
        let visit = || match operator_cookies(target).next() {
            Some(_) => login_lock(target),
            None => Arc::default(),
        };
        self.visit.get_or_init(visit).read().await
    }

    /// The script files of the pages of `target`, which all targets of its site share.
    pub(crate) fn files(&self, target: &Target) -> &Arc<PageFiles> {
        self.files.get_or_init(|| files_of_site(target))
    }

    /// The same, if someone has asked for them.
    pub(crate) fn known_files(&self) -> Option<&Arc<PageFiles>> {
        self.files.get()
    }

    pub(crate) fn stop_on(&self, cancel: Arc<AtomicBool>) {
        let _ = self.cancel.set(cancel);
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        let cancel = self.cancel.get();
        cancel.is_some_and(|cancel| cancel.load(Ordering::Relaxed))
    }

    /// `--sxss` stored values, and none of them turned up on a page.
    pub(crate) fn set_store_unseen(&self) {
        self.store_unseen.store(true, Ordering::Relaxed);
    }

    /// What to tell the operator after [`Self::set_store_unseen`].
    pub(crate) fn store_unseen(&self) -> Option<&'static str> {
        self.store_unseen.load(Ordering::Relaxed).then_some(
            "--sxss: no page the scan could find showed a stored value; if one does, \
             pass its address with --sxss-url",
        )
    }

    pub(crate) fn data_form(&self) -> Option<&Arc<FormContext>> {
        self.data_form.get()?.as_ref()
    }

    /// Look for the page that issues the token in the operator's body, once.
    pub(crate) async fn resolve_data_form(
        &self,
        find: impl Future<Output = Option<Arc<FormContext>>>,
    ) {
        self.data_form.get_or_init(|| find).await;
    }

    /// Record how `endpoint` answered a submission carrying nothing but the
    /// probe marker. `fields` are the names submitted, `text` is the answer.
    pub(crate) fn record_submission<'a>(
        &self,
        endpoint: &Url,
        fields: impl IntoIterator<Item = &'a str>,
        status: u16,
        text: &str,
    ) {
        let mut endpoint = endpoint.clone();
        endpoint.set_query(None);
        endpoint.set_fragment(None);
        // Reported in warnings and logs, which must not repeat `user:pass@`.
        let _ = endpoint.set_username("");
        let _ = endpoint.set_password(None);
        // A login form says so to the marker as it does to any wrong password,
        // and an error page printing the marker is one the payloads get to.
        let refused = is_refusal(status)
            && !(status != 419 && fields.into_iter().any(is_password_name))
            && !crate::scanning::markers::probe_reflected(text);
        let mut submissions = lock(&self.submissions);
        let entry = submissions.entry(endpoint.to_string()).or_default();
        if refused {
            entry.refused += 1;
            entry.status = status;
        } else {
            entry.other += 1;
        }
    }

    /// The page shows what another request sent.
    pub(crate) fn set_shows_others(&self) {
        self.shows_others.store(true, Ordering::Relaxed);
    }

    pub(crate) fn shows_others(&self) -> bool {
        self.shows_others.load(Ordering::Relaxed)
    }

    /// A parameter of the request did not come back in discovery. `status` is that of the
    /// answer, if there was one. Without this it would be missing from the report: only
    /// parameters that are shown get payloads.
    pub(crate) fn note_unshown(&self, name: &str, location: Location, status: Option<u16>) {
        self.note_without_value(name, location, Unshown::Answered(status));
    }

    /// The options of the scan left out the probe that asks for a parameter of the request.
    pub(crate) fn note_unasked(&self, name: &str, location: Location) {
        self.note_without_value(name, location, Unshown::NotAsked);
    }

    fn note_without_value(&self, name: &str, location: Location, unshown: Unshown) {
        let mut all = lock(&self.unshown);
        let is_known =
            |(known, place, _): &(String, Location, Unshown)| known == name && *place == location;
        if all.len() < MAX_DISCOVERED_PARAMS && !all.iter().any(is_known) {
            all.push((name.to_string(), location, unshown));
        }
    }

    /// Forget those of [`Self::note_unshown`] that are not for the report: a later probe found
    /// them, or the operator left them out.
    pub(crate) fn retain_unshown(&self, mut keep: impl FnMut(&str, &Location) -> bool) {
        lock(&self.unshown).retain(|(name, location, _)| keep(name, location));
    }

    /// All of [`Self::note_unshown`] and [`Self::note_unasked`], in order.
    pub(crate) fn unshown(&self) -> Vec<(String, Location, Unshown)> {
        let mut unshown = lock(&self.unshown).clone();
        unshown.sort_by_cached_key(|(name, location, _)| (format!("{location:?}"), name.clone()));
        unshown
    }

    /// So many fields of the operator's body are not looked at.
    pub(crate) fn note_fields_left_out(&self, count: usize) {
        self.fields_left_out.store(count, Ordering::Relaxed);
    }

    pub(crate) fn fields_left_out(&self) -> usize {
        self.fields_left_out.load(Ordering::Relaxed)
    }

    /// The endpoints that refused every harmless submission, as
    /// `<url> (<status>)`. Nothing sent to them was tested. A page can name any
    /// number of them, at any length, so the list is cut.
    pub(crate) fn refused_submissions(&self) -> Vec<String> {
        const MAX_LISTED: usize = 5;
        const MAX_URL_CHARS: usize = 200;
        let submissions = lock(&self.submissions);
        let refused = || {
            submissions
                .iter()
                .filter(|(_, s)| s.refused > 0 && s.other == 0)
        };
        let mut listed: Vec<String> = refused()
            .take(MAX_LISTED)
            .map(|(url, s)| {
                let short: String = url.chars().take(MAX_URL_CHARS).collect();
                let cut = if short.len() < url.len() { "…" } else { "" };
                format!("{short}{cut} ({})", s.status)
            })
            .collect();
        let more = refused().count() - listed.len();
        if more > 0 {
            listed.push(format!("{more} more"));
        }
        listed
    }
}

/// A status that says "not you" or "not without a valid token" rather than "not
/// this value": 401, 403, and Laravel's 419. A 400 or 422 is left out, because
/// form validation answers the marker with those.
pub(crate) fn is_refusal(status: u16) -> bool {
    matches!(status, 401 | 403 | 419)
}

fn is_password_name(name: &str) -> bool {
    ["pass", "pwd"]
        .iter()
        .any(|part| crate::utils::search::contains_ascii_case_insensitive(name, part))
}

async fn dispatch(
    request: RequestBuilder,
    retry: Option<(u32, u64)>,
) -> Result<Response, reqwest::Error> {
    match retry {
        Some((retries, delay)) => crate::utils::send_with_retry(request, retries, delay).await,
        None => crate::utils::http::send_counted(request).await,
    }
}

/// Send `request` for the visitor `jar` belongs to: with the cookies it holds,
/// keeping those the answer sets. Without a jar the request is a visitor of its
/// own, and cookies last from one redirect hop to the next.
///
/// `retry` is `(retries, delay)` for [`crate::utils::send_with_retry`]; `None`
/// sends once through [`crate::utils::http::send_counted`]. As with those two,
/// the caller counts the request.
pub(crate) async fn send(
    target: &Target,
    jar: Option<&CookieJar>,
    request: RequestBuilder,
    retry: Option<(u32, u64)>,
) -> Result<Response, reqwest::Error> {
    if jar.is_none() && !target.follow_redirects {
        return dispatch(request, retry).await;
    }
    // Boxed: every request of every phase awaits this function several futures
    // deep, and few of them take this way.
    Box::pin(async move {
        match jar {
            Some(jar) => send_with_jar(target, jar, request, retry).await,
            None => send_with_jar(target, &CookieJar::default(), request, retry).await,
        }
    })
    .await
}

/// [`send`] for anything but the submission of a form.
pub(crate) async fn send_aside(
    target: &Target,
    jar: Option<&CookieJar>,
    request: RequestBuilder,
    retry: Option<(u32, u64)>,
) -> Result<Response, reqwest::Error> {
    let _aside = target.session.stand_aside(target).await;
    send(target, jar, request, retry).await
}

async fn send_with_jar(
    target: &Target,
    jar: &CookieJar,
    request: RequestBuilder,
    retry: Option<(u32, u64)>,
) -> Result<Response, reqwest::Error> {
    let (client, request) = request.build_split();
    let mut request = request.inspect_err(|_| crate::tick_request_failure())?;
    if !target.follow_redirects {
        jar.attach(&target.url, &mut request);
        let response = dispatch(RequestBuilder::from_parts(client, request), retry).await?;
        jar.absorb(
            &target.url,
            response.url(),
            response.headers().get_all(SET_COOKIE),
        );
        return Ok(response);
    }

    // The transport follows redirects on its own without showing the hops, and
    // a hop is where a post/redirect/get flow sets its cookie (Django and Flask
    // keep the flash message in it). So follow by hand here.
    let Ok(client) = target.client_following(false) else {
        return dispatch(RequestBuilder::from_parts(client, request), retry).await;
    };
    let origin = request.url().clone();
    let headers = request.headers().clone();
    let mut method = request.method().clone();
    // What the next hop repeats. `None` for a streamed body, which cannot be
    // sent twice.
    let mut replay = request.try_clone();
    jar.attach(&target.url, &mut request);
    let mut response = dispatch(RequestBuilder::from_parts(client.clone(), request), retry).await?;
    for hop in 0.. {
        jar.absorb(
            &target.url,
            response.url(),
            response.headers().get_all(SET_COOKIE),
        );
        let Some(next) = next_hop(&origin, &response) else {
            break;
        };
        if hop == MAX_HOPS {
            // The transport makes this an error.
            crate::tick_request_failure();
            break;
        }
        let becomes_get = match response.status() {
            StatusCode::SEE_OTHER => method != Method::HEAD,
            StatusCode::MOVED_PERMANENTLY | StatusCode::FOUND => method == Method::POST,
            _ => false,
        };
        if becomes_get {
            method = Method::GET;
            let mut bare = Request::new(Method::GET, next.clone());
            *bare.headers_mut() = without_body_headers(&headers);
            replay = Some(bare);
        }
        let Some(mut request) = replay.as_ref().and_then(Request::try_clone) else {
            break;
        };
        if let Some(referer) = referer(response.url(), &next) {
            request.headers_mut().insert(REFERER, referer);
        }
        *request.url_mut() = next;
        jar.attach(&target.url, &mut request);
        // Not counted, so that a chain cut short weighs as one request that
        // failed. `send_with_retry` waits for the rate limiter itself.
        if retry.is_none() {
            crate::rate_limit_acquire().await;
        }
        let request = RequestBuilder::from_parts(client.clone(), request);
        response = dispatch(request, retry).await?;
    }
    Ok(response)
}

/// Count a request sent again through [`send`], whose caller counted the first.
pub(crate) async fn count(retry: Option<(u32, u64)>) {
    match retry {
        // `send_with_retry` waits for the rate limiter itself.
        Some(_) => crate::tick_request_count(),
        None => crate::record_outbound_request().await,
    }
}

/// The `Referer` the transport gives a hop.
fn referer(from: &Url, to: &Url) -> Option<HeaderValue> {
    if from.scheme() == "https" && to.scheme() == "http" {
        return None;
    }
    let mut from = from.clone();
    let _ = from.set_username("");
    let _ = from.set_password(None);
    from.set_fragment(None);
    from.as_str().parse().ok()
}

/// Where `response` redirects to, under the rule
/// [`super::same_host_redirect_policy`] applies.
fn next_hop(origin: &Url, response: &Response) -> Option<Url> {
    if !matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308) {
        return None;
    }
    let location = response.headers().get(reqwest::header::LOCATION)?;
    let location = String::from_utf8_lossy(location.as_bytes());
    let next = response.url().join(&location).ok()?;
    crate::utils::http::same_origin_or_tls_upgrade(origin, &next).then_some(next)
}

fn without_body_headers(headers: &HeaderMap) -> HeaderMap {
    let mut headers = headers.clone();
    headers.remove(CONTENT_TYPE);
    headers.remove(CONTENT_LENGTH);
    headers
}

#[cfg(test)]
mod tests;
