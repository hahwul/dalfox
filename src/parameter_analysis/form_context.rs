//! The form a parameter belongs to.
//!
//! Form discovery proves a field reflects by submitting the whole form. The scan
//! that follows has to submit the whole form too: a server rejects a body whose
//! required fields or anti-CSRF token are missing, and every payload then lands
//! on an error page. [`Param::form_fields`] has the other fields for that.
//! [`FormContext`] reads the token again when the server accepts it only once.
//!
//! [`Param::form_fields`]: super::Param::form_fields

use crate::target_parser::Target;
use crate::target_parser::session::{self, CookieJar, is_refusal, send};
use reqwest::header::HeaderName;
use reqwest::{Client, RequestBuilder, Response};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::{OnceCell, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};
use url::Url;

/// Longest tokens taken over from a page, together. The page decides how long they
/// are, and every payload sends them. Room for a sizeable `__VIEWSTATE`.
const MAX_TOKEN_BYTES: usize = 256 * 1024;

/// Most tokens renewed per form. The page, or the operator's body, decides how
/// many fields look like one, and every request writes them all anew.
const MAX_TOKENS: usize = 32;

#[derive(Debug)]
pub struct FormContext {
    /// The page that renders the form, and so issues its token.
    page: Url,
    /// Where the form posts to.
    action: Url,
    /// All fields as they were found, to know the form again on its page.
    fields: Arc<[(String, String)]>,
    /// The fields holding a server-issued token, with the value to send now.
    tokens: Mutex<Vec<(String, String)>>,
    /// The session the page was served in. `None` when nothing here depends on
    /// one: a server with session files (PHP's default) handles one request per
    /// session at a time, so cookies would make a parallel scan a serial one.
    pub(crate) cookies: Option<CookieJar>,
    /// Set once `page` was loaded in that session, so that `tokens` belong to it.
    loaded: OnceCell<()>,
    /// Held alone from reading a token to submitting it. A newer token may void
    /// the older one, so nothing else may load the page in between.
    visit: Arc<RwLock<()>>,
    /// A token is good for further submissions, see [`Self::token_lasts`].
    reusable: AtomicBool,
    /// A submission with a used token was refused, which may have been for the
    /// payload. If the server takes the next one, tokens are reused again.
    unsure: AtomicBool,
    /// The server took a used token, so tokens do last.
    proved: AtomicBool,
    /// This server refuses for other reasons than the token.
    refuses_anyway: AtomicBool,
}

/// The right to send one submission, held until it is answered.
struct Turn {
    /// The token was submitted before.
    reuses_token: bool,
    _guard: Option<Guard>,
}

#[allow(dead_code)] // Held, never read.
enum Guard {
    Alone(OwnedRwLockWriteGuard<()>),
    Shared(OwnedRwLockReadGuard<()>),
}

/// Fields whose framework shows another value on every page load, all of them
/// good for the whole session: Django, Rails, ASP.NET, gorilla/csrf, and `_csrf`
/// of Spring, Yii and csurf.
const MASKED_TOKENS: [&str; 5] = [
    "csrfmiddlewaretoken",
    "authenticity_token",
    "__RequestVerificationToken",
    "gorilla.csrf.Token",
    "_csrf",
];

fn is_masked(token: &str) -> bool {
    MASKED_TOKENS.contains(&token)
}

/// Whether a field name is one frameworks give their anti-CSRF token.
fn is_token_name(name: &str) -> bool {
    ["csrf", "xsrf", "token", "nonce"]
        .iter()
        .any(|part| crate::utils::search::contains_ascii_case_insensitive(name, part))
}

/// Whether a hidden field holds something the server issued for this rendering:
/// it is named like a token, or its value reads like one (`form_build_id`,
/// `__EVENTVALIDATION`). A wrong yes costs a few requests.
pub(crate) fn is_token_field(name: &str, value: &str) -> bool {
    !value.is_empty()
        && (is_token_name(name)
            || (value.len() >= 16
                && !value.contains(char::is_whitespace)
                && value.bytes().any(|b| b.is_ascii_digit())
                && value.bytes().any(|b| b.is_ascii_alphabetic())
                && !value.contains("://")))
}

struct RenderedForm {
    action: Option<Url>,
    /// Field names, with the value of the hidden ones.
    fields: Vec<(String, Option<String>)>,
}

impl RenderedForm {
    fn hidden(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find_map(|(n, value)| value.as_deref().filter(|_| n == name))
    }

    fn hidden_names(&self) -> impl Iterator<Item = &str> {
        let hidden = self.fields.iter().filter(|(_, value)| value.is_some());
        hidden.map(|(name, _)| &**name)
    }
}

fn rendered_post_forms(html: &str, page: &Url) -> Vec<RenderedForm> {
    let document = crate::utils::html::parse_document_bounded(html);
    document
        .select(crate::scanning::selectors::form())
        .filter(|form| {
            form.value()
                .attr("method")
                .is_some_and(|m| m.eq_ignore_ascii_case("post"))
        })
        .map(|form| RenderedForm {
            action: crate::utils::http::resolve_probeable_form_action(
                page,
                form.value().attr("action").unwrap_or(""),
            ),
            fields: form
                .select(crate::scanning::selectors::input_textarea_select())
                .filter_map(|input| {
                    let input = input.value();
                    let hidden = input
                        .attr("type")
                        .is_some_and(|t| t.eq_ignore_ascii_case("hidden"));
                    Some((
                        input.attr("name")?.to_string(),
                        hidden.then(|| input.attr("value").unwrap_or("").to_string()),
                    ))
                })
                .collect(),
        })
        .collect()
}

/// Set the part `name` of a captured multipart body, keeping everything else
/// byte for byte.
fn set_raw_part(raw: &mut String, name: &str, value: &str) {
    let old = crate::target_parser::raw_multipart_parts(raw)
        .into_iter()
        .flatten()
        .find(|part| part.name == name && part.filename.is_none())
        .map(|part| part.value);
    let Some(old) = old else { return };
    let quoted = format!("name=\"{name}\"");
    let Some(at) = raw.find(&quoted) else { return };
    let start = ["\r\n\r\n", "\n\n"]
        .iter()
        .filter_map(|gap| raw[at..].find(gap).map(|i| at + i + gap.len()))
        .min();
    if let Some(start) = start
        && raw[start..].starts_with(&old)
    {
        raw.replace_range(start..start + old.len(), value);
    }
}

impl FormContext {
    fn new(
        target: &Target,
        page: Url,
        action: Url,
        fields: Arc<[(String, String)]>,
        tokens: Vec<(String, String)>,
    ) -> Self {
        Self {
            page,
            action,
            fields,
            tokens: Mutex::new(tokens),
            cookies: Some(CookieJar::default()),
            loaded: OnceCell::new(),
            visit: target.session.visit(target),
            reusable: AtomicBool::new(false),
            unsure: AtomicBool::new(false),
            proved: AtomicBool::new(false),
            refuses_anyway: AtomicBool::new(false),
        }
    }

    /// A form found on the target's page. The flag of a field says whether
    /// [`is_token_field`] holds for it. `stateful` says the scan looks for what a
    /// submission leaves in the session, and not only at the answer to it.
    pub(crate) fn discovered(
        target: &Target,
        action: Url,
        fields: impl IntoIterator<Item = (String, String, bool)>,
        stateful: bool,
    ) -> Self {
        let mut tokens = Vec::new();
        let mut plain = Vec::new();
        for (name, value, is_token) in fields {
            if is_token {
                tokens.push((name.clone(), value.clone()));
            }
            plain.push((name, value));
        }
        tokens.sort_by_key(|(name, _)| !is_token_name(name));
        tokens.truncate(MAX_TOKENS);
        let fields = plain.into();
        let needs_session = stateful || !tokens.is_empty();
        let mut form = Self::new(target, target.url.clone(), action, fields, tokens);
        if !needs_session {
            form.cookies = None;
        }
        form
    }

    /// Continue the session the page was served in, instead of loading it again.
    pub(crate) fn join_session(&self, visitor: &CookieJar) {
        if let Some(cookies) = &self.cookies {
            cookies.take_over(visitor);
            let _ = self.loaded.set(());
        }
    }

    /// Go on as `visitor`, who has not seen the tokens here: they were issued to
    /// another session, so a form that has some loads its page first.
    pub(crate) fn continue_as(&self, visitor: &CookieJar) {
        if self.tokens().is_empty() {
            self.join_session(visitor);
        } else if let Some(cookies) = &self.cookies {
            cookies.take_over(visitor);
        }
    }

    /// The same form for a visitor of its own, so that what one parameter stores
    /// in the session does not show up in the answers to another.
    pub(crate) fn in_new_session(&self, target: &Target) -> Arc<Self> {
        let mut form = Self::new(
            target,
            self.page.clone(),
            self.action.clone(),
            self.fields.clone(),
            self.tokens().clone(),
        );
        let lasts = self.reusable.load(Relaxed) || self.unsure.load(Relaxed);
        form.reusable = AtomicBool::new(lasts);
        form.proved = AtomicBool::new(self.proved.load(Relaxed));
        if self.cookies.is_none() {
            form.cookies = None;
        }
        Arc::new(form)
    }

    /// The form behind the body the operator supplied, when that body carries an
    /// anti-CSRF token. A copied token has usually expired, or is spent by the
    /// first request. The page issuing a new one is the `Referer` of a captured
    /// request, else the target URL itself. `None` when neither renders a form
    /// with such a field: the body is then sent as given.
    pub(crate) async fn of_request_body(
        target: &Target,
        args: &crate::engine_options::EngineOptions,
    ) -> Option<Arc<Self>> {
        let data = target.data.as_deref()?;
        let fields = match crate::target_parser::raw_multipart_fields(data) {
            Some(fields) => fields,
            // JSON, XML and the like parse as one pair named after everything.
            None if data.trim_start().starts_with(['{', '[', '<']) => return None,
            None => url::form_urlencoded::parse(data.as_bytes())
                .into_owned()
                .collect(),
        };
        let mut tokens = fields.clone();
        tokens.retain(|(name, _)| is_token_name(name));
        if tokens.is_empty() {
            return None;
        }
        let (page, action) = (target.url.clone(), target.url.clone());
        let mut form = Self::new(target, page, action, fields.into(), tokens);
        let referer = target
            .headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("referer"))
            .and_then(|(_, value)| Url::parse(value).ok())
            .filter(|url| crate::utils::http::is_same_origin(&target.url, url))
            .filter(|url| args.url_in_scope(url.as_str()));
        let mut pages: Vec<Url> = referer.into_iter().chain([target.url.clone()]).collect();
        pages.dedup();
        let client = target.build_client_or_default();
        for page in pages {
            form.page = page;
            let html = {
                let _aside = target.session.stand_aside(target).await;
                form.load_page(&client, target).await
            };
            let Some(html) = html else {
                continue;
            };
            let forms = rendered_post_forms(&html, &form.page);
            if let Some(rendered) = form.find_in(&forms) {
                // The rest only sounds like one (`token_type`).
                let shown: HashSet<&str> = rendered.hidden_names().collect();
                {
                    let mut tokens = form.tokens();
                    tokens.retain(|(name, _)| shown.contains(&**name));
                    tokens.truncate(MAX_TOKENS);
                }
                form.try_token(&client, target, data).await;
                return Some(Arc::new(form));
            }
        }
        None
    }

    fn tokens(&self) -> MutexGuard<'_, Vec<(String, String)>> {
        self.tokens.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// `body` with the tokens as they are now. It is a JSON object that Dalfox
    /// wrote, or one that is urlencoded or captured multipart, of which everything
    /// else stays byte for byte.
    pub(crate) fn with_tokens(&self, body: &str) -> String {
        let tokens = self.tokens();
        if body.starts_with('{')
            && let Ok(serde_json::Value::Object(mut object)) = serde_json::from_str(body)
        {
            for (name, value) in &*tokens {
                if let Some(field) = object.get_mut(name) {
                    *field = value.as_str().into();
                }
            }
            return serde_json::Value::Object(object).to_string();
        }
        if crate::target_parser::raw_multipart_parts(body).is_some() {
            let mut raw = body.to_string();
            for (name, value) in &*tokens {
                set_raw_part(&mut raw, name, value);
            }
            return raw;
        }
        let pair = |pair: &str| {
            let raw_name = pair.split('=').next().unwrap_or(pair);
            let name = url::form_urlencoded::parse(raw_name.as_bytes()).next();
            let token = name.and_then(|(name, _)| tokens.iter().find(|(token, _)| *token == name));
            match token {
                Some((_, value)) => format!("{raw_name}={}", urlencoding::encode(value)),
                None => pair.to_string(),
            }
        };
        body.split('&').map(pair).collect::<Vec<_>>().join("&")
    }

    pub(crate) fn is_token(&self, name: &str) -> bool {
        self.tokens().iter().any(|(token, _)| token == name)
    }

    /// Whether a submission with a payload in `param` still carries a token. The
    /// payload may itself be in a field that only looks like one.
    pub(crate) fn has_token_beside(&self, param: &str) -> bool {
        self.tokens().iter().any(|(token, _)| token != param)
    }

    /// Note how the server took a harmless submission with the marker in `param`.
    pub(crate) fn record_answer(&self, target: &Target, param: &str, status: u16, text: &str) {
        // That one had no valid token, so it says nothing.
        if self.is_token(param) && is_token_name(param) {
            return;
        }
        let names = self.fields.iter().map(|(name, _)| name.as_str());
        let session = &target.session;
        session.record_submission(&self.action, names, status, text);
    }

    /// The headers a browser adds to a submission. Over HTTPS, Django and
    /// gorilla/csrf refuse one that does not say where it comes from.
    pub(crate) fn source_headers(&self) -> [(&'static str, String); 2] {
        let mut page = self.page.clone();
        let _ = page.set_username("");
        let _ = page.set_password(None);
        page.set_fragment(None);
        let origin = page.origin().ascii_serialization();
        [("Referer", page.into()), ("Origin", origin)]
    }

    /// Submit the form with a payload in `param`, the way its page would: in the
    /// page's session and with a token the server still takes. `build` runs once
    /// that token is what [`Self::with_tokens`] fills in. `retry` is as for [`send`], and as there
    /// the caller counts the request.
    pub(crate) async fn submit(
        &self,
        client: &Client,
        target: &Target,
        param: &str,
        retry: Option<(u32, u64)>,
        build: impl Fn() -> RequestBuilder,
    ) -> Result<Response, reqwest::Error> {
        let (turn, answer) = self.attempt(client, target, param, retry, &build).await?;
        if !is_refusal(answer.status().as_u16()) {
            if turn.reuses_token {
                self.proved.store(true, Relaxed);
            } else if self.unsure.swap(false, Relaxed) {
                self.reusable.store(true, Relaxed);
            }
            return Ok(answer);
        }
        if !turn.reuses_token {
            return Ok(answer);
        }
        // Was it the payload, or did the token go bad, say with a session that the
        // last payload ended? Either way the next submission gets a new token.
        self.reusable.store(false, Relaxed);
        self.unsure.store(true, Relaxed);
        if self.refuses_anyway.load(Relaxed) || target.session.is_cancelled() {
            return Ok(answer);
        }
        drop(turn);
        Box::pin(async {
            session::count(retry).await;
            let (turn, answer) = self.attempt(client, target, param, retry, &build).await?;
            // A block rule, but only if used tokens are known to be fine here.
            // Until then a single-use token may be all there is to it.
            let proved = self.proved.load(Relaxed);
            if turn.reuses_token {
            } else if is_refusal(answer.status().as_u16()) {
                self.refuses_anyway.store(proved, Relaxed);
            } else {
                self.unsure.store(false, Relaxed);
                self.reusable.store(proved, Relaxed);
            }
            Ok(answer)
        })
        .await
    }

    /// One submission, repeated as `retry` allows when the server is busy or does
    /// not answer.
    async fn attempt(
        &self,
        client: &Client,
        target: &Target,
        param: &str,
        retry: Option<(u32, u64)>,
        build: &impl Fn() -> RequestBuilder,
    ) -> Result<(Turn, Response), reqwest::Error> {
        let (retries, delay) = retry.unwrap_or_default();
        let mut done = 0;
        loop {
            let turn = self.turn(client, target, param).await;
            // The failed one may have used up its token, so each repeat needs
            // another. That cannot be left to `send`.
            let once = done < retries && !turn.reuses_token && self.has_token_beside(param);
            let left = if once { 0 } else { retries - done };
            let answer = self
                .send(target, build(), retry.map(|_| (left, delay)))
                .await;
            let wait = once
                .then(|| crate::utils::http::transient_backoff(&answer, done, retries, delay))
                .flatten()
                .filter(|_| !target.session.is_cancelled());
            let Some(wait) = wait else {
                return Ok((turn, answer?));
            };
            if answer.is_err() {
                crate::untick_request_failure();
            }
            drop(turn);
            tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
            done += 1;
            session::count(retry).await;
        }
    }

    async fn send(
        &self,
        target: &Target,
        request: RequestBuilder,
        retry: Option<(u32, u64)>,
    ) -> Result<Response, reqwest::Error> {
        let (client, request) = request.build_split();
        let mut request = request.inspect_err(|_| crate::tick_request_failure())?;
        for (name, value) in self.source_headers() {
            if let (Ok(name), Ok(value)) = (name.parse::<HeaderName>(), value.parse()) {
                request.headers_mut().entry(name).or_insert(value);
            }
        }
        let request = RequestBuilder::from_parts(client, request);
        send(target, self.cookies.as_ref(), request, retry).await
    }

    async fn turn(&self, client: &Client, target: &Target, param: &str) -> Turn {
        let shared = async |reuses_token| Turn {
            reuses_token,
            _guard: Some(Guard::Shared(self.visit.clone().read_owned().await)),
        };
        if !self.has_token_beside(param) {
            let turn = shared(false).await;
            if self.cookies.is_some() {
                // A failed load leaves the cell empty for the next one to retry.
                let load = async || match Box::pin(self.load_page(client, target)).await {
                    Some(html) => {
                        self.adopt(&html);
                        Ok(())
                    }
                    None => Err(()),
                };
                let _ = self.loaded.get_or_try_init(load).await;
            }
            return turn;
        }
        let reusable = || self.reusable.load(Relaxed) && self.loaded.initialized();
        if reusable() {
            return shared(true).await;
        }
        let guard = self.visit.clone().write_owned().await;
        // Those queued up here would otherwise go on one after another.
        if target.session.is_cancelled() {
            return Turn {
                reuses_token: false,
                _guard: None,
            };
        }
        if reusable() {
            drop(guard);
            return shared(true).await;
        }
        if let Some(html) = Box::pin(self.load_page(client, target)).await {
            self.adopt(&html);
            let _ = self.loaded.set(());
        }
        Turn {
            reuses_token: false,
            _guard: Some(Guard::Alone(guard)),
        }
    }

    /// Load the page after a submission that the server took, and see whether it
    /// still shows the token of that submission. Then later ones can go out at
    /// once and without a page load each, see [`Self::reuse_token`].
    ///
    /// Only after one that was taken: a value that fails validation leaves a
    /// single-use token unspent, and the page shows that one again as well.
    pub(crate) async fn token_lasts(&self, client: &Client, target: &Target) -> bool {
        // Another form may be about to submit the token that this page replaces.
        let _alone = self.visit.write().await;
        let html = self.load_page(client, target).await;
        html.is_some_and(|html| self.adopt(&html) == Some(false))
    }

    pub(crate) fn reuse_token(&self) {
        self.reusable.store(true, Relaxed);
    }

    /// [`Self::token_lasts`] for the operator's `body`, sent as it is but for
    /// the token. If the server does not take that, it takes nothing.
    async fn try_token(&self, client: &Client, target: &Target, body: &str) {
        let build = || {
            crate::utils::build_request(
                client,
                target,
                target.parse_method(),
                target.url.clone(),
                Some(self.with_tokens(body)),
            )
        };
        crate::record_outbound_request().await;
        let answer = Box::pin(self.submit(client, target, "", None, build)).await;
        if answer.is_ok_and(|answer| !is_refusal(answer.status().as_u16()))
            && self.token_lasts(client, target).await
        {
            self.reuse_token();
        }
    }

    /// The caller holds the visit.
    async fn load_page(&self, client: &Client, target: &Target) -> Option<String> {
        let request = crate::utils::build_request(
            client,
            target,
            reqwest::Method::GET,
            self.page.clone(),
            None,
        );
        crate::record_outbound_request().await;
        let page = send(target, self.cookies.as_ref(), request, None).await;
        if target.delay > 0 {
            tokio::time::sleep(std::time::Duration::from_millis(target.delay)).await;
        }
        crate::utils::http::read_body_counted(page.ok()?).await.ok()
    }

    /// This form among those of a page. Several may post to one URL, told apart
    /// by a hidden field (`action` in WordPress, `form_id` in Drupal), each with
    /// a token of its own.
    fn find_in<'f>(&self, forms: &'f [RenderedForm]) -> Option<&'f RenderedForm> {
        // Sets, because the page decides how many fields there are to compare, and
        // the operator's body how many look like a token.
        let tokens: HashSet<String> = self.tokens().iter().map(|(name, _)| name.clone()).collect();
        let names: HashSet<&str> = self.fields.iter().map(|(name, _)| &**name).collect();
        let pairs: HashSet<(&str, &str)> = self.fields.iter().map(|(n, v)| (&**n, &**v)).collect();
        let likeness = |form: &RenderedForm| {
            let same = |(name, value): &&(String, Option<String>)| match value {
                Some(value) if !tokens.contains(name) => pairs.contains(&(&**name, &**value)),
                _ => names.contains(&**name),
            };
            let same_action = form.action.as_ref() == Some(&self.action);
            (same_action, form.fields.iter().filter(same).count())
        };
        // Reversed, because `max_by_key` returns the last of equals.
        forms
            .iter()
            .rev()
            .filter(|form| form.hidden_names().any(|name| tokens.contains(name)))
            .max_by_key(|form| likeness(form))
    }

    /// Take over the tokens `html` shows for this form, and say whether any is a
    /// new one. `None` when the form is not there; the old values then stay.
    fn adopt(&self, html: &str) -> Option<bool> {
        let forms = rendered_post_forms(html, &self.page);
        let form = self.find_in(&forms)?;
        let mut changed = false;
        let mut tokens = self.tokens();
        let mut size: usize = tokens.iter().map(|(_, value)| value.len()).sum();
        for (name, value) in &mut *tokens {
            let Some(new) = form.hidden(name).filter(|new| new != value) else {
                continue;
            };
            let resized = size - value.len() + new.len();
            if resized > size.max(MAX_TOKEN_BYTES) {
                continue;
            }
            size = resized;
            changed |= !is_masked(name);
            new.clone_into(value);
        }
        Some(changed)
    }
}

#[cfg(test)]
mod tests;
