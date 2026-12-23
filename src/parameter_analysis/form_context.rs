//! The form a parameter belongs to.
//!
//! Form discovery proves a field reflects by submitting the whole form. The scan
//! that follows has to submit the whole form too: a server rejects a body whose
//! required fields or anti-CSRF token are missing, and every payload then lands
//! on an error page. [`FormContext`] keeps the other fields for that, and reads
//! the token again when the server accepts it only once.

use crate::target_parser::Target;
use crate::target_parser::session::{self, CookieJar, is_refusal, send};
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::{Client, RequestBuilder, Response};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use tokio::sync::{OnceCell, OwnedRwLockReadGuard, OwnedRwLockWriteGuard, RwLock};
use url::Url;

/// Most bytes of names and values kept of a form. The page decides how large they
/// are, and every payload sends all of them. Room for a sizeable `__VIEWSTATE`.
const MAX_FORM_BYTES: usize = 256 * 1024;

#[derive(Debug)]
enum FormBody {
    Fields(Vec<(String, String)>),
    /// A captured multipart body in its wire framing.
    Raw(String),
}

#[derive(Debug)]
pub struct FormContext {
    /// The page that renders the form, and so issues its token.
    page: Url,
    /// Where the form posts to.
    action: Url,
    body: Mutex<FormBody>,
    /// Names of the fields holding a server-issued token.
    tokens: Vec<String>,
    /// The session the page was served in. `None` when nothing here depends on
    /// one: a server with session files (PHP's default) handles one request per
    /// session at a time, so cookies would make a parallel scan a serial one.
    pub(crate) cookies: Option<CookieJar>,
    /// Set once `page` was loaded in that session.
    loaded: OnceCell<()>,
    /// Held alone from reading a token to submitting it. A newer token may void
    /// the older one, so nothing else may load the page in between.
    visit: Arc<RwLock<()>>,
    /// Every submission is made through one parameter, so what the server did
    /// with the token of one tells about the next.
    learns: bool,
    /// A submission was made with the token now in `body`.
    submitted: AtomicBool,
    /// The token in `body` is good for further submissions.
    reusable: AtomicBool,
    /// [`MASKED_TOKENS`] holds here.
    masks: AtomicBool,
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

/// Whether a field name is one frameworks give their anti-CSRF token.
fn is_token_name(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["csrf", "xsrf", "token", "nonce"]
        .iter()
        .any(|part| name.contains(part))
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

/// The value a browser submits for an untouched `input`, `textarea` or `select`.
pub(crate) fn default_value(field: &scraper::ElementRef<'_>) -> String {
    let own = |el: &scraper::ElementRef<'_>| el.value().attr("value").map(str::to_string);
    let text = |el: &scraper::ElementRef<'_>| el.text().collect::<String>();
    match field.value().name() {
        "textarea" => {
            let text = text(field);
            // The parser keeps the one newline a browser drops.
            text.strip_prefix('\n').unwrap_or(&text).to_string()
        }
        "select" => {
            let options = || {
                field
                    .descendent_elements()
                    .filter(|el| el.value().name() == "option")
            };
            options()
                .find(|option| option.value().attr("selected").is_some())
                .or_else(|| options().next())
                .map(|option| own(&option).unwrap_or_else(|| text(&option).trim().to_string()))
                .unwrap_or_default()
        }
        _ => own(field).unwrap_or_default(),
    }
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
    fn new(target: &Target, page: Url, action: Url, body: FormBody, tokens: Vec<String>) -> Self {
        Self {
            page,
            action,
            body: Mutex::new(body),
            cookies: Some(CookieJar::default()),
            loaded: OnceCell::new(),
            visit: target.session.visit(target),
            learns: true,
            submitted: AtomicBool::new(false),
            reusable: AtomicBool::new(false),
            masks: AtomicBool::new(true),
            refuses_anyway: AtomicBool::new(false),
            tokens,
        }
    }

    /// A form found on the target's page. `tokens` names its fields for which
    /// [`is_token_field`] holds. `stateful` says the scan looks for what a
    /// submission leaves in the session, and not only at the answer to it.
    pub(crate) fn discovered(
        target: &Target,
        action: Url,
        mut fields: Vec<(String, String)>,
        tokens: Vec<String>,
        stateful: bool,
    ) -> Self {
        let mut size = 0;
        fields.retain(|(name, value)| {
            let fits = size + name.len() + value.len() <= MAX_FORM_BYTES;
            if fits {
                size += name.len() + value.len();
            }
            fits
        });
        let body = FormBody::Fields(fields);
        let mut form = Self::new(target, target.url.clone(), action, body, tokens);
        if form.tokens.is_empty() && !stateful {
            form.cookies = None;
        }
        // Discovery goes through all fields. The one that fails validation
        // leaves a token unspent that the next one spends.
        form.learns = false;
        form
    }

    /// Continue the session the page was served in, instead of loading it again.
    pub(crate) fn join_session<'a>(&self, set_cookies: impl IntoIterator<Item = &'a HeaderValue>) {
        if let Some(cookies) = &self.cookies {
            cookies.absorb(&self.page, &self.page, set_cookies);
            let _ = self.loaded.set(());
        }
    }

    /// The same form for a visitor of its own, so that what one parameter stores
    /// in the session does not show up in the answers to another.
    pub(crate) fn in_new_session(&self, target: &Target) -> Arc<Self> {
        let body = match &*self.body_lock() {
            FormBody::Fields(fields) => FormBody::Fields(fields.clone()),
            FormBody::Raw(raw) => FormBody::Raw(raw.clone()),
        };
        let tokens = self.tokens.clone();
        let mut form = Self::new(target, self.page.clone(), self.action.clone(), body, tokens);
        form.masks = AtomicBool::new(self.masks.load(Relaxed));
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
        let body = match crate::target_parser::raw_multipart_fields(data) {
            Some(_) => FormBody::Raw(data.to_string()),
            // JSON, XML and the like parse as one pair named after everything.
            None if data.trim_start().starts_with(['{', '[', '<']) => return None,
            None => FormBody::Fields(
                url::form_urlencoded::parse(data.as_bytes())
                    .into_owned()
                    .collect(),
            ),
        };
        let page = target.url.clone();
        let mut form = Self::new(target, page, target.url.clone(), body, Vec::new());
        form.tokens = form.fields().into_iter().map(|(name, _)| name).collect();
        form.tokens.retain(|name| is_token_name(name));
        if form.tokens.is_empty() {
            return None;
        }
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
            let Some(html) = form.load_page(&client, target).await else {
                continue;
            };
            let forms = rendered_post_forms(&html, &form.page);
            if let Some(rendered) = form.find_in(&forms) {
                // The rest only sounds like one (`token_type`).
                form.tokens.retain(|name| rendered.hidden(name).is_some());
                return Some(Arc::new(form));
            }
        }
        None
    }

    fn body_lock(&self) -> std::sync::MutexGuard<'_, FormBody> {
        self.body.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fields(&self) -> Vec<(String, String)> {
        match &*self.body_lock() {
            FormBody::Fields(fields) => fields.clone(),
            FormBody::Raw(raw) => {
                crate::target_parser::raw_multipart_fields(raw).unwrap_or_default()
            }
        }
    }

    /// The form's own values as a request body: `name=value` pairs, or the
    /// captured multipart text. The body builders in `scanning::url_inject` take
    /// either and put the payload in.
    pub(crate) fn body(&self) -> String {
        match &*self.body_lock() {
            FormBody::Raw(raw) => raw.clone(),
            // `%20`, not `+`: the multipart builder does not read `+` as a space.
            FormBody::Fields(fields) => fields
                .iter()
                .map(|(name, value)| {
                    format!(
                        "{}={}",
                        urlencoding::encode(name),
                        urlencoding::encode(value)
                    )
                })
                .collect::<Vec<_>>()
                .join("&"),
        }
    }

    pub(crate) fn is_token(&self, name: &str) -> bool {
        self.tokens.iter().any(|token| token == name)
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
    /// that token is in [`Self::body`]. `retry` is as for [`send`], and as there
    /// the caller counts the request.
    pub(crate) async fn submit(
        &self,
        client: &Client,
        target: &Target,
        param: &str,
        retry: Option<(u32, u64)>,
        build: impl Fn() -> RequestBuilder,
    ) -> Result<Response, reqwest::Error> {
        let turn = self.turn(client, target, param).await;
        let answer = self.send(target, build(), retry).await?;
        if !turn.reuses_token
            || !is_refusal(answer.status().as_u16())
            || self.refuses_anyway.load(Relaxed)
            || target.session.is_cancelled()
        {
            return Ok(answer);
        }
        // Did the token go bad, say with a session the last payload ended?
        drop(turn);
        self.reusable.store(false, Relaxed);
        Box::pin(async {
            let _turn = self.turn(client, target, param).await;
            session::count(retry).await;
            let answer = self.send(target, build(), retry).await?;
            if is_refusal(answer.status().as_u16()) {
                self.refuses_anyway.store(true, Relaxed);
            } else {
                self.masks.store(false, Relaxed);
                self.reusable.store(false, Relaxed);
            }
            Ok(answer)
        })
        .await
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
        if self.tokens.is_empty() {
            let turn = shared(false).await;
            if self.cookies.is_some() {
                // A failed load leaves the cell empty for the next one to retry.
                let load = async || match Box::pin(self.load_page(client, target)).await {
                    Some(_) => Ok(()),
                    None => Err(()),
                };
                let _ = self.loaded.get_or_try_init(load).await;
            }
            return turn;
        }
        if self.reusable.load(Relaxed) {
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
        // A payload in the token field itself replaces the token.
        if !self.is_token(param) {
            if self.reusable.load(Relaxed) {
                drop(guard);
                return shared(true).await;
            }
            Box::pin(self.renew(client, target)).await;
        }
        Turn {
            reuses_token: false,
            _guard: Some(Guard::Alone(guard)),
        }
    }

    /// Load the page and take over the token it shows. When that is the one just
    /// submitted, loading the page again is of no use.
    async fn renew(&self, client: &Client, target: &Target) {
        let Some(html) = self.load_page(client, target).await else {
            return;
        };
        let changed = self.adopt(&html);
        if self.submitted.swap(true, Relaxed) && self.learns && changed == Some(false) {
            self.reusable.store(true, Relaxed);
        }
    }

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
        let own = self.fields();
        let likeness = |form: &RenderedForm| {
            let same = |(name, value): &&(String, Option<String>)| {
                own.iter().any(|(n, v)| {
                    n == name && (self.is_token(n) || value.as_ref().is_none_or(|value| value == v))
                })
            };
            let same_action = form.action.as_ref() == Some(&self.action);
            (same_action, form.fields.iter().filter(same).count())
        };
        // Reversed, because `max_by_key` returns the last of equals.
        forms
            .iter()
            .rev()
            .filter(|form| self.tokens.iter().any(|name| form.hidden(name).is_some()))
            .max_by_key(|form| likeness(form))
    }

    /// Take over the tokens `html` shows for this form, and say whether any is a
    /// new one. `None` when the form is not there; the old values then stay.
    fn adopt(&self, html: &str) -> Option<bool> {
        let forms = rendered_post_forms(html, &self.page);
        let form = self.find_in(&forms)?;
        let old = self.fields();
        let masks = self.masks.load(Relaxed);
        let mut changed = false;
        let mut body = self.body_lock();
        for name in &self.tokens {
            let Some(value) = form.hidden(name) else {
                continue;
            };
            changed |= !(masks && MASKED_TOKENS.contains(&name.as_str()))
                && old.iter().any(|(n, v)| n == name && v != value);
            match &mut *body {
                FormBody::Raw(raw) => set_raw_part(raw, name, value),
                FormBody::Fields(fields) => {
                    for field in fields.iter_mut().filter(|(n, _)| n == name) {
                        field.1 = value.to_string();
                    }
                }
            }
        }
        Some(changed)
    }
}

#[cfg(test)]
mod tests;
