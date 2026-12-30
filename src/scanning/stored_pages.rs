//! The pages that show a stored value (`--sxss`).
//!
//! A comment is written on one page and read on another. Without `--sxss-url`
//! only the pages around the form were checked, and a scan of anything else came
//! back clean. [`locate`] stores a number of its own through every parameter and
//! follows the links around the form until the numbers turn up.
//!
//! A page made for each submission (`/post/31`) cannot be written down as a URL.
//! For those [`StoredPages`] keeps how to get there, and [`pages_of_submission`]
//! goes that way after every payload.

use crate::engine_options::EngineOptions;
use crate::parameter_analysis::{Location, Param};
use crate::scanning::check_reflection;
use crate::scanning::url_inject::{cookie_jar, send_injection};
use crate::target_parser::Target;
use crate::target_parser::session::{self, CookieJar};
use reqwest::Client;
use reqwest::header::{CONTENT_TYPE, HeaderMap, LOCATION};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, OnceLock};
use std::time::Duration;
use tokio::time::sleep;
use url::Url;

/// Most pages read in one search, of which there are two at most.
const MAX_PAGES: usize = 30;
/// Links followed in a row from a page the search starts at.
const MAX_DEPTH: usize = 3;
/// Links read per page, and those of them kept as candidates.
const MAX_LINKS: usize = 2000;
const MAX_CANDIDATES: usize = 200;
const MAX_URL_LEN: usize = 2048;
/// Links kept of those that differ only in numbers (`/post/1`, `/post/2`).
const MAX_ALIKE: usize = 5;
/// Pages checked per parameter and payload. A name in the site's header is on
/// every page there is.
const MAX_SHOWN: usize = 4;
/// New pages looked at after one submission.
const MAX_NEW: usize = 3;
/// Links remembered per target.
const MAX_SEEN: usize = 100_000;

/// What the scan knows about the pages that show a parameter's stored value.
#[derive(Debug, Default)]
pub struct StoredPages {
    /// These show whatever was submitted last.
    pages: Vec<Url>,
    /// The answer to a submission leads to the page made for it.
    from_answer: bool,
    /// These get a link to the page made for a submission.
    lists: Vec<Url>,
    /// That link takes a while.
    late: bool,
    /// Pages made for earlier submissions. What they show besides the value (the
    /// latest posts, say) is on the next one too.
    examples: Vec<Url>,
    /// The same, around the form.
    others: Vec<Url>,
    /// So did the answer to the submission.
    in_answer: bool,
    seen: Arc<Seen>,
    /// What the store probe saw, before the first payload.
    probed: OnceLock<Probed>,
    /// Where the payload checked last was found.
    shown_on: Mutex<Option<Url>>,
    /// Payloads checked so far.
    tries: AtomicUsize,
    /// One of them was on a page that did not show the value of the store probe.
    woke: AtomicBool,
}

/// Where a harmless value sent through a parameter came back.
#[derive(Debug)]
pub(crate) struct Probed {
    /// The pages to check that showed it.
    pub(crate) pages: Vec<Url>,
    /// Those that have it, but had it before as well: one that shows the last value
    /// only, or that of another parameter.
    pub(crate) unsure: Vec<Url>,
    /// Those without it.
    pub(crate) silent: Vec<Url>,
    /// A page made for that submission showed it.
    pub(crate) on_new_page: bool,
    /// The answer to the submission did.
    pub(crate) in_answer: bool,
    /// All of these had it as text or in an attribute, where an escaped payload does
    /// nothing.
    as_text: bool,
}

impl Probed {
    pub(crate) fn new() -> Self {
        Self {
            pages: Vec::new(),
            unsure: Vec::new(),
            silent: Vec::new(),
            on_new_page: false,
            in_answer: false,
            as_text: true,
        }
    }

    /// Note how `page` shows `marker`.
    pub(crate) fn saw(&mut self, page: &str, marker: &str) {
        self.as_text =
            self.as_text && crate::parameter_analysis::copies::are_plain_text(page, marker);
    }

    pub(crate) fn on_a_page(&self) -> bool {
        !self.pages.is_empty() || self.on_new_page
    }

    fn is_only_in_answer(&self) -> bool {
        self.in_answer && !self.on_a_page() && self.unsure.is_empty()
    }
}

/// Links that were there before the submission at hand, as hashes: the target
/// decides how many there are and how long.
#[derive(Debug, Default)]
struct Seen(Mutex<HashSet<u64>>);

impl Seen {
    /// The `links` that were not there before, the likeliest to be made for a
    /// submission first. From now on they were there.
    fn take_new(&self, links: Vec<Link>) -> Vec<Link> {
        let mut known = lock(&self.0);
        let mut is_new = |part: &str, value: &str| {
            let mut hasher = DefaultHasher::new();
            (part, value).hash(&mut hasher);
            known.len() < MAX_SEEN && known.insert(hasher.finish())
        };
        let mut new: Vec<(bool, Link)> = Vec::new();
        for link in links {
            // Some sites put a timestamp into every link. That is no new page.
            let new_path = is_new("path", link.url.path());
            if is_new("url", link.url.as_str()) {
                new.push((new_path, link));
            }
        }
        new.sort_by_key(|(new_path, link)| (!new_path, link.rank));
        new.into_iter().map(|(_, link)| link).collect()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl StoredPages {
    /// The pages to check for a payload, if the search found any that show the
    /// value. It read the ones around the form too.
    pub(crate) fn found(&self) -> Option<Vec<Url>> {
        let pages: Vec<Url> = self.pages.iter().chain(&self.others).cloned().collect();
        (!pages.is_empty() || self.reads_answer()).then_some(pages)
    }

    /// Whether [`pages_of_submission`] needs the answer to a submission.
    fn reads_answer(&self) -> bool {
        self.from_answer || !self.lists.is_empty()
    }
}

/// Note the page the payload just sent through `param` was found on. `None`, which
/// comes first for each payload: in the answer to the injection itself, if at all.
pub(crate) fn note_shown(param: &Param, page: Option<&Url>) {
    let Some(stored) = &param.stored else {
        return;
    };
    *lock(&stored.shown_on) = page.cloned();
    match page {
        None => {
            stored.tries.fetch_add(1, Relaxed);
        }
        Some(page) if stored.probed.get().is_some_and(|p| p.silent.contains(page)) => {
            stored.woke.store(true, Relaxed);
        }
        Some(_) => {}
    }
}

/// The page [`note_shown`] was given last, as it goes into a report.
pub(crate) fn shown_on(param: &Param) -> Option<String> {
    let mut page = lock(&param.stored.as_ref()?.shown_on).clone()?;
    let _ = page.set_username("");
    let _ = page.set_password(None);
    Some(page.into())
}

/// Note where the store probe saw its value.
pub(crate) fn note_probed(param: &Param, probed: Probed) {
    if let Some(stored) = &param.stored {
        // A parameter is probed once.
        let _ = stored.probed.set(probed);
    }
}

fn probed(param: &Param) -> Option<&Probed> {
    param.stored.as_ref()?.probed.get()
}

/// Whether to wait for a page to show the value although the answer to the
/// submission has it: the operator or the search named one.
pub(crate) fn expects_page(param: &Param, args: &EngineOptions) -> bool {
    !args.sxss_url.is_empty() || param.stored.as_ref().is_some_and(|s| s.found().is_some())
}

/// Whether to read the page at `url` no more: it showed neither the value of the
/// store probe nor any of the first payloads. A handler can take those and not the
/// harmless value, which it may find too short, or show only what it refuses.
pub(crate) fn is_silent(param: &Param, url: &Url) -> bool {
    probed(param).is_some_and(|probed| probed.silent.contains(url)) && gave_up_on_silent(param)
}

/// Whether nothing but the answer to a submission shows the value of `param`, after
/// as many payloads.
pub(crate) fn is_only_in_answer(param: &Param) -> bool {
    probed(param).is_some_and(Probed::is_only_in_answer) && gave_up_on_silent(param)
}

/// How many payloads a page that never showed a value gets.
const PAYLOADS_BEFORE_GIVING_UP: usize = 48;

fn gave_up_on_silent(param: &Param) -> bool {
    param.stored.as_ref().is_some_and(|stored| {
        stored.tries.load(Relaxed) >= PAYLOADS_BEFORE_GIVING_UP && !stored.woke.load(Relaxed)
    })
}

/// Whether all that shows the value of `param` has it as text or in an attribute.
pub(crate) fn is_shown_as_text(param: &Param) -> bool {
    probed(param).is_some_and(|probed| probed.as_text)
}

/// Whether every page known to show the value of `param` has the payload just sent
/// escaped, given the pages that do. One that strips it instead may let a later
/// payload through. `in_answer` says it for the answer to the injection.
pub(crate) fn is_escaped_everywhere(
    param: &Param,
    escaped_on: &[Url],
    new_pages: &[Url],
    in_answer: impl FnOnce() -> bool,
) -> bool {
    let Some(stored) = &param.stored else {
        return false;
    };
    let probed = stored.probed.get();
    let answer_shows = stored.in_answer || probed.is_some_and(|p| p.in_answer);
    let new_page_shows = stored.reads_answer() || probed.is_some_and(|p| p.on_new_page);
    let mut fixed = stored
        .pages
        .iter()
        .chain(&stored.others)
        .chain(probed.iter().flat_map(|p| p.pages.iter().chain(&p.unsure)))
        .peekable();
    // The answer alone will do only if the probe has looked for a page.
    let only_in_answer = probed.is_some_and(Probed::is_only_in_answer);
    let is_known = fixed.peek().is_some() || new_page_shows || only_in_answer;
    is_known
        && fixed.all(|page| escaped_on.contains(page))
        && (!new_page_shows || new_pages.iter().any(|page| escaped_on.contains(page)))
        && (!answer_shows || in_answer())
}

/// Whether the answer to an injection has to be read for [`pages_of_submission`].
pub(crate) fn reads_answer(target: &Target, param: &Param) -> bool {
    param.stored.as_ref().is_some_and(|s| s.reads_answer())
        || crate::scanning::url_inject::multipart_file_target(target.data.as_deref(), &param.name)
            .is_some()
}

/// The pages that came to be with a submission through `param`: the uploaded
/// file, and the page made for it. `answer` is what the server said to it.
pub(crate) async fn pages_of_submission(
    client: &Client,
    target: &Target,
    param: &Param,
    args: &EngineOptions,
    answer: (&Url, &HeaderMap, &str),
) -> Vec<Url> {
    let (url, headers, body) = answer;
    let mut pages = check_reflection::uploaded_file_urls(target, param, args, url, headers, body);
    let Some(stored) = param.stored.as_ref().filter(|s| s.reads_answer()) else {
        return pages;
    };
    let scope = Scope::new(target, args);
    if stored.from_answer {
        let links = scope.answer_links(url, headers, body);
        pages.extend(newest(stored.seen.take_new(links)));
    }
    let looks = if stored.late { looks(args) } else { 1 };
    for look in 0..looks {
        if stored.lists.is_empty() || !wait_before(look, target).await {
            break;
        }
        let mut links = Vec::new();
        for list in &stored.lists {
            if let Some(page) = fetch(client, scope, cookie_jar(param), list).await {
                links.extend(scope.links(&page.text, &page.url));
            }
        }
        let new = stored.seen.take_new(links);
        if !new.is_empty() {
            pages.extend(newest(new));
            break;
        }
    }
    pages
}

/// Remember the links that are there before `param` submits anything, and return
/// what the pages made for earlier submissions show.
pub(crate) async fn before_first_submission(
    client: &Client,
    target: &Target,
    param: &Param,
    args: &EngineOptions,
) -> Vec<String> {
    let Some(stored) = &param.stored else {
        return Vec::new();
    };
    let scope = Scope::new(target, args);
    let jar = cookie_jar(param);
    remember_links(client, scope, jar, &stored.lists, &stored.seen).await;
    let mut bodies = Vec::new();
    for example in &stored.examples {
        bodies.extend(fetch(client, scope, jar, example).await.map(|p| p.text));
    }
    bodies
}

async fn remember_links(
    client: &Client,
    scope: Scope<'_>,
    jar: Option<&CookieJar>,
    lists: &[Url],
    seen: &Seen,
) {
    for list in lists {
        if let Some(page) = fetch(client, scope, jar, list).await {
            seen.take_new(scope.links(&page.text, &page.url));
        }
    }
}

struct Page {
    url: Url,
    /// Where it redirects to.
    next: Option<Url>,
    text: String,
    /// A browser would run a script in it.
    renders: bool,
}

async fn fetch(
    client: &Client,
    scope: Scope<'_>,
    jar: Option<&CookieJar>,
    url: &Url,
) -> Option<Page> {
    let Scope { target, args, .. } = scope;
    let request =
        crate::utils::build_request(client, target, reqwest::Method::GET, url.clone(), None);
    crate::record_outbound_request().await;
    let answer = session::send_aside(target, jar, request, None).await;
    pause(target, args).await;
    let answer = answer.ok()?;
    let headers = answer.headers().clone();
    let url = answer.url().clone();
    let dropped = args.ignore_return.contains(&answer.status().as_u16())
        || crate::utils::http::runs_no_script(&headers);
    let text = crate::utils::http::read_body_counted(answer).await.ok()?;
    Some(Page {
        renders: !dropped && check_reflection::response_body_supports_xss(mime(&headers), &text),
        next: scope.redirect(&url, &headers),
        url,
        text,
    })
}

async fn pause(target: &Target, args: &EngineOptions) {
    let pause = crate::utils::rate_limit::inter_request_pause(
        target.delay,
        target.waf_extra_delay_ms,
        args.waf_evasion,
    );
    if !pause.is_zero() {
        sleep(pause).await;
    }
}

fn mime(headers: &HeaderMap) -> &str {
    headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

/// Those of [`Seen::take_new`] worth loading.
fn newest(links: Vec<Link>) -> impl Iterator<Item = Url> {
    links.into_iter().take(MAX_NEW).map(|link| link.url)
}

/// How often to look for a store that shows up late.
fn looks(args: &EngineOptions) -> u64 {
    u64::from(args.sxss_retries.max(1))
}

/// Wait before look number `look`, as long as the check for a payload does.
/// `false` when the scan was stopped.
async fn wait_before(look: u64, target: &Target) -> bool {
    if look > 0 && !target.session.is_cancelled() {
        let wait = (500 * look).min(crate::cmd::scan::MAX_SXSS_BACKOFF_MS);
        sleep(Duration::from_millis(wait)).await;
    }
    !target.session.is_cancelled()
}

/// Which pages the search may load.
#[derive(Clone, Copy)]
struct Scope<'a> {
    target: &'a Target,
    args: &'a EngineOptions,
    /// The search under way.
    marker: Option<Marker>,
}

#[derive(Clone)]
struct Link {
    url: Url,
    /// Its text or address has a number of the search in it.
    marked: bool,
    /// Its place among the links that differ from it only in numbers, highest
    /// numbers first: a new entry usually has the highest one.
    rank: usize,
}

/// What says that a page does something when it is loaded, wherever it is in the
/// address: `deletepost.php`, `?action=trashcomment`.
const ACTS_ANYWHERE: [&str; 13] = [
    "delete",
    "remove",
    "destroy",
    "trash",
    "logout",
    "logoff",
    "signout",
    "signoff",
    "unsubscribe",
    "uninstall",
    "deactivate",
    "approve",
    "spam",
];

/// The same, as a word of its own only.
const ACTS_WHEN_LOADED: &str = "\
    del rm erase drop purge clear empty reset revoke cancel disable terminate kill shutdown \
    restart reboot restore reject accept confirm vote buy pay checkout ban block";

/// Whether loading `url` may log the visitor out or change data. Browsers do not
/// follow links on their own, so sites have such links.
pub(crate) fn acts_when_loaded(url: &Url) -> bool {
    let address = [url.path(), url.query().unwrap_or("")].join("?");
    // Any encoding: `/logout?msg=%B7%CE` is not UTF-8.
    let address = urlencoding::decode_binary(address.as_bytes());
    names_an_action(&String::from_utf8_lossy(&address))
}

/// Whether one of the words in `text` is what such a link is called.
pub(crate) fn names_an_action(text: &str) -> bool {
    has_word(text, |word| {
        ACTS_WHEN_LOADED.split(' ').any(|w| w == word)
            || ACTS_ANYWHERE.iter().any(|w| word.contains(w))
    })
}

/// Whether `text` is what a site calls the end of a session.
pub(crate) fn names_logout(text: &str) -> bool {
    has_word(text, |word| {
        ["logout", "logoff", "signout"].iter().any(|name| {
            let rest = word.strip_prefix(name);
            // `logoutput.txt` is a file.
            word.ends_with(name) || rest.is_some_and(|rest| !rest.starts_with("put"))
        })
    })
}

/// Whether `text` says nothing else than that: `log-out`, not `how-to-log-out`.
pub(crate) fn is_logout(text: &str) -> bool {
    let letters = text.chars().filter(|c| c.is_alphanumeric());
    let word: String = letters.flat_map(char::to_lowercase).take(9).collect();
    matches!(&*word, "logout" | "logoff" | "signout")
}

/// Whether `is_one` holds for a word in `text`, or for "log out" and the like
/// written as one.
fn has_word(text: &str, is_one: impl Fn(&str) -> bool) -> bool {
    let mut words: Vec<String> = Vec::new();
    let mut last = ' ';
    for c in text.chars() {
        if c.is_alphanumeric() {
            // `signOut` is two words.
            if !last.is_alphanumeric() || (c.is_uppercase() && last.is_lowercase()) {
                words.push(String::new());
            }
            if let Some(word) = words.last_mut() {
                word.extend(c.to_lowercase());
            }
        }
        last = c;
    }
    words.iter().any(|word| is_one(word))
        || words.windows(2).any(|pair| {
            // Not "log output" or "sign outgoing".
            matches!(&*pair[0], "log" | "sign")
                && matches!(&*pair[1], "out" | "off")
                && is_one(&pair.concat())
        })
}

/// Files that show nothing a visitor wrote.
fn is_static_file(url: &Url) -> bool {
    const EXTENSIONS: &str = "\
        css js mjs map json xml rss atom txt csv png jpg jpeg gif svg ico webp avif bmp woff woff2 \
        ttf otf eot pdf doc docx xls xlsx ppt pptx zip gz tar tgz rar 7z exe dmg apk iso mp3 mp4 \
        webm ogg wav avi mov";
    let file = url.path().rsplit('/').next().unwrap_or("");
    file.rsplit_once('.')
        .is_some_and(|(_, ext)| EXTENSIONS.split(' ').any(|e| ext.eq_ignore_ascii_case(e)))
}

/// `url` without its numbers, and those numbers. Long hex ids count as numbers of
/// no known order.
fn shape(url: &Url) -> (String, Vec<u64>) {
    static NUMBERS: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"[0-9a-fA-F-]{16,}|[0-9]+").expect("valid number regex")
    });
    let mut numbers = Vec::new();
    let shape = NUMBERS.replace_all(url.as_str(), |found: &regex::Captures| {
        numbers.extend(found[0].parse::<u64>());
        "0"
    });
    (shape.into_owned(), numbers)
}

impl<'a> Scope<'a> {
    fn new(target: &'a Target, args: &'a EngineOptions) -> Self {
        Self {
            target,
            args,
            marker: None,
        }
    }

    /// `href` on `page`, if it is a page the search may load.
    fn page(&self, page: &Url, href: &str) -> Option<Url> {
        let href = href.trim();
        if href.is_empty() || href.starts_with('#') || href.len() > MAX_URL_LEN {
            return None;
        }
        let mut url = page.join(href).ok()?;
        url.set_fragment(None);
        // These come from the target's page and are loaded with the operator's
        // cookies, like the action of a form.
        let allowed = url.as_str().len() <= MAX_URL_LEN
            && crate::utils::http::same_origin_or_tls_upgrade(&self.target.url, &url)
            && self.args.url_in_scope(url.as_str())
            && !is_static_file(&url)
            && !acts_when_loaded(&url);
        allowed.then_some(url)
    }

    fn redirect(&self, page: &Url, headers: &HeaderMap) -> Option<Url> {
        let location = String::from_utf8_lossy(headers.get(LOCATION)?.as_bytes());
        self.page(page, &location)
    }

    /// Where the answer to a submission leads.
    fn answer_links(&self, url: &Url, headers: &HeaderMap, body: &str) -> Vec<Link> {
        let redirect = self.redirect(url, headers).map(|url| Link {
            url,
            marked: false,
            rank: 0,
        });
        redirect.into_iter().chain(self.links(body, url)).collect()
    }

    /// The pages `html` leads to, each once, in the order they are worth a look.
    fn links(&self, html: &str, page: &Url) -> Vec<Link> {
        static BY_SCRIPT: LazyLock<regex::Regex> = LazyLock::new(|| {
            regex::Regex::new(
                r#"\blocation(?:\.href)?\s*=\s*["']([^"'<>\s]+)|\blocation\.(?:replace|assign)\(\s*["']([^"'<>\s]+)"#,
            )
            .expect("valid script redirect regex")
        });
        let mut known = HashSet::new();
        let mut links: Vec<(Url, bool)> = Vec::new();
        let mut add = |base: &Url, href: &str, marked: bool| {
            if let Some(url) = self.page(base, href)
                && known.insert(url.clone())
            {
                links.push((url, marked));
            }
        };
        for found in BY_SCRIPT.captures_iter(html).take(MAX_LINKS) {
            if let Some(href) = found.get(1).or(found.get(2)) {
                add(page, href.as_str(), false);
            }
        }
        // Scoped, because the document cannot be held across an await.
        {
            let document = crate::utils::html::parse_document_bounded(html);
            let base = document
                .select(crate::scanning::selectors::base_with_href())
                .next()
                .and_then(|base| page.join(base.value().attr("href")?).ok())
                .unwrap_or_else(|| page.clone());
            let elements = document.select(crate::scanning::selectors::links());
            for element in elements.take(MAX_LINKS) {
                let attr = |name| element.value().attr(name);
                // A script takes these over, usually to ask first.
                let acts = attr("data-method").is_some_and(|m| !m.eq_ignore_ascii_case("get"))
                    || attr("data-confirm").is_some()
                    || attr("download").is_some()
                    || attr("onclick").is_some_and(|code| code.contains("confirm("));
                if acts {
                    continue;
                }
                if element.value().name() == "meta" {
                    let content = attr("content").unwrap_or("");
                    // `<meta http-equiv="refresh" content="1; url=/board">`
                    if let Some((_, href)) = content.split_once('=') {
                        add(&base, href.trim().trim_matches(['"', '\'']), false);
                    }
                    continue;
                }
                let Some(href) = attr("href").or(attr("src")) else {
                    continue;
                };
                let marked = self.marker.is_some_and(|marker| {
                    let has_number = |text: &str| !marker.count(text).is_empty();
                    has_number(href) || element.text().take(MAX_ALIKE).any(has_number)
                });
                add(&base, href, marked);
            }
        }
        ranked(links)
    }
}

/// Give each link its [`Link::rank`].
fn ranked(links: Vec<(Url, bool)>) -> Vec<Link> {
    let shapes: Vec<_> = links.iter().map(|(url, _)| shape(url)).collect();
    let mut alike: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, (shape, _)) in shapes.iter().enumerate() {
        alike.entry(shape).or_default().push(i);
    }
    let mut ranks = vec![0; links.len()];
    for group in alike.values_mut() {
        // Of ids without an order, the newest is the first or the last.
        let mut ends = VecDeque::from(std::mem::take(group));
        while let Some(first) = ends.pop_front() {
            group.push(first);
            group.extend(ends.pop_back());
        }
        group.sort_by_key(|&i| Reverse(&shapes[i].1));
        for (rank, &i) in group.iter().enumerate() {
            ranks[i] = rank;
        }
    }
    links
        .into_iter()
        .zip(ranks)
        .map(|((url, marked), rank)| Link { url, marked, rank })
        .collect()
}

/// The numbers a search stores. Digits get through where a longer or a mixed
/// value does not, and nothing changes their case.
#[derive(Clone, Copy)]
struct Marker {
    base: u32,
}

impl Marker {
    /// Ten digits: this one, five for the search, and four for the number in it.
    /// Ten that start with a nine are no date.
    const LEAD: &str = "9";
    const DIGITS: usize = Self::LEAD.len() + 5 + 4;
    const MAX: usize = 10_000;

    fn new(target: &Target) -> Self {
        let id = crate::utils::make_scan_id(target.url.as_str());
        let base = id.get(..8).and_then(|id| u32::from_str_radix(id, 16).ok());
        Self {
            base: base.unwrap_or(0) % 100_000,
        }
    }

    fn number(self, index: usize) -> String {
        format!("{}{:05}{:04}", Self::LEAD, self.base, index % Self::MAX)
    }

    /// How often `text` shows each number of this search.
    fn count(self, text: &str) -> HashMap<usize, usize> {
        let base = format!("{}{:05}", Self::LEAD, self.base);
        let mut counts = HashMap::new();
        for (at, _) in text.match_indices(&base) {
            let index = text.get(at + base.len()..at + Self::DIGITS);
            if let Some(index) = index.filter(|i| i.bytes().all(|b| b.is_ascii_digit()))
                && let Ok(index) = index.parse()
            {
                *counts.entry(index).or_default() += 1;
            }
        }
        counts
    }
}

/// A page that showed a number.
struct Shown {
    url: Url,
    /// The page that links to it.
    list: Option<Url>,
    times: usize,
}

struct Candidate {
    url: Url,
    list: Option<Url>,
    depth: usize,
    marked: bool,
    rank: usize,
    /// Path segments it does not share with the form.
    distance: usize,
}

struct Search<'a> {
    client: Client,
    scope: Scope<'a>,
    params: Vec<Param>,
    marker: Marker,
    /// One visitor for the whole search. The numbers tell the parameters apart,
    /// which is what each parameter has a session of its own for later.
    visitor: CookieJar,
    /// Per parameter.
    shown: Vec<Vec<Shown>>,
    /// The parameters whose number was in the answer to a submission.
    in_answer: HashSet<usize>,
    /// Where the answers so far led.
    answers: Vec<Link>,
    seen: Arc<Seen>,
}

/// Find the pages that show what is stored through the parameters of `target`,
/// and note them there. With `--sxss-url` the operator has said where to look.
pub(crate) async fn locate(target: &Target, args: &EngineOptions) -> Target {
    let mut located = target.clone();
    for param in &mut located.reflection_params {
        param.stored = Some(Arc::default());
    }
    let method = args.sxss_method.parse().unwrap_or(reqwest::Method::GET);
    let nothing_to_store = !target
        .reflection_params
        .iter()
        .any(crate::scanning::param_jobs::param_is_http_scannable);
    if !args.sxss_url.is_empty() || method != reqwest::Method::GET || nothing_to_store {
        return located;
    }
    let marker = Marker::new(target);
    let mut search = Search {
        client: target.build_client_or_default(),
        scope: Scope {
            marker: Some(marker),
            ..Scope::new(target, args)
        },
        params: target.reflection_params.clone(),
        marker,
        visitor: CookieJar::default(),
        shown: located
            .reflection_params
            .iter()
            .map(|_| Vec::new())
            .collect(),
        in_answer: HashSet::new(),
        answers: Vec::new(),
        seen: Arc::default(),
    };
    let stored = search.run().await;
    let was_seen = |s: &StoredPages| s.in_answer || s.found().is_some();
    if !search.stopped() && !stored.iter().any(was_seen) {
        target.session.set_store_unseen();
    }
    for (param, stored) in located.reflection_params.iter_mut().zip(stored) {
        crate::dbg_log!(
            "sxss: param {} shows up on {:?}, on new pages named by the answer: {}, or linked from {:?}",
            param.name,
            stored.pages.iter().map(Url::as_str).collect::<Vec<_>>(),
            stored.from_answer,
            stored.lists.iter().map(Url::as_str).collect::<Vec<_>>(),
        );
        param.stored = Some(Arc::new(stored));
    }
    located
}

impl Search<'_> {
    fn stopped(&self) -> bool {
        self.scope.target.session.is_cancelled()
    }

    async fn run(&mut self) -> Vec<StoredPages> {
        let all: Vec<usize> = (0..self.params.len())
            .filter(|&i| crate::scanning::param_jobs::param_is_http_scannable(&self.params[i]))
            // Two numbers each.
            .take(Marker::MAX / 2)
            .collect();
        let sent = self.submit_forms_whole(&all).await;
        self.search(&sent).await;

        let late = self.pages_showing_any().is_empty();
        if late {
            // One at a time, because the server may have refused a form with a
            // number in every field. In reverse, because where a submission replaces
            // the one before it, only the last can be seen.
            for &i in all.iter().rev() {
                self.submit(i, &self.marker.number(i)).await;
            }
            for look in 0..looks(self.scope.args) {
                wait_before(look, self.scope.target).await;
            }
            self.search(&all).await;
        }
        let pages = self.pages_showing_any();
        for &i in all.iter().filter(|_| !pages.is_empty()) {
            if !self.shown[i].is_empty() {
                continue;
            }
            self.submit(i, &self.marker.number(i)).await;
            for (url, list) in &pages {
                if let Some(page) = self.load(url).await {
                    self.note(&page, list.as_ref());
                }
            }
        }

        let mut out = Vec::new();
        for i in 0..self.params.len() {
            out.push(self.follow_up(i, late).await);
        }
        out
    }

    /// Store a number through every parameter: in one submission through all the
    /// text fields of a form, because each may replace the one before. The other
    /// fields of such a form stay as they are, so that it is accepted. Returns the
    /// parameters that got theirs.
    async fn submit_forms_whole(&mut self, all: &[usize]) -> Vec<usize> {
        let mut forms: Vec<Vec<usize>> = Vec::new();
        let mut form_of: HashMap<(Option<&str>, &str, bool), usize> = HashMap::new();
        for &i in all {
            let param = &self.params[i];
            let multipart = param.location == Location::MultipartBody;
            let fields = param
                .form_fields
                .as_deref()
                .filter(|_| multipart || param.location == Location::Body);
            let Some(fields) = fields else {
                forms.push(vec![i]);
                continue;
            };
            let key = (param.form_action_url.as_deref(), fields, multipart);
            let form = *form_of.entry(key).or_insert_with(|| {
                forms.push(Vec::new());
                forms.len() - 1
            });
            forms[form].push(i);
        }
        let mut sent = Vec::new();
        for mut form in forms {
            let is_text = |&i: &usize| self.params[i].free_text;
            if form.iter().any(is_text) {
                form.retain(is_text);
            }
            // Without text fields it is about a button or a hidden field, and only
            // one of them can be off for the rest to be taken.
            let together = self.params[form[0]].free_text;
            let numbers: HashMap<String, String> = form
                .iter()
                .filter(|_| together)
                .map(|&i| {
                    let name = urlencoding::encode(&self.params[i].name).into_owned();
                    (name, self.marker.number(i))
                })
                .collect();
            let batches: Vec<Vec<usize>> = match together {
                true => vec![form],
                false => form.into_iter().map(|i| vec![i]).collect(),
            };
            for batch in batches {
                let i = batch[0];
                let plain = self.params[i].form_fields.clone();
                if let Some(fields) = plain.as_deref().filter(|_| together) {
                    self.params[i].form_fields = Some(with_numbers(fields, &numbers).into());
                }
                self.submit(i, &self.marker.number(i)).await;
                self.params[i].form_fields = plain;
                sent.extend(batch);
            }
        }
        sent
    }

    /// Submit `value` through parameter `i`, and return where the answer leads.
    async fn submit(&mut self, i: usize, value: &str) -> Vec<Url> {
        let Scope { target, args, .. } = self.scope;
        if self.stopped() {
            return Vec::new();
        }
        let mut param = self.params[i].clone();
        // Go on with the session of the submissions before.
        param.form = param.form.map(|form| form.in_new_session(target));
        match &param.form {
            Some(form) if !self.visitor.is_empty() => form.continue_as(&self.visitor),
            Some(_) => {}
            None => {
                let jar = CookieJar::default();
                jar.take_over(&self.visitor);
                param.cookies = Some(Arc::new(jar));
            }
        }
        let value = crate::encoding::pre_encoding::apply_param_encoding(value, &param);
        let retry = Some((args.retries, args.retry_delay));
        let answer = send_injection(&self.client, target, &param, &value, retry).await;
        crate::tick_request_count();
        pause(target, args).await;
        if let Some(jar) = cookie_jar(&param) {
            self.visitor.take_over(jar);
        }
        let Ok(answer) = answer else {
            return Vec::new();
        };
        let status = answer.status().as_u16();
        let (url, headers) = (answer.url().clone(), answer.headers().clone());
        let Ok(text) = crate::utils::http::read_body_counted(answer).await else {
            return Vec::new();
        };
        // As for a payload: an API that repeats the value in JSON shows it to no one.
        if check_reflection::answer_renders(status, &headers, &text, &param, args) {
            self.in_answer.extend(self.marker.count(&text).into_keys());
        }
        let mut new = self.scope.answer_links(&url, &headers, &text);
        let files =
            check_reflection::uploaded_file_urls(target, &param, args, &url, &headers, &text);
        new.extend(files.into_iter().map(|url| Link {
            url,
            marked: false,
            rank: 0,
        }));
        let mut new = self.seen.take_new(new);
        new.truncate(MAX_CANDIDATES);
        let urls = new.iter().take(MAX_NEW).map(|l| l.url.clone()).collect();
        self.answers.extend(new);
        self.answers.truncate(MAX_CANDIDATES);
        urls
    }

    async fn load(&self, url: &Url) -> Option<Page> {
        if self.stopped() {
            return None;
        }
        fetch(&self.client, self.scope, Some(&self.visitor), url).await
    }

    /// Note which numbers `page` shows, and return them.
    fn note(&mut self, page: &Page, list: Option<&Url>) -> Vec<usize> {
        if !page.renders {
            return Vec::new();
        }
        let mut noted = Vec::new();
        for (i, times) in self.marker.count(&page.text) {
            let Some(shown) = self.shown.get_mut(i) else {
                continue;
            };
            noted.push(i);
            if shown.iter().all(|known| known.url != page.url) {
                shown.push(Shown {
                    url: page.url.clone(),
                    list: list.cloned(),
                    times,
                });
            }
        }
        noted
    }

    /// Where the search starts: the pages a scan without it would check, whatever
    /// their address says, the page the operator's request came from, and the site's
    /// front page.
    fn starts(&self) -> Vec<Url> {
        let Scope { target, args, .. } = self.scope;
        let known = self
            .params
            .iter()
            .flat_map(|param| check_reflection::resolve_sxss_check_urls(target, param, args));
        let referer = target
            .headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("referer"))
            .map(|(_, value)| value.as_str());
        let others = referer
            .chain(["/"])
            .filter_map(|page| self.scope.page(&target.url, page));
        let mut starts: Vec<Url> = Vec::new();
        for url in known.chain(others) {
            if !starts.contains(&url) {
                starts.push(url);
            }
        }
        starts
    }

    /// Follow links until every number of `wanted` was seen, but read all pages
    /// one link away in any case: a value can be escaped on one page and not on the
    /// next.
    async fn search(&mut self, wanted: &[usize]) {
        let starts = self.starts();
        let distance = |url: &Url| {
            let segments = |url: &Url| {
                url.path()
                    .split('/')
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            };
            let path = segments(url);
            let shared = |start: &Url| {
                let start = segments(start);
                path.iter().zip(&start).take_while(|(a, b)| a == b).count()
            };
            path.len() - starts.iter().map(shared).max().unwrap_or(0)
        };
        let mut wanted: HashSet<usize> = wanted.iter().copied().collect();
        let mut queue: Vec<Candidate> = Vec::new();
        let answers = std::mem::take(&mut self.answers);
        let from_answers = answers.into_iter().map(|link| (link, None, 1));
        let from_starts = starts.iter().map(|url| {
            let link = Link {
                url: url.clone(),
                marked: false,
                rank: 0,
            };
            (link, None, 0)
        });
        let candidate = |(link, list, depth): (Link, Option<Url>, usize)| Candidate {
            distance: distance(&link.url),
            // A link with a number in it was made for a submission.
            depth: if link.marked { 0 } else { depth },
            marked: link.marked,
            rank: link.rank,
            url: link.url,
            list,
        };
        queue.extend(from_starts.chain(from_answers).map(candidate));
        let mut read = HashSet::new();
        while read.len() < MAX_PAGES {
            let next = (0..queue.len()).min_by_key(|&i| {
                let c = &queue[i];
                (c.depth, !c.marked, c.rank, c.distance, i)
            });
            // Not `swap_remove`: the order breaks ties.
            let Some(next) = next.map(|i| queue.remove(i)) else {
                break;
            };
            if next.depth > 1 && wanted.is_empty() {
                break;
            }
            if !read.insert(next.url.clone()) {
                continue;
            }
            let Some(page) = self.load(&next.url).await else {
                continue;
            };
            for i in self.note(&page, next.list.as_ref()) {
                wanted.remove(&i);
            }
            if let Some(url) = &page.next {
                let link = Link {
                    url: url.clone(),
                    marked: false,
                    rank: 0,
                };
                queue.push(candidate((link, next.list.clone(), next.depth)));
            }
            if next.depth >= MAX_DEPTH {
                continue;
            }
            let mut links = self.scope.links(&page.text, &page.url);
            self.seen.take_new(links.clone());
            links.retain(|link| link.marked || link.rank < MAX_ALIKE);
            links.sort_by_key(|link| (!link.marked, link.rank));
            links.truncate(MAX_CANDIDATES);
            let list = Some(page.url.clone());
            queue.extend(
                links
                    .into_iter()
                    .map(|link| candidate((link, list.clone(), next.depth + 1))),
            );
        }
    }

    /// The pages that showed the most numbers.
    fn pages_showing_any(&self) -> Vec<(Url, Option<Url>)> {
        let mut pages: Vec<(&Shown, usize)> = Vec::new();
        for shown in self.shown.iter().flatten() {
            match pages.iter_mut().find(|(known, _)| known.url == shown.url) {
                Some((_, numbers)) => *numbers += 1,
                None => pages.push((shown, 1)),
            }
        }
        pages.sort_by_key(|&(_, numbers)| Reverse(numbers));
        pages.truncate(MAX_SHOWN);
        pages
            .into_iter()
            .map(|(shown, _)| (shown.url.clone(), shown.list.clone()))
            .collect()
    }

    /// Submit a second number through parameter `i`, and see whether the pages
    /// that showed the first one show it too, or how else to get to it.
    async fn follow_up(&mut self, i: usize, late: bool) -> StoredPages {
        let Scope { target, args, .. } = self.scope;
        let known = check_reflection::resolve_sxss_check_urls(target, &self.params[i], args);
        let (others, mut shown): (Vec<Shown>, _) = std::mem::take(&mut self.shown[i])
            .into_iter()
            .partition(|page| known.contains(&page.url));
        let mut stored = StoredPages {
            others: others.into_iter().map(|page| page.url).collect(),
            in_answer: self.in_answer.contains(&i),
            seen: self.seen.clone(),
            ..Default::default()
        };
        shown.sort_by_key(|page| Reverse(page.times));
        shown.truncate(MAX_SHOWN);
        if shown.is_empty() {
            return stored;
        }
        let mut lists: Vec<Url> = Vec::new();
        for list in shown.iter().filter_map(|page| page.list.as_ref()) {
            if !lists.contains(list) {
                lists.push(list.clone());
            }
        }
        let jar = Some(&self.visitor);
        remember_links(&self.client, self.scope, jar, &lists, &self.seen).await;

        let second = self.params.len() + i;
        let answer = self.submit(i, &self.marker.number(second)).await;
        let looks = if late { looks(args) } else { 1 };
        for look in 0..looks {
            if shown.is_empty() || !wait_before(look, target).await {
                break;
            }
            for page in std::mem::take(&mut shown) {
                match self.shows(second, [page.url.clone()]).await {
                    true => stored.pages.push(page.url),
                    false => shown.push(page),
                }
            }
            if shown.is_empty() || stored.reads_answer() {
                continue;
            }
            stored.from_answer = self.shows(second, answer.clone()).await;
            for list in &lists {
                if stored.reads_answer() {
                    break;
                }
                let Some(page) = self.load(list).await else {
                    continue;
                };
                let links = self.scope.links(&page.text, &page.url);
                if self.shows(second, newest(self.seen.take_new(links))).await {
                    stored.lists.push(list.clone());
                    stored.late = look > 0;
                }
            }
        }
        stored.examples = shown.into_iter().map(|page| page.url).collect();
        if stored.pages.is_empty() && !stored.reads_answer() {
            // It was there once. Maybe the server takes one submission a minute.
            stored.pages.append(&mut stored.examples);
        }
        stored
    }

    async fn shows(&self, number: usize, pages: impl IntoIterator<Item = Url>) -> bool {
        for url in pages {
            if let Some(page) = self.load(&url).await
                && page.renders
                && self.marker.count(&page.text).contains_key(&number)
            {
                return true;
            }
        }
        false
    }
}

/// The urlencoded `fields` with `numbers` in the fields named there.
fn with_numbers(fields: &str, numbers: &HashMap<String, String>) -> String {
    let pair = |pair: &str| {
        let name = pair.split('=').next().unwrap_or(pair);
        match numbers.get(name) {
            Some(number) => format!("{name}={number}"),
            None => pair.to_string(),
        }
    };
    fields.split('&').map(pair).collect::<Vec<_>>().join("&")
}

#[cfg(test)]
mod tests;
