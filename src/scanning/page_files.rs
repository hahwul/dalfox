//! The script files of a page, read to learn what they do with a value that the page shows.
//!
//! [`super::written_string`] runs the scripts of a page, and most sites have theirs in files.
//! [`PageFiles::inline`] writes those that were read into the page, so that all that looks at
//! its scripts finds them there. They are read once for all targets of a site, and only for a
//! value that a script could get at.

use super::ast_dom_phase::{ExternalJs, fetch_external_js};
use super::ast_integration::{ModuleImportMap, push_same_origin_module_dependencies};
use crate::engine_options::EngineOptions;
use crate::target_parser::Target;
use futures::StreamExt;
use regex::Regex;
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::{Arc, LazyLock, Mutex};
use url::Url;

/// Files that are read for one page, those that a module imports among them.
const MAX_FILES: usize = 16;

/// Files that are read for one site. Each of its pages may have others.
const MAX_FILES_OF_SITE: usize = 32;

/// The largest file, and all the code that is written into a page, in bytes.
const MAX_FILE: usize = 256 << 10;
const MAX_CODE: usize = 256 << 10;

/// How deep the imports of a module are followed.
const MAX_DEPTH: usize = 2;

#[derive(Debug, Default)]
pub struct PageFiles {
    /// By [`key_of`]. `None` for one that is of no use.
    known: Mutex<HashMap<String, Option<Arc<File>>>>,
    /// Held while files are read, so that nobody reads the same ones.
    reading: tokio::sync::Mutex<()>,
}

#[derive(Debug)]
struct File {
    code: String,
    /// What it imports, if it is a module.
    imports: Vec<Url>,
}

/// `<script src="…"></script>`
struct Tag {
    at: Range<usize>,
    src: Url,
    is_module: bool,
    /// It runs when all of the page is there.
    is_late: bool,
    /// The other attributes: a script may read them.
    attributes: String,
}

impl PageFiles {
    /// Read the files of `page`, which `base` answered, that are not known yet. Each request
    /// takes a permit of `budget`.
    pub(crate) async fn read(
        &self,
        client: &reqwest::Client,
        (target, base): (&Target, &Url),
        page: &str,
        args: &EngineOptions,
        budget: &tokio::sync::Semaphore,
    ) {
        let is_read = |url: &Url| {
            crate::utils::http::is_same_origin(url, &target.url)
                && !is_library(url)
                && args.url_in_scope(url.as_str())
        };
        let is_new = |known: &HashMap<String, _>, url: &Url| {
            !known.contains_key(&key_of(url)) && is_read(url)
        };
        let tags = tags_of(page, base);
        let modules: HashSet<String> = (tags.iter())
            .filter(|tag| tag.is_module)
            .map(|tag| tag.src.to_string())
            .collect();
        let mut wanted: Vec<(Url, bool)> = Vec::new();
        for Tag { src, .. } in tags {
            if is_read(&src) && !wanted.iter().any(|(url, _)| *url == src) {
                let is_module = modules.contains(src.as_str());
                wanted.push((src, is_module));
            }
        }
        // What a page loads last is its own code more often than what others wrote.
        wanted.drain(..wanted.len().saturating_sub(MAX_FILES));
        if !wanted.iter().any(|(url, _)| is_new(&self.lock(), url)) {
            return;
        }
        let Some(_reading) = self.start_reading(target).await else {
            return;
        };
        let mut left = MAX_FILES;
        // As for payloads, see `ScanWorkerCtx::request_concurrency`.
        let at_once = match args.sxss || args.waf_evasion || target.delay > 0 {
            true => 1,
            false => target.workers.clamp(1, MAX_FILES),
        };
        for _ in 0..=MAX_DEPTH {
            {
                let known = self.lock();
                left = left.min(MAX_FILES_OF_SITE.saturating_sub(known.len()));
                // Two modules may import the same one.
                let mut seen = HashSet::new();
                wanted.retain(|(url, _)| is_new(&known, url) && seen.insert(key_of(url)));
            }
            wanted.drain(..wanted.len().saturating_sub(left));
            left -= wanted.len();
            if wanted.is_empty() || target.session.is_cancelled() {
                return;
            }
            let read = wanted.drain(..).map(|(url, is_module)| async move {
                let _permit = budget.acquire().await;
                if target.session.is_cancelled() {
                    return None;
                }
                let found = fetch_external_js(client, target, url.clone(), args, MAX_FILE).await;
                let (delay, more) = (target.delay, target.waf_extra_delay_ms);
                let pause =
                    crate::utils::rate_limit::inter_request_pause(delay, more, args.waf_evasion);
                if !pause.is_zero() {
                    tokio::time::sleep(pause).await;
                }
                let file = match found {
                    Some(ExternalJs::Body(code)) => File::of(code, &url, &target.url, is_module),
                    _ => None,
                };
                Some((url, file))
            });
            let read = futures::stream::iter(read).buffered(at_once);
            // Another scan of the site may still want those that this one did not ask for.
            for (url, file) in read.collect::<Vec<_>>().await.into_iter().flatten() {
                let imports = file.iter().flat_map(|file| &file.imports);
                wanted.extend(imports.map(|url| (url.clone(), true)));
                self.lock().insert(key_of(&url), file.map(Arc::new));
            }
        }
    }

    /// Wait for others that read files of this site: another scan of it may take its time. `None`
    /// if the one of `target` is to stop.
    async fn start_reading(&self, target: &Target) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        const LOOK: std::time::Duration = std::time::Duration::from_millis(100);
        while !target.session.is_cancelled() {
            if let Ok(reading) = tokio::time::timeout(LOOK, self.reading.lock()).await {
                return Some(reading);
            }
        }
        None
    }

    /// Keep the `code` of `url`, which was read for something else, so that nobody asks for it
    /// again. `page` has it, or imports it.
    pub(crate) fn note(&self, url: &Url, page: &Url, code: &str, is_module: bool) {
        let mut known = self.lock();
        let is_new = !known.contains_key(&key_of(url)) && known.len() < MAX_FILES_OF_SITE;
        if is_new && !is_library(url) {
            let code = Some(code).filter(|code| code.len() <= MAX_FILE);
            let file = code.and_then(|code| File::of(code.to_string(), url, page, is_module));
            known.insert(key_of(url), file.map(Arc::new));
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Option<Arc<File>>>> {
        self.known.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn find(&self, url: &Url) -> Option<Arc<File>> {
        self.lock().get(&key_of(url))?.clone()
    }

    /// `page` with the code of the files in it that are known.
    pub(crate) fn inline<'p>(&self, page: &'p str, base: &Url) -> Cow<'p, str> {
        if self.lock().values().all(Option::is_none) {
            return page.into();
        }
        let mut found: Vec<(Tag, Vec<Arc<File>>)> = Vec::new();
        // A module runs once, whoever wants it.
        let mut modules = HashSet::new();
        for tag in tags_of(page, base) {
            let mut files = Vec::new();
            match tag.is_module {
                true => self.with_imports(&tag.src, MAX_DEPTH, &mut modules, &mut files),
                false => files.extend(self.find(&tag.src)),
            }
            if !files.is_empty() {
                found.push((tag, files));
            }
        }
        // The code of the site itself is seldom the largest one.
        let size = |files: &[Arc<File>]| files.iter().map(|file| file.code.len()).sum::<usize>();
        let mut sizes: Vec<usize> = found.iter().map(|(_, files)| size(files)).collect();
        sizes.sort_unstable();
        let mut all = 0;
        let largest = sizes.into_iter().take_while(|size| {
            all += size;
            all <= MAX_CODE
        });
        let Some(largest) = largest.last() else {
            return page.into();
        };
        let (mut whole, mut late, mut at) = (String::with_capacity(page.len()), String::new(), 0);
        let mut left = MAX_CODE;
        for (tag, files) in found {
            let size = size(&files);
            if size > largest || size > left {
                continue;
            }
            left -= size;
            whole.push_str(&page[at..tag.at.start]);
            at = tag.at.end;
            let place = if tag.is_late { &mut late } else { &mut whole };
            for file in files {
                place.push_str("<script");
                place.push_str(&tag.attributes);
                place.push('>');
                place.push_str(&file.code);
                place.push_str("</script>");
            }
        }
        whole.push_str(&page[at..]);
        whole.push_str(&late);
        whole.into()
    }

    /// The file at `url` behind those that it imports.
    fn with_imports(
        &self,
        url: &Url,
        depth: usize,
        seen: &mut HashSet<Url>,
        files: &mut Vec<Arc<File>>,
    ) {
        let Some(file) = self.find(url) else { return };
        if seen.len() >= MAX_FILES || !seen.insert(url.clone()) {
            return;
        }
        if depth > 0 {
            for import in &file.imports {
                self.with_imports(import, depth - 1, seen, files);
            }
        }
        files.push(file);
    }
}

impl File {
    fn of(code: String, url: &Url, page: &Url, is_module: bool) -> Option<Self> {
        static LIBRARY: LazyLock<Regex> = LazyLock::new(|| {
            regex(concat!(
                r"(?i)^\s*/[/*][!*\s]*(?:@license\s+)?(?:jquery|bootstrap|vue|react|angular|alpine|lodash",
                r"|knockout|moment|popper|select2|sweetalert2?|handlebars|modernizr|swiper)\b(?:\.js)?\s*(?:javascript library\s*)?(?:v?\d|\()",
            ))
        });
        let start = code.floor_char_boundary(300);
        // The page of an error, with a 200.
        if code.trim_start().starts_with('<') || LIBRARY.is_match(&code[..start]) {
            return None;
        }
        let mut imports = Vec::new();
        if is_module {
            push_same_origin_module_dependencies(
                &code,
                url,
                page,
                &ModuleImportMap::default(),
                &mut HashSet::new(),
                &mut imports,
                MAX_FILES,
                |_| true,
            );
        }
        // What would end the element that gets the code, or open a comment in it. A string and
        // a pattern both have another spelling for the sign.
        static ENDS: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<(/script|!--)"));
        let code = match ENDS.is_match(&code) {
            true => ENDS.replace_all(&code, r"\x3c$1").into_owned(),
            false => code,
        };
        Some(Self { code, imports })
    }
}

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static regex")
}

/// What a file is known by. Its address may have the time of each answer in the query.
fn key_of(url: &Url) -> String {
    static TIME: LazyLock<Regex> = LazyLock::new(|| regex(r"\b1\d{9}(?:\d{3})?\b"));
    match url.query() {
        Some(query) => {
            let mut key = url.clone();
            key.set_query(Some(&TIME.replace_all(query, "0")));
            key.into()
        }
        None => url.to_string(),
    }
}

/// The scripts of `page` that are in files.
fn tags_of(page: &str, base: &Url) -> Vec<Tag> {
    static TAG: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>\s*</script\s*>"#));
    static ATTRIBUTE: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"([^\s=/>"']+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>"']+)))?"#));
    static BASE: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)<base\b[^>]*?\shref\s*=\s*["']?([^"'\s>]+)"#));
    let own_base = BASE.captures(page).and_then(|own| base.join(&own[1]).ok());
    let base = own_base.as_ref().unwrap_or(base);
    let (mut last, mut is_in_comment) = (0, false);
    let tags = TAG.captures_iter(page).filter_map(|tag| {
        let whole = tag.get(0)?;
        let before = &page[last..whole.start()];
        last = whole.end();
        let bounds = (before.rfind("<!--"), before.rfind("-->"));
        if bounds != (None, None) {
            is_in_comment = bounds.0 > bounds.1;
        }
        let (mut src, mut is_module, mut is_late, mut is_code) = (None, false, false, true);
        let mut attributes = String::new();
        for attribute in ATTRIBUTE.captures_iter(&tag[1]) {
            let value = attribute.get(2).or(attribute.get(3)).or(attribute.get(4));
            let value = value.map_or("", |value| value.as_str());
            match crate::utils::search::ascii_lowercase(&attribute[1]).as_ref() {
                "src" => {
                    let address = value.trim().replace("&amp;", "&");
                    src = base.join(&address).ok().filter(|_| !address.is_empty());
                    continue;
                }
                "defer" | "async" => {
                    is_late = true;
                    continue;
                }
                "nomodule" => is_code = false,
                "type" => {
                    let kind = crate::utils::search::ascii_lowercase(value.trim());
                    is_module = kind == "module";
                    is_code &= kind.is_empty() || is_module || kind.contains("javascript");
                }
                _ => {}
            }
            attributes.push(' ');
            attributes.push_str(&attribute[0]);
        }
        let mut src = src.filter(|_| is_code)?;
        src.set_fragment(None);
        (!is_in_comment).then(|| Tag {
            at: whole.range(),
            src,
            is_module,
            is_late: is_late && !is_module,
            attributes,
        })
    });
    tags.collect()
}

/// Whether the name of the file is that of a library. [`super::written_string`] knows what
/// those do that matter here.
fn is_library(url: &Url) -> bool {
    static NAME: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"(?i)^(?:jquery(?:[.-](?:ui|migrate|validate|form|cookie|easing|lazy(?:load)?))?|bootstrap|popper",
            r"|react(?:-dom)?|vue(?:x|-router)?|angular(?:-\w+)?|alpine(?:js)?|knockout|lodash|underscore|moment",
            r"|d3|chart|modernizr|polyfills?|swiper|slick|gsap|three|tinymce|ckeditor|select2|datatables",
            r"|highcharts|hls|axios|handlebars|mustache|marked|showdown|purify|dompurify|htmx|core-js|zepto|backbone",
            r"|ember|preact|turbo|stimulus|sweetalert2?|toastr|owl\.carousel|gtm|gtag|analytics|webpack|runtime",
            r"|require|html5shiv|respond|wow|aos|fontawesome|vendors?|framework)",
            r"(?:[.~-](?:min|slim|bundle|pack|prod|production|development|umd|global|esm|browser|compat|core|runtime",
            r"|legacy|v?\d[\w.]*|[0-9a-f]{6,}))*\.m?js$",
        ))
    });
    let name = url.path_segments().and_then(|mut parts| parts.next_back());
    name.is_some_and(|name| NAME.is_match(name))
}

/// Whether `page` has a script in a file that may get at the value that `marker` starts: it
/// is in a script, in an attribute, or in an element that a script finds by its name.
pub(crate) fn may_have_value(page: &str, marker: &str) -> bool {
    /// A page that shows a value more often shows it in the same places.
    const MAX_COPIES: usize = 64;
    static SOURCE: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)<script\b[^>]*?\ssrc\s*=\s*["']?([^"'\s>]+)"#));
    static NAMED: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\s(?:id|class)\s*="));
    let example = Url::parse("http://localhost/").ok();
    let mut sources = SOURCE.captures_iter(page);
    let has_file = sources.any(|source| {
        let url = example.as_ref().and_then(|base| base.join(&source[1]).ok());
        url.is_some_and(|url| !is_library(&url))
    });
    static BOUND: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)<(/?)script\b"));
    let mut bounds = BOUND.captures_iter(page).filter_map(|bound| {
        let is_open = bound[1].is_empty();
        Some((bound.get(0)?.start(), is_open))
    });
    let (mut next, mut is_open) = (bounds.next(), false);
    has_file
        && page.match_indices(marker).take(MAX_COPIES).any(|(at, _)| {
            let before = &page[..at];
            let Some(open) = before.rfind('<') else {
                return false;
            };
            let is_in_tag = !before[open..].contains('>');
            let tag = before[open..].split('>').next().unwrap_or_default();
            let is_script = tag
                .get(..7)
                .is_some_and(|t| t.eq_ignore_ascii_case("<script"));
            // A string of it may have a `<`.
            while let Some((_, opens)) = next.filter(|(bound, _)| *bound < at) {
                is_open = opens;
                next = bounds.next();
            }
            let is_script = is_script || is_open;
            is_in_tag || is_script || NAMED.is_match(tag)
        })
}

#[cfg(test)]
mod tests;
