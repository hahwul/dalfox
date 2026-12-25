//! Active probe for spellings of `<` that get past a filter.
//!
//! Runs only when the bulk probe did not get a raw `<` back. Some applications
//! filter first and transform the value afterwards: URL-decode it again,
//! normalize it (NFKC turns U+FF1C into `<`), or decode HTML entities. Others
//! check only the bytes in front of a NUL. A spelling that comes back as a raw
//! `<` is stored as the parameter's pre-encoding, so every later payload is sent
//! that way.
//!
//! The first three spellings share one request. None of them contains a raw
//! special character, so a filter that strips or escapes treats each on its own.
//! A filter that *refuses* the request may do so because of just one of them (a
//! rule on repeated percent-encoding, an ASCII-only check, a WAF that decodes
//! entities), so a refused probe is repeated with one spelling per request. The
//! NUL needs a request of its own: a filter that stops at the NUL would not look
//! at the other spellings behind it.
//!
//! The same request asks which elements the filter lets through: a list of
//! allowed tags often says nothing about their attributes.

use super::*;
use crate::encoding::pipeline::{EncodingPipeline, EncodingStep, Spelling};
use crate::encoding::pre_encoding::{PreEncodingType, apply_param_encoding};

/// Separators between the spellings in the shared probe. With the open and close
/// marker they bound every spelling on both sides, so a `<` of the page itself
/// is never read as an answer.
const SEP_A: &str = "sqaq7z";
const SEP_B: &str = "sqbq7z";

/// Elements that sites let users write.
const ALLOWED_TAGS: &[&str] = &[
    "b",
    "i",
    "a",
    "p",
    "img",
    "div",
    "span",
    "strong",
    "em",
    "u",
    "s",
    "br",
    "li",
    "ul",
    "ol",
    "h1",
    "h2",
    "h3",
    "font",
    "code",
    "pre",
    "blockquote",
    "small",
    "sub",
    "sup",
    "center",
    "hr",
    "mark",
    "del",
    "cite",
    "abbr",
    "section",
    "table",
    "label",
    "input",
    "button",
    "form",
    "video",
    "audio",
    "math",
    "animate",
    "set",
    "canvas",
    "select",
    "textarea",
];
const TAG_ID: &str = "sqtq7z";

/// Behind the last tag: a server that takes fewer characters loses it.
const TAGS_END: &str = "sqeq7z";

/// Requests for the tags that a server with a length limit did not take at once.
const MAX_TAG_PIECES: usize = 12;

/// One start tag for each of [`ALLOWED_TAGS`], in values of up to `chars` characters.
fn tag_pieces(chars: usize) -> Vec<String> {
    let mut pieces = vec![String::new()];
    for tag in ALLOWED_TAGS {
        let tag = format!("<{tag} id={TAG_ID}>");
        match pieces.last_mut() {
            Some(piece) if piece.is_empty() || piece.len() + tag.len() <= chars => {
                piece.push_str(&tag);
            }
            _ => pieces.push(tag),
        }
    }
    pieces
}

/// One `<` for the filter to change, and one that it may forget.
fn two_signs() -> String {
    format!("<{TAG_ID}<{TAG_ID}")
}

/// All of [`tag_pieces`], or nothing where a tag in the response would not be an element.
fn tag_list(param: &Param) -> String {
    if !matches!(
        param.injection_context,
        None | Some(InjectionContext::Html(None))
    ) {
        return String::new();
    }
    tag_pieces(usize::MAX).concat() + TAGS_END
}

/// The first of [`ALLOWED_TAGS`] that `body` has back with its attribute.
fn tag_back_in(body: &str) -> Option<&'static str> {
    static TAG: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(&format!(
            r#"(?i)<([a-z][a-z0-9]*)\s+id=["']?{TAG_ID}["']?\s*/?>"#
        ))
        .expect("valid tag regex")
    });
    TAG.captures_iter(body).find_map(|found| {
        ALLOWED_TAGS
            .iter()
            .copied()
            .find(|tag| tag.eq_ignore_ascii_case(&found[1]))
    })
}

/// Ask only for [`Param::allowed_tag`]. Costs one request.
pub(super) async fn detect_allowed_tag(
    client: &reqwest::Client,
    target: &Target,
    param: &mut Param,
    semaphore: &Arc<Semaphore>,
) {
    let tags = tag_list(param);
    if tags.is_empty() {
        return;
    }
    let prober = Prober {
        client,
        target,
        semaphore,
    };
    let open = crate::scanning::markers::open_marker();
    let body = prober.send(param, &format!("{open}{tags}")).await;
    prober
        .read_tags(param, body.as_deref().unwrap_or_default())
        .await;
}

struct Prober<'a> {
    client: &'a reqwest::Client,
    target: &'a Target,
    semaphore: &'a Arc<Semaphore>,
}

impl Prober<'_> {
    /// The body `value` comes back in. `None` for a failed request, and for a
    /// redirect: a `<` in `Location:` is not markup.
    async fn send(&self, param: &Param, value: &str) -> Option<String> {
        let _permit = self
            .semaphore
            .acquire()
            .await
            .expect("acquire semaphore permit");
        let resp = send_probe_request_detailed(self.client, self.target, param, value).await;
        resp.text.filter(|_| !resp.redirect)
    }

    /// Read [`Param::allowed_tag`] off `body`, the answer to [`tag_list`] behind a marker. If
    /// it lost its end, the tags are asked for again in values that the server takes.
    async fn read_tags(&self, param: &mut Param, body: &str) {
        param.allowed_tag = tag_back_in(body);
        let has = |marker| find_ascii_ci(body, marker).is_some();
        if param.allowed_tag.is_some()
            || !has(crate::scanning::markers::open_marker())
            || has(TAGS_END)
        {
            return;
        }
        let limit = match param.length_limit {
            Some(limit) => limit,
            None => {
                let longest = tag_list(param).len();
                let (client, target) = (self.client, self.target);
                let found =
                    length_limit::measure_up_to(longest, client, target, param, self.semaphore);
                let Some(limit) = found.await else {
                    return;
                };
                crate::dbg_log!("param {}: {:?}", param.name, limit);
                param.length_limit = Some(limit);
                limit
            }
        };
        let pieces = tag_pieces(limit.chars);
        let answers = pieces
            .iter()
            .take(MAX_TAG_PIECES)
            .map(|piece| self.send(param, piece));
        let answers = futures::future::join_all(answers).await;
        param.allowed_tag = answers.iter().flatten().find_map(|body| tag_back_in(body));
    }

    /// Whether `<` between the markers comes back raw once `param` is sent with
    /// `encoded`'s pre-encoding.
    async fn confirms(&self, encoded: &Param) -> bool {
        let marker = format!(
            "{}<{}",
            crate::scanning::markers::open_marker(),
            crate::scanning::markers::close_marker()
        );
        self.send(encoded, &apply_param_encoding(&marker, encoded))
            .await
            .is_some_and(|body| find_ascii_ci(&body, &marker).is_some())
    }

    /// The `chars` that come back raw when sent as `spelling`.
    async fn undone(&self, param: &Param, spelling: Spelling, chars: &[char]) -> Vec<char> {
        let open = crate::scanning::markers::open_marker();
        let sep = |i: usize| format!("sq{i}q7z");
        let mut value = open.to_string();
        for (i, &c) in chars.iter().enumerate() {
            value.push_str(&spelling.spell(c));
            value.push_str(&sep(i));
        }
        let Some(body) = self.send(param, &value).await else {
            return Vec::new();
        };
        chars
            .iter()
            .enumerate()
            .filter(|&(i, c)| {
                let before = i.checked_sub(1).map_or_else(|| open.to_string(), sep);
                find_ascii_ci(&body, &format!("{before}{c}{}", sep(i))).is_some()
            })
            .map(|(_, &c)| c)
            .collect()
    }
}

/// Look for a spelling of `<` that `param` turns back into a raw `<` and store
/// it on `param`. `refused` says the bulk probe was answered with a page that did
/// not echo it, although the bare marker does echo.
///
/// Costs one request when nothing decodes, which also finds
/// [`Param::allowed_tag`]. When several spellings work, the
/// multi-URL encoding wins (it hides every character from the filter), then the
/// fullwidth form (WAFs decode entities more often than they normalize Unicode).
pub(super) async fn detect_filter_bypass_spelling(
    client: &reqwest::Client,
    target: &Target,
    param: &mut Param,
    semaphore: &Arc<Semaphore>,
    refused: bool,
) {
    let prober = Prober {
        client,
        target,
        semaphore,
    };
    let with_url = |param: &Param, enc: PreEncodingType| Param {
        pre_encoding: Some(enc.as_str().to_string()),
        ..param.clone()
    };
    let invalid = param.invalid_specials.clone().unwrap_or_default();

    let bounds = [
        crate::scanning::markers::open_marker(),
        SEP_A,
        SEP_B,
        crate::scanning::markers::close_marker(),
    ];
    // Four percent-encoding layers on the wire: how many are left in the echo
    // says how often the application decodes, without any check along the way
    // seeing a `<`.
    let mut spelled = vec![
        apply_param_encoding("<", &with_url(param, PreEncodingType::QuadUrl)),
        Spelling::Fullwidth.spell('<'),
    ];
    // An entity ends in `;`: no use when the filter does not let that through.
    if !invalid.contains(&';') {
        spelled.push(Spelling::Entity.spell('<'));
    }

    let mut shared = bounds[0].to_string();
    for (text, end) in spelled.iter().zip(&bounds[1..]) {
        shared.push_str(text);
        shared.push_str(end);
    }
    let tags = if refused {
        String::new()
    } else {
        tag_list(param)
    };
    let two_signs = match refused || !tags.is_empty() {
        true => String::new(),
        false => two_signs(),
    };
    let mut body = prober
        .send(param, &format!("{shared}{tags}{two_signs}"))
        .await
        .unwrap_or_default();
    if !tags.is_empty() {
        prober.read_tags(param, &body).await;
    }
    // A `<` without a `>` may pass, both of them.
    param.changes_first_lt = !two_signs.is_empty()
        && find_ascii_ci(&body, &format!("<{TAG_ID}")).is_some()
        && find_ascii_ci(&body, &two_signs).is_none();
    // Refused, or cut: the tags may be the reason.
    if !(tags.is_empty() && two_signs.is_empty()) && !body_has_probe_marker(&body) {
        body = prober.send(param, &shared).await.unwrap_or_default();
    }
    if refused && !body_has_probe_marker(&body) {
        for (text, ends) in spelled.iter().zip(bounds.windows(2)) {
            let alone = format!("{}{text}{}", ends[0], ends[1]);
            body.push_str(&prober.send(param, &alone).await.unwrap_or_default());
        }
    }
    let reads =
        |i: usize, text: &str| find_ascii_ci(&body, &[bounds[i], text, bounds[i + 1]].concat());

    let url = if reads(0, "<").is_some() {
        Some(PreEncodingType::QuadUrl)
    } else if reads(0, "%3C").is_some() {
        Some(PreEncodingType::TripleUrl)
    } else if reads(0, "%253C").is_some() {
        Some(PreEncodingType::DoubleUrl)
    } else {
        None
    };
    if let Some(enc) = url
        // The last decode may itself be followed by a filter.
        && (enc == PreEncodingType::QuadUrl || prober.confirms(&with_url(param, enc)).await)
    {
        param.pre_encoding = Some(enc.as_str().to_string());
        forget_filter(param);
        return;
    }

    // What the filter does not let through raw; only these need the spelling.
    let mut blocked = invalid.clone();
    blocked.extend(param.filter.iter().flat_map(|f| &f.encoded));
    for (i, spelling) in [(1, Spelling::Fullwidth), (2, Spelling::Entity)] {
        if reads(i, "<").is_none() {
            continue;
        }
        let chars = prober.undone(param, spelling, &blocked).await;
        if !chars.contains(&'<') {
            continue;
        }
        if let Some(invalid) = param.invalid_specials.as_mut() {
            invalid.retain(|c| !chars.contains(c));
        }
        if let Some(valid) = param.valid_specials.as_mut() {
            valid.extend(chars.iter().filter(|c| invalid.contains(c)));
        }
        param.filter = None;
        param.pre_encoding_pipeline = Some(EncodingPipeline::new(vec![EncodingStep::Respell {
            spelling,
            chars,
        }]));
        return;
    }

    // A filter that stops at a NUL can only have let the value through whole if
    // it checks and refuses. One that rewrites the value would cut it there. In
    // a path, servers refuse the NUL themselves.
    if refused && param.location == Location::Query {
        let nul = Param {
            pre_encoding_pipeline: Some(EncodingPipeline::new(vec![EncodingStep::Splice {
                prefix: "\0".to_string(),
                suffix: String::new(),
            }])),
            ..param.clone()
        };
        if prober.confirms(&nul).await {
            param.pre_encoding_pipeline = nul.pre_encoding_pipeline;
            forget_filter(param);
        }
    }
}

/// The encoding carries every character past the filter, so nothing the bulk
/// probe learned about single characters applies any more.
fn forget_filter(param: &mut Param) {
    param.valid_specials = None;
    param.invalid_specials = None;
    param.filter = None;
}

#[cfg(test)]
mod tests;
