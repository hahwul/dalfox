//! Leaves out attributes for an element that cannot run them.
//!
//! A value may get out of its attribute in a `<link>`, a `<meta>` or a hidden
//! `<input>`. That is worth a report, but most events never reach an element that is not
//! shown, and the catalog has hundreds of handlers. The answer with the first payload that
//! got out has the tag. Each payload after it is put into that tag here: one that would run
//! nothing even if it came back as it was sent is not sent.
//!
//! A payload with a tag of its own needs a `<`. As long as the page never has one more than
//! it had in that answer, one payload of every shape is enough, as for
//! [`shape_proof::ShapeProof`].

use super::check_dom_verification::{classify_dom_evidence, payload_is_in_a_tag};
use super::check_reflection::{decode_html_entities, in_sent_case};
use super::*;
use crate::utils::html::segments::{SegmentKind, segments};

/// Copies of the value on one page that are looked at.
const MAX_COPIES: usize = 8;

/// Longest tag that is looked at.
const MAX_TAG: usize = 4096;

/// How often a server may decode a value.
const LAYERS: usize = 4;

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct DeadEnd {
    /// The tags that show the value, without it.
    tags: Vec<(String, String)>,
    /// What the page was answered with, and how often it had a `<`.
    status: u16,
    lt: usize,
    /// The shapes of the payloads with a tag so far.
    shapes: HashSet<u64>,
    /// A payload with a tag got another answer, or a `<` on the page.
    takes_tags: bool,
}

impl DeadEnd {
    /// `body` is the page with `payload`, for which only a reflection is reported. `None`
    /// unless each copy is as it was sent, and in a text or out of a value: another payload
    /// could get out where this one did not.
    pub(super) fn of(payload: &str, body: &str, status: u16) -> Option<Self> {
        if payload.contains('<') || payload.is_empty() {
            return None;
        }
        let body = &*in_sent_case(body, payload);
        let copies: Vec<usize> = body.match_indices(payload).map(|(at, _)| at).collect();
        if copies.is_empty()
            || copies.len() > MAX_COPIES
            || copies.len() != shape_proof::whole_copies(body, payload)
        {
            return None;
        }
        let mut copies = copies.into_iter().peekable();
        let mut tags = Vec::new();
        for html in segments(body) {
            // The first quote of a payload ends the value that it is in.
            while let Some(at) = copies.next_if(|at| (html.start..=html.end).contains(at)) {
                match &html.kind {
                    SegmentKind::Text | SegmentKind::Comment => {}
                    SegmentKind::RawText { element, .. }
                        if !["script", "style"]
                            .iter()
                            .any(|e| element.eq_ignore_ascii_case(e)) => {}
                    SegmentKind::AttrValue { element, .. } => {
                        let name = element.as_ptr() as usize - body.as_ptr() as usize;
                        let start = name.checked_sub(1)?;
                        let after = &body[at + payload.len()..];
                        let end = after.find('>')? + 1;
                        if at - start + end > MAX_TAG || is_in_foreign_content(&body[..start]) {
                            return None;
                        }
                        // In the head nothing is shown, not even a `<link>`.
                        let before = format!("<body>{}", &body[start..at]);
                        let tag = (before, after[..end].to_string());
                        // A `<td>` is no element without its table.
                        if !payload_is_in_a_tag(payload, &with(&tag, payload)) {
                            return None;
                        }
                        tags.push(tag);
                    }
                    _ => return None,
                }
            }
        }
        (copies.next().is_none() && !tags.is_empty()).then(|| Self {
            tags,
            status,
            lt: count_lt(body),
            ..Self::default()
        })
    }

    /// Whether to leave out `payload`. If not, it counts as sent.
    pub(super) fn leaves_out(
        &mut self,
        payload: &Payload,
        cache: &shape_proof::ShapeCache,
    ) -> bool {
        if !may_bring_a_tag(payload) {
            return self.runs_nothing(payload);
        }
        if self.takes_tags {
            return false;
        }
        let before = self.shapes.len();
        self.shapes.extend(cache.shapes(payload));
        self.shapes.len() == before
    }

    /// Fold in the answer to `payload`.
    pub(super) fn observe(&mut self, payload: &str, status: u16, body: Option<&str>) {
        self.takes_tags |= may_bring_a_tag(payload)
            && (status != self.status || body.is_none_or(|body| count_lt(body) > self.lt));
    }

    /// Whether `payload` runs nothing in any of the tags, however often it is decoded.
    pub(super) fn runs_nothing(&self, payload: &str) -> bool {
        let runs = |text: &str| {
            let runs = |tag| classify_dom_evidence(text, &with(tag, text)).is_some();
            self.tags.iter().any(runs)
        };
        !layers(payload).any(|text| runs(&text))
    }
}

/// `payload` and what is left of it each time that a server decodes it.
fn layers(payload: &str) -> impl Iterator<Item = String> {
    let decode = |text: &String| {
        let decoded = decode_html_entities(text);
        let decoded = match urlencoding::decode(&decoded) {
            Ok(decoded) => decoded.into_owned(),
            Err(_) => decoded,
        };
        (decoded != *text).then_some(decoded)
    };
    std::iter::successors(Some(payload.to_string()), decode).take(LAYERS + 1)
}

/// A server may take a character that is not ASCII for a `<`.
pub(super) fn may_bring_a_tag(payload: &str) -> bool {
    !payload.is_ascii() || layers(payload).any(|text| text.contains('<'))
}

fn count_lt(body: &str) -> usize {
    body.bytes().filter(|&byte| byte == b'<').count()
}

fn with((before, after): &(String, String), payload: &str) -> String {
    format!("{before}{payload}{after}")
}

/// Whether an `<svg>` or `<math>` is open, where elements get events of their own. One that
/// is closed again counts as well.
fn is_in_foreign_content(before: &str) -> bool {
    let find = |tag: &str| {
        crate::utils::html::find_ascii_case_insensitive(before.as_bytes(), 0, tag.as_bytes())
    };
    find("<svg").is_some() || find("<math").is_some()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUT: &str = "\" onwheel=alert(1) id=x x=\"";

    fn dead_end(page: &str) -> Option<DeadEnd> {
        DeadEnd::of(OUT, &page.replace('@', OUT), 200)
    }

    #[test]
    fn a_handler_is_left_out_where_the_element_gets_no_event() {
        let page = "<title>t</title><link rel=canonical href=\"/s?q=@\"><p>@</p>";
        let end = dead_end(page).unwrap();
        for dead in [
            "\" onmouseover=alert(1) x=\"",
            "\" onfocus=alert(1) autofocus tabindex=0 x=\"",
            "%22%20onclick%3Dalert(1)%20x%3D%22",
            "&#34; onclick=alert(1) x=&#34;",
        ] {
            assert!(end.runs_nothing(dead), "{dead}");
        }
        let marker = markers::class_marker();
        let shown = "style=content-visibility:auto oncontentvisibilityautostatechange";
        let live = format!("\" {shown}=alert(1) class={marker} x=\"");
        assert!(!end.runs_nothing(&live), "{live}");
        // The same handler in an element that is shown.
        let end = dead_end("<link href=\"@\"><input value=\"@\">").unwrap();
        assert!(!end.runs_nothing("\" onmouseover=alert(1) x=\""));
    }

    #[test]
    fn one_payload_of_a_shape_is_enough_while_no_lt_comes_back() {
        let page = "<input type=hidden value=\"@\">";
        let cache = shape_proof::ShapeCache::default();
        let payload = |text: &str| Payload::new(text.to_string());
        let img = |n: usize| payload(&format!("\"><img src=x onerror=alert({n})>"));
        let escaped = page.replace('@', "\"&gt;&lt;img src=x onerror=alert(1)&gt;");
        let raw = page.replace('@', &img(1));

        let mut end = dead_end(page).unwrap();
        assert!(!end.leaves_out(&img(1), &cache));
        end.observe(&img(1), 200, Some(&escaped));
        assert!(end.leaves_out(&img(2), &cache));
        for other in [
            "\"><svg onload=alert(1)>",
            "%22%3E%3Csvg onload=alert(1)>",
            "\u{ff02}\u{ff1e}\u{ff1c}svg onload=alert(1)>",
        ] {
            assert!(!end.leaves_out(&payload(other), &cache), "{other}");
        }
        // The last one is not answered as the others are, or got a tag into the page.
        for (status, body) in [(403, Some(&escaped)), (200, None), (200, Some(&raw))] {
            let mut end = dead_end(page).unwrap();
            assert!(!end.leaves_out(&img(1), &cache));
            end.observe(&img(1), status, body.map(String::as_str));
            assert!(!end.leaves_out(&img(2), &cache), "{status} {body:?}");
        }
    }

    #[test]
    fn nothing_is_known_unless_every_copy_is_raw_and_in_a_value() {
        assert!(dead_end("<input type=hidden value=\"@\">").is_some());
        for page in [
            "<p>@</p>",
            "<input type=hidden value=\"@\"><script>q = \"@\"</script>",
            "<input type=hidden @>",
            "<input type=hidden value=\"@",
            // This one gets out of the first value only.
            "<link href=\"@\"><input value='@'>",
            "<table><tr><td title=\"@\">x</table>",
            "<svg><set attributeName=x to=\"@\"></svg>",
        ] {
            assert_eq!(dead_end(page), None, "{page}");
        }
        let escaped = OUT.replace('"', "&quot;");
        let page = format!("<input type=hidden value=\"{OUT}\"><b title='{escaped}'>");
        assert_eq!(DeadEnd::of(OUT, &page, 200), None);
    }
}
