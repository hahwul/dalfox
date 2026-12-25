//! Whether a page can hold DOM evidence for a payload at all.
//!
//! Building the DOM of a response is most of what a scan spends its CPU on, and
//! most responses hold the payload escaped, in text. The checks on the DOM
//! ([`super::check_dom_verification`]) read only these places: a `class` or `id`
//! with the scan's marker, an `on*` handler, a URL that runs code, `srcdoc`, and
//! the text of a `<script>`. So a page is parsed only if one of them, in any tag
//! the page could have, has something of the payload.
//!
//! The answer errs on the side of parsing. It does not know the tokenizer's
//! state, so it takes markup inside scripts, comments and quoted values for tags.

use super::check_reflection::decode_html_entities;
use super::live_code::{is_executable_url, is_handler_name};
use super::markers;
use crate::utils::html::find_ascii_case_insensitive;
use crate::utils::html::segments::{TagPart, any_possible_tag};

/// Shorter runs of letters and digits than this are in any piece of code.
const MIN_WORD_LEN: usize = 3;

/// How much longer code may get in the page through character references.
const LONGEST_REFERENCE: usize = 8;

pub(super) fn can_hold_evidence(payload: &str, html: &str) -> bool {
    let payload_forms = [payload.to_ascii_lowercase(), {
        let decoded = decode_html_entities(payload);
        decoded.to_ascii_lowercase()
    }];
    let words: Vec<&str> = payload_forms.iter().flat_map(|form| words(form)).collect();
    if words.is_empty() {
        return true;
    }
    let shares = |text: &str| {
        let text = text.to_ascii_lowercase();
        let mut own = self::words(&text).peekable();
        // Code without any word: brackets, or other scripts.
        own.peek().is_none()
            || words.iter().any(|word| text.contains(word))
            || own.any(|word| payload_forms.iter().any(|form| form.contains(word)))
    };
    let shares_either = |text: &str| {
        !text.trim().is_empty()
            && (shares(text) || { text.contains('&') && shares(&decode_html_entities(text)) })
    };
    let marked = |value: &str| {
        [markers::class_marker(), markers::id_marker(), "dalfox"]
            .iter()
            .any(|marker| {
                find_ascii_case_insensitive(value.as_bytes(), 0, marker.as_bytes()).is_some()
            })
    };
    any_possible_tag(html, |part| match part {
        TagPart::Attr(name, value) => {
            if name.eq_ignore_ascii_case("class") || name.eq_ignore_ascii_case("id") {
                marked(value)
            } else if is_handler_name(name) || name.eq_ignore_ascii_case("srcdoc") {
                shares_either(value)
            } else {
                may_run_as_url(value) && shares_either(&without_breaks(value))
            }
        }
        TagPart::End(element, rest) => {
            element.eq_ignore_ascii_case("script") && {
                // The checks want the whole text to be a part of the payload. Text
                // that goes on for longer is the page's own.
                let text = rest.trim_start();
                let mut end = text.len().min(payload.len() * LONGEST_REFERENCE);
                while !text.is_char_boundary(end) {
                    end -= 1;
                }
                let text = &text[..end];
                match text.split_once('<') {
                    Some((code, after))
                        if !code.contains('&')
                            && after
                                .get(..7)
                                .is_some_and(|n| n.eq_ignore_ascii_case("/script")) =>
                    {
                        let code = code.trim_end().to_ascii_lowercase();
                        payload_forms.iter().any(|form| form.contains(&code))
                    }
                    Some(_) => shares_either(text),
                    None => end == rest.trim_start().len() && shares_either(text),
                }
            }
        }
    })
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| word.len() >= MIN_WORD_LEN)
}

/// Whether the browser may read an executable scheme at the start of `value`.
/// It knows more character references than `decode_html_entities`, so one that is
/// left counts.
fn may_run_as_url(value: &str) -> bool {
    if !starts_like_a_scheme(value) {
        return false;
    }
    let value = decode_html_entities(value);
    starts_like_a_scheme(&value) && (is_executable_url(&value) || value.contains('&'))
}

fn starts_like_a_scheme(value: &str) -> bool {
    value
        .trim_start_matches(|c: char| c <= ' ')
        .starts_with(['j', 'J', 'd', 'D', '&'])
}

/// A URL without the characters that its parser drops.
fn without_breaks(value: &str) -> String {
    value.replace(['\t', '\n', '\r'], "")
}

#[cfg(test)]
mod tests;
