//! Parameters that take nothing but letters and digits.
//!
//! A page number that the application casts to an integer, or a user name it
//! checks against `^[\w-]+$`, is reflected but cannot carry a payload: every
//! payload needs at least one character that such a check removes or refuses.
//! The catalog for a parameter like that is a few thousand requests, and it is
//! the most common kind of parameter there is.
//!
//! The verdict ([`Param::plain_only`]) needs every character to fail on its own,
//! those that start an encoding (`%`, `&`, `\`) included, and a harmless value to
//! be reflected still when it is all over: a rate limit or a ban fails every
//! probe as well. The scan sends its first payloads all the same and goes back to
//! the whole catalog if one of them leaves a trace.

use super::*;

/// Characters a payload has no use for as long as the others are refused.
const HARMLESS: &[char] = &['-', '.', ',', '+'];

/// What a filter puts in the place of a character it does not take.
const FILLERS: &[char] = &['_', '?', '*', ' ', '\u{fffd}'];

/// Around a character sent to a parameter that shows digits only. Together they
/// are not longer than a number may well be, and both ends are digits for a
/// check that looks at one of them.
const DIGITS_BEFORE: &str = "901977";
const DIGITS_AFTER: &str = "52";

/// The digits of the two encoded characters that are sent between them: `&#60;`,
/// and `%2560`, which a query string carries as it is, so that `%60` arrives.
const ENCODED: &[&str] = &["2560", "60"];

/// Whether `c` leads nowhere in `context` on its own. A `/` or `:` is of use at
/// the start of a URL and in code.
fn is_harmless(c: char, context: Option<&InjectionContext>) -> bool {
    HARMLESS.contains(&c)
        || matches!(c, '/' | ':')
            && matches!(
                context,
                Some(InjectionContext::Html(_) | InjectionContext::Attribute(_))
            )
}

/// Whether nothing of what was sent between the markers is in `body`, but for
/// characters that are harmless in `context`: every copy of the value has lost
/// them, or there is none.
pub(super) fn only_plain_came_back(body: &str, context: Option<&InjectionContext>) -> bool {
    let open = crate::scanning::markers::open_marker();
    let close = crate::scanning::markers::close_marker();
    let mut rest = body;
    loop {
        let start = find_ascii_ci(rest, open);
        let end = find_ascii_ci(rest, close);
        match (start, end) {
            (None, None) => return true,
            (Some(start), Some(end)) if start < end => {
                let plain = rest[start + open.len()..end].chars().all(|c| {
                    c.is_alphanumeric() || FILLERS.contains(&c) || is_harmless(c, context)
                });
                if !plain {
                    return false;
                }
                rest = &rest[end + close.len()..];
            }
            // Half a copy: what was cut off is unknown.
            _ => return false,
        }
    }
}

/// Like [`only_plain_came_back`], for a value sent between [`DIGITS_BEFORE`] and
/// [`DIGITS_AFTER`]. A cast ends the number at the first other character, so the
/// second half may be missing.
fn only_digits_are_back(body: &str) -> bool {
    /// Longer than any spelling of one character.
    const WINDOW: usize = 14;
    body.match_indices(DIGITS_BEFORE).all(|(at, _)| {
        let rest = &body[at + DIGITS_BEFORE.len()..];
        let rest = ENCODED
            .iter()
            .find_map(|digits| rest.strip_prefix(digits))
            .unwrap_or(rest);
        rest.starts_with(DIGITS_AFTER) || {
            let window: String = rest.chars().take(WINDOW).collect();
            !window.contains(DIGITS_AFTER)
        }
    })
}

/// An answer that says something about the value: not an error of the network, a
/// rate limit, or a server that is down.
pub(super) fn is_verdict(resp: &ProbeResponse) -> bool {
    !matches!(resp.status, 0 | 429 | 503)
}

/// Whether `param`, of which only its digits-only marker came back, takes digits
/// and nothing else. Costs 7 to 16 requests.
pub(super) async fn takes_only_digits(
    client: &reqwest::Client,
    target: &Arc<Target>,
    param: &Param,
    semaphore: &Arc<Semaphore>,
) -> bool {
    // Markup cannot do without letters, or an encoding to write them in. A URL
    // can: `//16843009/`.
    //
    // The encodings are whole ones of a character: a server that decodes stops at
    // a lone `%`, which looks as if it took none. What is left of them without
    // their special characters is [`ENCODED`].
    let needed: &[&str] = match param.injection_context {
        // Code can as well (`[][(![]+[])[+[]]…`), but not without a bracket, and a
        // string has to end first.
        Some(InjectionContext::Javascript(_)) => &[
            "a", "A", "%2560", "&#60;", "\\", "<", "/", ":", "'", "\"", "`", "[", "(", "{", "$",
        ],
        Some(InjectionContext::Html(_) | InjectionContext::Attribute(_)) => {
            &["a", "A", "%2560", "&#60;", "\\", "<"]
        }
        _ => &["a", "A", "%2560", "&#60;", "\\", "<", "/", ":"],
    };
    let refused = |c: &'static str| async move {
        let value = format!("{DIGITS_BEFORE}{c}{DIGITS_AFTER}");
        let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
        let resp = send_probe_request_detailed(client, target, param, &value).await;
        is_verdict(&resp) && resp.text.as_deref().is_some_and(only_digits_are_back)
    };
    let answers = futures::future::join_all(needed.iter().map(|&c| refused(c))).await;
    if !answers.into_iter().all(|refused| refused) {
        return false;
    }
    let marker = crate::scanning::check_reflection::NUMERIC_PROBE_MARKER;
    let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
    let resp = send_probe_request_detailed(client, target, param, marker).await;
    resp.text.is_some_and(|text| text.contains(marker))
}

/// Whether `param`, whose markers come back without any of the probed characters
/// between them, refuses the two that start an encoding as well: a whole one each,
/// see [`takes_only_digits`]. Costs three requests.
pub(super) async fn takes_no_encoding(
    client: &reqwest::Client,
    target: &Arc<Target>,
    param: &Param,
    semaphore: &Arc<Semaphore>,
) -> bool {
    let send = |between: &'static str| async move {
        let value = format!(
            "{}{between}{}",
            crate::scanning::markers::open_marker(),
            crate::scanning::markers::close_marker()
        );
        let _permit = semaphore.acquire().await.expect("acquire semaphore permit");
        send_probe_request_detailed(client, target, param, &value).await
    };
    let context = param.injection_context.as_ref();
    let refused = |resp: &ProbeResponse| {
        is_verdict(resp)
            && resp
                .text
                .as_deref()
                .is_some_and(|text| only_plain_came_back(text, context))
    };
    let (percent, entity) = futures::future::join(send("%253C"), send("&lt;")).await;
    if !refused(&percent) || !refused(&entity) {
        return false;
    }
    // Last, so that a ban the probes before it brought about shows. As long as they
    // are, in case it is the length that is refused.
    let control = send("aaaa").await;
    control
        .text
        .as_deref()
        .is_some_and(|text| extract_reflected_segment(text).is_some())
}

/// Whether the characters of `valid` are of no use in `param`'s context.
pub(super) fn nothing_useful(valid: &[char], param: &Param) -> bool {
    valid
        .iter()
        .all(|&c| is_harmless(c, param.injection_context.as_ref()))
}

#[cfg(test)]
mod tests;
