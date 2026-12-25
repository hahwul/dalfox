//! For a page that writes a value in another letter case.
//!
//! A browser reads `<SVG ONLOAD=…>` like `<svg onload=…>`, but the checks look for the
//! payload as it was sent. So where nothing but names has changed, they are given the
//! page with the payload in it as it was. In code a letter in another case makes it
//! another code, which stays as it is.

use regex::Regex;
use std::borrow::Cow;
use std::sync::LazyLock;

/// Shorter ones may be on the page anyway.
const MIN_LENGTH: usize = 10;

/// What a browser reads in any case, in the first group.
static IN_ANY_CASE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        // Elements, attributes, and those without a value.
        r"(?i)</?([a-z][\w:-]*)",
        r#"(?i)[\s/"'`]([a-z][\w:-]*)\s*="#,
        r#"(?i)[\s/"'`](autofocus|open|controls|muted|autoplay|loop|hidden)\b"#,
        // Values without a use for the letters in them.
        r#"(?i)[\s/"'`](?:id|class|type|style)\s*=\s*["']?([\w:;-]*)"#,
        r"(?i)(&#x[0-9a-f]+)",
        r"(?i)(%[0-9a-f]{2})",
        // A scheme.
        r#"(?i)(?:^|=)["']?\s*(javascript|data):"#,
    ]
    .map(|pattern| Regex::new(pattern).expect("static regex"))
    .into()
});

/// `body` with every copy of `payload` as it was sent, for those that differ from it
/// only in the case of names.
pub(crate) fn in_sent_case<'a>(body: &'a str, payload: &str) -> Cow<'a, str> {
    if payload.len() < MIN_LENGTH || body.contains(payload) {
        return Cow::Borrowed(body);
    }
    let folded = body.to_ascii_lowercase();
    let wanted = payload.to_ascii_lowercase();
    let mut out = String::new();
    let mut done = 0;
    let mut in_any_case = None;
    for (at, _) in folded.match_indices(&wanted) {
        let shown = &body.as_bytes()[at..at + payload.len()];
        let in_any_case = in_any_case.get_or_insert_with(|| any_case(payload));
        let mut letters = shown.iter().zip(payload.as_bytes()).zip(&*in_any_case);
        if letters.all(|((shown, sent), any)| shown == sent || *any) {
            out.push_str(&body[done..at]);
            out.push_str(payload);
            done = at + payload.len();
        }
    }
    if done == 0 {
        return Cow::Borrowed(body);
    }
    out.push_str(&body[done..]);
    Cow::Owned(out)
}

/// Which bytes of `payload` a browser reads in any case.
fn any_case(payload: &str) -> Vec<bool> {
    let mut any = vec![false; payload.len()];
    for pattern in IN_ANY_CASE.iter() {
        for found in pattern.captures_iter(payload) {
            if let Some(name) = found.get(1) {
                any[name.range()].fill(true);
            }
        }
    }
    any
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_payload_that_differs_in_names_only_is_put_back() {
        for (payload, shown) in [
            (
                "</tiTle><script>alert(1)</script>",
                "</title><script>alert(1)</script>",
            ),
            (
                "<IMG src=x onerror=alert(1) ClAss=dlx1a>",
                "<img src=x onerror=alert(1) class=dlx1a>",
            ),
            (
                "<svg onload=&#x61;&#108;ert`1` id=dlx1a>"
                    .replace("ert`1`", "&#101;(1)")
                    .as_str(),
                "<SVG ONLOAD=&#X61;&#108;&#101;(1) ID=DLX1A>",
            ),
            (
                "\" onfocus=alert(1) autofocus id=dlx1a x=\"",
                "\" ONFOCUS=alert(1) AUTOFOCUS ID=DLX1A X=\"",
            ),
        ] {
            let page = format!("<p>{shown}</p><i>{shown}</i>");
            let back = format!("<p>{payload}</p><i>{payload}</i>");
            assert_eq!(in_sent_case(&page, payload), back);
        }
    }

    #[test]
    fn a_page_that_changes_the_code_stays_as_it_is() {
        for (payload, shown) in [
            ("<svg onload=alert(1)>", "<SVG ONLOAD=ALERT(1)>"),
            (
                "<svg onload=Function('x')()>",
                "<svg onload=function('x')()>",
            ),
            (
                "<script>location='javas'+'cript:x'</script>",
                "<SCRIPT>LOCATION='javas'+'cript:x'</SCRIPT>",
            ),
            ("<svg onload=alert(1)>", "<svg onload=alert(1)>"),
            // The quote starts a value, but not where the element ends in it.
            (
                "<xmp><p title=\"</xmp><svg/onload=alert(1) class=dlx1a>",
                "<XMP><P TITLE=\"</XMP><SVG/ONLOAD=ALERT(1) CLASS=DLX1A>",
            ),
            ("<b>", "<B>"),
        ] {
            assert!(matches!(in_sent_case(shown, payload), Cow::Borrowed(_)));
        }
        // One copy of two.
        let page = "<SVG ONLOAD=alert(1)><SVG ONLOAD=ALERT(1)>";
        assert_eq!(
            in_sent_case(page, "<svg onload=alert(1)>"),
            "<svg onload=alert(1)><SVG ONLOAD=ALERT(1)>"
        );
    }
}
