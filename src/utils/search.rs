//! Byte and substring scans over whole response bodies.
//!
//! One reflection verdict makes a dozen passes over a body of up to 16 MiB, so
//! these test a block of positions at a time in a branch-free loop the compiler
//! can vectorize, and look closer only at a block that has a candidate.

const BLOCK: usize = 32;

fn block(bytes: &[u8], at: usize) -> Option<&[u8; BLOCK]> {
    bytes.get(at..)?.first_chunk()
}

/// Offset of the first byte at or after `from` that `wanted` accepts. `wanted`
/// has to be branch-free (`|`, not `||`) for the loop to be vectorized.
pub(crate) fn find_byte(bytes: &[u8], from: usize, wanted: impl Fn(u8) -> bool) -> Option<usize> {
    let mut at = from;
    while let Some(block) = block(bytes, at) {
        if block.iter().fold(false, |any, &b| any | wanted(b)) {
            break;
        }
        at += BLOCK;
    }
    let tail = bytes.get(at..)?;
    tail.iter().position(|&b| wanted(b)).map(|i| at + i)
}

/// Offset of the first window at or after `from` that `same` accepts. A
/// position is a candidate when its first and last byte match the needle's
/// after setting the `FOLD` bits on both sides, so `FOLD` may only widen what
/// `same` accepts.
#[inline]
fn find_window<const FOLD: u8>(
    hay: &[u8],
    needle: &[u8],
    from: usize,
    same: impl Fn(&[u8]) -> bool,
) -> Option<usize> {
    let first = needle.first()? | FOLD;
    let last = needle.last()? | FOLD;
    let gap = needle.len() - 1;
    let end = hay.len().checked_sub(gap)?;
    let mut at = from;
    while let (Some(heads), Some(tails)) = (block(hay, at), block(hay, at + gap)) {
        let candidate = |k: usize| (heads[k] | FOLD == first) & (tails[k] | FOLD == last);
        if (0..BLOCK).fold(false, |any, k| any | candidate(k))
            && let Some(k) =
                (0..BLOCK).find(|&k| candidate(k) && same(&hay[at + k..at + k + needle.len()]))
        {
            return Some(at + k);
        }
        at += BLOCK;
    }
    (at..end).find(|&i| same(&hay[i..i + needle.len()]))
}

/// `hay[from..].find(needle)`, as an offset into `hay`.
pub(crate) fn find_str(hay: &str, needle: &str, from: usize) -> Option<usize> {
    if needle.is_empty() {
        return (from <= hay.len()).then_some(from);
    }
    let needle = needle.as_bytes();
    find_window::<0>(hay.as_bytes(), needle, from, |w| w == needle)
}

/// Offset of the first ASCII-case-insensitive occurrence of `needle` in
/// `bytes[from..]`, as an absolute offset. An empty needle is never found.
///
/// Allocation-free on purpose. The obvious spelling — lowercasing the rest of
/// the document and calling `find` — allocates a copy of the *remaining* body
/// at each call site, so a page with 10 000 `<script>` tags would allocate
/// 10 000 progressively shorter copies: quadratic memory traffic inside the
/// very guard (`utils::html`) that exists to stop a quadratic blowup.
pub(crate) fn find_ascii_case_insensitive(
    bytes: &[u8],
    from: usize,
    needle: &[u8],
) -> Option<usize> {
    find_window::<0x20>(bytes, needle, from, |w| w.eq_ignore_ascii_case(needle))
}

/// Borrow text that already has no uppercase ASCII bytes.
pub(crate) fn ascii_lowercase(text: &str) -> std::borrow::Cow<'_, str> {
    if find_byte(text.as_bytes(), 0, |b| b.is_ascii_uppercase()).is_some() {
        std::borrow::Cow::Owned(text.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// ASCII-only case-insensitive containment, including the empty needle.
/// Like folding both strings and calling `contains`, without allocating either copy.
pub(crate) fn contains_ascii_case_insensitive(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let Some(end) = hay.len().checked_sub(needle.len()) else {
        return false;
    };
    let (hay, needle) = (hay.as_bytes(), needle.as_bytes());
    let lower = needle[0].to_ascii_lowercase();
    let upper = needle[0].to_ascii_uppercase();
    let mut from = 0;
    let mut candidates = 0;
    while from <= end {
        let Some(relative) = memchr::memchr2(lower, upper, &hay[from..=end]) else {
            return false;
        };
        let at = from + relative;
        if hay[at..at + needle.len()].eq_ignore_ascii_case(needle) {
            return true;
        }
        from = at + 1;
        candidates += 1;
        // Dense near-matches retain the existing vectorized first/last filter.
        if candidates == 32 {
            return find_ascii_case_insensitive(hay, from, needle).is_some();
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Haystacks around the block size, with the needle (after a near miss that
    /// shares its first and last byte) at every offset.
    fn cases() -> impl Iterator<Item = (String, String, usize)> {
        let needles = [
            "<",
            "a)",
            "<b>",
            "<script",
            "alert(1)",
            "é<x>é",
            "日",
            "<svg onload=alert(1) class=dlx0123>",
        ];
        needles.into_iter().flat_map(|needle| {
            (0..=2 * BLOCK + 3).map(move |at| {
                let mut chars: Vec<char> = needle.chars().collect();
                let middle = chars.len() / 2;
                chars[middle] = if chars.len() > 2 { '~' } else { '.' };
                let near_miss: String = chars.into_iter().collect();
                let hay = format!("{near_miss}{}{needle}é{needle}", ".".repeat(at));
                (hay, needle.to_string(), near_miss.len() + at)
            })
        })
    }

    #[test]
    fn find_str_is_str_find() {
        for (hay, needle, at) in cases() {
            for from in [0, at, at + needle.len(), hay.len()] {
                let expected = hay[from..].find(&needle).map(|i| from + i);
                assert_eq!(find_str(&hay, &needle, from), expected, "{hay:?} {from}");
            }
            assert_eq!(find_str(&needle, &hay, 0), None);
        }
        assert_eq!(find_str("abc", "", 3), Some(3));
        assert_eq!(find_str("", "", 0), Some(0));
        assert_eq!(find_str("", "a", 0), None);
    }

    #[test]
    fn find_ascii_case_insensitive_is_a_folded_window_scan() {
        for (hay, needle, at) in cases() {
            for (hay, needle) in [
                (hay.clone(), needle.to_ascii_uppercase()),
                (hay.to_ascii_uppercase(), needle.clone()),
            ] {
                for from in [0, at, at + needle.len()] {
                    let expected = (from..hay.len()).find(|&i| {
                        hay.as_bytes()
                            .get(i..i + needle.len())
                            .is_some_and(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
                    });
                    let found =
                        find_ascii_case_insensitive(hay.as_bytes(), from, needle.as_bytes());
                    assert_eq!(found, expected, "{hay:?} {from}");
                }
            }
        }
        // `[` and `{` differ only in the bit that folds letters.
        assert_eq!(find_ascii_case_insensitive(b"{x{ [X[", 0, b"[x["), Some(4));
    }

    #[test]
    fn lowercase_borrows_normalized_ascii_and_unicode() {
        for text in [
            "",
            "text/javascript",
            "한글",
            "äöÉ",
            "MODULE",
            "Text/JavaScript",
            "ÄA",
        ] {
            let folded = ascii_lowercase(text);
            assert_eq!(folded, text.to_ascii_lowercase());
            assert_eq!(
                matches!(folded, std::borrow::Cow::Borrowed(_)),
                !text.bytes().any(|b| b.is_ascii_uppercase())
            );
        }
    }

    #[test]
    fn containment_matches_ascii_folded_strings() {
        for (hay, needle, _) in cases() {
            for text in [&hay, &hay.to_ascii_uppercase()] {
                for query in [needle.as_str(), "", "missing", "É", "[X["] {
                    assert_eq!(
                        contains_ascii_case_insensitive(text, query),
                        text.to_ascii_lowercase()
                            .contains(&query.to_ascii_lowercase())
                    );
                }
            }
        }
        assert!(!contains_ascii_case_insensitive("Ä", "ä"));
    }

    #[test]
    fn lowercase_finds_uppercase_across_block_boundaries() {
        for at in 0..=2 * BLOCK + 3 {
            let text = format!("{}Z한글", "a".repeat(at));
            let folded = ascii_lowercase(&text);
            assert_eq!(folded, text.to_ascii_lowercase());
            assert!(matches!(folded, std::borrow::Cow::Owned(_)));
        }
        let text = "한글 and lowercase".repeat(64);
        assert!(matches!(
            ascii_lowercase(&text),
            std::borrow::Cow::Borrowed(_)
        ));
    }

    #[test]
    fn containment_keeps_overlaps_and_dense_prefixes() {
        let prefix = "a".repeat(1024);
        for needle in ["aaaab", "aaaaaa", "aaba", "éX", "🦊x", "[x[", "javascript:"] {
            for hay in [
                prefix.clone(),
                format!("{prefix}{}", needle.to_ascii_uppercase()),
                format!("{prefix}é🦊[X["),
            ] {
                assert_eq!(
                    contains_ascii_case_insensitive(&hay, needle),
                    hay.to_ascii_lowercase()
                        .contains(&needle.to_ascii_lowercase())
                );
            }
        }
    }

    #[test]
    fn find_byte_is_position() {
        for at in 0..=2 * BLOCK + 3 {
            let hay = format!("{}%+", ".".repeat(at));
            assert_eq!(find_byte(hay.as_bytes(), 0, |b| b == b'%'), Some(at));
            assert_eq!(find_byte(hay.as_bytes(), at + 1, |b| b == b'%'), None);
            assert_eq!(
                find_byte(hay.as_bytes(), at + 1, |b| b == b'+'),
                Some(at + 1)
            );
        }
        assert_eq!(find_byte(b"", 0, |_| true), None);
    }
}
