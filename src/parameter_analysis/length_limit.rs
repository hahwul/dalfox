//! How long a value may be, for a parameter that did not take the bulk probe.
//!
//! A `maxlength` that the server enforces cuts the value off or refuses all of it.
//! Most of the catalog is longer than such a limit, and a payload that loses its
//! call is a request for nothing. The limit is read off a plain value whose every
//! part tells its place.

use super::*;
use crate::scanning::markers::{class_marker, id_marker};
use regex::Regex;
use std::sync::LazyLock;

/// Longer than the bulk probe: a value that comes back in one piece shows that its
/// characters were the reason, not its length.
const RULER_LENGTH: usize = 63;

/// Shorter than a marker.
const SHORT_LENGTH: usize = 9;

/// The longest value a parameter takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LengthLimit {
    pub chars: usize,
    /// A longer one loses its end. If not, it is refused.
    pub cuts: bool,
}

/// `length` letters and digits, of which every three in a row are there once.
fn ruler(length: usize) -> String {
    let marks: String = (10..)
        .take(length / 3 + 1)
        .map(|n| format!("x{n}"))
        .collect();
    marks[..length].to_string()
}

/// How much of the start of `ruler` is in `body`, by the longest copy. `None` if
/// only another part of it is there.
fn reading(body: &str, ruler: &str) -> Option<usize> {
    let body = body.to_ascii_lowercase();
    let common = |at: usize| {
        let pairs = body[at..].bytes().zip(ruler.bytes());
        pairs.take_while(|(a, b)| a == b).count()
    };
    let starts = body.match_indices(&ruler[..6]);
    let longest = starts.map(|(at, _)| common(at)).max();
    longest.or_else(|| {
        let marks = ruler.as_bytes().as_chunks::<6>().0.iter().skip(1);
        let is_there = |mark: &[u8; 6]| std::str::from_utf8(mark).is_ok_and(|m| body.contains(m));
        (!marks.into_iter().any(is_there)).then_some(0)
    })
}

/// The limit of `param`, which echoes neither the bulk probe nor two markers, if it
/// takes a value that is shorter than one. A parameter that never echoes costs one
/// request.
pub(super) async fn below_markers(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    semaphore: &Arc<Semaphore>,
) -> Option<LengthLimit> {
    if param.pre_encoding.is_some() || param.pre_encoding_pipeline.is_some() {
        return None;
    }
    let short = ruler(SHORT_LENGTH);
    let permit = semaphore.acquire().await.ok()?;
    let answer = send_probe_request_for_param(client, target, param, &short).await;
    drop(permit);
    if reading(&answer?, &short) != Some(SHORT_LENGTH) {
        return None;
    }
    measure(client, target, param, semaphore).await
}

/// The limit of `param`, if one explains why it did not take the bulk probe. One
/// request, and up to six if longer values are refused.
pub(super) async fn measure(
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    semaphore: &Arc<Semaphore>,
) -> Option<LengthLimit> {
    measure_up_to(RULER_LENGTH, client, target, param, semaphore).await
}

/// The limit of `param`, if it is below `longest`.
pub(super) async fn measure_up_to(
    longest: usize,
    client: &reqwest::Client,
    target: &Target,
    param: &Param,
    semaphore: &Arc<Semaphore>,
) -> Option<LengthLimit> {
    let send = |value: String| async move {
        let _permit = semaphore.acquire().await.ok()?;
        let answer = send_probe_request_detailed(client, target, param, &value).await;
        // Too many requests, or a server in trouble, is no verdict on the value.
        let is_verdict = !matches!(answer.status, 0 | 429 | 502..=504);
        answer.text.filter(|_| is_verdict)
    };
    LengthLimit::find(send, 0, longest).await
}

impl LengthLimit {
    /// The limit between `taken` characters and `longest`, by the pages that `send` gives
    /// for plain values. `None` if one of `longest` comes back, or nothing can be told.
    pub(crate) async fn find<F: Future<Output = Option<String>>>(
        send: impl Fn(String) -> F,
        mut taken: usize,
        longest: usize,
    ) -> Option<Self> {
        let read = |length: usize| {
            let ruler = ruler(length);
            let page = send(ruler.clone());
            async move { reading(&page.await?, &ruler) }
        };
        match read(longest).await? {
            0 => {}
            chars => return (chars < longest).then_some(Self { chars, cuts: true }),
        }
        let mut refused = longest;
        while refused - taken > 1 {
            let length = (taken + refused).div_ceil(2);
            // The first six tell where a copy starts.
            if length < 6 {
                return None;
            }
            match read(length).await? {
                back if back == length => taken = length,
                0 => refused = length,
                _ => return None,
            }
        }
        Some(Self {
            chars: taken,
            cuts: false,
        })
    }

    /// Leave out what is of no use in `payloads`: what is refused, or loses its call
    /// and its marker, or is the same as an earlier one after the cut.
    pub(crate) fn retain<T: std::borrow::Borrow<String>>(self, payloads: &mut Vec<T>) {
        let mut seen = std::collections::HashSet::new();
        payloads.retain(
            |payload| match payload.borrow().char_indices().nth(self.chars) {
                None => !self.cuts || seen.insert(payload.borrow().clone()),
                Some(_) if !self.cuts => false,
                Some((end, _)) => {
                    let kept = &payload.borrow()[..end];
                    has_evidence(kept) && seen.insert(kept.to_string())
                }
            },
        );
    }
}

/// Whether the start of a payload can still show that it got through.
fn has_evidence(start: &str) -> bool {
    static CALL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:alert|confirm|prompt|print)\W{0,3}[(`][^)`]*[)`]")
            .expect("static regex")
    });
    start.contains(class_marker()) || start.contains(id_marker()) || CALL.is_match(start)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_ruler_reads_the_length_of_the_longest_copy() {
        let ruler = ruler(RULER_LENGTH);
        assert_eq!(ruler.len(), RULER_LENGTH);
        let page = |n: usize| format!("<title>{}</title><p>{}", &ruler[..10], &ruler[..n]);
        assert_eq!(reading(&page(20), &ruler), Some(20));
        assert_eq!(reading(&page(63), &ruler), Some(63));
        assert_eq!(reading(&page(40).to_uppercase(), &ruler), Some(40));
        assert_eq!(reading("Too long.", &ruler), Some(0));
        // The end is kept, not the start.
        assert_eq!(reading(&ruler[30..], &ruler), None);
    }

    #[test]
    fn a_payload_is_left_out_if_its_call_is_cut_off() {
        let all = || -> Vec<String> {
            [
                "<svg onload=alert(1)>",
                "<svg onload=alert(1)><!-- and a long comment -->",
                "<svg onload=alert(1)><!-- and a longer comment -->",
                "<svg onload=eval(atob('YWxlcnQoMSk='))>",
                "<iframe srcdoc='<svg onload=alert(1)>'>",
            ]
            .map(String::from)
            .to_vec()
        };
        let retain = |chars, cuts| {
            let mut payloads = all();
            LengthLimit { chars, cuts }.retain(&mut payloads);
            payloads
        };
        assert_eq!(retain(21, true), all()[..1]);
        // The page has a `>` somewhere.
        assert_eq!(retain(20, true), all()[..1]);
        assert_eq!(retain(19, true), [""; 0]);
        assert_eq!(retain(21, false), all()[..1]);
        assert_eq!(retain(39, false).len(), 3);
        assert_eq!(retain(100, true), all());
    }

    #[tokio::test]
    async fn a_limit_is_found_between_two_lengths() {
        let find = async |limit: usize, cuts: bool, taken: usize| {
            let sent = std::sync::atomic::AtomicUsize::new(0);
            let send = |value: String| {
                sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let page = match value.len() > limit {
                    true if cuts => value[..limit].to_string(),
                    true => "Too long.".to_string(),
                    false => value,
                };
                async move { Some(page) }
            };
            let found = LengthLimit::find(send, taken, 320).await;
            (found.map(|f| (f.chars, f.cuts)), sent.into_inner())
        };
        for limit in [61, 80, 128, 255, 319] {
            assert_eq!(find(limit, true, 60).await, (Some((limit, true)), 1));
            let (found, sent) = find(limit, false, 60).await;
            assert_eq!(found, Some((limit, false)));
            assert!(sent <= 10, "{sent} requests for {limit}");
        }
        assert_eq!(find(320, true, 60).await.0, None);
        assert_eq!(find(320, false, 60).await.0, None);
    }
}
