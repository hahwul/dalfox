pub mod pipeline;
pub mod pre_encoding;

use base64::{Engine, engine::general_purpose::STANDARD};

/// Encoders applied to every base payload, in the fixed order the expansion
/// emits them. Also the single source of truth for
/// [`encoder_expansion_factor`], so a newly supported encoder can't be added
/// to the expansion while the request-count estimate keeps ignoring it.
const EXPANSION_ORDER: [&str; 9] = [
    "url", "html", "htmlpad", "2url", "3url", "4url", "base64", "unicode", "zwsp",
];

/// How many payloads [`apply_encoders_to_payloads`] produces per distinct base
/// payload: the original plus one variant per recognised encoder, or exactly
/// `1` when `"none"` is selected.
///
/// This is the multiplier every request-count estimate needs (`--dry-run`, the
/// debug preflight estimate, the REST `/preflight` endpoint and the MCP
/// `preflight_dalfox` tool). All four used to re-derive it from a hand-written
/// literal list that had drifted out of step with the expansion above: it
/// omitted `htmlpad`, `unicode` and `zwsp`, so a caller asking for any of them
/// was quoted an `estimated_total_requests` well below what the scan would
/// actually send — on an estimate whose entire purpose is sizing scan impact.
///
/// The count is an upper bound per base payload: variants that collide with the
/// original (or with each other) are de-duplicated away by the expansion, e.g.
/// a payload with nothing to percent-encode.
pub fn encoder_expansion_factor(encoders: &[String]) -> usize {
    if encoders.iter().any(|e| e == "none") {
        return 1;
    }
    1 + EXPANSION_ORDER
        .iter()
        .filter(|e| encoders.iter().any(|x| x == *e))
        .count()
}

/// Apply encoder policy to a list of base payloads and return expanded, de-duplicated variants.
/// Policy:
/// - If encoders contains "none", return only the original payloads (deduplicated), no variants.
/// - Otherwise, include original payload and, for each encoder present, append its variant(s).
/// - Encoder application order is fixed to: url, html, htmlpad, 2url, 3url, 4url, base64, unicode, zwsp
/// - Results are de-duplicated while preserving the first occurrence order.
pub fn apply_encoders_to_payloads(base_payloads: &[String], encoders: &[String]) -> Vec<String> {
    encode_selected(base_payloads, encoders, &Selection::all())
}

/// Which payloads of a catalog a parameter gets, and how many are enough. Encoding a
/// payload that is dropped afterwards costs more than all else in a short scan.
pub(crate) struct Selection<'a> {
    keep: Option<&'a dyn Fn(&str) -> bool>,
    /// `0` for no limit.
    enough: usize,
    /// How many payloads were not made because there were enough.
    left: std::cell::Cell<usize>,
}

impl<'a> Selection<'a> {
    pub(crate) fn all() -> Self {
        Self::of(None, 0)
    }

    pub(crate) fn of(keep: Option<&'a dyn Fn(&str) -> bool>, enough: usize) -> Self {
        Self {
            keep,
            enough,
            left: Default::default(),
        }
    }

    /// Whether `payload`, not encoded yet, is of use.
    pub(crate) fn keeps(&self, payload: &str) -> bool {
        self.keep.is_none_or(|keep| keep(payload))
    }

    /// Whether `requests` different ones are enough, with `unmade` payloads to go.
    pub(crate) fn is_enough(&self, requests: usize, unmade: usize) -> bool {
        let enough = self.enough > 0 && requests >= self.enough;
        if enough {
            self.left.set(self.left.get() + unmade);
        }
        enough
    }

    pub(crate) fn left(&self) -> usize {
        self.left.get()
    }
}

/// [`apply_encoders_to_payloads`] for the payloads of `selection`.
pub(crate) fn encode_selected(
    base_payloads: &[String],
    encoders: &[String],
    selection: &Selection,
) -> Vec<String> {
    // Dedup base first while preserving order
    let mut seen = std::collections::HashSet::with_capacity(base_payloads.len());
    let mut bases: Vec<&String> = Vec::with_capacity(base_payloads.len());
    for p in base_payloads {
        if selection.keeps(p) && seen.insert(p) {
            bases.push(p);
        }
    }

    // No encoders and no request cap need no second output deduplication.
    if (encoders.is_empty() && selection.enough == 0) || encoders.iter().any(|e| e == "none") {
        return bases.into_iter().cloned().collect();
    }

    let mut active_names = [""; EXPANSION_ORDER.len()];
    let mut active_len = 0;
    for name in EXPANSION_ORDER {
        if encoders.iter().any(|encoder| encoder == name) {
            active_names[active_len] = name;
            active_len += 1;
        }
    }
    let active_encoders = &active_names[..active_len];

    let mut estimated_cap = bases.len() * (1 + active_encoders.len());
    if selection.enough > 0 {
        estimated_cap = estimated_cap.min(selection.enough * 2);
    }
    let mut out: Vec<String> = Vec::with_capacity(estimated_cap);
    let mut out_seen = std::collections::HashSet::with_capacity(estimated_cap);
    // In a query, a payload and its `url` form are one request.
    let mut requests = 0;

    for (at, p) in bases.iter().enumerate() {
        if selection.is_enough(requests, (bases.len() - at) * (1 + active_encoders.len())) {
            break;
        }
        // Always include original first
        if out_seen.insert((*p).clone()) {
            out.push((*p).clone());
            requests += 1;
        }
        // Then encoder variants in fixed order gated by encoders set
        for &e in active_encoders {
            let Some(v) = encode_named(e, p) else {
                continue;
            };
            if out_seen.insert(v.clone()) {
                out.push(v);
                requests += usize::from(e != "url");
            }
        }
    }
    out
}

/// Apply one `--encoders` encoder by name; `None` for an unknown name
/// (including `"none"`).
pub(crate) fn encode_named(name: &str, payload: &str) -> Option<String> {
    Some(match name {
        "url" => url_encode(payload),
        "html" => html_entity_encode(payload),
        "htmlpad" => html_entity_zero_padded_encode(payload),
        "2url" => double_url_encode(payload),
        "3url" => triple_url_encode(payload),
        "4url" => quadruple_url_encode(payload),
        "base64" => base64_encode(payload),
        "unicode" => unicode_fullwidth_encode(payload),
        "zwsp" => zero_width_encode(payload),
        _ => return None,
    })
}

#[cfg(test)]
mod encoder_policy_tests;

/// URL-encodes the given payload string.
/// Example: "<" becomes "%3C"
pub fn url_encode(payload: &str) -> String {
    let first = payload.bytes().position(
        |b| !matches!(b, b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'-' | b'_' | b'.' | b'~'),
    );
    let Some(first) = first else {
        return payload.to_owned();
    };
    // Match the encoder's small spare capacity, then grow only if needed. An
    // exact-size counting pass costs a second full scan even for plain text.
    let mut out = String::with_capacity(payload.len() | 15);
    // Everything before the first escaped byte is ASCII, so this is a UTF-8 boundary.
    out.push_str(&payload[..first]);
    urlencoding::Encoded(&payload[first..]).append_to(&mut out);
    out
}

pub(crate) fn repeat_url_encode(payload: &str, rounds: usize) -> String {
    if rounds == 0 {
        return payload.to_string();
    }
    let encoded = url_encode(payload);
    if rounds == 1 {
        return encoded;
    }
    let percents = encoded.bytes().filter(|&b| b == b'%').count();
    if percents == 0 {
        return encoded;
    }
    let mut out = String::with_capacity(encoded.len() + percents * 2 * (rounds - 1));
    let mut parts = encoded.split('%');
    out.push_str(parts.next().unwrap_or_default());
    for part in parts {
        out.push('%');
        for _ in 1..rounds {
            out.push_str("25");
        }
        out.push_str(part);
    }
    out
}

/// Base64-encodes the given payload string.
/// Example: "<" becomes "PA=="
pub fn base64_encode(payload: &str) -> String {
    STANDARD.encode(payload)
}

/// What `text` stands for, or `None` if it is no base64.
pub(crate) fn base64_decoded(text: &str) -> Option<Vec<u8>> {
    STANDARD.decode(text.trim()).ok()
}

/// HTML entity-encodes the given payload string using hex entities.
/// Example: "<" becomes "&#x003c;"
pub fn html_entity_encode(payload: &str) -> String {
    use std::fmt::Write;
    let capacity = if payload.is_ascii() {
        payload.len() * 8
    } else {
        payload
            .chars()
            .map(|c| match c as u32 {
                0..=0xffff => 8,
                0x10000..=0xfffff => 9,
                _ => 10,
            })
            .sum()
    };
    let mut out = String::with_capacity(capacity);
    for c in payload.chars() {
        if c.is_ascii() {
            // What `{:04x}` writes, for the many payloads that are all ASCII.
            const HEX: &[u8; 16] = b"0123456789abcdef";
            out.push_str("&#x00");
            out.push(HEX[c as usize >> 4] as char);
            out.push(HEX[c as usize & 15] as char);
            out.push(';');
        } else {
            let _ = write!(out, "&#x{:04x};", c as u32);
        }
    }
    out
}

/// Double URL-encodes the given payload string.
/// First encodes, then encodes the result again.
/// Example: "<" becomes "%253C"
pub fn double_url_encode(payload: &str) -> String {
    repeat_url_encode(payload, 2)
}

/// Triple URL-encodes the given payload string.
/// Useful when the target or framework decodes percent-encoding more than twice.
pub fn triple_url_encode(payload: &str) -> String {
    repeat_url_encode(payload, 3)
}

/// Quadruple URL-encodes the given payload string.
/// Useful when one decode happens in request parsing before application logic.
pub fn quadruple_url_encode(payload: &str) -> String {
    repeat_url_encode(payload, 4)
}

/// Unicode fullwidth encoding: maps ASCII 0x21-0x7E to fullwidth equivalents
/// (U+FF01-U+FF5E). Useful for bypassing WAFs that only check ASCII characters.
/// Example: "<" (0x3C) becomes "＜" (U+FF1C)
pub fn unicode_fullwidth_encode(payload: &str) -> String {
    let capacity = if payload.is_ascii() {
        payload.len() * 3
    } else {
        payload.len()
            + payload
                .bytes()
                .filter(|b| (0x21..=0x7e).contains(b))
                .count()
                * 2
    };
    let mut out = String::with_capacity(capacity);
    for c in payload.chars() {
        let code = c as u32;
        out.push(if (0x21..=0x7e).contains(&code) {
            char::from_u32(code - 0x21 + 0xff01).unwrap_or(c)
        } else {
            c
        });
    }
    out
}

/// HTML entity encoding with zero-padded hex codes.
/// Bypasses WAF regex patterns that expect exactly `&#xNN;` format.
/// Example: "<" becomes "&#x000003c;" (7-digit zero-padded hex)
pub fn html_entity_zero_padded_encode(payload: &str) -> String {
    use std::fmt::Write;
    let capacity = payload
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == ' ' {
                1
            } else {
                11
            }
        })
        .sum();
    let mut out = String::with_capacity(capacity);
    for c in payload.chars() {
        if c.is_ascii_alphanumeric() || c == ' ' {
            out.push(c);
        } else {
            if c.is_ascii() {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("&#x00000");
                out.push(HEX[c as usize >> 4] as char);
                out.push(HEX[c as usize & 15] as char);
                out.push(';');
            } else {
                let _ = write!(out, "&#x{:07x};", c as u32);
            }
        }
    }
    out
}

/// Zero-width space encoding: inserts U+200B after key characters commonly
/// filtered by WAFs (<, >, ", ', (, ), /, ;). The zero-width space is invisible
/// but may bypass simple string matching.
pub fn zero_width_encode(payload: &str) -> String {
    let special = |b: u8| matches!(b, b'<' | b'>' | b'"' | b'\'' | b'(' | b')' | b'/' | b';');
    let Some(first) = payload.bytes().position(special) else {
        return payload.to_string();
    };
    // Keep the original growth allowance, but bound it by what the suffix can
    // add. Counting every insertion first costs another complete body scan.
    let capacity = payload.len() + (payload.len() - first).saturating_mul(3).min(payload.len());
    let mut out = String::with_capacity(capacity);
    out.push_str(&payload[..first]);
    for c in payload[first..].chars() {
        out.push(c);
        if matches!(c, '<' | '>' | '"' | '\'' | '(' | ')' | '/' | ';') {
            out.push('\u{200B}');
        }
    }
    out
}

/// Selectively HTML-entity-encode only the specified characters in a payload.
fn selective_html_encode(payload: &str, chars_to_encode: &[char]) -> String {
    use std::fmt::Write;
    let capacity = payload
        .chars()
        .map(|c| {
            if !chars_to_encode.contains(&c) {
                c.len_utf8()
            } else {
                match c as u32 {
                    0..=0xffff => 8,
                    0x10000..=0xfffff => 9,
                    _ => 10,
                }
            }
        })
        .sum();
    let mut out = String::with_capacity(capacity);
    for c in payload.chars() {
        if chars_to_encode.contains(&c) {
            if c.is_ascii() {
                const HEX: &[u8; 16] = b"0123456789abcdef";
                out.push_str("&#x00");
                out.push(HEX[c as usize >> 4] as char);
                out.push(HEX[c as usize & 15] as char);
                out.push(';');
            } else {
                let _ = write!(out, "&#x{:04x};", c as u32);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Apply adaptive encoding to a single payload based on which chars are blocked.
pub fn apply_adaptive_encoding(payload: &str, invalid_specials: &[char]) -> Vec<String> {
    let mut variants = vec![payload.to_string()];

    let angle_blocked = invalid_specials.contains(&'<') || invalid_specials.contains(&'>');
    let quote_blocked = invalid_specials.contains(&'"') || invalid_specials.contains(&'\'');
    let paren_blocked = invalid_specials.contains(&'(') || invalid_specials.contains(&')');

    if angle_blocked {
        // Encode only angle brackets
        let angles = selective_html_encode(payload, &['<', '>']);
        let encoded_angles = url_encode(&angles);
        variants.push(angles);
        let url = url_encode(payload);
        let html_url = html_entity_encode(&url);
        let double = url_encode(&url);
        let triple = url_encode(&double);
        let quad = url_encode(&triple);
        variants.extend([url, double, triple, quad]);
        variants.push(unicode_fullwidth_encode(payload));
        // Combo: url(html)
        variants.push(encoded_angles);
        // Combo: html(url)
        variants.push(html_url);
    }

    if quote_blocked {
        // Encode only quotes
        variants.push(selective_html_encode(payload, &['"', '\'']));
    }

    if paren_blocked {
        // Encode only parens
        variants.push(selective_html_encode(payload, &['(', ')']));
    }

    // Compact this bounded list in place, retaining the first occurrence order.
    let mut unique = 0;
    for at in 0..variants.len() {
        if !variants[..unique].contains(&variants[at]) {
            variants.swap(unique, at);
            unique += 1;
        }
    }
    variants.truncate(unique);
    variants
}

#[cfg(test)]
mod tests;
