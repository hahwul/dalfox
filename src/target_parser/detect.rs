//! Tells what a piece of input text is, so that `scan` reads a capture or an
//! API spec without being told its type.

use super::{is_raw_http_request, strip_bom};
use serde::Deserializer;
use serde::de::{IgnoredAny, MapAccess, Visitor};

/// Input that describes requests, in contrast to a list with a target a line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum DocumentKind {
    RawHttp,
    Har,
    OpenApi,
    Postman,
}

impl DocumentKind {
    /// The kind an explicit `--input-type` names.
    pub(crate) fn from_input_type(input_type: &str) -> Option<Self> {
        Some(match input_type {
            "raw-http" => Self::RawHttp,
            "har" => Self::Har,
            "openapi" => Self::OpenApi,
            "postman" => Self::Postman,
            _ => return None,
        })
    }

    pub(crate) fn input_type(self) -> &'static str {
        match self {
            Self::RawHttp => "raw-http",
            Self::Har => "har",
            Self::OpenApi => "openapi",
            Self::Postman => "postman",
        }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::RawHttp => "raw HTTP request",
            Self::Har => "HAR file",
            Self::OpenApi => "OpenAPI spec",
            Self::Postman => "Postman collection",
        }
    }
}

/// The kind of document `text` is, or `None` for a target list and for anything
/// unknown. It takes the whole text: a spec with sorted keys has `openapi`
/// behind its `components`, and a HAR has a title for every page before its
/// `entries`.
pub(crate) fn document_kind(text: &str) -> Option<DocumentKind> {
    if is_raw_http_request(text) {
        return Some(DocumentKind::RawHttp);
    }
    let text = strip_bom(text).trim_start();
    if !text.starts_with('{') {
        return is_yaml_spec(text).then_some(DocumentKind::OpenApi);
    }
    // Only a key at the top says what the document is: a schema in a spec may
    // have a `log` and an `entries` property.
    let keys = top_level_keys(text);
    let has = |key: Key| keys & (1 << key as u8) != 0;
    if has(Key::OpenApi) || has(Key::Swagger) {
        Some(DocumentKind::OpenApi)
    } else if has(Key::Log) && text.contains("\"entries\"") {
        Some(DocumentKind::Har)
    } else if has(Key::Info) && has(Key::Item) {
        Some(DocumentKind::Postman)
    } else {
        None
    }
}

/// A line `openapi: 3.x` or `swagger: "2.0"`. The space and the digit keep a
/// target such as `swagger:8080` out.
fn is_yaml_spec(text: &str) -> bool {
    text.lines().any(|line| {
        line.strip_prefix("openapi:")
            .or_else(|| line.strip_prefix("swagger:"))
            .filter(|value| value.starts_with([' ', '\t']))
            .is_some_and(|value| {
                value
                    .trim_start()
                    .trim_start_matches(['"', '\''])
                    .starts_with(|c: char| c.is_ascii_digit())
            })
    })
}

/// Top-level keys that contribute to document-kind detection.
#[derive(Clone, Copy, serde::Deserialize)]
#[serde(field_identifier, rename_all = "lowercase")]
enum Key {
    OpenApi,
    Swagger,
    Log,
    Info,
    Item,
    #[serde(other)]
    Other,
}

/// The keys of the object `text` starts with, up to one that settles the kind
/// and as far as it is JSON. A capture that was cut off still names its kind,
/// and its parser says what is wrong. Each enum discriminant names one flag.
fn top_level_keys(text: &str) -> u8 {
    struct Keys<'a>(&'a mut u8);
    impl<'de> Visitor<'de> for Keys<'_> {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(key) = map.next_key::<Key>()? {
                // Keep only the five facts needed by detection, even with huge unknown keys.
                let settled = matches!(key, Key::OpenApi | Key::Swagger | Key::Log);
                *self.0 |= 1 << key as u8;
                if settled {
                    break;
                }
                map.next_value::<IgnoredAny>()?;
            }
            Ok(())
        }
    }
    let mut keys = 0;
    let _ = serde_json::Deserializer::from_str(text).deserialize_map(Keys(&mut keys));
    keys
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_every_document() {
        use DocumentKind::*;
        for (text, want) in [
            ("GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n", RawHttp),
            (r#"{"log":{"entries":[]}}"#, Har),
            (
                "\u{feff}\n {\"openapi\": \"3.0.0\", \"paths\": {}}",
                OpenApi,
            ),
            (r#"{"swagger":"2.0"}"#, OpenApi),
            ("# api\nopenapi: 3.1.0\npaths: {}\n", OpenApi),
            ("info: {}\nswagger: \"2.0\"\n", OpenApi),
            ("\u{feff}openapi: '3.0.0'\n", OpenApi),
            (
                r#"{"info":{"_postman_id":"x","name":"c"},"item":[]}"#,
                Postman,
            ),
            // Cut off in the middle: the parser is the one to complain.
            (r#"{"log":{"version":"1.2","entries":[{"requ"#, Har),
        ] {
            assert_eq!(document_kind(text), Some(want), "{text:?}");
        }
    }

    #[test]
    fn a_list_and_other_text_are_no_document() {
        for text in [
            "",
            "https://a.test/openapi.json\nhttps://b.test/\n",
            // Hosts and ports, not YAML.
            "swagger:8080\nopenapi:3000\n",
            r#"{"name":"pkg","version":"1.0.0"}"#,
            r#"{"log":{"level":"debug"}}"#,
            r#"{"url":"https://a.test/","log":"x"}"#,
            r#"["https://a.test/"]"#,
        ] {
            assert_eq!(document_kind(text), None, "{text:?}");
        }
    }

    #[test]
    fn only_a_key_at_the_top_counts() {
        let spec = r#"{"components":{"schemas":{"A":{"properties":{"log":{},"entries":{}}}}},"openapi":"3.0.0"}"#;
        assert_eq!(document_kind(spec), Some(DocumentKind::OpenApi));
        let har = r#"{"log":{"entries":[{"request":{},"info":{},"item":[],"openapi":"3"}]}}"#;
        assert_eq!(document_kind(har), Some(DocumentKind::Har));
        assert_eq!(document_kind(r#"{"a":{"openapi":"3.0.0"}}"#), None);
    }

    #[test]
    fn a_key_far_behind_is_found() {
        let pages = format!(r#"{{"title":"{}"}}"#, "p".repeat(64 * 1024));
        let har = format!(r#"{{"log":{{"pages":[{pages}],"entries":[]}}}}"#);
        assert_eq!(document_kind(&har), Some(DocumentKind::Har));
        let spec = format!(r#"{{"components":{pages},"openapi":"3.0.0"}}"#);
        assert_eq!(document_kind(&spec), Some(DocumentKind::OpenApi));
    }
}
