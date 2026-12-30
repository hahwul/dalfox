//! One response body judged against one payload.
//!
//! The classifier, the report gates and the DOM verdict all look at the same
//! decoded views of the body and ask the same questions of them. [`Echo`]
//! builds each view, and answers each shared question, at most once.
//!
//! A view is as large as the body (up to 16 MiB), so an `Echo` is meant to
//! live only while its response is being judged, never across an `await`.

use super::{ReflectionKind, payload_variants};
use crate::parameter_analysis::Param;
use crate::scanning::page_files::PageFiles;
use crate::target_parser::Target;
use crate::utils::search::{find_byte, find_str};
use std::cell::OnceCell;
use url::Url;

/// The body after one decoding, when that decoding changed it.
pub(super) struct View {
    pub(super) text: String,
    /// The decoding produced a structural character (`<`, `>`, `"`, `'`), so
    /// `text` has more of them than the body: a decoding never consumes one.
    pub(super) unescaped_structure: bool,
    /// First offset of each payload variant in `text`.
    pub(super) hits: Vec<Option<usize>>,
}

impl View {
    pub(super) fn holds_variant(&self) -> bool {
        self.hits.iter().any(Option::is_some)
    }
}

pub(crate) struct Echo<'a> {
    pub(crate) body: &'a str,
    pub(crate) payload: &'a str,
    /// Whether an address that the document loaded from it can read is a live
    /// place. See [`super::is_only_read_back`].
    pub(super) read_back_is_live: bool,
    variants: OnceCell<Vec<String>>,
    payload_at: OnceCell<Option<usize>>,
    raw_hits: OnceCell<Vec<Option<usize>>>,
    html: OnceCell<Option<View>>,
    url: OnceCell<Option<View>>,
    html_url: OnceCell<Option<View>>,
    form: OnceCell<Option<View>>,
    in_event_handler: OnceCell<bool>,
    in_written_string: OnceCell<bool>,
    /// See [`Self::with_files`].
    files: Option<(&'a PageFiles, Url)>,
    /// `None` if there are no files in it.
    whole: OnceCell<Option<String>>,
    /// For [`super::attribute_data`].
    pub(super) known: super::attribute_data::Known,
    kind: OnceCell<Option<ReflectionKind>>,
    inert_when_escaped: OnceCell<bool>,
    inert_everywhere: OnceCell<bool>,
}

impl<'a> Echo<'a> {
    pub(crate) fn new(body: &'a str, payload: &'a str) -> Self {
        Self {
            body,
            payload,
            read_back_is_live: true,
            variants: OnceCell::new(),
            payload_at: OnceCell::new(),
            raw_hits: OnceCell::new(),
            html: OnceCell::new(),
            url: OnceCell::new(),
            html_url: OnceCell::new(),
            form: OnceCell::new(),
            in_event_handler: OnceCell::new(),
            in_written_string: OnceCell::new(),
            files: None,
            whole: OnceCell::new(),
            known: Default::default(),
            kind: OnceCell::new(),
            inert_when_escaped: OnceCell::new(),
            inert_everywhere: OnceCell::new(),
        }
    }

    /// The body answers a request for `param` of `target`, whose script files are known by
    /// what they do.
    pub(crate) fn with_files(mut self, target: &'a Target, param: &Param) -> Self {
        self.files = target.session.known_files().map(|files| {
            let base = crate::scanning::url_inject::effective_query_base(&target.url, param);
            (&**files, base)
        });
        self
    }

    /// The body with the script files that are known.
    pub(super) fn whole(&self) -> Option<&str> {
        let whole = self.whole.get_or_init(|| {
            let (files, base) = self.files.as_ref()?;
            match files.inline(self.body, base) {
                std::borrow::Cow::Owned(whole) => Some(whole),
                std::borrow::Cow::Borrowed(_) => None,
            }
        });
        whole.as_deref()
    }

    /// [`super::classify_reflection`] for this body and payload.
    pub(crate) fn kind(&self) -> Option<ReflectionKind> {
        *self.kind.get_or_init(|| super::classify_echo(self))
    }

    /// The body holds the payload only escaped, and inert wherever it landed.
    pub(super) fn is_inert_when_escaped(&self) -> bool {
        *self
            .inert_when_escaped
            .get_or_init(|| super::escaped_echo_is_inert(self))
    }

    pub(super) fn is_inert_everywhere(&self) -> bool {
        *self
            .inert_everywhere
            .get_or_init(|| super::reflection_inert_at_every_occurrence(self))
    }

    /// Free the decoded views. Verdicts already reached are kept; a view that
    /// is needed again is rebuilt.
    pub(crate) fn drop_views(&mut self) {
        self.html.take();
        self.url.take();
        self.html_url.take();
        self.form.take();
    }

    /// The payload, then its decoded forms ([`payload_variants`]).
    pub(super) fn variants(&self) -> &[String] {
        self.variants.get_or_init(|| payload_variants(self.payload))
    }

    /// First offset of the payload itself in the body.
    pub(super) fn payload_at(&self) -> Option<usize> {
        *self
            .payload_at
            .get_or_init(|| find_str(self.body, self.payload, 0))
    }

    /// First offset of each variant in the body.
    pub(super) fn raw_hits(&self) -> &[Option<usize>] {
        self.raw_hits.get_or_init(|| {
            let decoded = self.variants().iter().skip(1);
            std::iter::once(self.payload_at())
                .chain(decoded.map(|v| find_str(self.body, v, 0)))
                .collect()
        })
    }

    fn view(&self, (text, unescaped_structure): (String, bool)) -> View {
        let hits = self.variants().iter().map(|v| find_str(&text, v, 0));
        View {
            hits: hits.collect(),
            text,
            unescaped_structure,
        }
    }

    /// The body with its character references decoded.
    pub(super) fn html(&self) -> Option<&View> {
        self.html
            .get_or_init(|| Some(self.view(super::html_entities_decoded(self.body)?)))
            .as_ref()
    }

    // The views below are kept only when they hold a variant: without one they
    // decide nothing, and each is as large as the body.

    /// The body percent-decoded.
    pub(super) fn url(&self) -> Option<&View> {
        self.url
            .get_or_init(|| {
                Some(self.view(super::percent_decoded(self.body, false)?))
                    .filter(View::holds_variant)
            })
            .as_ref()
    }

    /// [`Self::html`] percent-decoded.
    pub(super) fn html_url(&self) -> Option<&View> {
        self.html_url
            .get_or_init(|| {
                let html = self.html()?;
                let (text, unescaped) = super::percent_decoded(&html.text, false)?;
                Some(self.view((text, unescaped || html.unescaped_structure)))
                    .filter(View::holds_variant)
            })
            .as_ref()
    }

    /// The body form-decoded.
    pub(super) fn form(&self) -> Option<&View> {
        self.form
            .get_or_init(|| {
                let held = self.raw_hits().iter().any(Option::is_some) || self.url().is_some();
                self.form_view(self.body, held)
            })
            .as_ref()
    }

    /// [`Self::form`] on top of [`Self::html`]. Only the classifier asks.
    pub(super) fn html_form(&self) -> Option<View> {
        let html = self.html()?;
        self.form_view(
            &html.text,
            html.holds_variant() || self.html_url().is_some(),
        )
    }

    /// `source` form-decoded, or `None` when that adds nothing to `source`
    /// percent-decoded. The two differ only by a space for each `+`: they are
    /// the same text when there is no `+`, and a variant without a space that
    /// occurs in the first occurs in the second too. `held` says whether
    /// `source` or its percent-decoded text holds a variant.
    fn form_view(&self, source: &str, held: bool) -> Option<View> {
        if !held && !self.variants().iter().any(|v| v.contains(' ')) {
            return None;
        }
        find_byte(source.as_bytes(), 0, |b| b == b'+')?;
        Some(self.view(super::percent_decoded(source, true)?)).filter(View::holds_variant)
    }

    /// Some variant sits in an inline event handler, raw or entity-encoded
    /// ([`super::html_entity_reflection_in_unsafe_context`]).
    ///
    /// A character reference cannot span the quote, space or `>` that bounds
    /// an attribute value, so the decoded value is a substring of the decoded
    /// body: with no variant in the body or in [`Self::html`] there is no
    /// handler to look for.
    pub(super) fn in_event_handler(&self) -> bool {
        *self.in_event_handler.get_or_init(|| {
            (self.raw_hits().iter().any(Option::is_some)
                || self.html().is_some_and(View::holds_variant))
                && super::html_entity_reflection_in_unsafe_context(self.body, self.variants())
        })
    }

    /// See [`super::is_in_written_string`].
    pub(super) fn in_written_string(&self) -> bool {
        *self
            .in_written_string
            .get_or_init(|| super::is_in_written_string(self))
    }

    /// The payload is a tag that came back escaped in an attribute whose value a
    /// framework writes to `innerHTML` (`v-html`): the browser undoes the
    /// escaping before the framework reads the value.
    pub(super) fn in_framework_sink(&self) -> bool {
        self.payload.contains('<')
            && self.html().is_some_and(|view| {
                let sink = crate::parameter_analysis::mining::detect_framework_html_sink;
                view.holds_variant()
                    && self
                        .variants()
                        .iter()
                        .any(|v| v.contains('<') && sink(&view.text, v).is_some())
            })
    }
}

#[cfg(test)]
mod tests;
