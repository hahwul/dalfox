//! Whether script a server reflected can still run in a browser.
//!
//! A marker on a parsed element proves the payload reached the markup, not
//! that its code arrived whole: a server that upper-cases its input turns
//! `alert(1)` into `ALERT(1)`, one that strips parentheses leaves `alert1`, and
//! a handler can land on an element that never fires it. Reporting those as
//! verified is wrong twice, because a verified parameter is not scanned
//! further and the payload that does work is never sent.

use super::check_reflection::percent_decoded;
use super::decode_html_entities;
use super::js_context_verify::{
    handler_runs, script_parses, script_payload_hits_sink, script_runs,
};
use super::tag_probe::NESTED;

/// What shows its content in an SVG tree. A `<title>` does not, nor does an element that SVG
/// does not know, such as `<svg><marquee>`.
const SVG_CONTAINERS: &[&str] = &[
    "a",
    "foreignobject",
    "g",
    "svg",
    "switch",
    "text",
    "textpath",
    "tspan",
];

/// What never shows its content in HTML.
const SHOWS_NO_CONTENT: &[&str] = &[
    "audio", "datalist", "head", "meter", "option", "progress", "rp", "video",
];

/// What gives a style to its content in an SVG tree, which is all that
/// `content-visibility` needs: nothing of it has to be drawn.
const SVG_STYLES: &[&str] = &[
    "a",
    "circle",
    "clippath",
    "defs",
    "ellipse",
    "filter",
    "foreignobject",
    "g",
    "image",
    "line",
    "lineargradient",
    "marker",
    "mask",
    "path",
    "pattern",
    "polygon",
    "polyline",
    "radialgradient",
    "rect",
    "stop",
    "svg",
    "switch",
    "symbol",
    "text",
    "textpath",
    "tspan",
];

fn is_svg(node: scraper::ElementRef) -> bool {
    &*node.value().name.ns == "http://www.w3.org/2000/svg"
}

/// One element of a response (HTML or XML) as these checks read it.
pub(crate) struct Element<'a> {
    pub(crate) tag: &'a str,
    pub(crate) attrs: Vec<(&'a str, &'a str)>,
    pub(crate) svg: bool,
    node: Option<scraper::ElementRef<'a>>,
}

impl<'a> Element<'a> {
    pub(crate) fn html(node: scraper::ElementRef<'a>) -> Self {
        let value = node.value();
        Self {
            tag: value.name(),
            attrs: value.attrs().collect(),
            svg: is_svg(node),
            node: Some(node),
        }
    }

    /// XML names are case-sensitive, so `ONLOAD` or `<SCRIPT>` mean nothing here.
    pub(crate) fn xml(node: roxmltree::Node<'a, '_>) -> Self {
        let known = |name: &str| !name.bytes().any(|b| b.is_ascii_uppercase());
        let tag = node.tag_name().name();
        Self {
            tag: if known(tag) { tag } else { "" },
            attrs: node
                .attributes()
                .map(|a| (a.name(), a.value()))
                .filter(|(name, _)| known(name))
                .collect(),
            svg: node.tag_name().namespace() == Some("http://www.w3.org/2000/svg"),
            node: None,
        }
    }

    fn attr(&self, name: &str) -> Option<&'a str> {
        self.attrs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|&(_, v)| v)
    }

    fn tag_is(&self, names: &[impl AsRef<str>]) -> bool {
        names
            .iter()
            .any(|n| self.tag.eq_ignore_ascii_case(n.as_ref()))
    }

    fn type_is(&self, value: &str) -> bool {
        self.attr("type")
            .is_some_and(|t| t.trim().eq_ignore_ascii_case(value))
    }

    /// Whether the element has a box a user can hover, focus or click. In an SVG tree only
    /// what SVG draws has one.
    ///
    /// Only what the browser hides on its own counts: `display:none` and the
    /// `hidden` attribute depend on CSS a stylesheet or script can override.
    /// An inline `display` overrides the browser's rule for every element but
    /// a hidden input, which has no box at all.
    fn is_rendered(&self) -> bool {
        const HIDDEN_BY_THE_BROWSER: &[&str] = &[
            "base", "br", "head", "link", "meta", "noembed", "noframes", "param", "script",
            "source", "style", "template", "title", "track", "wbr",
        ];
        if self.svg {
            const SHAPES: &[&str] = &[
                "circle", "ellipse", "image", "line", "path", "polygon", "polyline", "rect", "use",
            ];
            return self.tag_is(SHAPES) || self.tag_is(SVG_CONTAINERS);
        }
        if self.tag_is(&["input"]) {
            return !self.type_is("hidden");
        }
        !self.tag_is(HIDDEN_BY_THE_BROWSER)
            || self.attr("style").is_some_and(|s| {
                crate::utils::search::contains_ascii_case_insensitive(s, "display")
            })
    }

    /// Whether an element around this one never shows what is in it. The
    /// `hidden` attribute and `display:none` do not count: a page takes them
    /// away again.
    fn is_inside_unrendered(&self) -> bool {
        self.is_inside(SHOWS_NO_CONTENT, SVG_CONTAINERS)
    }

    /// Whether an element around this one is one of `html`, or one in an SVG tree that is
    /// not one of `svg`.
    fn is_inside(&self, html: &[&str], svg: &[&str]) -> bool {
        self.node.is_some_and(|node| {
            // Their names only: there may be many of them, with many attributes.
            let mut around = node.ancestors().filter_map(scraper::ElementRef::wrap);
            around.any(|e| {
                let is_one_of = |names: &[&str]| {
                    let name = e.value().name();
                    names.iter().any(|n| name.eq_ignore_ascii_case(n))
                };
                match is_svg(e) {
                    true => !is_one_of(svg),
                    false => is_one_of(html),
                }
            })
        })
    }

    /// Whether it gives the `<a>` around it another `href`.
    fn animates_link(&self) -> bool {
        let parent = self.node.and_then(|node| node.parent());
        self.tag_is(&["animate", "set"])
            && self
                .attr("attributename")
                .is_some_and(|name| matches!(name, "href" | "xlink:href"))
            && parent
                .and_then(scraper::ElementRef::wrap)
                .is_some_and(|parent| parent.value().name() == "a")
    }

    /// Whether the browser runs a `scheme` URL it finds in the attribute `attr`.
    ///
    /// - `javascript:` runs where a click, a submit or a frame load follows the
    ///   URL. Not on `img`/`script`/`link` (a fetch), nor on `base` (the
    ///   standard refuses the scheme there), nor in `srcdoc` (markup, no URL).
    /// - `data:text/html` runs only as a frame's document. Browsers refuse to
    ///   take the page itself to one.
    /// - An `<embed>` or `<object>` loads such a document, but does not run
    ///   `javascript:` in any browser of today.
    fn follows_url(&self, attr: &str, scheme: UrlScheme) -> bool {
        let attr = |name: &str| attr.eq_ignore_ascii_case(name);
        let takes_document =
            (attr("src") && self.tag_is(&["embed"])) || (attr("data") && self.tag_is(&["object"]));
        let is_shut = self.attr("sandbox").is_some_and(shuts_scripts);
        let is_frame = !self.svg
            && ((attr("src") && self.tag_is(&["iframe", "frame"]) && !is_shut)
                || (scheme != UrlScheme::JavaScript && takes_document));
        // No one gets to a link that is not shown, but for one with a key of its own.
        if !is_frame && self.attr("accesskey").is_none() && self.is_inside_unrendered() {
            return false;
        }
        if self.svg {
            // `<svg><iframe>` is an unknown SVG element.
            return scheme == UrlScheme::JavaScript
                && if self.tag_is(&["a"]) {
                    attr("href") || attr("xlink:href")
                } else {
                    // An `<animate>` without a duration does not get to its `to`.
                    (attr("values") || (attr("to") && self.tag_is(&["set"])))
                        && self.animates_link()
                };
        }
        is_frame
            || (scheme == UrlScheme::JavaScript
                && ((attr("href") && self.tag_is(&["a", "area"]))
                    || (attr("action") && self.tag_is(&["form"]))
                    || (attr("formaction") && self.tag_is(&["input", "button"]))))
    }

    /// Whether it gets a `load` without an address. Chrome gives one to no other SVG
    /// element, and a frame that fails to load gets one as well.
    fn loads_itself(&self) -> bool {
        const LOADS: &[&str] = &["body", "frame", "frameset", "iframe", "style"];
        if self.svg {
            self.tag_is(&["svg"])
        } else {
            self.tag_is(LOADS)
        }
    }

    /// Whether it fetches what an attribute of it names, which ends in `load` or
    /// `error`.
    fn fetches(&self) -> bool {
        let has = |name| self.attr(name).is_some();
        if self.svg {
            return self.tag_is(&["image", "script", "use"]) && (has("href") || has("xlink:href"));
        }
        match self.tag.to_ascii_lowercase().as_str() {
            "img" => self.has_src() || self.parent_is(&["picture"]),
            "script" => self.has_src(),
            "input" => self.has_src() && self.type_is("image"),
            "embed" => self.has_src() || has("type"),
            "object" => has("data") || has("type"),
            "track" => self.has_src() || has("default"),
            // An icon or a canonical link is silent.
            "link" => self.attr("rel").is_some_and(|rel| {
                rel.split_ascii_whitespace().any(|kind| {
                    ["stylesheet", "preload", "modulepreload", "prefetch"]
                        .iter()
                        .any(|k| kind.eq_ignore_ascii_case(k))
                })
            }),
            _ => false,
        }
    }

    /// Whether every address that it has is empty. That is an error at best.
    fn has_empty_address(&self) -> bool {
        let mut addresses = self
            .attrs
            .iter()
            .filter(|(name, _)| {
                let name = name.to_ascii_lowercase();
                name.ends_with("src") || name.ends_with("srcset") || name.ends_with("href")
            })
            .peekable();
        addresses.peek().is_some() && addresses.all(|(_, value)| value.trim().is_empty())
    }

    /// `src`, `srcset`, or one that a script of the page turns into it, such as
    /// `data-src`.
    fn has_src(&self) -> bool {
        self.attrs.iter().any(|(name, _)| {
            let name = name.to_ascii_lowercase();
            name.ends_with("src") || name.ends_with("srcset")
        })
    }

    fn parent_is(&self, names: &[&str]) -> bool {
        self.node
            .and_then(|node| node.parent())
            .and_then(scraper::ElementRef::wrap)
            .is_some_and(|parent| names.contains(&parent.value().name()))
    }

    /// Whether it is an entry of a drop-down list, which Chrome draws outside of the
    /// page.
    fn is_in_drop_down(&self) -> bool {
        let list = self
            .node
            .filter(|_| self.tag_is(&["optgroup", "option"]))
            .and_then(|node| {
                node.ancestors()
                    .filter_map(scraper::ElementRef::wrap)
                    .find(|e| e.value().name() == "select")
            });
        list.is_some_and(|list| {
            let rows = list
                .value()
                .attr("size")
                .and_then(|n| n.trim().parse().ok());
            list.value().attr("multiple").is_none() && rows.unwrap_or(0) < 2
        })
    }

    fn is_disabled(&self) -> bool {
        self.attr("disabled").is_some()
            && self.tag_is(&[
                "button", "input", "optgroup", "option", "select", "textarea",
            ])
    }

    /// Whether it can have the focus. Chrome gives it to every SVG element with a
    /// handler for it.
    fn takes_focus(&self) -> bool {
        const TAKES_IT: &[&str] = &[
            "body", "button", "dialog", "embed", "frameset", "iframe", "input", "object", "select",
            "summary", "textarea",
        ];
        let has = |name| self.attr(name).is_some();
        let index = self.attr("tabindex").map(str::trim);
        !self.is_disabled()
            && (self.svg
                || self.tag_is(TAKES_IT)
                || has("href") && self.tag_is(&["a", "area"])
                || has("controls") && self.tag_is(&["audio", "video"])
                || index.is_some_and(|n| n.parse::<i32>().is_ok())
                || (self.attr("contenteditable")).is_some_and(|v| !v.eq_ignore_ascii_case("false")))
    }

    /// Whether the event behind the handler attribute `name` can reach this
    /// element.
    pub(crate) fn can_fire(&self, name: &str) -> bool {
        let is = |event: &str| name.eq_ignore_ascii_case(event);
        // Neither event bubbles, so only an element that loads something gets one.
        if is("onload") {
            return self.loads_itself() || self.fetches() && !self.has_empty_address();
        }
        if is("onerror") {
            // The one of `<body>` is the window's.
            return (!self.svg && self.tag_is(&["body", "frameset", "style"]))
                || self.fetches()
                || (self.has_src() && self.tag_is(&["audio", "video"]))
                || (self.tag_is(&["source"]) && self.parent_is(&["audio", "video"]));
        }
        // Animation timing exists only inside an SVG tree: `<animate>` after a
        // `<svg` that an unquoted value swallowed is an unknown HTML element.
        if is("onbegin") || is("onend") || is("onrepeat") {
            const TIMED: &[&str] = &["animate", "animatemotion", "animatetransform", "set"];
            return self.svg && self.tag_is(TIMED);
        }
        // An access key clicks an element that is not shown, but no hidden input. An
        // option it only selects.
        if is("onclick")
            && self.attr("accesskey").is_some()
            && !self.tag_is(&["input", "optgroup", "option"])
        {
            return true;
        }
        // One that is open from the start says so wherever it is.
        if is("ontoggle") && !self.svg && self.tag_is(&["details"]) && self.attr("open").is_some() {
            return true;
        }
        // Chrome fires it on an element without a box too, such as a hidden
        // input (Firefox wants a box), or one in the `<defs>` of an `<svg>`.
        if is("oncontentvisibilityautostatechange") {
            return !self.is_inside(SHOWS_NO_CONTENT, SVG_STYLES)
                && self
                    .attr("style")
                    .is_some_and(style_arms_content_visibility);
        }
        if self.is_inside_unrendered() {
            return false;
        }
        self.is_rendered() && !self.is_in_drop_down() && self.gets(&name.to_ascii_lowercase())
    }

    /// Whether the event of the handler `name` ever comes to an element of this
    /// kind that is shown. Checked in Chrome with a mouse and a keyboard; a name
    /// that is not listed is taken to come.
    fn gets(&self, name: &str) -> bool {
        const NO_CARET: &[&str] = &[
            "audio", "canvas", "embed", "hr", "iframe", "img", "object", "select", "svg", "video",
        ];
        const NO_TEXT: &[&str] = &[
            "button", "checkbox", "color", "file", "image", "radio", "range", "reset", "submit",
        ];
        // Inside `<svg>`, a `<details>` or `<form>` is an unknown SVG element.
        let is_html = |e: &Element, names: &[&str]| !e.svg && e.tag_is(names);
        let takes_text = |e: &Element| {
            !e.tag_is(NO_CARET) && !(e.tag_is(&["input"]) && NO_TEXT.iter().any(|t| e.type_is(t)))
        };
        let editable = |e: &Element| {
            takes_text(e)
                && (is_html(e, &["input", "textarea"])
                    || e.attr("contenteditable")
                        .is_some_and(|v| !v.eq_ignore_ascii_case("false")))
        };
        let changeable = |e: &Element| {
            const BUTTONS: &[&str] = &["button", "image", "reset", "submit"];
            editable(e)
                || is_html(e, &["select"])
                || (is_html(e, &["input"]) && !BUTTONS.iter().any(|t| e.type_is(t)))
        };
        // A dialog that is not open yet is opened, and closed again, by the page.
        // One that is open from the start stays, unless `closedby` lets a click
        // next to it close it.
        let closes = || {
            self.attr("open").is_none()
                || self
                    .attr("closedby")
                    .is_some_and(|by| by.eq_ignore_ascii_case("any"))
        };
        match name {
            "onabort" | "oncanplay" | "oncanplaythrough" | "ondurationchange" | "onemptied"
            | "onended" | "onloadeddata" | "onloadedmetadata" | "onloadstart" | "onpause"
            | "onplay" | "onplaying" | "onprogress" | "onratechange" | "onseeked" | "onseeking"
            | "onstalled" | "onsuspend" | "ontimeupdate" | "onvolumechange" | "onwaiting" => {
                is_html(self, &["audio", "video"])
            }
            // Events of the window.
            "onafterprint"
            | "onbeforeprint"
            | "onbeforeunload"
            | "onhashchange"
            | "onlanguagechange"
            | "onmessage"
            | "onmessageerror"
            | "onoffline"
            | "ononline"
            | "onpagehide"
            | "onpageshow"
            | "onpopstate"
            | "onrejectionhandled"
            | "onstorage"
            | "onunhandledrejection"
            | "onunload" => self.tag_is(&["body", "frameset"]),
            "onresize" => self.tag_is(&["body", "frameset", "svg", "video"]),
            "onformdata" | "onreset" | "onsubmit" => self.is_or_holds(|e| is_html(e, &["form"])),
            "onbeforeinput" => self.is_or_holds(editable),
            "oninput" => self.is_or_holds(changeable),
            "oncopy" | "oncut" | "onpaste" => takes_text(self),
            "onblur" | "onfocus" => self.takes_focus(),
            "onfocusin" | "onfocusout" => self.is_or_holds(|e| e.takes_focus()),
            "onauxclick" | "onclick" | "oncontextmenu" | "ondblclick" | "onmousedown"
            | "onmouseup" => !self.is_disabled(),
            "ontoggle" => {
                is_html(self, &["details", "dialog"]) || !self.svg && self.attr("popover").is_some()
            }
            "onbeforetoggle" => {
                is_html(self, &["dialog"]) || !self.svg && self.attr("popover").is_some()
            }
            "oncancel" => {
                (is_html(self, &["dialog"]) && closes())
                    || (is_html(self, &["input"]) && self.type_is("file"))
            }
            "onclose" => {
                let form = |e: &Element| {
                    let method = e.attr("method").unwrap_or_default();
                    is_html(e, &["form"]) && method.eq_ignore_ascii_case("dialog")
                };
                is_html(self, &["dialog"]) && (closes() || self.is_or_holds(form))
            }
            "onslotchange" => self.tag_is(&["slot"]),
            // Those of `<marquee>` are gone from Chrome.
            "onsecuritypolicyviolation" | "onstart" | "onbounce" | "onfinish" => false,
            _ => true,
        }
    }

    /// Whether `is` holds for the element or, for an event that bubbles up to it,
    /// something near the start of what is in it.
    fn is_or_holds(&self, is: impl Fn(&Element) -> bool) -> bool {
        // Elements nest, so without a bound this is quadratic on a hostile page.
        const NODES: usize = 1000;
        is(self)
            || self.node.is_none_or(|node| {
                node.descendants()
                    .take(NODES)
                    .filter_map(scraper::ElementRef::wrap)
                    .any(|e| is(&Element::html(e)))
            })
    }
}

/// Whether the declaration that applies for `content-visibility` in an inline
/// `style` is `auto`: the last one wins, and a `!important` one beats any
/// normal one. `oncontentvisibilityautostatechange` fires on nothing else, and
/// the payload's own `style` may be dropped (the parser keeps the first
/// duplicate attribute, a filter may strip it).
fn style_arms_content_visibility(style: &str) -> bool {
    let (mut normal, mut important) = (None, None);
    for (property, value) in style.split(';').filter_map(|decl| decl.split_once(':')) {
        if !property.trim().eq_ignore_ascii_case("content-visibility") {
            continue;
        }
        let value: String = value
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_lowercase();
        match value.strip_suffix("!important") {
            Some(v) => important = Some(v.to_string()),
            None => normal = Some(value),
        }
    }
    important.or(normal).is_some_and(|v| v == "auto")
}

/// `on` followed by an event name.
pub(crate) fn is_handler_name(name: &str) -> bool {
    name.len() > 2 && name.as_bytes()[..2].eq_ignore_ascii_case(b"on")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum UrlScheme {
    JavaScript,
    DataHtml,
}

/// The executable scheme a URL starts with and what follows it, read as the
/// URL parser does: leading control characters and spaces are skipped, tabs and
/// line breaks are dropped anywhere.
fn executable_url(value: &str) -> Option<(UrlScheme, String)> {
    let value = value.trim_matches(|c: char| c <= ' ');
    // Every attribute of a page comes through here.
    if !value.starts_with(['j', 'J', 'd', 'D']) {
        return None;
    }
    let value: String = value
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    for (prefix, scheme) in [
        ("javascript:", UrlScheme::JavaScript),
        ("data:text/html", UrlScheme::DataHtml),
    ] {
        if value.len() >= prefix.len()
            && value.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        {
            return Some((scheme, value[prefix.len()..].to_string()));
        }
    }
    None
}

/// Whether a frame with these `flags` in its `sandbox` runs no script, from its address neither.
fn shuts_scripts(flags: &str) -> bool {
    let mut flags = flags.split_ascii_whitespace();
    !flags.any(|flag| flag.eq_ignore_ascii_case("allow-scripts"))
}

/// Whether nothing runs in this `<iframe>`.
pub(crate) fn is_shut_frame(frame: &scraper::node::Element) -> bool {
    frame.name() == "iframe" && frame.attr("sandbox").is_some_and(shuts_scripts)
}

/// Whether `value`, or the URL that it starts, is script.
pub(crate) fn is_javascript_url(value: &str) -> bool {
    matches!(executable_url(value), Some((UrlScheme::JavaScript, _)))
}

/// Whether a link, form or frame of `page` has a `javascript:` URL with `marker`
/// at the start of a line of its script.
pub(crate) fn starts_script_in_url(page: &str, marker: &str) -> bool {
    let document = crate::utils::html::parse_document_bounded(page);
    let nodes = document.tree.nodes().filter_map(scraper::ElementRef::wrap);
    nodes.map(Element::html).any(|element| {
        element.attrs.iter().any(|&(name, value)| {
            let Some((scheme @ UrlScheme::JavaScript, code)) = executable_url(value) else {
                return false;
            };
            let code = url_decoded(code);
            let lead = code.split_once(marker).map(|(lead, _)| lead);
            element.follows_url(name, scheme)
                && lead.is_some_and(|lead| {
                    lead.is_empty() || lead.ends_with(['\n', '\r', '\u{2028}', '\u{2029}'])
                })
        })
    })
}

/// Whether `value` is a URL whose scheme a browser may run.
pub(crate) fn is_executable_url(value: &str) -> bool {
    executable_url(value).is_some()
}

/// Whether the URL in `element`'s attribute `attr` runs the code of `payload_url`.
/// The payload has to have arrived whole: what the server adds after it may be
/// harmless (`//&next=/home`) or a syntax error (`&next=/home`).
pub(crate) fn url_runs(element: &Element, attr: &str, value: &str, payload_url: &str) -> bool {
    let (Some((scheme, code)), Some((payload_scheme, payload_code))) =
        (executable_url(value), executable_url(payload_url))
    else {
        return false;
    };
    if scheme != payload_scheme
        || !element.follows_url(attr, scheme)
        || payload_code.is_empty()
        || !code.contains(&payload_code)
    {
        return false;
    }
    if scheme == UrlScheme::DataHtml {
        return true;
    }
    let leads = code.starts_with(&payload_code);
    let source = url_decoded(code);
    if leads {
        return script_parses(&source);
    }
    // The page's own `javascript:` URL took it up, possibly in a string.
    script_payload_hits_sink(&source, &url_decoded(payload_code))
}

/// `code` of a `javascript:` URL as the browser runs it.
fn url_decoded(code: String) -> String {
    percent_decoded(&code, false).map_or(code, |(text, _)| text)
}

/// Whether the page's own `javascript:` URL in `element`'s attribute `attr`
/// runs a call of `payload`, which got out of the string it was put in.
pub(crate) fn url_runs_breakout(element: &Element, attr: &str, value: &str, payload: &str) -> bool {
    let Some((scheme @ UrlScheme::JavaScript, code)) = executable_url(value) else {
        return false;
    };
    element.follows_url(attr, scheme)
        && script_payload_hits_sink(&url_decoded(code), &url_decoded(payload.to_string()))
}

/// The code a payload brings, read from the payload itself.
#[derive(Default)]
pub(crate) struct PayloadCode {
    /// Handler attributes, name and value.
    handlers: Vec<(String, String)>,
    scripts: Vec<String>,
    /// Executable URLs in an attribute that runs them.
    urls: Vec<String>,
    /// Names of the elements the payload itself forms for its marker.
    tags: Vec<String>,
    /// It has a `<`, and forms none.
    is_no_markup: bool,
}

/// Whether a `//` comment that `text` goes on with holds all of it.
pub(super) fn is_one_line(text: &str) -> bool {
    !text.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
}

impl PayloadCode {
    /// Read the code on the payload's marker elements, or, for a payload that
    /// forms none on its own (`" onfocus=alert(1) autofocus x="`,
    /// `<body onload=…>`), from its text.
    ///
    /// The entity-decoded payload is read as well: bypass shapes spell the sink
    /// with character references a server may decode before it reflects. One in
    /// [`NESTED`] is read as the filter leaves it.
    pub(crate) fn of(payload: &str, is_marker: impl Fn(scraper::ElementRef) -> bool) -> Self {
        let mut code = Self::default();
        let left = (payload.contains(NESTED)).then(|| payload.replace(NESTED, "<"));
        let payload = left.as_deref().unwrap_or(payload);
        // One in percent escapes shows its code once the server has decoded it, and one with
        // zero-width spaces in it (`zwsp`) once they are gone.
        let mut payload = payload.replace('\u{200b}', "");
        if !payload.contains(['<', '=']) {
            while let Some((unescaped, _)) = percent_decoded(&payload, false) {
                payload = unescaped;
            }
        }
        let payload = payload.as_str();
        let decoded = decode_html_entities(payload);
        let forms = [Some(payload), (decoded != payload).then_some(&*decoded)];
        let add_elements = |code: &mut Self, lead: &str| {
            for form in forms.into_iter().flatten() {
                // Breakouts such as `'"><svg/class=… onload=…//` leave their tag open.
                let end = if form.trim_end().ends_with('>') {
                    ""
                } else {
                    ">"
                };
                // Bounded: html5ever is O(depth^2) and this runs once per payload,
                // which `--custom-payload` files and remote lists supply too.
                let markup = format!("{lead}{form}{end}");
                let fragment = crate::utils::html::parse_fragment_bounded(&markup);
                for node in fragment.select(super::selectors::universal()) {
                    if is_marker(node) {
                        code.add_element(node);
                    }
                }
            }
        };
        add_elements(&mut code, "");
        if code.tags.is_empty() {
            for form in forms.into_iter().flatten() {
                code.add_handlers_in_text(form);
            }
        }
        // `iframe src=javascript:…`, for a value that names an element.
        if code.tags.is_empty() && code.is_empty() && !payload.contains('<') {
            add_elements(&mut code, "<");
            if code.is_empty() {
                code.tags.clear();
            }
        }
        code.is_no_markup = payload.contains('<') && code.tags.is_empty();
        code
    }

    /// The code of every handler attribute.
    pub(crate) fn handler_code(&self) -> impl Iterator<Item = &str> {
        self.handlers.iter().map(|(_, code)| &**code)
    }

    /// The text of every script.
    pub(crate) fn script_code(&self) -> impl Iterator<Item = &str> {
        self.scripts.iter().map(|s| &**s)
    }

    fn is_empty(&self) -> bool {
        self.handlers.is_empty() && self.scripts.is_empty() && self.urls.is_empty()
    }

    fn add_element(&mut self, node: scraper::ElementRef) {
        let element = Element::html(node);
        self.tags.push(element.tag.to_string());
        for &(name, value) in &element.attrs {
            let value = value.trim();
            if value.is_empty() {
                continue;
            }
            if is_handler_name(name) {
                self.handlers.push((name.to_string(), value.to_string()));
            } else if executable_url(value)
                .is_some_and(|(scheme, _)| element.follows_url(name, scheme))
            {
                self.urls.push(value.to_string());
            }
        }
        if element.tag_is(&["script"]) {
            let text = crate::utils::html::own_text(node);
            if !text.trim().is_empty() {
                self.scripts.push(text.trim().to_string());
            }
        }
    }

    /// Every `on<event>=value` written in `text`. An attribute fragment forms no
    /// element, so there is nothing to parse. The value ends where the
    /// attribute would: at its closing quote, or at white space or `>`.
    fn add_handlers_in_text(&mut self, text: &str) {
        let bytes = text.as_bytes();
        let mut at = 0;
        while at + 2 < bytes.len() {
            let start = at;
            at += 1;
            // `on` starts an attribute name, not the middle of a longer word.
            if !bytes[start..start + 2].eq_ignore_ascii_case(b"on")
                || (start > 0
                    && (bytes[start - 1].is_ascii_alphanumeric()
                        || matches!(bytes[start - 1], b'_' | b'-')))
            {
                continue;
            }
            let skip = |from: usize, keep: fn(&u8) -> bool| {
                from + bytes[from..].iter().take_while(|b| keep(b)).count()
            };
            let name_end = skip(start, u8::is_ascii_alphabetic);
            let eq = skip(name_end, u8::is_ascii_whitespace);
            if name_end == start + 2 || bytes.get(eq) != Some(&b'=') {
                continue;
            }
            let mut value = skip(eq + 1, u8::is_ascii_whitespace);
            let end = match bytes.get(value) {
                Some(&quote @ (b'"' | b'\'')) => {
                    value += 1;
                    bytes[value..]
                        .iter()
                        .position(|&b| b == quote)
                        .map_or(bytes.len(), |len| value + len)
                }
                _ => skip(value, |b| !b.is_ascii_whitespace() && *b != b'>'),
            };
            if end > value {
                self.handlers.push((
                    text[start..name_end].to_string(),
                    decode_html_entities(&text[value..end]),
                ));
            }
            at = end.max(name_end);
        }
    }

    /// Whether `element` got a handler of an attribute fragment as it was sent.
    /// For when the marker could not land; a payload that opens its own tag
    /// always brings its marker along. The page may go on in a comment at its end.
    pub(crate) fn arrived_on(&self, element: &Element) -> bool {
        let is_sent = |sent: &str, value: &str| {
            let rest = value.strip_prefix(sent);
            rest.is_some_and(|rest| rest.is_empty() || sent.ends_with("//") && is_one_line(rest))
        };
        self.tags.is_empty()
            && element.attrs.iter().any(|&(name, value)| {
                self.handlers
                    .iter()
                    .any(|(n, v)| n.eq_ignore_ascii_case(name) && is_sent(v, value.trim()))
                    && element.can_fire(name)
                    && handler_runs(value, [value])
            })
    }

    /// Whether `element`, which carries the payload's marker, runs this code: in
    /// a handler that can fire there, in its script text, or in a URL it
    /// follows. Code counts when it arrived whole, or when what is left of it
    /// still calls a sink; either way the result has to parse.
    ///
    /// A marker without code is an element whose presence is the exploit
    /// (`<base href=…>`, a clobbering `<form id=…>`), so the marker has to sit on
    /// that element and not on one of the page's.
    pub(crate) fn runs_on(&self, element: &Element, script_text: impl FnOnce() -> String) -> bool {
        if self.is_empty() {
            return self.tags.is_empty() && !self.is_no_markup || element.tag_is(&self.tags);
        }
        element.attrs.iter().any(|&(name, value)| {
            if is_handler_name(name) {
                // The page's own handlers on the element prove nothing.
                let mut brought = self
                    .handlers
                    .iter()
                    .filter(|(n, _)| n.eq_ignore_ascii_case(name))
                    .peekable();
                return brought.peek().is_some()
                    && element.can_fire(name)
                    && handler_runs(value, brought.map(|(_, v)| &**v));
            }
            self.urls
                .iter()
                .any(|url| url_runs(element, name, value, url))
        }) || (!self.scripts.is_empty()
            && element.tag_is(&["script"])
            && script_runs(&script_text(), self.script_code()))
    }
}

#[cfg(test)]
mod tests;
