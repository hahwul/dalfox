use super::*;
use crate::scanning::markers::class_marker;

/// The first element of `html` that is not part of the parser's own skeleton.
fn with_element<T>(html: &str, check: impl FnOnce(Element) -> T) -> T {
    let fragment = scraper::Html::parse_fragment(html);
    let node = fragment
        .select(&scraper::Selector::parse(":not(html)").expect("valid selector"))
        .next()
        .expect("snippet contains an element");
    check(Element::html(node))
}

fn bare(tag: &str) -> Element<'_> {
    Element {
        tag,
        attrs: Vec::new(),
        svg: false,
        node: None,
    }
}

fn code_of(payload: &str) -> PayloadCode {
    PayloadCode::of(payload, |node| {
        node.value()
            .attr("class")
            .is_some_and(|c| c.contains(class_marker()))
    })
}

/// Whether `payload`'s code runs on the first element of `html`.
fn runs(payload: &str, html: &str) -> bool {
    let payload = payload.replace("{M}", class_marker());
    with_element(html, |e| code_of(&payload).runs_on(&e, || "".into()))
}

#[test]
fn a_payload_without_its_angle_bracket_brings_the_code_of_its_address() {
    let payload = "iframe src=javascript:alert(1) class={M} x=";
    let shown = payload.replace("{M}", class_marker());
    assert!(runs(payload, &format!("<{shown}>")));
    assert!(!runs(payload, &format!("<{}>", shown.to_uppercase())));
    let cut = format!("<iframe class={}>", class_marker());
    assert!(!runs(payload, &cut));
    // A fragment of attributes names no element.
    assert!(runs("x class={M}", &cut));
}

#[test]
fn javascript_urls_run_only_where_a_browser_follows_them() {
    // Pin the (element, attribute) pairs that browsers actually dereference
    // as code. xssmaze /mediacontext exercises src reflections on every media
    // element; verification must NOT promote those to V, while the genuine
    // navigation/frame-load/submit pairs must keep doing so. Any change to
    // the whitelist surfaces here instead of silently flipping behavior.

    // Should be exec URL contexts (V allowed):
    for (tag, attr) in [
        ("a", "href"),
        ("area", "href"),
        ("iframe", "src"),
        ("frame", "src"),
        ("form", "action"),
        ("input", "formaction"),
        ("button", "formaction"),
        // Case insensitivity guarantee
        ("A", "HREF"),
        ("IFRAME", "Src"),
    ] {
        assert!(
            bare(tag).follows_url(attr, UrlScheme::JavaScript),
            "{tag}@{attr} must be a verified-V exec URL context"
        );
    }

    // Resource-fetch / inert pairs (V forbidden — only R should fire):
    for (tag, attr) in [
        ("img", "src"),
        ("audio", "src"),
        ("video", "src"),
        ("source", "src"),
        ("script", "src"),
        ("track", "src"),
        // No browser runs one here (Chrome 159, Firefox 162, WebKit)
        ("embed", "src"),
        ("object", "data"),
        // The standard refuses the scheme here, or the value is no URL
        ("base", "href"),
        ("link", "href"),
        ("use", "xlink:href"),
        ("iframe", "srcdoc"),
        // Other innocuous combinations
        ("img", "alt"),
        ("a", "target"),
        ("div", "data-href"),
        ("link", "rel"),
        ("meta", "content"),
        ("iframe", "name"),
    ] {
        assert!(
            !bare(tag).follows_url(attr, UrlScheme::JavaScript),
            "{tag}@{attr} must NOT be treated as exec URL context"
        );
    }
}

#[test]
fn data_urls_run_only_as_a_frame_document() {
    for (tag, attr, expected) in [
        ("iframe", "src", true),
        ("object", "data", true),
        // Browsers refuse to take the page itself to a data: document.
        ("a", "href", false),
        ("form", "action", false),
        ("button", "formaction", false),
    ] {
        assert_eq!(
            bare(tag).follows_url(attr, UrlScheme::DataHtml),
            expected,
            "{tag}@{attr}"
        );
    }
}

#[test]
fn a_url_runs_when_the_payload_arrived_whole_and_still_parses() {
    let payload = "javascript:alert(1)";
    for (value, expected) in [
        ("javascript:alert(1)", true),
        (" JAVASCRIPT:alert(1)", true),
        ("java\tscript:alert(1)", true),
        ("javascript:alert(1)//&next=/home", true),
        // `alert(1)&next=/home` assigns to an expression: a syntax error.
        ("javascript:alert(1)&next=/home", false),
        ("JAVASCRIPT:ALERT(1)", false),
        ("javascript:alert1", false),
        ("/go?to=javascript:alert(1)", false),
        ("javascript:void(0)", false),
    ] {
        assert_eq!(
            url_runs(&bare("a"), "href", value, payload),
            expected,
            "{value}"
        );
    }
    // The URL is percent-decoded before it is compiled.
    assert!(url_runs(
        &bare("a"),
        "href",
        "javascript:%61lert(1)",
        "javascript:%61lert(1)"
    ));
}

#[test]
fn events_reach_only_the_elements_that_get_them() {
    for (html, name, expected) in [
        ("<svg></svg>", "onload", true),
        ("<img src=x>", "onerror", true),
        ("<input type=image src=x>", "onerror", true),
        ("<input type=text>", "onerror", false),
        ("<a href=/>x</a>", "onload", false),
        ("<div></div>", "onerror", false),
        ("<div></div>", "onmouseover", true),
        ("<input type=text>", "onfocus", true),
        (r#"<input type=" HIDDEN ">"#, "onfocus", false),
        (r#"<div type="hidden"></div>"#, "onclick", true),
        // An access key clicks what is not shown.
        ("<input type=hidden accesskey=x>", "onclick", false),
        ("<link rel=canonical href=/ accesskey=x>", "onclick", true),
        ("<link rel=canonical href=/>", "onclick", false),
        ("<link rel=stylesheet href=/>", "onload", true),
        ("<meta name=description>", "onmouseover", false),
        (
            "<meta name=description style=display:block>",
            "onmouseover",
            true,
        ),
    ] {
        assert_eq!(
            with_element(html, |e| e.can_fire(name)),
            expected,
            "{name} on {html}"
        );
    }
}

/// Observed in Chrome 156.
#[test]
fn load_and_error_need_something_to_load() {
    let both = ["onload", "onerror"];
    for (tag, html, expected) in [
        ("svg", "<svg>", [true, false]),
        ("circle", "<svg><circle>", [false, false]),
        ("a", "<svg><a href=x>", [false, false]),
        ("style", "<svg><style>", [false, false]),
        ("image", "<svg><image>", [false, false]),
        ("image", "<svg><image href=x>", [true, true]),
        ("use", "<svg><use xlink:href=x>", [true, true]),
        ("script", "<svg><script href=x>", [true, true]),
        ("style", "<style>", [true, true]),
        ("body", "<body>", [true, true]),
        ("iframe", "<iframe title=x></iframe>", [true, false]),
        ("img", "<img alt=x>", [false, false]),
        ("img", "<img src=''>", [false, true]),
        ("img", "<img src='' srcset=x>", [true, true]),
        ("script", "<script src=' '></script>", [false, true]),
        ("iframe", "<iframe src=''></iframe>", [true, false]),
        ("img", "<img srcset=x>", [true, true]),
        ("img", "<img data-src=x>", [true, true]),
        ("img", "<picture><source srcset=x><img>", [true, true]),
        ("source", "<picture><source srcset=x><img>", [false, false]),
        ("source", "<video><source></video>", [false, true]),
        ("video", "<video controls></video>", [false, false]),
        ("video", "<video src=x></video>", [false, true]),
        ("audio", "<audio><source src=x></audio>", [false, false]),
        ("object", "<object title=x></object>", [false, false]),
        ("object", "<object data=x></object>", [true, true]),
        ("embed", "<embed type=text/html>", [true, true]),
        ("script", "<script>1</script>", [false, false]),
        ("script", "<script src=x></script>", [true, true]),
        ("input", "<input type=image>", [false, false]),
        ("track", "<video><track default></video>", [true, true]),
    ] {
        assert_eq!(both.map(|name| gets(html, tag, name)), expected, "{html}");
    }
}

/// Observed in Chrome 156.
#[test]
fn focus_comes_to_what_can_have_it() {
    for (tag, html, expected) in [
        ("p", "<p>x</p>", false),
        ("p", "<p tabindex=0>x</p>", true),
        ("p", "<p tabindex=x>x</p>", false),
        ("p", "<p contenteditable>x</p>", true),
        ("a", "<a name=x>x</a>", false),
        ("a", "<a href=x>x</a>", true),
        ("video", "<video></video>", false),
        ("video", "<video controls></video>", true),
        ("input", "<input>", true),
        ("input", "<input disabled tabindex=0>", false),
        ("summary", "<details><summary>x</details>", true),
        ("circle", "<svg><circle>", true),
        ("body", "<body>", true),
    ] {
        for name in ["onfocus", "onblur", "onfocusin"] {
            assert_eq!(gets(html, tag, name), expected, "{name} on {html}");
        }
    }
    // This one bubbles.
    assert!(gets("<p><input></p>", "p", "onfocusin"));
    assert!(!gets("<p><input></p>", "p", "onfocus"));
}

/// Observed in Chrome 156, which draws a drop-down list outside of the page.
#[test]
fn an_entry_of_a_drop_down_list_gets_no_mouse() {
    for (html, expected) in [
        ("<select><option>x</select>", false),
        ("<select><option accesskey=x>x</select>", false),
        ("<select size=1><optgroup><option>x</select>", false),
        ("<select size=4><option>x</select>", true),
        ("<select multiple><option>x</select>", true),
    ] {
        for name in ["onmouseover", "onclick", "onwheel"] {
            assert_eq!(gets(html, "option", name), expected, "{name} on {html}");
        }
    }
    let shown = "oncontentvisibilityautostatechange";
    assert!(gets(
        "<select><option style=content-visibility:auto>x</select>",
        "option",
        shown
    ));
    assert!(!gets("<br>", "br", "onmouseover"));
    assert!(gets("<input disabled>", "input", "onmouseover"));
    assert!(!gets("<input disabled>", "input", "onclick"));
}

/// Whether the event `name` comes to the first `tag` in `html`.
fn gets(html: &str, tag: &str, name: &str) -> bool {
    let document = scraper::Html::parse_document(html);
    let node = document
        .select(&scraper::Selector::parse(tag).unwrap())
        .next()
        .unwrap();
    Element::html(node).can_fire(name)
}

/// Observed in Chrome: loaded, then used with the mouse and the keyboard.
#[test]
fn an_event_of_one_kind_of_element_reaches_no_other() {
    for (html, yes, no) in [
        (
            "<input value=x>",
            "wheel auxclick contextmenu dblclick input beforeinput copy cut paste",
            "toggle beforetoggle close cancel formdata submit reset slotchange loadstart \
             loadeddata abort play securitypolicyviolation hashchange message resize",
        ),
        (
            "<input type=checkbox>",
            "wheel input dblclick",
            "beforeinput copy cut paste",
        ),
        (
            "<input type=submit>",
            "wheel auxclick",
            "input beforeinput copy cut paste submit",
        ),
        ("<input type=file>", "cancel", "copy"),
        (
            "<select><option>x</select>",
            "wheel input",
            "beforeinput copy cut paste",
        ),
        (
            "<textarea>x</textarea>",
            "input beforeinput paste",
            "toggle",
        ),
        (
            "<img src=x>",
            "wheel auxclick contextmenu dblclick",
            "input beforeinput copy cut paste loadstart",
        ),
        (
            "<a href=/>x</a>",
            "wheel copy cut paste",
            "input beforeinput",
        ),
        (
            "<b contenteditable>x</b>",
            "input beforeinput paste",
            "play",
        ),
        (
            "<b contenteditable=false>x</b>",
            "copy",
            "input beforeinput",
        ),
        // These bubble.
        ("<div><p><input></p></div>", "input beforeinput", "submit"),
        (
            "<div><form><button>x</form></div>",
            "submit formdata reset",
            "input",
        ),
        ("<form><button>x</form>", "submit formdata reset", "toggle"),
        ("<details><summary>x</details>", "toggle", "beforetoggle"),
        ("<div popover id=x>y</div>", "toggle beforetoggle", "close"),
        // Opened by a script of the page, which closes it again.
        ("<dialog>x</dialog>", "close cancel toggle", "submit"),
        ("<dialog open>x</dialog>", "wheel", "close cancel"),
        (
            "<dialog open closedby=any>x</dialog>",
            "close cancel",
            "submit",
        ),
        (
            "<dialog open><form method=dialog><button>x</dialog>",
            "close",
            "cancel",
        ),
        ("<dialog open><form><button>x</dialog>", "submit", "close"),
        (
            "<video src=x></video>",
            "loadstart loadeddata play resize",
            "copy submit",
        ),
        ("<audio src=x></audio>", "loadstart suspend", "resize"),
        ("<slot>x</slot>", "slotchange", "toggle"),
        ("<svg></svg>", "wheel resize", "copy hashchange"),
        // Nothing is known against it.
        ("<div>x</div>", "animationstart scroll select", "pageshow"),
    ] {
        for (events, expected) in [(yes, true), (no, false)] {
            for event in events.split_ascii_whitespace() {
                assert_eq!(
                    with_element(html, |e| e.can_fire(&format!("on{event}"))),
                    expected,
                    "{event} on {html}"
                );
            }
        }
    }
    let body = scraper::Html::parse_document("<body><p>x</body>");
    let body = body
        .select(&scraper::Selector::parse("body").unwrap())
        .next()
        .unwrap();
    for event in ["onhashchange", "onmessage", "onpageshow", "onResize"] {
        assert!(Element::html(body).can_fire(event), "{event}");
    }
}

#[test]
fn a_handler_runs_only_as_far_as_its_code_survived() {
    let tag = "<svg onload=alert(1) class={M}>";
    for (html, expected) in [
        ("<svg onload=alert(1)></svg>", true),
        // JavaScript names are case-sensitive.
        ("<svg onload=ALERT(1)></svg>", false),
        // Parentheses, or the name, removed.
        ("<svg onload=alert1></svg>", false),
        ("<svg onload=(1)></svg>", false),
        // `alert(1)>` is a syntax error.
        ("<svg onload=alert(1)&gt;></svg>", false),
        // The server added code but kept the call.
        ("<svg onload=\"x=1;alert(1);\"></svg>", true),
        // Altered but still calling a sink.
        ("<svg onload=alert(/1/)></svg>", true),
        // The page's own handler, not the payload's.
        ("<button onclick=\"confirm('ok')\"></button>", false),
    ] {
        assert_eq!(runs(tag, html), expected, "{html}");
    }
}

/// Bypass shapes name no sink, so only their arriving whole can be checked.
#[test]
fn an_obfuscated_handler_runs_when_it_arrived_whole() {
    let payload = "\" onfocus=self['ale'+'rt'](1) autofocus class={M} x=\"";
    assert!(runs(payload, "<input onfocus=\"self['ale'+'rt'](1)\">"));
    assert!(!runs(payload, "<input onfocus=\"SELF['ALE'+'RT'](1)\">"));
    assert!(!runs(payload, "<input onfocus=\"self['ale'+''](1)\">"));
    assert!(!runs(payload, "<input>"));
}

/// The marker of a payload that opens its own tag, dropped on the page's
/// element by an unquoted value: `<input value=<iframe/src=… class=…>`.
#[test]
fn a_marker_on_the_pages_own_element_proves_nothing() {
    let framed = "<iframe/src=javascript:alert(1) class={M}>";
    assert!(!runs(
        framed,
        "<input value=\"<iframe/src=javascript:alert(1)\">"
    ));
    assert!(runs(framed, "<iframe src=javascript:alert(1)></iframe>"));
    // Without code the element itself is the exploit.
    let clobber = "<form class={M}><input name=action></form>";
    assert!(runs(clobber, "<form></form>"));
    assert!(!runs(clobber, "<div></div>"));
}

#[test]
fn handlers_are_read_from_attribute_fragments() {
    let handlers = |payload: &str| code_of(payload).handlers;
    let one = |name: &str, value: &str| vec![(name.to_string(), value.to_string())];
    assert_eq!(handlers("button=alert(1)"), []);
    assert_eq!(handlers("\" id=dlx x=\""), []);
    assert_eq!(
        handlers("\" onmouseover=alert(1) x=\""),
        one("onmouseover", "alert(1)")
    );
    assert_eq!(
        handlers("'/onfocus=\"alert (1)\"/x='"),
        one("onfocus", "alert (1)")
    );
    // Only a server that decodes first makes a handler of this one.
    assert_eq!(
        handlers("\" onfocus&#61;alert(1) x=\""),
        one("onfocus", "alert(1)")
    );
    assert_eq!(handlers("\" onmouseover=x onfocus=alert(1) \"").len(), 2);
}

#[test]
fn reading_handlers_is_linear_in_their_count() {
    let many = " onx=a".repeat(40_000);
    let start = std::time::Instant::now();
    assert_eq!(code_of(&many).handlers.len(), 40_000);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "took {:?}",
        start.elapsed()
    );
}

#[test]
fn deeply_nested_payload_does_not_stall_the_payload_parse() {
    // This gate parses once per payload, so one pathological entry in a
    // `--custom-payload` file or a fetched `--remote-payloads` list stalls the
    // whole scan: html5ever's tree building is O(depth^2). Measured on this
    // shape in debug — 15.2 s unbounded vs 11 ms through the nesting guard.
    //
    // A wall-clock assertion is the only way to pin the call site: both parsers
    // return the same answer for realistic payloads, which is precisely why the
    // swap is safe. The bound is set far from both figures (≈270x the bounded
    // time, ≈5x under the unbounded one) so it can only fail if the guard is
    // gone, not because the machine is busy.
    let depth = 20_000;
    let payload = format!(
        "{}<svg onload=alert(1) class={}>{}",
        "<div>".repeat(depth),
        class_marker(),
        "</div>".repeat(depth)
    );
    let start = std::time::Instant::now();
    let _ = code_of(&payload);
    let elapsed = start.elapsed();
    assert!(
        elapsed.as_secs() < 3,
        "nesting guard is not applied to the payload parse: took {elapsed:?}"
    );
}

#[test]
fn style_arms_content_visibility_reads_the_applied_declaration() {
    for (style, armed) in [
        ("content-visibility:auto", true),
        ("CONTENT-VISIBILITY : AUTO ;", true),
        ("color:red; content-visibility: auto", true),
        ("--x-content-visibility:auto", false),
        ("content-visibility:auto;content-visibility:visible", false),
        (
            "content-visibility:auto !important;content-visibility:visible",
            true,
        ),
        ("content-visibility:hidden", false),
        ("", false),
    ] {
        assert_eq!(style_arms_content_visibility(style), armed, "{style:?}");
    }
}

/// Each case as Chrome 159 plays it.
#[test]
fn an_element_that_shows_no_content_keeps_events_from_what_is_in_it() {
    let armed = "style=content-visibility:auto oncontentvisibilityautostatechange=alert(1)";
    for (before, handler, fires) in [
        ("<select><option>", armed, false),
        ("<select><option>", "onfocus=alert(1)", false),
        ("<select><option>", "onerror=alert(1) src=x", true),
        ("<datalist><option>", armed, false),
        ("<video>", armed, false),
        ("<meter>", "onmouseover=alert(1)", false),
        ("<ruby>a<rp>", armed, false),
        ("<button>", armed, true),
        ("<canvas>", armed, true),
        ("<details><summary>s</summary>", armed, true),
    ] {
        let html = format!("{before}<img id=x {handler}>");
        let document = scraper::Html::parse_document(&html);
        let fired = document
            .select(&scraper::Selector::parse("#x").unwrap())
            .any(|node| {
                let element = Element::html(node);
                element
                    .attrs
                    .iter()
                    .any(|(name, _)| is_handler_name(name) && element.can_fire(name))
            });
        assert_eq!(fired, fires, "{html}");
    }
    // The same goes for a click on a link, unless it has a key.
    for (html, tag, fires) in [
        ("<select><option><a href=javascript:alert(1)>x", "a", false),
        ("<video><a href=javascript:alert(1)>x", "a", false),
        (
            "<video><a href=javascript:alert(1) accesskey=x>x",
            "a",
            true,
        ),
        ("<details><a href=javascript:alert(1)>x", "a", true),
        ("<svg><title><a href=javascript:alert(1)>x", "a", false),
        (
            "<video><iframe src=javascript:alert(1)></iframe>",
            "iframe",
            true,
        ),
    ] {
        let document = scraper::Html::parse_document(html);
        let selector = scraper::Selector::parse(tag).unwrap();
        let element = Element::html(document.select(&selector).next().unwrap());
        let mut attrs = element.attrs.iter();
        let runs =
            attrs.any(|(name, value)| url_runs(&element, name, value, "javascript:alert(1)"));
        assert_eq!(runs, fires, "{html}");
    }
    // In an SVG tree nothing has to be drawn for one of the events.
    for (around, shown, styled) in [
        ("defs", false, true),
        ("linearGradient", false, true),
        ("symbol", false, true),
        ("g", true, true),
        ("metadata", false, false),
        ("marquee", false, false),
        ("title", false, false),
    ] {
        for (handler, fires) in [(armed, styled), ("onmouseover=alert(1)", shown)] {
            let html = format!("<svg><{around}><rect {handler}></rect></{around}></svg>");
            let name = handler.split(' ').next_back().unwrap();
            let name = name.split('=').next().unwrap();
            assert_eq!(gets(&html, "rect", name), fires, "{html}");
        }
    }
    // Nothing in the head is shown; in the body Chrome fires it on a `<meta>`.
    for (html, fires) in [
        (format!("<head><meta {armed}></head>"), false),
        (format!("<body><meta {armed}>"), true),
    ] {
        let document = scraper::Html::parse_document(&html);
        let meta = document
            .select(&scraper::Selector::parse("meta").unwrap())
            .next()
            .unwrap();
        assert_eq!(
            Element::html(meta).can_fire("oncontentvisibilityautostatechange"),
            fires,
            "{html}"
        );
    }
}

/// Whether a handler of the first `tag` in `html` can fire.
fn fires(html: &str, tag: &str) -> bool {
    let document = scraper::Html::parse_document(html);
    let node = document
        .select(&scraper::Selector::parse(tag).unwrap())
        .next()
        .unwrap();
    let element = Element::html(node);
    element
        .attrs
        .iter()
        .any(|(name, _)| is_handler_name(name) && element.can_fire(name))
}

#[test]
fn only_a_link_that_loads_something_says_so() {
    for (link, expected) in [
        ("<link rel=stylesheet href=x onload=alert(1)>", true),
        (
            "<link rel='alternate StyleSheet' href=x onerror=alert(1)>",
            true,
        ),
        ("<link rel=prefetch href=x onerror=alert(1)>", true),
        ("<link rel=canonical href=x onload=alert(1)>", false),
        ("<link rel=icon href=x onerror=alert(1)>", false),
        ("<link href=x onload=alert(1)>", false),
    ] {
        assert_eq!(fires(link, "link"), expected, "{link}");
    }
}

/// Checked in Chrome 159.
#[test]
fn an_access_key_clicks_what_is_not_shown() {
    for (html, tag, expected) in [
        (
            "<link rel=canonical accesskey=x onclick=alert(1)>",
            "link",
            true,
        ),
        ("<link rel=canonical onclick=alert(1)>", "link", false),
        (
            "<meta name=description accesskey=x onclick=alert(1)>",
            "meta",
            true,
        ),
        ("<datalist><b accesskey=x onclick=alert(1)>", "b", true),
        ("<datalist><b onclick=alert(1)>", "b", false),
        ("<input accesskey=x onclick=alert(1)>", "input", true),
        (
            "<input type=hidden accesskey=x onclick=alert(1)>",
            "input",
            false,
        ),
    ] {
        assert_eq!(fires(html, tag), expected, "{html}");
    }
}

#[test]
fn content_visibility_reaches_elements_without_a_box() {
    let armed = "style=content-visibility:auto oncontentvisibilityautostatechange=alert(1)";
    for (html, fires) in [
        (format!("<input type=hidden {armed}>"), true),
        (format!("<meta name=description {armed}>"), true),
        (format!("<div {armed}>x</div>"), true),
        (
            "<input type=hidden oncontentvisibilityautostatechange=alert(1)>".to_string(),
            false,
        ),
        ("<input type=hidden onfocus=alert(1)>".to_string(), false),
    ] {
        let fired = with_element(&html, |element| {
            element
                .attrs
                .iter()
                .any(|(name, _)| is_handler_name(name) && element.can_fire(name))
        });
        assert_eq!(fired, fires, "{html}");
    }
}

#[test]
fn an_animated_href_runs_like_the_link_it_is_for() {
    let runs = |svg: &str| {
        let fragment = scraper::Html::parse_fragment(svg);
        let animation = scraper::Selector::parse("animate, set").expect("valid selector");
        let node = fragment.select(&animation).next().expect("an animation");
        let element = Element::html(node);
        let mut attrs = element.attrs.iter();
        attrs.any(|(name, value)| url_runs(&element, name, value, "javascript:alert(1)"))
    };
    let link = "attributeName=href values=javascript:alert(1)";
    assert!(runs(&format!("<svg><a><animate {link} />")));
    let old_name = "attributeName=xlink:href to=javascript:alert(1)";
    assert!(runs(&format!("<svg><a><set {old_name} />")));
    assert!(!runs(
        "<svg><a><animate attributeName=href to=javascript:alert(1) />"
    ));
    // Another attribute, no link, or no SVG.
    assert!(!runs(&format!(
        "<svg><a><animate {} />",
        link.replace("href", "x")
    )));
    assert!(!runs(&format!("<svg><animate {link} />")));
    assert!(!runs(&format!("<a><animate {link} /></a>")));
}

#[test]
fn a_script_url_has_the_marker_at_the_start_of_a_line() {
    let starts = |page: &str| starts_script_in_url(page, "MARK");
    assert!(starts("<a href='javascript:MARK//https://a.test/'>x</a>"));
    assert!(starts("<a href='javascript://a.test/%0aMARK'>x</a>"));
    assert!(starts("<iframe src='javascript://a.test/&#x2028;MARK'>"));
    for page in [
        // What a server that leaves out or replaces the line feed makes of it.
        "<a href='javascript://a.test/MARK'>x</a>",
        "<a href='javascript://a.test/\nMARK'>x</a>",
        "<a href='javascript://a.test/%250aMARK'>x</a>",
        // Not followed, or not the start of the URL.
        "<img src='javascript:MARK//'>",
        "<link rel=canonical href='javascript:MARK//'>",
        "<a href='/go?u=javascript:MARK//'>x</a>",
        "<p>javascript:MARK//</p>",
    ] {
        assert!(!starts(page), "{page}");
    }
}

#[test]
fn a_nested_payload_brings_the_code_that_the_filter_leaves() {
    let payload = "<<b>script class={M}>alert(1)<<b>/script>".replace("{M}", class_marker());
    let runs = |text: &str| {
        let html = format!("<script class={}>x</script>", class_marker());
        with_element(&html, |e| code_of(&payload).runs_on(&e, || text.into()))
    };
    assert!(runs("alert(1)"));
    assert!(!runs("alert1"));
}

/// Observed in Chrome 159: an element that SVG does not draw gets no mouse and no focus, and
/// neither does what is in one.
#[test]
fn in_an_svg_tree_only_what_is_drawn_gets_events() {
    let armed = "style=content-visibility:auto oncontentvisibilityautostatechange=alert(1)";
    let armed = armed.to_string();
    for (html, tag, expected) in [
        ("<svg><marquee onpointerover=alert(1)>x", "marquee", false),
        ("<marquee onpointerover=alert(1)>x", "marquee", true),
        ("<svg><text><xss onclick=alert(1)>x", "xss", false),
        ("<svg><xss onfocus=alert(1) tabindex=1>x", "xss", false),
        ("<svg><text><a onclick=alert(1)>x", "a", true),
        ("<svg><text><tspan onclick=alert(1)>x", "tspan", true),
        (
            "<svg><rect width=9 height=9 onclick=alert(1) />",
            "rect",
            true,
        ),
        ("<svg><foreignObject><p onclick=alert(1)>x", "p", true),
        // This one leaves the tree.
        ("<svg><text><b onclick=alert(1)>x", "b", true),
        ("<svg><title><b onclick=alert(1)>x", "b", false),
        ("<svg><title><a onfocus=alert(1) tabindex=1>x", "a", false),
        (
            "<svg><title><details open ontoggle=alert(1)>x",
            "details",
            true,
        ),
        ("<svg><title><img src=x onerror=alert(1)>", "img", true),
        ("<svg><title><details ontoggle=alert(1)>x", "details", false),
        (
            "<datalist><details open ontoggle=alert(1)>x",
            "details",
            true,
        ),
        // An unknown element of SVG.
        ("<svg><details open ontoggle=alert(1)>x", "details", false),
        (&format!("<svg><xss {armed}>x"), "xss", true),
        (&format!("<svg><title><b {armed}>x"), "b", false),
    ] {
        assert_eq!(fires(html, tag), expected, "{html}");
    }
}

/// Checked in Chrome 159: they are not in it, or in no other browser.
#[test]
fn a_marquee_does_not_say_that_it_starts() {
    for name in ["onstart", "onbounce", "onfinish"] {
        assert!(!gets("<marquee>x</marquee>", "marquee", name), "{name}");
    }
}

/// Each candidate asks for the elements around it, and a page may have many of both.
#[test]
fn many_attributes_around_an_element_cost_nothing() {
    let mut html = "<video>".to_string();
    for i in 0..300 {
        let attributes: String = (0..100).map(|a| format!(" a{a}={i}")).collect();
        html.push_str(&format!("<div{attributes}>"));
    }
    html.push_str(&"<b onclick=x>".repeat(200));
    let page = scraper::Html::parse_fragment(&html);
    let started = std::time::Instant::now();
    let selector = scraper::Selector::parse("b").expect("valid selector");
    let hidden = page
        .select(&selector)
        .filter(|node| Element::html(*node).is_inside_unrendered());
    assert_eq!(hidden.count(), 200);
    assert!(started.elapsed() < std::time::Duration::from_secs(2));
}
