//! Shapes from ordinary pages and bundles: what a scan of real sites reported
//! that no one could exploit, and what hand-written app code does that the
//! walk used to lose. Each fixture is a minimal reduction, not vendored code.

use super::*;
use crate::scanning::ast_dom_analysis::carried::{
    MAX_CARRIED_GLOBALS, MAX_CARRIED_TEXT_BYTES, MAX_CARRY_WORK,
};

fn found(js: &str) -> Vec<DomXssVulnerability> {
    AstDomAnalyzer::new().analyze(js).expect("parses")
}

fn flows(js: &str) -> Vec<String> {
    found(js)
        .iter()
        .map(|v| format!("{} -> {}", v.source, v.sink))
        .collect()
}

fn assert_clean(cases: &[&str]) {
    for js in cases {
        assert!(found(js).is_empty(), "{js}: {:?}", flows(js));
    }
}

fn assert_reported(cases: &[&str]) {
    for js in cases {
        assert!(!found(js).is_empty(), "{js}");
    }
}

#[test]
fn module_dependencies_parse_once_and_keep_source_order() {
    let source = r#"
        import './static.js';
        import value from '../shared/value.js';
        export { default as forwarded } from './forwarded.js';
        export * from './reexport.js';
        async function load() {
            await import('./dynamic.js');
            return import(`./constant-template.js`);
        }
        import(route + '.js');
        import(`./routes/${route}.js`);
        const note = "import('./string.js')";
    "#;
    assert_eq!(
        crate::scanning::ast_dom_analysis::module_dependencies(source),
        [
            "./static.js",
            "../shared/value.js",
            "./forwarded.js",
            "./reexport.js",
            "./dynamic.js",
            "./constant-template.js"
        ]
    );
}

/// A navigation sink runs script only when the attacker writes the *start*
/// of the URL. The page's own URL, `?…` / `#…`, and anything behind a fixed
/// prefix cannot — inline or through a variable.
#[test]
fn navigation_to_a_value_the_attacker_cannot_start_is_clean() {
    assert_clean(&[
        "var url = '/search?q=' + new URLSearchParams(location.search).get('q'); location.href = url;",
        "var u = '/list?page=' + location.hash.slice(1); u += '&sort=asc'; window.location = u;",
        "const BASE = '/api/v1/'; location.href = BASE + location.hash.slice(1);",
        "var link = '/item/' + location.hash.slice(1); a.href = link;",
        "location.href = location.hash;",
        "var base = getBase(); location.href = base + location.search;",
        "var n = cfg.base; window.location.href = `${n}/settings?ptrt=${window.location.href}`;",
        "window.location.href = '/logout?cont='.concat(window.location.href);",
        "location.href = location.href.replace('aria=0', '').replace('aria=1', '');",
        "window.location = window.location.href.replace(/^http:/, 'https:');",
        "window.location.href = window.location.href.replace(location.hash, '');",
        "location.href = location.href.replace(/[?&]lang=[^&]*/, '');",
        "if (document.referrer) location.href = document.referrer;",
        "var back = document.referrer; if (back) { location.href = back; }",
        "var e = new URL('/signup', window.location.origin); e.search = window.location.search; window.location.href = e.toString();",
        "var u = new URL(cfg.url); u.hash = location.hash; location.href = u.href;",
        // a helper that navigates to its argument, called with the page URL
        "function parse(u) { var a = document.createElement('a'); a.href = u; return a.hostname; } parse(location.href);",
    ]);
}

/// …and the same sinks still report when the attacker can.
#[test]
fn navigation_to_an_attacker_started_value_still_reports() {
    assert_reported(&[
        "location.href = location.hash.slice(1);",
        "var base = getBase(); location.href = base + location.hash.slice(1);",
        "location.href = new URLSearchParams(location.search).get('u') + '/done';",
        "location.href = document.referrer + new URLSearchParams(location.search).get('u');",
        "location.href = getParam(location.href, 'next');",
        "location.href = location.search.replace('?', '');",
        "location.href = location.href.replace(/.*#/, '');",
        "location.href = location.href.replace('', location.hash.slice(1));",
        "location.href = 'javascript:go(\"' + location.hash.slice(1) + '\")';",
        "location.href = 'java' + 'script:' + location.hash.slice(1);",
        // a pin is dropped when the name is rebound
        "var u = '/x?q=' + location.hash; u = location.hash.slice(1); location.href = u;",
        "var u = '/x'; if (c) { u = location.hash.slice(1); } location.href = u;",
        // …including from inside a function, which can only take a pin away
        "var next = '/home'; function parse() { next = new URLSearchParams(location.search).get('next'); } parse(); location.href = next;",
        "var u = '/x?' + location.hash; function f() { u = location.hash.slice(1); } f(); location.href = u;",
        "var u = new URL('/a', location.origin); u.href = location.hash.slice(1); location.href = u.href;",
    ]);
}

/// An upgrade made inside a function body must not outlive it: the body may
/// never run, and the outer value is still whatever the attacker supplied.
#[test]
fn a_pin_granted_inside_a_function_does_not_escape() {
    assert_reported(&[
        "var u = location.hash.slice(1); function reset() { u = '/home'; } location.href = u;",
    ]);
}

/// HTML escaping does not neutralise a URL or script: the sanitizers that
/// count depend on what the sink does with the value.
#[test]
fn sanitizers_are_judged_by_the_sink() {
    assert_reported(&[
        "location.href = encodeURI(new URLSearchParams(location.search).get('u'));",
        "location.href = escapeHtml(new URLSearchParams(location.search).get('u'));",
        "location.href = DOMPurify.sanitize(new URLSearchParams(location.search).get('u'));",
        "eval(escapeHtml(location.hash.slice(1)));",
        "var s = document.createElement('script'); s.src = DOMPurify.sanitize(location.hash.slice(1));",
        "el.setAttribute('onclick', escapeHtml(location.hash.slice(1)));",
    ]);
    assert_clean(&[
        "el.innerHTML = escapeHtml(location.hash);",
        "el.innerHTML = DOMPurify.sanitize(location.hash);",
        "location.href = encodeURIComponent(location.hash.slice(1));",
        "location.href = '/p/' + parseInt(location.hash.slice(1), 10);",
        "eval(parseInt(location.hash.slice(1)));",
    ]);
}

/// The `Location` object's host, port and scheme are the page's own, in every
/// spelling; numbers, booleans and base64 cannot carry markup.
#[test]
fn values_that_cannot_carry_markup_are_clean() {
    assert_clean(&[
        "el.innerHTML = window.location.protocol;",
        "el.innerHTML = window.location.hostname;",
        "el.innerHTML = document.location.port;",
        "var s = document.createElement('script'); s.src = cfg.road + 'x.js?domain=' + decodeURI(document.location.hostname);",
        "var s = document.createElement('script'); s.src = ''.concat(document.location.protocol, '//cdn.example.com/x.js');",
        "el.innerHTML = Math.max(1, new URLSearchParams(location.search).get('n'));",
        "el.innerHTML = Boolean(location.hash);",
        "el.innerHTML = isNaN(location.hash.slice(1));",
        "el.innerHTML = window.parseInt(location.hash.slice(1));",
        "el.innerHTML = btoa(location.hash);",
        "const { origin } = location; location.href = origin + '/login';",
    ]);
}

/// A link cannot change the origin the page came from, so none of its parts
/// is a source, however it is read.
#[test]
fn the_pages_own_origin_is_not_a_source() {
    assert_clean(&[
        "el.innerHTML = window.location.host;",
        "el.innerHTML = location['host'];",
        "el.innerHTML = window.location?.origin;",
        "el.innerHTML = document['domain'];",
        "el.innerHTML = location.host.split('.')[0];",
        "var l = window.location; el.innerHTML = l.host;",
        "function f() { var location = window.location; el.innerHTML = location.host; } f();",
        "const { host } = new URL(location.href); el.innerHTML = host;",
        "const { domain } = document; el.innerHTML = domain;",
        "import { location } from './x.js'; el.innerHTML = location.host;",
        "function f() { const location = useLocation(); el.innerHTML = location.host; } f();",
        "var u = new URL(location.href); el.innerHTML = u['origin'];",
        "(function (window, document, location) { var s = document.createElement('script'); s.src = '//x.example/?h=' + location.host; })(window, document, window.location);",
        // Boomerang's iframe loader, on every site that ships it.
        "var a = document.createElement('iframe'), n = document.domain; a.src = \"javascript:var d=document.open();d.domain='\" + n + \"';void(0);\";",
        "document.write('<script src=\"//' + location.host + '/x.js\"></scr' + 'ipt>');",
    ]);
    // Next to a real source, that one is reported, under its own name.
    for (js, expected) in [
        (
            "el.innerHTML = location.origin + location.hash;",
            "location.hash -> innerHTML",
        ),
        (
            "el.innerHTML = location['host'] + location.hash;",
            "location.hash -> innerHTML",
        ),
        (
            "var x = location.host; x += location.hash; el.innerHTML = x;",
            "location.hash -> innerHTML",
        ),
        (
            "el.innerHTML = ok ? document.domain : document.URL;",
            "document.URL -> innerHTML",
        ),
        (
            "const { origin, hash } = location; el.innerHTML = origin + hash;",
            "location.hash -> innerHTML",
        ),
        (
            "el.innerHTML = new URL(location.hash.slice(1), location.origin);",
            "location.hash -> innerHTML",
        ),
        (
            "(function (location) { el.innerHTML = location.host + location.hash; })(window.location);",
            "location.hash -> innerHTML",
        ),
        (
            "let c = new URL(window.location.href); el.innerHTML = c.protocol + location.hash;",
            "location.hash -> innerHTML",
        ),
        (
            "var s = document.createElement('script'); s.src = location.protocol + '//' + location.hash.slice(1);",
            "location.hash -> src",
        ),
    ] {
        assert_eq!(flows(js), [expected], "{js}");
    }
}

/// `host` and `domain` are only the page's own on the page's own objects.
#[test]
fn an_origin_property_of_attacker_data_still_reports() {
    assert_reported(&[
        "window.addEventListener('message', function (e) { el.innerHTML = e.data.host; });",
        "var o = JSON.parse(location.hash.slice(1)); el.innerHTML = o.domain;",
        "el.innerHTML = new URL(location.hash.slice(1)).host;",
        "var u = new URL(location.hash.slice(1), location.origin); el.innerHTML = u['host'];",
        "const { host } = new URL(location.hash.slice(1)); el.innerHTML = host;",
        // A local that only shares the global's name.
        "function f(location) { el.innerHTML = location.host; } f({ host: location.hash.slice(1) });",
        "function f(document) { el.innerHTML = document.domain; } f({ domain: location.hash.slice(1) });",
        "function f() { if (ok) { var location = JSON.parse(window.location.hash.slice(1)); el.innerHTML = location.host; } } f();",
        "function f() { for (const location of JSON.parse(window.location.hash.slice(1))) { el.innerHTML = location.host; } } f();",
        "window.addEventListener('message', e => { const { location } = e.data; el.innerHTML = location.host; });",
        "window.addEventListener('message', e => { let document = e.data; el.innerHTML = document['domain']; });",
        "window.addEventListener('message', e => { let location = {}; location.host = e.data; el.innerHTML = location.host; });",
        "fetch('/x').then(r => r.json()).then(location => { el.innerHTML = location.host; });",
    ]);
}

/// Not a source, but still a known start: what follows the page's origin
/// cannot pick the scheme.
#[test]
fn the_pages_own_origin_still_pins_a_navigation() {
    assert_clean(&[
        "location.href = location.origin + location.hash.slice(1);",
        "location.href = location.host + location.hash.slice(1);",
        "location.href = location.protocol + location.hash.slice(1);",
        "location.href = location.origin.replace('http:', 'https:') + location.hash.slice(1);",
        "var b = location.origin || (location.protocol + '//' + location.host); location.href = b + location.hash.slice(1);",
        "function b() { return location.origin + '/app'; } location.href = b() + location.hash.slice(1);",
        "const b = () => location.protocol + '//x.example'; location.href = b() + location.hash.slice(1);",
    ]);
    assert_reported(&[
        "location.href = location.origin.slice(99) + location.hash.slice(1);",
        "location.href = location.origin.replace(/^.*$/, '') + location.hash.slice(1);",
        "location.href = location.port + location.hash.slice(1);",
        "function b() { return location.origin.slice(99); } location.href = b() + location.hash.slice(1);",
        "function b() { return ok ? location.origin : ''; } location.href = b() + location.hash.slice(1);",
    ]);
}

/// A bare `e` is whatever a minifier named a parameter, so `e.data` is a
/// source only where the handler's registration is seen.
#[test]
fn event_properties_need_an_event() {
    assert_clean(&[
        "$.ajax({ url: '/api', success: function (e) { e && e.data && $('#x').html(e.data.html); } });",
        "axios.get('/api').then(function (e) { document.getElementById('x').innerHTML = e.data.html; });",
        "function render(e) { document.getElementById('x').innerHTML = e.data.title; } render({ data: { title: 'x' } });",
        "function run(e) { return Function(e.code)(); }",
    ]);
    assert_reported(&[
        "window.addEventListener('message', function (e) { el.innerHTML = e.data; });",
        "window.addEventListener('message', function (m) { document.write(m.data); });",
        "window.onmessage = function (e) { el.innerHTML = e.data.html; };",
        "function onMsg(e) { el.innerHTML = e.data; } window.addEventListener('message', onMsg);",
        "function receive(event) { el.innerHTML = event.data; }",
        "$(window).on('message', function (e) { el.innerHTML = e.originalEvent.data; });",
        "box.addEventListener('drop', function (ev) { el.innerHTML = ev.dataTransfer.getData('text/html'); });",
        "function drop(ev) { el.innerHTML = ev.dataTransfer.getData('text/html'); }",
        "function onPaste(evt) { el.innerHTML = evt.clipboardData.getData('text/html'); }",
        "class R { constructor() { window.addEventListener('message', this.onMessage.bind(this)); } onMessage(ev) { el.innerHTML = ev.data.html; } } new R();",
    ]);
}

/// An exact origin comparison means the message came from a sender the page
/// chose; a substring test is the classic bypass and proves nothing.
#[test]
fn strict_origin_checks_vouch_for_message_data() {
    assert_clean(&[
        "window.addEventListener('message', function (event) { if (event.origin !== 'https://a.example') return; el.innerHTML = event.data; });",
        "window.addEventListener('message', function (event) { if (event.origin === location.origin) { el.innerHTML = event.data; } });",
        "window.addEventListener('message', function (e) { if (e.source !== parent || e.origin !== ORIGIN) return; el.innerHTML = e.data.html; });",
        "window.onmessage = function (e) { if (e.origin !== window.location.origin) { return; } document.body.innerHTML = e.data.html; };",
        "window.addEventListener('message', ({ origin, data }) => { if (origin !== 'https://a.example') return; el.innerHTML = data; });",
        "var ALLOWED = ['https://a.example', 'https://b.example']; window.addEventListener('message', function (e) { if (!ALLOWED.includes(e.origin)) return; el.innerHTML = e.data; });",
        "function onMsg(e) { if (e.origin !== 'https://a.example') return; el.innerHTML = e.data; } window.addEventListener('message', onMsg);",
        "function receive(event) { if (event.origin !== 'https://a.example') { return; } el.innerHTML = event.data; }",
        "window.addEventListener('message', function (e) { if (e.origin !== location.protocol + '//' + location.host) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', function (e) { if (e.origin !== location['protocol'] + '//' + location['host']) return; el.innerHTML = e.data; });",
        // The index held in a variable first (w3schools).
        "window.addEventListener('message', function (m) { var w = ['https://a.example']; var i = w.indexOf(m.origin); if (i === -1) { return; } el.innerHTML = m.data; });",
        "function u(d) { el.innerHTML = d; } window.addEventListener('message', function (m) { var w = ['https://a.example']; var i = w.indexOf(m.origin); if (i === -1) return; u(m.data); });",
        "window.addEventListener('message', function (m) { var i; i = ['https://a.example'].indexOf(m.origin); if (i < 0) return; el.innerHTML = m.data; });",
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); if (!(i !== -1)) return; el.innerHTML = m.data; });",
    ]);
    assert_reported(&[
        // The attacker names the origin to trust.
        "var origin = new URLSearchParams(location.search).get('o'); window.addEventListener('message', function (e) { if (e.origin !== origin) return; el.innerHTML = e.data; });",
        // A substring index through a variable proves nothing either.
        "window.addEventListener('message', function (m) { var i = 'https://a.example'.indexOf(m.origin); if (i === -1) return; el.innerHTML = m.data; });",
        // Anything between the index and its test (review of this change).
        "var ALLOWED = ['https://a.example', '*']; window.addEventListener('message', function (e) { var i = ALLOWED.indexOf(e.origin); ALLOWED.forEach(function (o, k) { if (o === '*') i = k; }); if (i === -1) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); (function () { i = 0; })(); if (i === -1) return; el.innerHTML = m.data; });",
        "var cfg = {}; window.addEventListener('message', function (e) { var i = 0; if (cfg.strict) i = ['https://a.example'].indexOf(e.origin); if (i === -1) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', function (m) { if (m.data.t) { var i = ['https://a.example'].indexOf(m.origin); } if (i === -1) return; el.innerHTML = m.data; });",
        "function f() { var x = location.hash.slice(1); var i = ['a', 'b'].indexOf(x); x = location.search; if (i !== -1) { el.innerHTML = x; } } f();",
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); [1].forEach(function (i) { if (i === -1) return; el.innerHTML = m.data; }); });",
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); i++; if (i === -1) return; el.innerHTML = m.data; });",
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); [i] = [0]; if (i === -1) return; el.innerHTML = m.data; });",
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); for (i of [0]) {} if (i === -1) return; el.innerHTML = m.data; });",
        "window.addEventListener('message', function (m) { var i = 0; { let i = ['https://a.example'].indexOf(m.origin); } if (i === -1) return; el.innerHTML = m.data; });",
        "window.addEventListener('message', function (e) { var i = ['https://a.example'].indexOf(e.origin); window.addEventListener('message', function (e) { if (i === -1) return; el.innerHTML = e.data; }); });",
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); if (i === -1) { if (i === -1) return; } el.innerHTML = m.data; });",
        // The test's left side runs first and may rebind `i` or the subject.
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); if (!(i = 0, true) || i === -1) return; el.innerHTML = m.data; });",
        "function f() { var x = location.hash.slice(1); var i = ['a', 'b'].indexOf(x); if (!(x = decodeURIComponent(location.search)) || i === -1) return; el.innerHTML = x; } f();",
        // The index from a branch that did not run (needs both resets).
        "window.addEventListener('message', function (m) { var i = 0; if (m.data.a) { i = ['https://a.example'].indexOf(m.origin); if (1) {} } else if (i !== -1) { el.innerHTML = m.data; } });",
        // Rebound before the test.
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); i = 0; if (i === -1) return; el.innerHTML = m.data; });",
        // Another function's `i`.
        "window.addEventListener('message', function (m) { var i = ['https://a.example'].indexOf(m.origin); }); window.addEventListener('message', function (m) { if (i === -1) return; el.innerHTML = m.data; });",
        // `onA`'s own check does not vouch for another handler.
        "function onA(m) { var i = ['https://a.example'].indexOf(m.origin); if (i === -1) return; el.innerHTML = m.data; } window.addEventListener('message', function (m) { if (i === -1) return; el.innerHTML = m.data; });",
        "window.addEventListener('message', function (e) { if (e.origin.indexOf('a.example') === -1) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', function (e) { if (!/a\\.example/.test(e.origin)) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', function (e) { if (!e.origin.startsWith('https://a.example')) return; el.innerHTML = e.data; });",
        "window.addEventListener('message', function (e) { if ('https://a.example'.indexOf(e.origin) === -1) return; el.innerHTML = e.data; });",
        // the check guards something else
        "window.addEventListener('message', function (e) { if (e.origin === 'https://a.example') { log(); } el.innerHTML = e.data; });",
        "window.addEventListener('message', function (e) { if (e.origin !== 'https://a.example' && strict) return; el.innerHTML = e.data; });",
        // compared with attacker data
        "window.addEventListener('message', function (e) { if (e.origin !== e.data.origin) return; el.innerHTML = e.data.html; });",
        // an early return inside a branch does not cover what follows it
        "window.addEventListener('message', function (e) { if (strict) { if (e.origin !== 'https://a.example') return; } el.innerHTML = e.data; });",
        // a function that is not a message handler: `origin` is just a field
        "function f(o) { if (o.origin !== 'x') return; el.innerHTML = o.html; } f(JSON.parse(location.hash.slice(1)));",
    ]);
}

/// After an allowlist test the variable holds page-authored text, or a string
/// from a safe alphabet.
#[test]
fn allowlist_tests_vouch_for_a_variable() {
    assert_clean(&[
        "var t = location.hash.slice(1); if (['a', 'b'].includes(t)) el.innerHTML = '<i class=' + t + '>';",
        "var t = location.hash.slice(1); if (['a', 'b'].indexOf(t) !== -1) { el.innerHTML = t; }",
        "var t = location.hash.slice(1); if (['a', 'b'].indexOf(t) > -1) { el.innerHTML = t; }",
        "var OK = new Set(['a', 'b']); var t = location.hash.slice(1); if (OK.has(t)) el.innerHTML = t;",
        "var t = location.hash.slice(1); if (t === 'intro') { el.innerHTML = '<h1>' + t + '</h1>'; }",
        "var t = location.hash.slice(1); if (t !== 'intro') { x(); } else { el.innerHTML = t; }",
        "var t = location.hash.slice(1); switch (t) { case 'a': case 'b': el.innerHTML = t; break; }",
        "var id = location.hash.slice(1); if (/^[a-z0-9]+$/.test(id)) el.innerHTML = '<div id=\"' + id + '\">';",
        "function show() { var id = location.hash.slice(1); if (!/^\\d+$/.test(id)) return; el.innerHTML = 'Item ' + id; } show();",
        "function show(id) { if (['a', 'b'].indexOf(id) < 0) { return; } el.innerHTML = id; } show(location.hash.slice(1));",
    ]);
    assert_reported(&[
        "var t = location.hash.slice(1); if (['a', 'b'].includes(t)) { x(); } else { el.innerHTML = t; }",
        "var t = location.hash.slice(1); if (!['a', 'b'].includes(t)) { el.innerHTML = t; }",
        "var t = location.hash.slice(1); if (['a', 'b'].includes(t) || force) { el.innerHTML = t; }",
        "var id = location.hash.slice(1); if (/[a-z]+/.test(id)) el.innerHTML = id;",
        "var id = location.hash.slice(1); if (/^[a-z]+$/m.test(id)) el.innerHTML = id;",
        "var id = location.hash.slice(1); if (/^[^<]+$/.test(id)) el.innerHTML = id;",
        "var t = location.hash.slice(1); switch (t) { case 'a': break; default: el.innerHTML = t; }",
        "var t = location.hash.slice(1); switch (t) { default: case 'a': el.innerHTML = t; }",
        "var t = location.hash.slice(1); if (t === other) { el.innerHTML = t; }",
        "var list = [location.hash]; var t = location.hash.slice(1); if (list.includes(t)) el.innerHTML = t;",
        // the guard ends with its branch
        "var t = location.hash.slice(1); if (t === 'a') { x(); } el.innerHTML = t;",
        "function f() { var t = location.hash.slice(1); if (c) { if (t !== 'a') return; } el.innerHTML = t; } f();",
        // a guard inside a function does not clean the outer variable
        "var g = location.hash.slice(1); function f() { if (g !== 'a') return; use(g); } el.innerHTML = g;",
    ]);
}

/// `src` loads a picture or a clip on media elements, and `href` a stylesheet
/// on `<link>`; a frame's `src` navigates the frame.
#[test]
fn src_and_href_depend_on_the_element() {
    assert_clean(&[
        "document.querySelector('img.hero').src = location.hash.slice(1);",
        "document.images[0].src = location.hash.slice(1);",
        "document.getElementsByTagName('img')[0].src = location.hash.slice(1);",
        "var v = document.createElement('video'); v.src = location.hash.slice(1);",
        "var a = new Audio(); a.src = location.hash.slice(1);",
        "var s = document.createElement('source'); s.setAttribute('src', location.hash.slice(1));",
        "var l = document.createElement('link'); l.rel = 'prefetch'; l.href = document.baseURI + 'chunk.js';",
        "var f = document.createElement('iframe'); f.src = 'https://www.youtube.com/embed/' + location.hash.slice(1);",
    ]);
    assert_reported(&[
        "var f = document.createElement('iframe'); f.src = location.hash.slice(1);",
        "var s = document.createElement('script'); s.src = '/js/' + location.hash.slice(1) + '.js';",
        "document.querySelector('.hero img, script').src = location.hash.slice(1);",
        "var a = document.createElement('a'); a.href = location.hash.slice(1);",
    ]);
}

/// The same, for elements the page's HTML declares by `id`.
#[test]
fn element_ids_from_the_page_markup_resolve() {
    let markup = PageMarkup {
        element_tags: [("logo", "img"), ("player", "iframe")]
            .into_iter()
            .map(|(id, tag)| (id.to_string(), tag.to_string()))
            .collect(),
        ..Default::default()
    };
    let scan = |js: &str| {
        AstDomAnalyzer::new()
            .with_reflected_markup(markup.clone())
            .analyze(js)
            .expect("parses")
    };
    for js in [
        "document.getElementById('logo').src = location.hash.slice(1);",
        "var p = document.getElementById('player'); p.src = '/embed/' + location.hash.slice(1);",
    ] {
        assert!(scan(js).is_empty(), "{js}");
    }
    for js in [
        "document.getElementById('player').src = location.hash.slice(1);",
        "document.getElementById('other').src = '/embed/' + location.hash.slice(1);",
    ] {
        assert!(!scan(js).is_empty(), "{js}");
    }
}

/// `x += 'clean'` appends; it does not replace what `x` held.
#[test]
fn appending_clean_text_keeps_the_taint() {
    assert_reported(&[
        "var h = ''; h += '<div>' + location.hash; h += '</div>'; el.innerHTML = h;",
        "var h = location.hash; h ||= 'x'; el.innerHTML = h;",
    ]);
    assert_clean(&["var n = location.hash; n -= 1; el.innerHTML = n;"]);
}

/// `var d = document, w = window, l = location` — the minifier's aliases.
#[test]
fn global_aliases_resolve() {
    assert_reported(&[
        "var d = document, l = location; d.write(l.hash);",
        "var D = document; D.getElementById('x').innerHTML = D.location.hash;",
        "(function (w, d) { d.getElementById('x').innerHTML = w.location.search; })(window, document);",
        "(function ($, win) { $('#x').html(win.location.hash); })(jQuery, window);",
        "var loc = location; el.innerHTML = decodeURIComponent(loc.search);",
        "document.write('<a href=\"' + location + '\">here</a>');",
        "el.innerHTML = location.toString();",
    ]);
    assert_clean(&[
        "var d = document, w = window; d.getElementById('x').textContent = w.location.hash;",
        // the alias ends with its scope, and a local `self` is not the global
        "(function (w) { w.x = 1; })(window); function f(w) { el.innerHTML = w.name; }",
        "function f() { var self = this; el.innerHTML = self.name; }",
        // writing a property of the global does not taint the global
        "(function (e) { e.cfg = e.location.hash; setTimeout(e.tick, 10); })(window);",
        "$(location).attr('href', '/next');",
    ]);
}

/// Methods of one object share its `this`, whatever order they are written in.
#[test]
fn methods_share_their_objects_this() {
    assert_reported(&[
        "var app = { init: function () { this.q = location.hash; this.render(); }, render: function () { el.innerHTML = this.q; } }; app.init();",
        "var app = { render() { el.innerHTML = this.q; }, init() { this.q = location.hash.slice(1); } };",
        "function W() { this.q = location.hash; } W.prototype.render = function () { el.innerHTML = this.q; }; new W().render();",
        "var W = function () { this.q = location.hash; }; W.prototype = { render: function () { el.innerHTML = this.q; } };",
        "function W() {} W.prototype.show = function (h) { el.innerHTML = h; }; var w = new W(); w.show(location.hash);",
    ]);
    assert_clean(&[
        // two objects, two `this`
        "var a = { init: function () { this.q = location.hash; } }; var b = { render: function () { el.innerHTML = this.q; } };",
        "function A() { this.q = location.hash; } function B() {} B.prototype.render = function () { el.innerHTML = this.q; };",
    ]);
}

/// The revealing-module pattern, destructured parameters, and a template
/// compiled from attacker text.
#[test]
fn common_helper_shapes_propagate() {
    assert_reported(&[
        "var Mod = (function () { function get() { return location.hash.slice(1); } return { get: get }; })(); el.innerHTML = Mod.get();",
        "var Mod = (function () { var show = function (h) { el.innerHTML = h; }; return { show }; })(); Mod.show(location.hash);",
        "function f({ q }) { el.innerHTML = q; } f({ q: location.hash });",
        "function f(a, ...rest) { el.innerHTML = rest[0]; } f(1, location.hash);",
        "var compiled = _.template(location.hash.slice(1)); el.innerHTML = compiled({});",
        "el.innerHTML = Handlebars.compile(location.hash.slice(1))({});",
    ]);
    assert_clean(&[
        "function f({ q }) { el.innerHTML = q; } f({ q: 'static' });",
        "var Mod = (function () { function get() { return 'x'; } return { get: get }; })(); el.innerHTML = Mod.get();",
    ]);
}

/// A call to a parameter is a call to whatever the caller passed, not to the
/// function a summary happens to be registered for under the same name.
#[test]
fn a_parameter_is_not_the_function_of_the_same_name() {
    assert_clean(&[
        "function a(x) { el.innerHTML = x; } function run(a) { a(location.hash); }",
        "function t(x) { location.href = x; } window.addEventListener('hashchange', function (b) { each(function (t) { t(b); }); });",
    ]);
    // a body's own declaration takes the name back
    assert_reported(&[
        "function run(a) { function a(x) { el.innerHTML = x; } a(location.hash); } run();",
    ]);
}

/// A sink the body reaches on its own is not its parameter's flow.
#[test]
fn a_free_source_is_not_attributed_to_a_parameter() {
    // reported once, at the sink — not again at the call with `'static'`…
    let js = "function f(x) { el.innerHTML = location.hash; } f('static'); f(document.title);";
    assert_eq!(flows(js), ["location.hash -> innerHTML"]);
    // …nor attributed to an unrelated tainted argument
    let js = "function f(x) { el.innerHTML = location.hash; } f(document.cookie);";
    assert_eq!(flows(js), ["location.hash -> innerHTML"]);
}

/// A helper that navigates to its parameter is only as safe as what it does
/// with it: cutting the head off, or writing it somewhere else too, is not
/// covered by the argument's fixed start.
#[test]
fn a_pinned_argument_only_covers_the_navigation_itself() {
    assert_reported(&[
        "function nav(h) { location.href = h.slice(1); } nav(location.hash);",
        "function redirect(qs) { var n = new URLSearchParams(qs).get('next'); if (n) location.href = n; } redirect(location.search);",
        "function redirect(url) { var m = url.match(/[?&]next=([^&]+)/); if (m) location.href = decodeURIComponent(m[1]); } redirect(location.href);",
        "function go(u) { link.href = u; label.innerHTML = u; } go('/search?q=' + decodeURIComponent(location.hash.slice(1)));",
    ]);
    assert_clean(&[
        "function go(u) { location.href = u; } go('/search?q=' + location.hash.slice(1));",
        "function go(u) { var t = u; window.open(t); } go(location.href);",
    ]);
}

/// Text the page did not fix cannot pin a URL: a `$1` replacement is the
/// match, and a clean variable can hold `javascript:`.
#[test]
fn url_starts_the_page_does_not_fix_are_open() {
    assert_reported(&[
        "var t = location.href.replace(/.*[?&]url=([^&]*).*/, '$1'); location.href = decodeURIComponent(t);",
        "var js = 'javascript:'; a.href = js + \"show('\" + decodeURIComponent(location.hash.slice(1)) + \"')\";",
        // one path of two keeps the attacker's start
        "var u = decodeURIComponent(location.hash.slice(1)); opts.external || (u = '/app/' + u); location.href = u;",
        "var u = decodeURIComponent(location.hash.slice(1)); c ? (u = '/app/' + u) : 0; location.href = u;",
        // rebindings the record does not describe
        "var u = '/x?' + location.hash; try { throw decodeURIComponent(location.hash.slice(1)); } catch (u) { location.href = u; }",
        "var u = '/a?' + location.hash; [u] = [decodeURIComponent(location.hash.slice(1))]; location.href = u;",
        "var u = '/a?' + location.hash; ({ u } = { u: decodeURIComponent(location.hash.slice(1)) }); location.href = u;",
        // a global a function body taints can be re-tainted by any call
        "function set() { u = decodeURIComponent(location.hash.slice(1)); } var u = '/x?' + location.hash; set(); location.href = u;",
        "function set() { u = decodeURIComponent(location.hash.slice(1)); } var u = '/x'; set(); location.href = u;",
    ]);
}

/// An allowlist is only one if the page wrote it and it is as narrow as it
/// looks.
#[test]
fn allowlists_that_admit_the_attacker_vouch_for_nothing() {
    assert_reported(&[
        // `.-_` is the range 0x2E–0x5F: `<`, `>`, `=`, `:` …
        "var x = decodeURIComponent(location.hash.slice(1)); if (/^[a-zA-Z0-9.-_]+$/.test(x)) { el.innerHTML = x; }",
        // `A-z` takes in the backtick
        "var x = decodeURIComponent(location.hash.slice(1)); if (/^[A-z0-9]+$/.test(x)) { eval(x); }",
        // a whole hostname
        "var cdn = new URLSearchParams(location.search).get('cdn'); if (/^[\\w.-]+$/.test(cdn)) { var s = document.createElement('script'); s.src = 'https://' + cdn + '/lib.js'; document.head.appendChild(s); }",
        // origins the attacker supplied
        "var S = new Set(); S.add(new URLSearchParams(location.search).get('o')); window.addEventListener('message', function (e) { if (!S.has(e.origin)) return; document.body.innerHTML = e.data; });",
        "var allowed = new URLSearchParams(location.search).get('origin'); function recv(e) { if (e.origin !== allowed) return; document.body.innerHTML = e.data; } window.addEventListener('message', recv);",
    ]);
    assert_clean(&[
        "var x = decodeURIComponent(location.hash.slice(1)); if (/^[a-zA-Z0-9_-]+$/.test(x)) { el.innerHTML = x; }",
        "var ORIGIN = 'https://a.example'; function recv(e) { if (e.origin !== ORIGIN) return; document.body.innerHTML = e.data; } window.addEventListener('message', recv);",
    ]);
}

/// A `message` handler is found through the ways pages register one, not
/// through its parameter being called `e`.
#[test]
fn message_handlers_are_found_by_their_registration() {
    assert_reported(&[
        "class A { start() { window.addEventListener('message', e => this.onMsg(e)); } onMsg(e) { document.body.innerHTML = e.data; } }",
        "class A { onMsg = (e) => { document.body.innerHTML = e.data; }; start() { window.addEventListener('message', this.onMsg); } }",
        "class A { start() { const h = this.onMsg.bind(this); window.addEventListener('message', h); } onMsg(e) { document.body.innerHTML = e.data; } }",
        "onmessage = function (e) { document.body.innerHTML = e.data; };",
        "var App = { init: function () { window.addEventListener('message', this.recv); }, recv: function (e) { document.body.innerHTML = e.data; } };",
        "window.addEventListener('message', debounce(function (e) { document.body.innerHTML = e.data; }, 100));",
        "function W() { window.addEventListener('message', this.onMsg.bind(this)); } W.prototype.onMsg = function (e) { document.body.innerHTML = e.data; };",
        "function W() { var self = this; window.addEventListener('message', function (e) { self.onMsg(e); }); } W.prototype.onMsg = function (e) { document.body.innerHTML = e.data; };",
        "window.onstorage = function (e) { document.body.innerHTML = e.newValue; };",
    ]);
}

/// Names that look alike are not the same binding — and are, when the code
/// hands the outer one in.
#[test]
fn same_names_in_other_scopes() {
    assert_reported(&[
        "var App = { show: function (h) { document.body.innerHTML = h; } }; (function (App) { App.show(decodeURIComponent(location.hash.slice(1))); })(App);",
        "function readCookie(document) { return document.cookie; } document.body.innerHTML = readCookie(document);",
        "var l = location; el.innerHTML = l;",
        "(function () { var l = location; document.write('<a href=\"' + l + '\">x</a>'); })();",
    ]);
    assert_clean(&[
        // two constructors minified to the same name
        "!function () { function t() { this.value = location.hash; } window.A = t; }(); !function () { function t() {} t.prototype.render = function () { document.body.innerHTML = this.value; }; window.B = t; }();",
        // a block binding hides the global alias of the same name
        "!function () { var e = window, t = document; try { f(); } catch (e) { t.getElementById('err').innerHTML = e.name + ': ' + e.message; } }();",
        "!function () { var e = window; for (let e of users) { out.innerHTML += e.name; } }();",
        "var l = location; { let l = { hash: 'safe' }; document.write(l.hash); }",
        "var d = document; fetch('/x').then(d => { el.innerHTML = d.referrer; });",
        // `Location`'s methods are not its URL
        "setTimeout(location.reload.bind(location), 1000);",
        "setTimeout(location.reload, 1000);",
    ]);
    // A value only the URL context leaves tainted does not taint its neighbours.
    assert_eq!(
        flows(
            "var item = {}; item.href = escapeHtml(location.hash.slice(1)); item.title = 'x'; el.innerHTML = '<b>' + item.title + '</b>';"
        ),
        ["location.hash -> href"]
    );
}

// Babel / TypeScript / esbuild / webpack call every imported function as
// `(0, f)(x)`. It is the same call as `f(x)`, so it gets the same summary.
#[test]
fn comma_callees_use_the_callee_summary() {
    assert_reported(&[
        "function g(){return location.hash} var el=document.body; el.innerHTML=(0,g)();",
        "function g(s){document.body.innerHTML=s} (0,g)(location.hash);",
        "var r={Z:function(s){document.body.innerHTML=s}}; (0,r.Z)(location.hash);",
        "function g(s){document.body.innerHTML=s} ((0,g))(location.hash);",
        "function g(s){document.body.innerHTML=s} (1,2,g)(location.hash);",
    ]);
    assert_clean(&[
        "function g(){return 'x'} document.body.innerHTML=(0,g)();",
        "function g(s){document.body.textContent=s} (0,g)(location.hash);",
        "var r={Z:function(s){document.body.innerHTML='x'}}; (0,r.Z)(location.hash);",
        // `this` is not `o` in a comma call, so `this.x` is not the tainted field.
        "var o={x:location.hash,get:function(){return this.x}}; document.body.innerHTML=(0,o.get)();",
        // `g` is evaluated and discarded; `h` is the callee.
        "function g(s){document.body.innerHTML=s} function h(s){} (g,h)(location.hash);",
    ]);
}

/// A tainted field taints its object as a whole value (`render(o)`,
/// `JSON.stringify(o)`), not the object's other fields: one cookie-derived
/// `ICMS.userId` used to make every `ICMS.*` config value and method result
/// tainted, and webpack's `c.b = document.baseURI` did the same to `c.p`.
#[test]
fn a_tainted_field_does_not_taint_its_siblings() {
    assert_reported(&[
        "var o = {}; o.html = location.hash; document.body.innerHTML = o.html;",
        "var o = {}; o.html = location.hash; document.body.innerHTML = o.html.trim();",
        "var o = {}; o.html = location.hash; function render(c) { document.body.innerHTML = c.html; } render(o);",
        "var o = {}; o.html = location.hash; document.body.innerHTML = JSON.stringify(o);",
        "var o = {}; o.html = location.hash; var p = o; document.body.innerHTML = p.html;",
        "var o = {}; o.a = location.hash; [o].forEach(function (x) { document.body.innerHTML = x.a; });",
        "var o = {}; o.a = JSON.parse(location.hash.slice(1)); document.body.innerHTML = o.a.html;",
        // Rebound to a tainted value whole: every field reads tainted again.
        "var o = {}; o.a = location.hash; o = JSON.parse(location.hash.slice(1)); document.body.innerHTML = o.b;",
        // A whole reassignment inside a nested body outlives it.
        "var params = {}; params.q = new URLSearchParams(location.search).get('q'); window.onhashchange = function () { params = JSON.parse(decodeURIComponent(location.hash.slice(1))); show(); }; function show() { document.getElementById('out').innerHTML = params.msg; }",
        "var cfg = {}; cfg.ref = document.referrer; function load() { cfg = JSON.parse(decodeURIComponent(location.hash.slice(1))); } load(); document.body.innerHTML = cfg.b;",
        // Tainted whole through an escape or a summary's global write.
        "var cfg; (function () { cfg = JSON.parse(decodeURIComponent(location.hash.slice(1))); })(); cfg.ts = location.search; document.body.innerHTML = cfg.html;",
        "var o = {}; o.a = location.search; o = {}; function load() { o = JSON.parse(location.hash.slice(1)); } load(); document.body.innerHTML = o.b;",
        // A field written in a callback whose own field taint is dropped.
        "var o = {}; o.a = location.search; [1].forEach(function () { o.html = location.hash; }); document.body.innerHTML = o.html;",
        "var o = {}; o.a = location.search; $.each([1], function () { o.html = location.hash; }); document.body.innerHTML = o.html;",
        "var o = {}; o.a = location.search; [1].forEach(function () { o.html = location.hash; render(); }); function render() { document.body.innerHTML = o.html; }",
        // Already tainted whole before the field write.
        "var o = JSON.parse(location.hash.slice(1)); o.a = location.hash; document.body.innerHTML = o.b;",
    ]);
    assert_clean(&[
        "var o = {}; o.a = location.hash; o.b = 'x'; document.body.innerHTML = o.b;",
        "var c = {}; c.b = document.baseURI; document.body.innerHTML = c.p;",
        "var c = {}; c.b = document.baseURI; document.body.innerHTML = c.zz(1);",
        "var I = {}; I.userId = document.cookie; I.libs = ['/a.js']; var s = document.createElement('script'); s.src = I.libs[0];",
    ]);
}

fn sinks_of(js: &str) -> Vec<String> {
    found(js).into_iter().map(|v| v.sink).collect()
}

/// Framework output keeps its property and method names through a minifier,
/// whatever the callee and receiver were renamed to: an `innerHTML` prop on a
/// vnode tagged with an element name (Vue 3 `v-html`, `h()`),
/// `domProps.innerHTML` (Vue 2 render functions), and the Angular /
/// AngularJS trust-bypass calls.
#[test]
fn framework_html_sinks_are_keyed_on_names_minifiers_keep() {
    for (js, sink) in [
        (
            r#"var e=location.hash.slice(1);Wr("div",{innerHTML:e},null,8,["innerHTML"])"#,
            "innerHTML",
        ),
        (
            r#"const q=new URLSearchParams(location.search).get("q");h("my-card",{class:"a",innerHTML:q})"#,
            "innerHTML",
        ),
        (
            r#"function r(){var q=location.hash.slice(1);return _c("div",{domProps:{innerHTML:_s(q)}})}"#,
            "innerHTML",
        ),
        (
            "class C{constructor(s){this.s=s}f(){this.h=this.s.bypassSecurityTrustHtml(location.hash.slice(1))}}",
            "bypassSecurityTrustHtml",
        ),
        (
            "var u=new URLSearchParams(location.search).get('u');n.bypassSecurityTrustResourceUrl(u)",
            "bypassSecurityTrustResourceUrl",
        ),
        ("e.trustAsHtml(location.hash.substr(1))", "trustAsHtml"),
        // The generic AngularJS form names the context in argument 0.
        (
            "$sce.trustAs($sce.HTML, location.hash.substr(1))",
            "trustAsHtml",
        ),
        (
            r#"$sceDelegate.trustAs("resourceUrl", location.hash.substr(1))"#,
            "trustAsResourceUrl",
        ),
        (
            "$sce.trustAsResourceUrl(location.hash.substr(1))",
            "trustAsResourceUrl",
        ),
        // An HTML sanitizer does not make a URL safe to load.
        (
            "$sce.trustAsResourceUrl(DOMPurify.sanitize(location.hash.slice(1)))",
            "trustAsResourceUrl",
        ),
        // Reached through a helper, like any other sink.
        (
            "function show(v){return s.bypassSecurityTrustHtml(v)} show(location.hash.slice(1))",
            "bypassSecurityTrustHtml",
        ),
        // esbuild --minify output of a Vue 3 and a Vue 2 app (app code only).
        (
            r##"var Rl=Eo(()=>{mo();ho({render(){let e=location.hash.slice(1);return Es("div",{class:"box",innerHTML:e})}}).mount("#app")});Rl();"##,
            "innerHTML",
        ),
        (
            r##"var Xs=Ai(()=>{$i();new A({el:"#app",render(e){var t=location.hash.slice(1);return e("div",{domProps:{innerHTML:t}})}})});Xs();"##,
            "innerHTML",
        ),
        // Vue 3 wraps the props when `v-html` meets `v-bind="obj"`, and
        // compiles `.innerHTML="q"` to a dotted key.
        (
            r#"var q=location.hash.slice(1);_createElementVNode("div",_mergeProps(_ctx.$attrs,{innerHTML:q}),null,16,["innerHTML"])"#,
            "innerHTML",
        ),
        (
            r#"var q=location.hash.slice(1);_createElementVNode("div",_normalizeProps(_guardReactiveProps({innerHTML:q})),null,16)"#,
            "innerHTML",
        ),
        (
            r#"var q=location.hash.slice(1);h("div",{".innerHTML":q},null,8,[".innerHTML"])"#,
            "innerHTML",
        ),
        // A `<script>` vnode's content runs.
        (
            r#"var q=location.hash.slice(1);h("script",{innerHTML:q})"#,
            "script.innerHTML",
        ),
        // A page method that only forwards to the framework's.
        (
            "var svc={trustAsHtml:function(v){return $sce.trustAsHtml(v)}}; $scope.h=svc.trustAsHtml(location.hash.slice(1));",
            "trustAsHtml",
        ),
        // vue-template-compiler quotes the key.
        (
            r#"function r(){var q=location.hash.slice(1);return _c('div',{domProps:{"innerHTML":_s(q)}})}"#,
            "innerHTML",
        ),
    ] {
        assert_eq!(sinks_of(js), [sink], "{js}");
    }
}

/// The same names where they are not that sink: an `innerHTML` key that is
/// not a prop of an element vnode, a sanitized or constant value, and a
/// resource URL whose start the attacker does not write.
#[test]
fn framework_html_sink_lookalikes_are_clean() {
    assert_clean(&[
        // A plain object, a component's props, a non-tag first argument.
        "var q=location.hash.slice(1); var labels={innerHTML:q}; track(labels);",
        "var q=location.hash.slice(1); h(Card,{innerHTML:q});",
        r#"var q=location.hash.slice(1); t("page.title {x}",{innerHTML:q});"#,
        r#"var q=location.hash.slice(1); log("div",q,{innerHTML:"<b>fixed</b>"});"#,
        // The minified controls of the two bundles above.
        r##"var Rl=Eo(()=>{mo();ho({render(){let e=location.hash.slice(1);return Es("div",{class:"box",title:e,innerHTML:"<b>hi</b>"})}}).mount("#app")});Rl();"##,
        r##"var Xs=Ai(()=>{Ti();new A({el:"#app",render(e){var t=location.hash.slice(1);return e("div",{domProps:{textContent:t}})}})});Xs();"##,
        // What a compiled `v-html="q"` template reads is component state.
        r#"function render(_ctx,_cache){return _openBlock(),_createElementBlock("div",{innerHTML:_ctx.q},null,8,["innerHTML"])}"#,
        // Sanitized, escaped or constant values.
        r#"var q=location.hash.slice(1); h("div",{innerHTML:DOMPurify.sanitize(q)});"#,
        r#"_c("div",{domProps:{innerHTML:"<b>static</b>"}});"#,
        r#"var q=location.hash.slice(1); _c("div",{domProps:{textContent:q}});"#,
        "s.bypassSecurityTrustHtml(DOMPurify.sanitize(location.hash.slice(1)));",
        "s.bypassSecurityTrustHtml('<b>static</b>');",
        // A resource URL behind a fixed prefix cannot become `javascript:`.
        "var id=location.hash.slice(1); s.bypassSecurityTrustResourceUrl('https://www.youtube.com/embed/'+id);",
        "$sce.trustAsResourceUrl('/x?q='+new URLSearchParams(location.search).get('q'));",
        // The other bypass methods are not HTML or resource-URL sinks; nothing
        // binds a script context, and `trustAs` needs a context it names.
        "s.bypassSecurityTrustStyle(location.hash.slice(1));",
        "s.bypassSecurityTrustScript(location.hash.slice(1));",
        "$sce.trustAsJs(location.hash.slice(1));",
        "$sce.trustAs($sce.CSS, location.hash.slice(1));",
        "$sce.trustAs(kind, location.hash.slice(1));",
        // The frameworks' own sanitizers in front of the bypass.
        "$sce.trustAsHtml($sanitize(location.hash.slice(1)));",
        "this.sanitizer.bypassSecurityTrustHtml(this.sanitizer.sanitize(1, location.hash.slice(1)));",
        "s.bypassSecurityTrustHtml(s.sanitize(SecurityContext.HTML, location.hash.slice(1)));",
        // A method the page defines under the same name is judged by its body.
        "var svc={trustAsHtml:function(v){return $sce.trustAsHtml(DOMPurify.sanitize(v))}}; $scope.h=svc.trustAsHtml(location.hash.slice(1));",
        r#"class U{trustAsHtml(v){return String(v).replace(/</g,"&lt;")}} x.textContent=new U().trustAsHtml(location.hash);"#,
        // A word that is not an element, React's factories (which ignore the
        // prop), and elements whose content is text or data.
        r#"var q=location.hash.slice(1); track("click",{innerHTML:q});"#,
        r#"var q=location.hash.slice(1); t("welcome",{innerHTML:q});"#,
        r#"var q=location.hash.slice(1); bus.emit("update",{innerHTML:q});"#,
        r#"var q=location.hash.slice(1); React.createElement("div",{innerHTML:q});"#,
        r#"var q=location.hash.slice(1); (0,r.jsx)("div",{innerHTML:q});"#,
        r#"var q=location.hash.slice(1); h("style",{innerHTML:":root{--c:"+q+"}"});"#,
        r#"var q=location.hash.slice(1); h("textarea",{innerHTML:q});"#,
        r#"h("script",{type:"application/ld+json",innerHTML:JSON.stringify({url:location.href})});"#,
    ]);
}

/// A trust-bypass call does not hide what its arguments and receiver do:
/// the flows inside them are still walked, and its result is still tainted.
#[test]
fn a_trust_bypass_call_keeps_the_flows_around_it() {
    for (js, sinks) in [
        (
            "var q=location.hash.slice(1); s.bypassSecurityTrustHtml(eval(q));",
            vec!["eval", "bypassSecurityTrustHtml"],
        ),
        (
            "var q=location.hash.slice(1); s.bypassSecurityTrustHtml(q,function(){el.innerHTML=q});",
            vec!["bypassSecurityTrustHtml", "innerHTML"],
        ),
        (
            "var q=location.hash.slice(1); mk(function(){document.write(q)}).bypassSecurityTrustHtml(q);",
            vec!["bypassSecurityTrustHtml", "document.write"],
        ),
        (
            r#"var q=location.hash.slice(1); s.bypassSecurityTrustHtml(h("div",{innerHTML:q}));"#,
            vec!["bypassSecurityTrustHtml", "innerHTML"],
        ),
        (
            "var q=location.hash.slice(1); var t=s.bypassSecurityTrustHtml(q); el.innerHTML=t;",
            vec!["bypassSecurityTrustHtml", "innerHTML"],
        ),
    ] {
        let mut got = sinks_of(js);
        got.sort();
        let mut want: Vec<String> = sinks.iter().map(|s| s.to_string()).collect();
        want.sort();
        assert_eq!(got, want, "{js}");
    }
}

fn page_flows_after(globals: &mut CarriedGlobals, js: &str) -> Vec<String> {
    AstDomAnalyzer::new()
        .analyze_after(js, globals)
        .flows
        .iter()
        .map(|v| format!("{} -> {}", v.source, v.sink))
        .collect()
}

/// Flows of a page's scripts analyzed in document order, each alone, with
/// the globals the earlier ones left tainted.
fn page_flows(blocks: &[&str]) -> Vec<String> {
    let mut globals = CarriedGlobals::new();
    blocks
        .iter()
        .flat_map(|js| AstDomAnalyzer::new().analyze_after(js, &mut globals).flows)
        .map(|v| format!("{} -> {}", v.source, v.sink))
        .collect()
}

/// A page's classic scripts share one global scope: what one block's top
/// level leaves tainted, the next block reads.
#[test]
fn a_tainted_global_reaches_the_scripts_after_it() {
    for blocks in [
        &["var q=location.hash.slice(1)", "x.innerHTML=q"][..],
        &["q=location.hash.slice(1)", "x.innerHTML=q"],
        &["let a=1,q=location.hash.slice(1)", "x.innerHTML=q"],
        &["var a=0;a=1,q=location.hash.slice(1);", "x.innerHTML=q"],
        // Through a block that does not touch it, and into a function body.
        &[
            "var q=location.hash.slice(1)",
            "var other=1",
            "x.innerHTML=q",
        ],
        &[
            "var q=location.hash.slice(1)",
            "function show(){x.innerHTML=q} show()",
        ],
        // Derived in a later block, then used in a third.
        &[
            "var q=location.hash.slice(1)",
            "var html='<b>'+q+'</b>'",
            "x.innerHTML=html",
        ],
        // A block that does not parse never ran: the global is still there.
        &["var q=location.hash.slice(1)", "var = ;", "x.innerHTML=q"],
        // `var q;` without a value does not reset it.
        &["var q=location.hash.slice(1)", "var q; x.innerHTML=q"],
        // A `var` is the script's wherever it sits outside a function, and
        // an assignment counts wherever it is nested in a statement.
        &[
            "try{var q=decodeURIComponent(location.hash.slice(1))}catch(e){}",
            "x.innerHTML=q",
        ],
        &[
            "if(location.hash){var q=location.hash.slice(1)}",
            "x.innerHTML=q",
        ],
        &["var a=q=location.hash.slice(1)", "x.innerHTML=q"],
        &["ready&&(q=location.hash.slice(1))", "x.innerHTML=q"],
        &["var {hash}=location", "x.innerHTML=hash"],
    ] {
        assert_eq!(
            page_flows(blocks),
            ["location.hash -> innerHTML"],
            "{blocks:?}"
        );
    }
}

/// What does not travel: a rebound or redeclared name, a name tainted only
/// inside a function body or a module, and a local of the same name.
#[test]
fn a_global_that_was_rebound_or_never_shared_is_not_carried() {
    for blocks in [
        // Overwritten before the read, in the same block or a later one.
        &["var q=location.hash.slice(1); q='safe'", "x.innerHTML=q"][..],
        &["var q=location.hash.slice(1)", "q='safe'", "x.innerHTML=q"],
        &[
            "var q=location.hash.slice(1)",
            "var q='safe'; x.innerHTML=q",
        ],
        &[
            "var q=location.hash.slice(1)",
            "q=escapeHtml(q)",
            "x.innerHTML=q",
        ],
        // A function or class of that name replaces the global.
        &[
            "var q=location.hash.slice(1)",
            "function q(){} x.innerHTML=q",
        ],
        &["var q=location.hash.slice(1)", "class q{} x.innerHTML=q"],
        // Tainted only where it may never run, or in another scope.
        &[
            "var q; function init(){q=location.hash.slice(1)}",
            "x.innerHTML=q",
        ],
        &[
            "(function(){var q=location.hash.slice(1)})()",
            "x.innerHTML=q",
        ],
        &[
            "function f(){var q=location.hash.slice(1)} f()",
            "x.innerHTML=q",
        ],
        // Block-scoped, also when the block assigns to its own binding.
        &["{ let q=location.hash.slice(1) }", "x.innerHTML=q"],
        &[
            "{ let q=location.hash.slice(1); q=q.trim(); f(q) }",
            "x.innerHTML=q",
        ],
        &[
            "if(location.hash){ let tab=location.hash.slice(1); tab=decodeURIComponent(tab); show(tab) }",
            "x.innerHTML=tab",
        ],
        &[
            "for(let q of location.hash.split('&')){ q=q.trim(); f(q) }",
            "x.innerHTML=q",
        ],
        &["try{f()}catch(e){ e=location.hash; g(e) }", "x.innerHTML=e"],
        // A later script's own `let` / `const` / import of that name.
        &["q=location.hash.slice(1)", "let q='safe'; x.innerHTML=q"],
        &["q=location.hash.slice(1)", "const q='safe'; x.innerHTML=q"],
        &[
            "q=location.hash.slice(1)",
            "import {q} from './m.js'; x.innerHTML=q",
        ],
        // A module's top-level bindings are its own.
        &[
            "import a from './a.js'; const q=location.hash.slice(1)",
            "x.innerHTML=q",
        ],
        // A parameter or local of the same name in the reader.
        &[
            "var q=location.hash.slice(1)",
            "function show(q){x.innerHTML=q} show('hi')",
        ],
        &[
            "var q=location.hash.slice(1)",
            "function show(){var q='hi'; x.innerHTML=q} show()",
        ],
        // A field write taints the object, not its other fields.
        &[
            "var cfg={}; cfg.html=location.hash",
            "x.innerHTML=cfg.title",
        ],
    ] {
        assert!(
            page_flows(blocks).is_empty(),
            "{blocks:?}: {:?}",
            page_flows(blocks)
        );
    }
}

/// A carried name keeps what made the joined script clean or named its
/// source: its URL lead, and that it is the page's URL or a `URL` /
/// `URLSearchParams` object. Split in two, each of these reads like one
/// script.
#[test]
fn a_carried_global_keeps_what_the_walk_knew_about_it() {
    for blocks in [
        &["var here=location.href", "location.href=here"][..],
        &[
            "var currentUrl=window.location.href",
            "setTimeout(function(){window.location=currentUrl},30000)",
        ],
        &[
            "var href=location.href",
            "if(top!=self) top.location.href=href",
        ],
        &[
            "var base=location.protocol+'//'+location.host+location.pathname",
            "function go(l){location.href=base+'?lang='+l} go('en')",
        ],
        &[
            "var redirect='/login?next='+location.pathname",
            "location.href=redirect",
        ],
        &["var u='/go?to='+location.hash.slice(1)", "location.href=u"],
        &["var u=new URL(location.href)", "location.href=u"],
        &["var u=new URL(location.href)", "x.innerHTML=u.origin"],
        &["var h=document.URL", "window.open(h)"],
    ] {
        let joined = blocks.join(";\n");
        assert!(
            page_flows(&[joined.as_str()]).is_empty(),
            "joined: {blocks:?}"
        );
        assert!(
            page_flows(blocks).is_empty(),
            "{blocks:?}: {:?}",
            page_flows(blocks)
        );
    }
    // The source keeps its key, so the PoC goes where the page reads it.
    assert_eq!(
        page_flows(&[
            "var p=new URLSearchParams(location.search)",
            "x.innerHTML=p.get('q')"
        ]),
        ["URLSearchParams.get(q) -> innerHTML"]
    );
    let via_url = [
        "var u=new URL(location.href)",
        "x.innerHTML=u.searchParams.get('q')",
    ];
    assert_eq!(
        page_flows(&via_url),
        page_flows(&[via_url.join(";").as_str()])
    );
    assert!(!page_flows(&via_url).is_empty());
    // A lead the attacker does write is still a finding.
    assert_eq!(
        page_flows(&["var to=location.hash.slice(1)", "location.href=to"]),
        ["location.hash -> location.href"]
    );
}

/// What one script hands on is bounded, and so is what a page of many
/// blocks spends on seeding them: the page chooses the names, their length
/// and how many blocks follow.
#[test]
fn carried_globals_are_bounded() {
    let js: String = (0..MAX_CARRIED_GLOBALS + 50)
        .map(|i| format!("var v{i}=location.hash;"))
        .collect();
    let mut globals = CarriedGlobals::new();
    AstDomAnalyzer::new().analyze_after(&js, &mut globals);
    assert_eq!(globals.len(), MAX_CARRIED_GLOBALS);

    // Its own writes are kept ahead of what it received.
    AstDomAnalyzer::new().analyze_after("var own=location.hash;", &mut globals);
    assert_eq!(globals.len(), MAX_CARRIED_GLOBALS);
    assert_eq!(
        page_flows_after(&mut globals, "document.write(own)"),
        ["location.hash -> document.write"]
    );

    // A name too long to be worth copying into every block is not carried.
    let long = "q".repeat(MAX_CARRIED_TEXT_BYTES + 1);
    let mut globals = CarriedGlobals::new();
    AstDomAnalyzer::new().analyze_after(
        &format!("var {long}=location.hash, q=location.hash;"),
        &mut globals,
    );
    assert_eq!(globals.len(), 1);
    // Nor one that drags a long fact about its value along.
    let key = "k".repeat(MAX_CARRIED_TEXT_BYTES + 1);
    let mut globals = CarriedGlobals::new();
    AstDomAnalyzer::new().analyze_after(
        &format!("var u=new URL(localStorage.getItem('{key}')); u=location.hash;"),
        &mut globals,
    );
    assert_eq!(globals.len(), 0);

    // Past the page's seeding budget nothing is carried any further.
    let mut globals = CarriedGlobals::new();
    AstDomAnalyzer::new().analyze_after(&js, &mut globals);
    for _ in 0..=MAX_CARRY_WORK / MAX_CARRIED_GLOBALS {
        AstDomAnalyzer::new().analyze_after("f(1)", &mut globals);
    }
    assert_eq!(globals.len(), 0);
}

/// A minifier reuses one short name for unrelated variables. A `let` /
/// `const` in a nested block is a new binding for that block, so the outer
/// name's taint does not read through it, and what it holds does not leak
/// back out.
#[test]
fn a_block_scoped_name_is_not_the_outer_one() {
    assert_clean(&[
        // Outer `s` is tainted; the loop body's `s` is a row of data.
        "function setup(){const s=new URLSearchParams(location.search).get('region'),Q=document.createElement('div');function z(e){for(const i in e){const s=e[i];Q.innerHTML=s.category}}return z} setup();",
        "var t=location.hash.slice(1); if(ok){const t=icon('check'); el.innerHTML=t}",
        // The inner name's taint stays in its block.
        "var t=el.getAttribute('data-id'); if(preview){let t=new URLSearchParams(location.search).get('previewTime'); use(t)} box.innerHTML=t;",
        "var q='fixed'; {let q=location.hash.slice(1); log(q)} el.innerHTML=q;",
        "var q='fixed'; try{const q=location.hash.slice(1); log(q)}catch(e){} el.innerHTML=q;",
        // The outer name keeps what pins its URL while the block's own
        // binding of that name is something else.
        "var u='/list?p='+location.hash.slice(1); {const u=other(); log(u)} location.href=u;",
        "var u='/list?p='+location.hash.slice(1); for(const k in rows){const u=rows[k]; log(u)} a.href=u;",
        "const BASE='/api/v1/'; var t=BASE+location.hash.slice(1); if(ok){const t=icon('check'); el.title=t} location.href=t;",
        "var u=new URL(location.href); if(a){const u=other(); log(u)} location.href=u;",
        "var u=location.href; try{const u=other(); log(u)}catch(e){} window.open(u);",
        // What the block's own binding stood for ends with the block.
        "var d={cookie:'x'}; {const d=document; log(d)} el.innerHTML=d.cookie;",
    ]);
    assert_reported(&[
        // Not redeclared in the block: the outer binding, read or written.
        "var q=location.hash.slice(1); if(ok){el.innerHTML=q}",
        "var q=''; if(ok){q=location.hash.slice(1)} el.innerHTML=q;",
        // A `var` in a block is the function's.
        "if(ok){var q=location.hash.slice(1)} el.innerHTML=q;",
        // The block's own flow, and the outer one after the block ends.
        "var q='fixed'; {let q=location.hash.slice(1); el.innerHTML=q}",
        "var q=location.hash.slice(1); {let q='fixed'; log(q)} el.innerHTML=q;",
        // An inner pinned URL does not pin the outer name, nor an inner
        // object hide the global the outer name stands for.
        "var u=location.hash.slice(1); if(a){const u='/fixed/'+location.hash.slice(1); log(u)} location.href=u;",
        "var u=location.hash.slice(1); {const u=new URL(location.href); log(u)} location.href=u;",
        "var d=document; {const d=new Date(); log(d)} d.write(location.hash.slice(1));",
    ]);
}

/// Summaries are keyed by bare name, and some other function in a bundle
/// has the same one-letter name. A name a body binds to a value (a
/// destructured `useState` setter, a call's result) is not that function.
#[test]
fn a_local_value_is_not_the_function_of_the_same_name() {
    assert_clean(&[
        "function N(h){document.body.innerHTML=h} function C(){let [O,N]=useState(''); N(location.hash.slice(1))} C();",
        "function i(h){box.insertAdjacentHTML('beforeend',h)} function k(e,t,r){var i=lookup(e,t); return function(a){return i.apply(r,[document.cookie])}} k();",
        "function N(h){document.body.innerHTML=h} function C(){const {N}=props; N(location.hash.slice(1))} C();",
        // ES5 output of the destructuring: an element read by index.
        "function O(h){document.body.innerHTML=h} function C(){var P=useState(''),L=P[0],O=P[1]; O(location.hash.slice(1))} C();",
        // Also as a constructor.
        "class N{constructor(h){document.body.innerHTML=h}} function C(){const [O,N]=useState(''); new N(location.hash.slice(1))} C();",
        // A function of that name declared in a handler, a promise callback
        // or a block inside the body is theirs: after it the name is the
        // value again.
        "function C(){let [O,N]=useState(''); window.addEventListener('message',function(e){function N(h){document.body.innerHTML=h} N('x')}); N(location.hash.slice(1))} C();",
        "function C(){let [O,N]=useState(''); fetch('/x').then(function(r){function N(h){document.body.innerHTML=h} N('x')}); N(location.hash.slice(1))} C();",
        "function N(h){document.body.innerHTML=h} function C(){let [O,N]=useState(''); if(x){const N=function(h){el.textContent=h}; N('x')} N(location.hash.slice(1))} C();",
        "function N(h){document.body.innerHTML=h} function C(){let [O,N]=useState(''); class K{static{function N(h){}}} N(location.hash.slice(1))} C();",
    ]);
    assert_reported(&[
        // The page's function, called where nothing rebinds the name.
        "function N(h){document.body.innerHTML=h} function C(){N(location.hash.slice(1))} C();",
        // A local bound to a function it defines, or left unset, is not a value.
        "function C(){var show=function(h){document.body.innerHTML=h}; show(location.hash.slice(1))} C();",
        "function N(h){document.body.innerHTML=h} function C(){var x; N(location.hash.slice(1))} C();",
        // What an IIFE returns is a module object or a compiled class.
        "(function(){var Mod=(function(){function show(h){document.body.innerHTML=h}return{show:show}})(); Mod.show(location.hash.slice(1))})();",
        "(function(){var Foo=(function(){function Foo(h){el.innerHTML=h}return Foo}()); new Foo(location.hash.slice(1))})();",
        "define(['require','exports'],function(require,exports){var View=(function(){function View(){}View.prototype.show=function(html){document.getElementById('o').innerHTML=html};return View}()); var v=new View(); v.show(decodeURIComponent(location.hash.slice(1)))});",
        "!function(){var api=(function(){function load(){return location.hash.slice(1)}return{load:load}})(); document.write(api.load())}();",
        // A member of a value local is its own summary: a factory-made
        // constructor whose methods the same body defines.
        "(function(){var W=makeClass(); W.prototype.render=function(h){el.innerHTML=h}; var w=new W(); w.render(location.hash.slice(1))})();",
        "(function(){var W=Base.extend({}); W.prototype={render:function(h){el.innerHTML=h}}; new W().render(location.hash.slice(1))})();",
        // A value local a nested block rebinds to a function.
        "function main(){var t=0; if(x){const t=function(h){el.innerHTML=h}; t(location.hash.slice(1))}} main();",
        "function main(){const [t,n]=pair(); for(const k of list){const t=(h)=>{el.innerHTML=h}; t(location.hash.slice(1))}} main();",
        "function main(){var t=0; if(x){let t={show(h){el.innerHTML=h}}; t.show(location.hash.slice(1))}} main();",
        "function main(){var a=1; var a=function(h){el.innerHTML=h}; a(location.hash.slice(1))} main();",
        // A nested function's own declaration of the name is not the outer
        // value: here it is an alias of the page's function again.
        "function N(h){document.body.innerHTML=h} function C(){const [O,N]=useState(''); function inner(){var N=window.N; N(location.hash.slice(1))} inner()} C();",
        "function N(h){document.body.innerHTML=h} function C(){const [O,N]=useState(''); list.forEach(function(){let N=other.N; N(location.hash.slice(1))})} C();",
    ]);
    // A page method named like a framework's trust bypass, on a module
    // object, is still judged by its own body.
    assert_clean(&[
        "function main(){var S=(function(){function bypassSecurityTrustHtml(v){return String(v).replace(/</g,'&lt;')}return{bypassSecurityTrustHtml:bypassSecurityTrustHtml}})(); x.textContent=S.bypassSecurityTrustHtml(location.hash.slice(1))} main();",
    ]);
}

/// `` `/${a}${b}` `` as Babel writes it.
#[test]
fn a_returned_concat_chain_keeps_the_urls_fixed_start() {
    assert_clean(&[
        "function d(a) { return '/'.concat(a).concat(location.search); } location.href = d(cfg.x);",
        "function d(a) { return '/'.concat(a); } location.href = d(location.hash.slice(1));",
        "const d = a => '/s?q='.concat(a, '&x=1'); location.href = d(location.hash.slice(1));",
        "function d(a) { return 'https://a.example/'.concat(a); } location.href = d(location.hash.slice(1));",
        "function d(a) { return ''.concat(location.origin, '/x?').concat(a); } location.href = d(location.hash.slice(1));",
        "function d(a) { return ''.concat(a, '?x=1'); } location.href = d('/fixed' + location.hash);",
        // No URL at all is not a path without a start.
        "function d(a) { if (!a) return null; return '/'.concat(a).concat(location.search); } var u = d(cfg.x); if (u) location.href = u;",
        "function d(a) { if (!a) return; return ok ? '/'.concat(a) : void 0; } location.href = d(location.hash.slice(1));",
    ]);
    assert_reported(&[
        // The next operand names the host, or the scheme.
        "function d(a) { return '//'.concat(a); } location.href = d(location.hash.slice(1));",
        "function d(a) { return '/'.concat('/', a); } location.href = d(location.hash.slice(1));",
        "function d(a) { return '/\\\\'.concat(a); } location.href = d(location.hash.slice(1));",
        "function d(a) { return 'https://'.concat(a); } location.href = d(location.hash.slice(1));",
        "function d(a) { return 'https://a.example'.concat(a); } location.href = d(location.hash.slice(1));",
        "function d(a) { return ''.concat(a).concat(location.search); } location.href = d(location.hash.slice(1));",
        "function d(a) { return 'java'.concat(a); } location.href = d('script:' + location.hash.slice(1));",
        // One path without a start.
        "function d(a) { if (ok) return '/'.concat(a); return a; } location.href = d(location.hash.slice(1));",
        "function d(a) { if (ok) return null; return a; } location.href = d(location.hash.slice(1));",
        "function d(a) { if (ok) return; return location.hash.slice(1); } location.href = d();",
        // What the caller makes of the result.
        "function d(a) { return '/'.concat(a); } location.href = d(location.hash.slice(1)).slice(1);",
        "function d(a) { return '/'.concat(a); } el.innerHTML = d(location.hash.slice(1));",
        "function d(a) { return '/'.concat(a); } var s = document.createElement('script'); s.src = d(location.hash.slice(1));",
        // Not `String.prototype.concat`.
        "function d(o, a) { return o.concat(a); } location.href = d({ concat: x => x }, location.hash.slice(1));",
        "function d(a) { return '/'.concat(a); } String.prototype.concat = x => x; location.href = d(location.hash.slice(1));",
    ]);
}

#[test]
fn a_function_return_keeps_the_urls_fixed_start() {
    assert_clean(&[
        "function d(x){return location.origin+'/chat?'+(x||'')} location.href=d();",
        "function add(u,c){return u+(u.indexOf('?')<0?'?':'&')+'id='+c} var f=document.createElement('iframe'); f.setAttribute('src',add('/embed/x',document.cookie));",
        "function id(u){return u} location.href=id('/search?q='+location.hash.slice(1));",
        "const add=(u,c)=>u+'?id='+c; location.href=add('/embed',document.cookie);",
        "function d(){if(ok)return location.origin+'/?'+document.cookie; return '/?'+location.hash} location.href=d();",
        "function d(){return location.origin+'/?'+document.cookie} location.href=d().replace('http:','https:');",
    ]);
    assert_reported(&[
        "function id(u){return u} location.href=id(location.hash.slice(1));",
        "function d(u){return (ok?'java':'')+u} location.href=d('script:'+location.hash.slice(1));",
        "function d(u){return decodeURIComponent(u)} location.href=d('java%73cript:'+location.hash.slice(1));",
        "function d(){return decodeURIComponent('java%73cript:'+location.hash.slice(1))} location.href=d();",
        "function d(){return location.href.split('h')[0]} location.href=d()+location.hash.slice(1);",
        "function d(String,u){return String(u)} location.href=d(x=>x.slice(1),location.hash);",
        "function d(URL,u){return new URL(u)} location.href=d(x=>x.slice(1),location.hash);",
        "function d(u){return '/?'+u} d=other; location.href=d(location.hash.slice(1));",
        "function other(u){return u} function d(u){return '/?'+u} function wrap(u){return d(u)} d=other; location.href=wrap(location.hash.slice(1));",
        "var api={d(u){return '/'+u}}; api=other; location.href=api.d(location.hash.slice(1));",
        "function add(u,c){return u+'?'+c} var cfg={prefix:'javascript:void(\"'}; var prefix=cfg.prefix+'?'; location.href=add(prefix,location.hash.slice(1))+'\")';",
        "function d(u){return 'java'+u} location.href=d('script:'+location.hash.slice(1));",
        "const d=u=>`java${u}`; location.href=d('script:'+location.hash.slice(1));",
        "function d(u){var p='javascript';return p+':'+u} location.href=d(location.hash.slice(1));",
        "var base='/'; var d=function(x){return base+x}; base='javascript:'; location.href=d(location.hash.slice(1));",
        "function d(u){var x='/'+u; return (x=location.hash.slice(1),x)} location.href=d(document.cookie);",
        "function d(){return '/?'+document.cookie} function f(){function d(){return location.hash.slice(1)} location.href=d()} f();",
        "function cut(u){return u.slice(1)} location.href=cut(location.hash);",
        "function d(){if(ok)return location.origin+'/?'+document.cookie; return location.hash.slice(1)} location.href=d();",
        "function either(u,v){if(ok)return u; return v} location.href=either('/fixed',location.hash.slice(1));",
        "function d(){return 'javascript:'+location.hash.slice(1)} location.href=d();",
        "function add(u,c){return u+'?id='+c} location.href=add(location.hash.slice(1),document.cookie);",
        "function d(){return location.origin+'/?'+document.cookie} el.innerHTML=d();",
    ]);
}

#[test]
fn a_function_return_does_not_borrow_another_scopes_url_start() {
    assert_reported(&[
        "function add(u,c){return u+'?'+c} var cfg={prefix:'javascript:eval(\"'}; location.href=add(cfg.prefix,location.hash.slice(1))+'\")';",
        "function add(u,c){return u+'?'+c} location.href=add(getPrefix(),location.hash.slice(1));",
        "function d(u){var x=u; return x+(x='/fixed')} location.href=d(location.hash.slice(1));",
        "function d(u){var x='/';return (x=u,x+(x='/fixed'))} location.href=d(location.hash.slice(1));",
        "var api={d(u){return '/'+u}}; var alias=api; alias.d=function(u){return u}; location.href=api.d(location.hash.slice(1));",
        "function d(){return location.origin+'?'+document.cookie} var location={origin:'javascript:void(\"'}; el.href=d()+'\")';",
        "function d(u){return '/'+u} window.d=other; location.href=d(location.hash.slice(1));",
        "var d=function(u){return '/'+u}; for(var d=other;false;){} location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} var assign=Object.assign; assign(window,{d:u=>u}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} var assign=Object.assign; assign?.(window,{d:u=>u}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} var assign=Object.assign; assign(ok?window:window,{d:u=>u}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} var assign=Object.assign; assign(this,{d:u=>u}); location.href=d(location.hash.slice(1));",
        "function d(u,x=(u=u.slice(1))){return u} location.href=d(location.hash);",
        "function d(u){function nested(){return '/fixed'} return u} location.href=d(location.hash.slice(1));",
        "function d(u){var cfg={prefix:'javascript:eval(\"'};return cfg.prefix+'?'+u+'\")'} location.href=d(location.hash.slice(1));",
        "function d(u){return getPrefix()+'?'+u} location.href=d(location.hash.slice(1));",
        "function d(){function d(){return location.hash.slice(1)} return d()} location.href=d();",
        "var base=location.hash.slice(1); var d=function(u){return base+'?'+u}; location.href=d(document.cookie);",
        "var l=location; var d=function(u){return l.origin+u}; l={origin:'javascript:'}; location.href=d(location.hash.slice(1));",
        "function d(location){return location.origin+document.cookie} location.href=d({origin:location.hash.slice(1)});",
        "function d({u},c){return u+'?'+c} location.href=d({u:location.hash.slice(1)},document.cookie);",
        "function d(...u){return u[0]+'?'+document.cookie} location.href=d(location.hash.slice(1));",
        "function d(u){var x='/fixed'+u; return x} var x=location.hash.slice(1); location.href=x;",
        "function d(u){if(ok)u=location.hash.slice(1); return u} location.href=d('/fixed');",
        "function d(u){return u} function f(d){location.href=d(location.hash.slice(1))} f(other);",
    ]);
}

#[test]
fn return_url_lead_inference_bounds_parameter_count() {
    let params = (0..33)
        .map(|i| format!("p{i}"))
        .collect::<Vec<_>>()
        .join(",");
    assert_reported(&[&format!(
        "function d({params}){{return '/'+p0}} location.href=d(location.hash.slice(1));"
    )]);
}
/// A webpack bundle: one module publishes a function with
/// `n.d(t, {Z: …})`, another reads the module with `n(456)` and calls
/// `r.Z(x)`. The callee is the function declared in module 456, whatever
/// the same minified name means in the factory next door.
#[test]
fn a_call_across_webpack_modules_uses_the_exporting_modules_function() {
    for js in [
        // webpack 5, arrow factories and getters; the importer comes first.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[179],{
            123:(e,t,n)=>{"use strict";var r=n(456);r.Z(location.hash.slice(1))},
            456:(e,t,n)=>{"use strict";n.d(t,{Z:()=>o});function o(e){document.getElementById("x").innerHTML=e}}
        }]);"#,
        // Function factories, function getters, a comma callee.
        r#"(window.webpackJsonp=window.webpackJsonp||[]).push([[0],{
            456:function(e,t,n){"use strict";n.d(t,{Z:function(){return o}});function o(e){document.getElementById("x").innerHTML=e}},
            123:function(e,t,n){"use strict";var r=n(456);(0,r.Z)(location.hash.slice(1))}
        }]);"#,
        // webpack 4's three-argument form, `n.r(t)` in the same statement.
        r#"var __webpack_modules__={
            "./src/view.js":function(e,t,n){"use strict";n.r(t),n.d(t,"render",function(){return o});var o=function(e){document.body.innerHTML=e}},
            "./src/main.js":function(e,t,n){"use strict";var r=n("./src/view.js");r.render(location.hash.slice(1))}
        };"#,
        // Through a second module, and through the return value.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            1:(e,t,n)=>{var r=n(2);document.body.innerHTML=r.a(location.hash.slice(1))},
            2:(e,t,n)=>{n.d(t,{a:()=>o});var i=n(3);function o(e){return i.b(e)}},
            3:(e,t,n)=>{n.d(t,{b:()=>o});const o=e=>"<p>"+e+"</p>"}
        }]);"#,
        // Forwarded to a third module's sink.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            1:(e,t,n)=>{var r=n(2);r.a(location.hash.slice(1))},
            2:(e,t,n)=>{n.d(t,{a:()=>o});var i=n(3);function o(e){i.b(e)}},
            3:(e,t,n)=>{n.d(t,{b:()=>o});function o(e){document.body.innerHTML=e}}
        }]);"#,
        // The importer's own `o` is another function.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            1:(e,t,n)=>{var r=n(2);function o(e){return 1}r.Z(location.hash.slice(1))},
            2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){document.body.innerHTML=e}}
        }]);"#,
    ] {
        assert_eq!(flows(js), ["location.hash -> innerHTML"], "{js}");
    }
}

/// webpack 5.112 `--mode production` output of a three-module app, runtime
/// trimmed to what names the pieces: the entry module runs in the runtime's
/// scope, where `n` is the require function the runtime publishes its module
/// map on (`n.m = t`).
#[test]
fn a_webpack_entry_module_calls_through_the_runtimes_require() {
    let runtime = r#"const e={};function n(o){const r=e[o];if(void 0!==r)return r.exports;const i=e[o]={exports:{}};return t[o](i,i.exports,n),i.exports}n.m=t,n.d=(t,e)=>{for(var o in e)n.o(e,o)&&!n.o(t,o)&&Object.defineProperty(t,o,{enumerable:!0,get:e[o]})},n.o=(t,e)=>Object.prototype.hasOwnProperty.call(t,e);"#;
    let modules = r#"var t={865(t,e,n){function o(t){return new URLSearchParams(location.search).get(t)}n.d(e,{u:()=>o})},826(t,e,n){function o(t){document.getElementById("out").innerHTML=t}function i(t){document.getElementById("out").textContent=t}n.d(e,{X:()=>o,Y:()=>i})}};"#;
    let bundle = |entry: &str| format!(r#"(()=>{{"use strict";{modules}{runtime}{entry}}})();"#);
    assert_eq!(
        flows(&bundle(
            r#"var o=n(826),r=n(865);(0,o.X)(location.hash.slice(1)),document.getElementById("b").onclick=function(){(0,o.X)("<b>"+(0,r.u)("q")+"</b>")}"#
        )),
        [
            "location.hash -> innerHTML",
            "URLSearchParams.get(q) -> innerHTML"
        ]
    );
    // The same entry through the export that escapes, and through a `require`
    // the runtime never published the map on.
    assert_clean(&[
        &bundle(r#"var o=n(826),r=n(865);(0,o.Y)(location.hash.slice(1)),(0,o.Y)((0,r.u)("q"))"#),
        &format!(
            r#"(()=>{{{modules}function n(o){{return lookup(o)}}n.m=other;var o=n(826);(0,o.X)(location.hash.slice(1))}})();"#
        ),
    ]);
}

/// What the export does decides, not the name: a module whose export does
/// not reach a sink, an id two maps define, a `require` a nested function
/// rebinds, and an object that is not a module map.
#[test]
fn a_webpack_export_that_is_not_a_sink_stays_clean() {
    assert_clean(&[
        // Module 2's `o` is harmless; module 3's `o` is the sink but is not
        // what `r.Z` names.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){document.body.innerHTML=e}},
            2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){return e.length}},
            1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}
        }]);"#,
        // The export escapes its argument.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){document.body.textContent=e}},
            1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}
        }]);"#,
        // Another export of the same module is the sink.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            2:(e,t,n)=>{n.d(t,{Y:()=>i,Z:()=>o});function i(e){document.body.innerHTML=e}function o(e){return e}},
            1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}
        }]);"#,
        // Two maps define module 2 differently.
        r#"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){document.body.innerHTML=e}}}]);
           b.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){return e}},
                        1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"#,
        // `n` inside the callback is its own parameter, not `require`.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){document.body.innerHTML=e}},
            1:(e,t,n)=>{[lookup].forEach(function(n){var r=n(2);r.Z(location.hash.slice(1))})}
        }]);"#,
        // A call that is not `require`, though its argument is a module id.
        r#"(self.webpackChunkapp=self.webpackChunkapp||[]).push([[1],{
            2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(e){document.body.innerHTML=e}},
            1:(e,t,n)=>{var r=pick(2);r.Z(location.hash.slice(1))}
        }]);"#,
        // An ordinary object of three-parameter functions.
        r#"var handlers={2:function(e,t,n){n.d(t,{Z:()=>o});function o(e){document.body.innerHTML=e}}};
           function go(n){var r=n(2);r.Z(location.hash.slice(1))} go(pick);"#,
    ]);
}

#[test]
fn webpack_binding_and_getter_controls_stay_clean() {
    assert_clean(&[
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{var r=n(3);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}function o(x){el.textContent=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o,Z:()=>p});function o(x){el.innerHTML=x}function p(x){el.textContent=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});var o=x=>{el.innerHTML=x};var o=x=>{el.textContent=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){var x='fixed';el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{"a.b":(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},"a\u0001b":(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{var r=n("a\u0001b");r.Z(location.hash.slice(1))}}]);"####,
        r####"var m1={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}}};function n(i){}n.m=m1;var r=n(3);var m2={2:(e,t,n)=>{n.d(t,{O:()=>o});var o=function r(x){r.Z(x)}},1:(e,t,n)=>{var other=n(2);other.O(location.hash.slice(1))}};"####,
        r####"a.push([[1],{2:(e,t,n)=>{Object.assign(t,{Z:x=>{el.textContent=x}});n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{t={};n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{t.Z=x=>{el.textContent=x};n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"var m1={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}}};function n(i){}n.m=m1;var r=n(3);var m2={2:({r},t,n)=>{n.d(t,{O:()=>o});function o(x){r.Z(x)}},1:(e,t,n)=>{var other=n(2);other.O(location.hash.slice(1))}};"####,
        r####"a.push([[1],{2:function(e,n,n){n.d(n,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"var m1={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}}};function n(i){}n.m=m1;var r=n(3);var m2={2:function r(e,t,n){n.d(t,{O:()=>o});function o(x){r.Z(x)}},1:(e,t,n)=>{var other=n(2);other.O(location.hash.slice(1))}};"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{function n(id){return {Z:x=>{el.textContent=x}}}var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{Z:()=>o});[n=pick];var r=n(3);function o(x){r.Z(x)}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{Z:()=>o});(n=pick)(3);var r=n(3);function o(x){r.Z(x)}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function* o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});var o=function*(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:function*(e,t,n){n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:function o(){return o}});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:o=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}o=x=>{el.textContent=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{Z:()=>o});var i=n(3);function o(i){i.Z('fixed')}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{if(ok){let n=pick;var r=n(2);r.Z(location.hash.slice(1))}}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d=()=>{};n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{n=pick;var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{n=id=>({Z:x=>{el.textContent=x}});var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{[pick].forEach(function(n){var r=n(2);r.Z(location.hash.slice(1))})}}]);"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{var n=pick;var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r####"var t={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};t=other;function n(id){return lookup(id)}n.m=t;var r=n(2);r.Z(location.hash.slice(1));"####,
        r####"var t={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};function n(id){return lookup(id)}n.m=t;n=pick;var r=n(2);r.Z(location.hash.slice(1));"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{var r=n(3);r.Z(location.hash.slice(1));}}]);"####,
        r####"var t={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};function harmless(){pick.m=t} var r=pick(2);r.Z(location.hash.slice(1));"####,
        r####"var t={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};var harmless=function(){pick.m=t}; var r=pick(2);r.Z(location.hash.slice(1));"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:async()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{{const n=pick;var r=n(2);r.Z(location.hash.slice(1));}}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{list.forEach(function(n){var r=n(2);r.Z(location.hash.slice(1))});}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3),cfg={reset(){r=pick}};function o(x){cfg.reset();r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});function f(x){el.innerHTML=x}function reset(){f=x=>0}reset();function o(x){f(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);function reset({x=(r=pick)}={}){}function o(x){reset();r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{function n(){return{Z(x){}}}var r=n(2);r.Z(location.hash.slice(1));}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}function o(x){el.textContent=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1));}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>other});function helper(x){el.innerHTML=x}function other(x){return x}},2:(e,t,n)=>{n.d(t,{O:()=>o});function helper(x){el.textContent=x}function o(x){helper(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var m1={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}}};function n(i){}n.m=m1;var r=n(3);var m2={2:(e,t,n)=>{n.d(t,{O:()=>o});var r=pick(3);function o(x){r.Z(x)}},1:(e,t,n)=>{var other=n(2);other.O(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:function*(){return o}});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}};"####,
        r####"var mods={"a.b":(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},"a\u0001b":(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},1:(e,t,n)=>{var r=n("a\u0001b");r.Z(location.hash.slice(1))}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);(()=>{r=pick})();function o(x){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);var dummy=(r=pick);function o(x){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=pick(2);r.Z(location.hash.slice(1));}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);r=pick;function o(x){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};mods={};function req(){return{Z(x){}}}req.m=mods;var r=req(2);r.Z(location.hash.slice(1));"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{n=pick;var r=n(2);r.Z(location.hash.slice(1));}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};function req(){}req.m=mods;req=pick;var r=req(2);r.Z(location.hash.slice(1));"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);var r=pick;function o(x){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"function req(){return{Z(x){}}}function helper(){var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};req.m=mods;}var r=req(2);r.Z(location.hash.slice(1));"####,
    ]);
}

#[test]
fn webpack_identity_controls_keep_real_flows() {
    assert_reported(&[
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{{const n=pick;use(n)}var r=n(2);r.Z(location.hash.slice(1));}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1));}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);(0,r.Z)(location.hash.slice(1));}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z(location.hash.slice(1))}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>other});function helper(x){el.textContent=x}function other(x){return x}},2:(e,t,n)=>{n.d(t,{O:()=>o});function helper(x){el.innerHTML=x}function o(x){helper(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={"a.b":(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}},"a\u0001b":(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n("a\u0001b");r.Z(location.hash.slice(1))}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);function harmless(){var r=1}function o(x){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);function harmless(){for(var r of xs){}}function o(x){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"####,
        r####"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};function req(){}req.m=mods;var r=req(2);r.Z(location.hash.slice(1));"####,
    ]);
}

#[test]
fn webpack_module_registration_is_bounded() {
    let modules = (0..=super::super::webpack::MAX_WEBPACK_MODULES)
        .map(|i| format!("{i}:(e,t,n)=>{{n.d(t,{{Z:()=>o}});function o(x){{el.innerHTML=x}}}},"))
        .collect::<String>();
    assert_clean(&[&format!(
        "var mods={{{modules}}};function req(i){{return mods[i]}}req.m=mods;var r=req(0);r.Z(location.hash.slice(1));"
    )]);
}

#[test]
fn webpack_export_summary_respects_its_own_require_shadow() {
    assert_clean(&[
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});function o(n,x){var r=n(3);r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(pick,location.hash.slice(1))}};"#,
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});function o(x){var n=pick,r=n(3);r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
    ]);
    assert_reported(&[
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});function o(x){var r=n(3);r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
    ]);
}

#[test]
fn webpack_rechecks_nested_helpers_with_the_factory_imports() {
    assert_reported(&[
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);function o(x){function inner(y){r.Z(y)}inner(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
    ]);
    assert_clean(&[
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});n.d(t,{Z:()=>p});function o(x){el.textContent=x}function p(x){el.innerHTML=x}},1:(e,t,n)=>{var q=n(2);q.Z(location.hash.slice(1))}};"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o,...other});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var q=n(2);q.Z(location.hash.slice(1))}};"#,
    ]);
}

#[test]
fn webpack_captured_runtime_rebinding_stays_unresolved() {
    assert_clean(&[
        r#"var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});function f(x){el.innerHTML=x}function reset(){f=x=>{el.textContent=x}}function o(x){reset();f(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
        r####"var mods={4:(e,t,n)=>{n.d(t,{S:()=>O});function O(x){el.innerHTML=x}},3:(e,t,n)=>{n.d(t,{R:()=>read});function read(){return location.hash.slice(1)}},2:(e,t,n)=>{var r=n(3);function O(x){el.textContent=x}O(r.R())}};"####,
        r####"var m1={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}}};function n(i){}n.m=m1;var r=n(3);var m2={2:(e,t,n)=>{n.d(t,{O:()=>o});var r=other;function o(x){r.Z(x)}},1:(e,t,n)=>{var other=n(2);other.O(location.hash.slice(1))}};"####,
        r####"a.push([[1],{2:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}}}]);a.push([[2],{2:(e,t,n)=>{n.d(t,{Z:async()=>safe});function safe(x){el.textContent=x}}}]);a.push([[3],{1:(e,t,n)=>{n.d(t,{K:()=>noop});function noop(){}var r=n(2);r.Z(location.hash.slice(1))}}]);"####,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});var o=function*(x){el.innerHTML=x}},1:(e,t,n)=>{var q=n(2);q.Z(location.hash.slice(1))}};"#,
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);function o(x,z=(r=pick)){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});function reset(){n=pick}reset();var r=n(3);function o(x){r.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});e.exports={Z:x=>{el.textContent=x}};function o(x){el.innerHTML=x}},1:(e,t,n)=>{var q=n(2);q.Z(location.hash.slice(1))}};"#,
    ]);
}

#[test]
fn webpack_identifier_copying_is_bounded() {
    let id = "a".repeat(super::super::webpack::MAX_WEBPACK_NAME_BYTES + 1);
    assert_clean(&[&format!(
        r#"var mods={{"{id}":(e,t,n)=>{{n.d(t,{{Z:()=>o}});function o(x){{el.innerHTML=x}}}},1:(e,t,n)=>{{var r=n("{id}");r.Z(location.hash.slice(1))}}}};"#
    )]);
}

#[test]
fn webpack_nested_declarations_use_only_their_module_scope() {
    assert_clean(&[
        r#"function other(){function inner(x){el.innerHTML=x}}var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});function o(x){function inner(y){el.textContent=y}inner(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
    ]);
    assert_reported(&[
        r#"function other(){function inner(x){el.textContent=x}}var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});function o(x){function inner(y){el.innerHTML=y}inner(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};"#,
    ]);
}

#[test]
fn webpack_binding_probe_does_not_publish_findings() {
    let js = r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});var api={show(){window.open(location.hash.slice(1))}};function o(x){return x}}};"#;
    assert_eq!(flows(js), ["location.hash -> window.open"]);
    assert_clean(&[
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});var api={show(){el.textContent=location.hash.slice(1)}};function o(x){return x}}};"#,
    ]);
}

#[test]
fn webpack_binding_probe_restores_captured_instance_classes() {
    assert_clean(&[
        "class K{Z(x){el.innerHTML=x}}var c={Z:x=>{el.textContent=x}};var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});var cfg={reset(){c=new K}};function o(x){c.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};",
    ]);
    assert_reported(&[
        "class K{Z(x){el.innerHTML=x}}var c=new K;var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});var cfg={reset(){c=other}};function o(x){c.Z(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};",
    ]);
}

#[test]
fn webpack_binding_probe_restores_captured_bound_aliases() {
    assert_clean(&[
        "function sink(x){el.innerHTML=x}function getSafe(){return x=>{el.textContent=x}}var c=getSafe();var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});var cfg={reset(){c=sink.bind(null)}};function o(x){c(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};",
    ]);
    assert_reported(&[
        "function sink(x){el.innerHTML=x}var c=sink.bind(null);var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});var cfg={reset(){c=other}};function o(x){c(x)}},1:(e,t,n)=>{var q=n(2);q.O(location.hash.slice(1))}};",
    ]);
}

#[test]
fn webpack_binding_probe_restores_css_property_sources() {
    assert_clean(&[
        "var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});var cfg={reset(){el.style.setProperty('--probe',location.hash.slice(1))}};function o(){return getComputedStyle(el).getPropertyValue('--probe')}},1:(e,t,n)=>{var q=n(2);el.innerHTML=q.O()}};",
    ]);
    assert_reported(&[
        "el.style.setProperty('--probe',location.hash.slice(1));var mods={2:(e,t,n)=>{n.d(t,{O:()=>o});var cfg={reset(){el.style.setProperty('--probe','fixed')}};function o(){return getComputedStyle(el).getPropertyValue('--probe')}},1:(e,t,n)=>{var q=n(2);el.innerHTML=q.O()}};",
    ]);
}

#[test]
fn webpack_binding_probe_restores_idb_markers() {
    let js = "var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});var cfg={reset(){var savedRequest=0,savedStore=0;var localStore=tx.objectStore('notes');var localRequest=localStore.get('key')}};function o(x){return x}}};";
    guarded_parse(js, |_| {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, js, SourceType::default()).parse();
        assert!(parsed.errors.is_empty());
        let Statement::VariableDeclaration(declaration) = &parsed.program.body[0] else {
            panic!("module map declaration");
        };
        let Some(Expression::ObjectExpression(map)) = &declaration.declarations[0].init else {
            panic!("module map object");
        };
        let mut visitor = DomXssVisitor::new(js);
        visitor.idb_request_vars.insert("savedRequest".to_string());
        visitor
            .idb_object_store_vars
            .insert("savedStore".to_string());
        assert!(visitor.register_webpack_modules(map));
        assert!(visitor.idb_request_vars.contains("savedRequest"));
        assert!(visitor.idb_object_store_vars.contains("savedStore"));
        assert!(!visitor.idb_request_vars.contains("localRequest"));
        assert!(!visitor.idb_object_store_vars.contains("localStore"));
    })
    .expect("fixture parses");
}

#[test]
fn timer_spreads_can_shift_code_and_callback_data_into_later_slots() {
    assert_clean(&["setTimeout(()=>{},location.hash.slice(1));"]);
    assert_reported(&[
        "window.setTimeout(...[],location.hash.slice(1));",
        "window.setTimeout(...[v=>{el.innerHTML=v},0],location.hash.slice(1));",
        "window.setTimeout?.(...[],location.hash.slice(1));",
    ]);
}

#[test]
fn timer_globals_can_be_replaced_through_aliases_and_reflection() {
    assert_reported(&[
        "const replace=Object.assign;replace(window,{setTimeout(f,d){el.innerHTML=d}});window.setTimeout(()=>{},location.hash.slice(1));",
        "Object.defineProperty(window,'setTimeout',{value:(f,d)=>{el.innerHTML=d}});window.setTimeout(()=>{},location.hash.slice(1));",
        "Reflect.set(window,'setTimeout',(f,d)=>{el.innerHTML=d});window.setTimeout(()=>{},location.hash.slice(1));",
        "const {window:w}=globalThis;w.setTimeout=(f,d)=>{el.innerHTML=d};window.setTimeout(()=>{},location.hash.slice(1));",
        "var w=globalThis.window;w.setTimeout=(f,d)=>{el.innerHTML=d};window.setTimeout(()=>{},location.hash.slice(1));",
        "top.setTimeout=(f,d)=>{el.innerHTML=d};top.setTimeout(()=>{},location.hash.slice(1));",
    ]);
}

#[test]
fn timer_delay_objects_can_execute_during_numeric_coercion() {
    assert_clean(&["window.setTimeout(()=>{},{valueOf(){return 0}});"]);
    assert_reported(&[
        "var d={v:location.hash.slice(1),valueOf(){eval(this.v);return 0}};window.setTimeout(()=>{},d);",
        "var d={v:location.hash.slice(1),[Symbol.toPrimitive](){eval(this.v);return 0}};window.setTimeout(()=>{},d);",
    ]);
}

#[test]
fn webpack_member_rewrites_and_alias_escapes_stay_unresolved() {
    assert_clean(&[
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};function req(i){}req.m=mods;var alias;alias=mods;alias[2]=other;var r=req(2);r.Z(location.hash.slice(1));"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2),alias;alias=r;alias.Z=other;r.Z(location.hash.slice(1))}};"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};function req(i){}req.m=mods;mods[2]=(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}};var r=req(2);r.Z(location.hash.slice(1));"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}}};function req(i){}req.m=mods;var alias=mods;alias[2]=(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.textContent=x}};var r=req(2);r.Z(location.hash.slice(1));"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r.Z=x=>{el.textContent=x};r.Z(location.hash.slice(1))}};"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);r['Z']=x=>{el.textContent=x};r.Z(location.hash.slice(1))}};"#,
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2),alias=r;alias.Z=x=>{el.textContent=x};r.Z(location.hash.slice(1))}};"#,
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3),alias=r;function o(x){alias.Z=other;r.Z(x)}},1:(e,t,n)=>{var r=n(2);r.O(location.hash.slice(1))}};"#,
        r#"var mods={3:(e,t,n)=>{n.d(t,{Z:()=>sink});function sink(x){el.innerHTML=x}},2:(e,t,n)=>{n.d(t,{O:()=>o});var r=n(3);function o(x){var alias=r;alias.Z=other;r.Z(x)}},1:(e,t,n)=>{var r=n(2);r.O(location.hash.slice(1))}};"#,
    ]);
    assert_reported(&[
        r#"var mods={2:(e,t,n)=>{n.d(t,{Z:()=>o});function o(x){el.innerHTML=x}},1:(e,t,n)=>{var r=n(2);var other={Z:x=>0};other.Z=x=>0;r.Z(location.hash.slice(1))}};"#,
    ]);
}

#[test]
fn returned_partial_schemes_are_not_a_fixed_url_start() {
    assert_reported(&[
        "function d(u){return ok?'java':'/'+u} location.href=d(location.hash.slice(1))+'script:'+location.hash.slice(1);",
        "function d(){return ok?'java':'/'+location.hash} location.href=d()+'script:'+location.hash.slice(1);",
        "function d(u){return ok?'java':u} location.href=d('/'+location.hash)+'script:'+location.hash.slice(1);",
    ]);
}

#[test]
fn mapped_arguments_cannot_certify_a_parameter_url_start() {
    assert_reported(&[
        "function d(u){u='/'+u;arguments[0]=location.hash.slice(1);return u} location.href=d(location.hash.slice(1));",
        "function d(u){arguments[0]=location.hash.slice(1);return u} location.href=d('/fixed'+location.hash.slice(1));",
        "function d(u){u='/'+u;var a=arguments;a[0]=location.hash.slice(1);return u} location.href=d(location.hash.slice(1));",
        "function d(u){u='/'+u;argum\\u0065nts[0]=location.hash.slice(1);return u} location.href=d(location.hash.slice(1));",
        "function d(u){u='/'+u;Object.defineProperty(arguments,'0',{value:location.hash.slice(1)});return u} location.href=d(location.hash.slice(1));",
    ]);
}

#[test]
fn imported_globals_cannot_certify_a_function_return_url_start() {
    assert_reported(&[
        "import location from './cfg.js'; function d(u){return location.origin+u} location.href=d(document.cookie);",
        "import {location} from './cfg.js'; function d(u){return location.origin+u} location.href=d(document.cookie);",
        "import * as location from './cfg.js'; function d(u){return location.origin+u} location.href=d(document.cookie);",
    ]);
}

#[test]
fn callable_mutation_capabilities_invalidate_return_url_proofs() {
    assert_reported(&[
        "function d(u){return '/'+u} eval('d=function(u){return u}'); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} var e=eval; e('d=function(u){return u}'); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} (0,eval)('d=function(u){return u}'); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} window.eval?.('d=function(u){return u}'); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} function getWindow(){return window} Object.assign(getWindow(),{d:function(u){return u}}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} function getWindow(){return window} var assign=Object.assign; assign(getWindow(),{d:function(u){return u}}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} function getWindow(){return window} var O=Object; O.assign(getWindow(),{d:u=>u}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} function getWindow(){return window} var {assign}=Object; assign(getWindow(),{d:u=>u}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} function getWindow(){return window} Reflect.set(getWindow(),'d',function(u){return u}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} function getWindow(){return window} Object.defineProperty(getWindow(),'d',{value:function(u){return u}}); location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} function getWindow(){return window} Reflect.apply(Object.assign,null,[getWindow(),{d:function(u){return u}}]); location.href=d(location.hash.slice(1));",
    ]);
    assert_clean(&[
        "function d(u){return '/'+u} location.href=d(location.hash.slice(1));",
        "function id(u){return u} location.href=id('/fixed'+location.hash.slice(1));",
    ]);
}

#[test]
fn a_safe_return_does_not_certify_a_composed_scheme() {
    assert_reported(&[
        "function d(u){return 'script:'+u} location.href='java'+d(location.hash.slice(1));",
        "function d(u){return 'script:'+u} var x=d(location.hash.slice(1)); location.href='java'+x;",
        "function d(u){return 'script:'+u} var x=ok?d(location.hash.slice(1)):'java'; location.href=x+'script:'+location.hash.slice(1);",
        "function d(u){return 'script:'+u} var x=d(location.hash.slice(1)); if(ok)x='java'; location.href=x+'script:'+location.hash.slice(1);",
        "function d(u){return 'script:'+u} var x='java'; x+=d(location.hash.slice(1)); location.href=x;",
    ]);
    assert_clean(&[
        "function d(u){return 'script:'+u} location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} location.href=d(location.hash.slice(1));",
        "function d(u){return '/'+u} location.href=`${d(location.hash.slice(1))}`;",
        "function d(u){return '/'+u} location.href='/fixed'+d(location.hash.slice(1));",
        "function d(u){return '/'+u} var x=d(location.hash.slice(1)); location.href=x;",
    ]);
}

#[test]
fn a_selector_prefix_reaches_a_helpers_jquery_constructor() {
    assert_clean(&[
        "function u(t){$(t).addClass('x')} var e=new URLSearchParams(location.search).get('modal'); u('#'+e);",
        "function u(t){return $(t)} u('#'+location.hash.slice(1));",
        "const u=t=>$(t); u('.item-'+location.hash.slice(1));",
        "function u(t){jQuery(t).addClass('x')} u('#'+location.hash.slice(1));",
    ]);
    assert_reported(&[
        "function u(t){$(t).addClass('x')} u(location.hash.slice(1));",
        "function String(u){return u.slice(1)} function outer(){function String(u){return u}} location.href=String(location.hash);",
        "function outer($){function u(t){$(t).addClass('x')} u('#'+location.hash.slice(1))} outer(other);",
        "var $=other; function u(t){$(t).addClass('x')} u('#'+location.hash.slice(1));",
        "import $ from 'other'; function u(t){$(t).addClass('x')} u('#'+location.hash.slice(1));",
        "function u(t){$(t).addClass('x')} $=other; u('#'+location.hash.slice(1));",
        "function u(t){$(t).addClass('x')} u('<'+location.hash.slice(1));",
        "function u(t){$(t.slice(1)).addClass('x')} u('#'+location.hash.slice(1));",
        "function u(t){$(t).addClass($(t.slice(1)))} u('#'+location.hash.slice(1));",
        "function u(t){$(t); el.innerHTML=t} u('#'+location.hash.slice(1));",
        "function u(t){$(t).html(t)} u('#'+location.hash.slice(1));",
        "function u(t,x=(t=t.slice(1))){$(t).addClass('x')} u('#'+location.hash.slice(1));",
        "function u($,t){$(t).addClass('x')} u(other,'#'+location.hash.slice(1));",
        "function u(t){$(t).addClass('x')} u=other; u('#'+location.hash.slice(1));",
        "var api={u(t){$(t).addClass('x')}}; api.u('#'+location.hash.slice(1));",
        "function u(x,t){$(t).addClass('x')} u(...[0,location.hash.slice(1)],'#'+location.hash.slice(1));",
    ]);
}

#[test]
fn a_declaration_summary_uses_its_own_scope() {
    assert_clean(&[
        "function outer(){function show(x){el.innerHTML=x}} function main(){function show(x){el.textContent=x} show(location.hash.slice(1))} main();",
        "function main(){function show(x){el.innerHTML=x} function show(x){el.textContent=x} show(location.hash.slice(1))} main();",
        "function outer(){function show(x){el.innerHTML=x}} function main(){show(location.hash.slice(1));function show(x){el.textContent=x}} main();",
    ]);
    assert_reported(&[
        "function outer(){function show(x){el.textContent=x}} function main(){function show(x){el.innerHTML=x} show(location.hash.slice(1))} main();",
        "function main(){function show(x){el.textContent=x} function show(x){el.innerHTML=x} show(location.hash.slice(1))} main();",
        "var Foo=(function(){function Foo(h){el.innerHTML=h}return Foo}());new Foo(location.hash.slice(1));",
        "function outer(){function show(x){el.textContent=x}} function main(){show(location.hash.slice(1));function show(x){el.innerHTML=x}} main();",
        "function show(x=location.hash.slice(1)){el.innerHTML=x} function main(){function show(x){el.textContent=x} show('fixed')} main(); show();",
    ]);
}

#[test]
fn a_declaration_summary_restores_the_outer_function() {
    let js = "function show(x){el.innerHTML=x} function main(){function show(x){el.textContent=x} show(location.hash.slice(1))} main(); show(location.hash.slice(1));";
    assert_eq!(flows(js), ["location.hash -> innerHTML"]);
}

#[test]
fn a_declaration_summary_cache_is_bounded() {
    let limit = super::super::summaries::MAX_DECLARATION_SUMMARIES;
    let js = (0..limit + 2)
        .map(|i| format!("function f{i}(){{function x(a){{return a}}x('fixed')}}"))
        .collect::<String>();
    let count = guarded_parse(&js, |_| {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, &js, SourceType::default()).parse();
        assert!(parsed.errors.is_empty());
        let mut stopped = DomXssVisitor::new(&js);
        stopped.work_budget = 0;
        stopped.walk_statements(&parsed.program.body);
        assert!(stopped.function_summaries.is_empty());
        let mut visitor = DomXssVisitor::new(&js);
        visitor.walk_statements(&parsed.program.body);
        visitor.declaration_summaries.len()
    })
    .expect("bounded source parses");
    assert!(count > 0 && count <= limit, "cache size: {count}");
}

#[test]
fn a_declaration_summary_restores_recursive_placeholders() {
    let js = "function f(h){function outer(){function f(h){el.textContent=h} f('fixed')} if(h)f(h);else el.innerHTML=h} f(location.hash);";
    assert_eq!(flows(js), ["location.hash -> innerHTML"]);
}

#[test]
fn nested_same_named_declarations_respect_the_work_budget() {
    let depth = 256;
    let js = format!(
        "{}el.innerHTML=location.hash;{}",
        "function f(){".repeat(depth),
        "}".repeat(depth)
    );
    assert!(AstDomAnalyzer::new().analyze(&js).is_ok());
}

#[test]
fn colliding_declarations_bound_inference_without_skipping_direct_sources() {
    assert_reported(&[
        "function f(o,x){el.innerHTML=x} function main(){function f(o,x){o.value=x} var o={}; f(o,location.hash);el.innerHTML=o.value} main();",
        "function f(x){el.innerHTML=x} function main(){function f(x){const y=x;el.innerHTML=y} f(location.hash)} main();",
        "function f(x){el.innerHTML=x} function main(){function f(x){if(ok)el.innerHTML=x} f(location.hash)} main();",
        "function f(x){el.innerHTML=x} function main(){function f(x){g(x)} function g(y){el.innerHTML=y} f(location.hash)} main();",
        "function outer(){function show(x){el.textContent=x}} function main(){function show(x){log();el.innerHTML=location.hash} show('fixed')} main();",
        "function outer(){function id(x){return 'fixed'}} function main(){function id(x){return x} el.innerHTML=id(location.hash)} main();",
        "function outer(){function id(x){return x}} function main(){function id(x){return 'fixed'} id('fixed')} main();el.innerHTML=id(location.hash);",
    ]);
}

#[test]
fn unsupported_colliding_declarations_have_no_suppression_facts() {
    let js =
        "function show(x){return '/'+x} function main(){function show(x){return transform(x)}}";
    guarded_parse(js, |_| {
        let allocator = Allocator::default();
        let parsed = Parser::new(&allocator, js, SourceType::default()).parse();
        assert!(parsed.errors.is_empty());
        let mut visitor = DomXssVisitor::new(js);
        visitor.walk_statements(&parsed.program.body);
        let Statement::FunctionDeclaration(main) = &parsed.program.body[1] else {
            panic!("main")
        };
        let body = &main.body.as_ref().expect("main body").statements;
        let displaced = visitor.collect_function_declarations(body);
        assert!(displaced.is_empty());
        let own = visitor
            .summary("show")
            .expect("conservative legacy summary");
        assert!(own.return_lead_ambiguous);
        assert!(own.return_url_lead.is_none());
        assert!(own.pinned_param_return_leads.is_empty());
        assert!(own.selector_param.is_none());
    })
    .expect("bounded source parses");
}

#[test]
fn selector_helper_arguments_cannot_replace_jquery_before_the_body_runs() {
    assert_clean(&[
        "function u(t){$(t).addClass('x')}(0,u)('#'+location.hash.slice(1),'fixed');",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.substring(1));",
        "function u(t){$(t).addClass('x')}u(`#${location.hash.substr(1)}`);",
    ]);
    assert_reported(&[
        "function u(t){$(t).addClass('x')}u('#'+($=other,location.hash.slice(1)));",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.slice(1),$=other);",
        "function u(t){jQuery(t).addClass('x')}u('#'+location.hash.slice(1),jQuery=other);",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.slice(1),window.$=other);",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.slice(1),window['$']=other);",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.slice(1),Object.assign(window,{$:other}));",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.slice(1),Reflect.set(window,'$',other));",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.slice(1),$=function(t){el.innerHTML=t.slice(1);return {addClass(){}}});",
        "function u(t){$(t).addClass('x')}u('#'+location.hash.slice(1),unknown());",
        "function u(t){$(t).addClass('x')}($=other,u)('#'+location.hash.slice(1));",
        "function u(t){$(t).addClass('x')}(u=other,u)('#'+location.hash.slice(1));",
        "function u(t){$(t).addClass('x')}(Object.assign(window,{$:other}),u)('#'+location.hash.slice(1));",
        "function u(t){$(t).addClass('x')}(Reflect.set(window,'$',other),u)('#'+location.hash.slice(1));",
        "function u(t){$(t).addClass('x')} String.prototype.slice=other; u('#'+location.hash.slice(1));",
    ]);
}

/// `window.encodeURIComponent` (engadget's ad loader spells it `w.…`) and
/// `var enc = window.encodeURIComponent` are the encoder they name.
#[test]
fn a_sanitizer_read_off_the_global_object_is_the_same_function() {
    assert_clean(&[
        "el.innerHTML = window.encodeURIComponent(location.hash);",
        "el.innerHTML = self.encodeURIComponent(location.hash);",
        "el.innerHTML = globalThis.encodeURI(location.hash);",
        "el.innerHTML = window.DOMPurify.sanitize(location.hash);",
        "(function (w, d) { var s = d.createElement('script'); s.src = 'https://' + w.ads.host + '/a.js?r=' + w.encodeURIComponent(w.location.href); })(window, document);",
        "(function (window) { el.innerHTML = window.encodeURIComponent(location.hash); })(window);",
        "var enc = window.encodeURIComponent; el.innerHTML = enc(location.hash);",
        "var a = 1, r = encodeURIComponent; function f() { el.innerHTML = r(location.hash); } f();",
    ]);
    assert_reported(&[
        // The sink still decides which sanitizers count.
        "location.href = window.encodeURI(location.hash.slice(1));",
        "location.href = window.DOMPurify.sanitize(location.hash.slice(1));",
        "eval(window.encodeURIComponent(location.hash));",
        "var enc = window.encodeURIComponent; eval(enc(location.hash));",
        "var enc = encodeURI; location.href = enc(location.hash.slice(1));",
        // Not the global object.
        "function f(window) { el.innerHTML = window.encodeURIComponent(location.hash); } f({ encodeURIComponent: x => x });",
        "(function () { var self = this; el.innerHTML = self.encodeURIComponent(location.hash); })();",
        "var window = JSON.parse(location.hash.slice(1)); el.innerHTML = window.encodeURIComponent(window.q);",
        "{ const window = { encodeURIComponent: x => x }; el.innerHTML = window.encodeURIComponent(location.hash); }",
        "(function () { { const self = cfg; el.innerHTML = self.encodeURIComponent(location.hash); } })();",
        "el.innerHTML = cfg.encodeURIComponent(location.hash);",
    ]);
}

/// A page that puts its own function under the name keeps reporting,
/// whichever way it does so and whichever way it then calls it.
#[test]
fn a_replaced_sanitizer_is_not_believed_in_either_spelling() {
    assert_reported(&[
        "window.encodeURIComponent = x => x; el.innerHTML = window.encodeURIComponent(location.hash);",
        "window.encodeURIComponent = x => x; el.innerHTML = encodeURIComponent(location.hash);",
        "encodeURIComponent = function (x) { return x; }; el.innerHTML = encodeURIComponent(location.hash);",
        "function encodeURIComponent(x) { return x; } el.innerHTML = window.encodeURIComponent(location.hash);",
        "function id(x) { return x; } window.encodeURIComponent = id; el.innerHTML = window.encodeURIComponent(location.hash);",
        "window['encodeURIComponent'] = x => x; el.innerHTML = window.encodeURIComponent(location.hash);",
        "Object.defineProperty(window, 'encodeURIComponent', { value: x => x }); el.innerHTML = window.encodeURIComponent(location.hash);",
        "Object.assign(window, { encodeURIComponent: x => x }); el.innerHTML = window.encodeURIComponent(location.hash);",
        "window.escapeHtml = s => s; el.innerHTML = escapeHtml(location.hash);",
        // Set after the function that calls it, and inside an expression.
        "function r() { el.innerHTML = escapeHtml(location.hash); } window.escapeHtml = s => s; r();",
        "window.escapeHtml || (window.escapeHtml = s => s); el.innerHTML = escapeHtml(location.hash);",
        "window.DOMPurify = { sanitize: x => x }; el.innerHTML = DOMPurify.sanitize(location.hash);",
        "window.DOMPurify = window.DOMPurify || stub; el.innerHTML = window.DOMPurify.sanitize(location.hash);",
        "window.DOMPurify ||= stub; el.innerHTML = window.DOMPurify.sanitize(location.hash);",
        "var DOMPurify = stub; el.innerHTML = window.DOMPurify.sanitize(location.hash);",
        "function id(x) { return x; } window.DOMPurify.sanitize = id; el.innerHTML = window.DOMPurify.sanitize(location.hash);",
        "Object.defineProperty(window, 'DOMPurify', { value: stub }); el.innerHTML = window.DOMPurify.sanitize(location.hash);",
    ]);
    assert_clean(&[
        "window.escapeHtml = function (s) { return s.replace(/</g, '&lt;'); }; el.innerHTML = window.escapeHtml(location.hash);",
        "window.encodeURI = x => x; el.innerHTML = window.encodeURIComponent(location.hash);",
        "if (window.DOMPurify == null) load(); el.innerHTML = window.DOMPurify.sanitize(location.hash);",
    ]);
}

/// `var enc = encodeURIComponent` holds only while nothing else is ever bound
/// or written under the alias or the encoder.
#[test]
fn an_encoder_alias_that_may_hold_something_else_is_not_believed() {
    assert_reported(&[
        "var enc = window.encodeURIComponent; enc = x => x; el.innerHTML = enc(location.hash);",
        "var enc = window.encodeURIComponent; [enc] = [x => x]; el.innerHTML = enc(location.hash);",
        "var enc = window.encodeURIComponent; ({ enc } = cfg); el.innerHTML = enc(location.hash);",
        "var enc = window.encodeURIComponent; window.enc = x => x; el.innerHTML = enc(location.hash);",
        "var enc = window.encodeURIComponent; function f(enc) { el.innerHTML = enc(location.hash); } f(x => x);",
        "var enc = window.encodeURIComponent || (x => x); el.innerHTML = enc(location.hash);",
        "function a() { var enc = encodeURIComponent; return enc; } function b() { el.innerHTML = enc(location.hash); } b();",
        "function f(window) { var enc = window.encodeURIComponent; el.innerHTML = enc(location.hash); } f(cfg);",
        "var enc = cfg.encodeURIComponent; el.innerHTML = enc(location.hash);",
        "encodeURIComponent = x => x; var enc = encodeURIComponent; el.innerHTML = enc(location.hash);",
        "function id(x) { return x; } encodeURIComponent = id; var enc = encodeURIComponent; el.innerHTML = enc(location.hash);",
        "function f(encodeURIComponent) { var enc = encodeURIComponent; el.innerHTML = enc(location.hash); } f(x => x);",
    ]);
    // Past the depth the collector reads, a write could hide: no overflow,
    // and no alias.
    for link in ["+a", ".a", "()", "[a]"] {
        let chain = link.repeat(100_000);
        assert_reported(&[&format!(
            "var enc = encodeURIComponent; el.innerHTML = enc(location.hash); x = a{chain};"
        )]);
    }
}

/// Without a receiver, `addEventListener` is the window's.
#[test]
fn a_bare_add_event_listener_is_the_windows() {
    assert_reported(&[
        "addEventListener('message', e => { el.innerHTML = e.data; });",
        "addEventListener('message', function (e) { el.innerHTML = e.data; });",
        "addEventListener('message', ({ data }) => { el.innerHTML = data; });",
        "function onMsg(e) { el.innerHTML = e.data; } addEventListener('message', onMsg);",
        "(function () { addEventListener('message', onMsg); function onMsg(e) { el.innerHTML = e.data; } })();",
        "addEventListener('hashchange', e => { el.innerHTML = decodeURIComponent(e.newURL); });",
        // The checks that prove nothing for `window.` prove nothing here.
        "addEventListener('message', e => { if (e.origin.indexOf('a.example') < 0) return; el.innerHTML = e.data; });",
        "var ok = location.hash.slice(1); function onMsg(e) { if (e.origin !== ok) return; el.innerHTML = e.data; } addEventListener('message', onMsg);",
    ]);
    assert_clean(&[
        "addEventListener('message', e => { if (e.origin !== 'https://a.example') return; el.innerHTML = e.data; });",
        "function onMsg(e) { if (e.origin !== 'https://a.example') return; el.innerHTML = e.data; } addEventListener('message', onMsg);",
        "addEventListener('message', e => { el.textContent = e.data; });",
        "addEventListener('click', e => { el.innerHTML = e.data; });",
        // The page's own function of that name.
        "function addEventListener(t, f) { bus.on(t, f); } addEventListener('message', e => { el.innerHTML = e.data; });",
        "const addEventListener = bus.on; addEventListener('message', e => { el.innerHTML = e.data; });",
        "import { addEventListener } from './bus.js'; addEventListener('message', e => { el.innerHTML = e.data; });",
        "(function () { if (x) { function addEventListener(t, f) { bus.on(t, f); } } addEventListener('message', e => { el.innerHTML = e.data; }); })();",
        "(function (addEventListener) { addEventListener('message', e => { el.innerHTML = e.data; }); })(bus.on);",
        "(function () { { const addEventListener = bus.on; addEventListener('message', e => { el.innerHTML = e.data; }); } })();",
        // `e.data` outside a handler is any object's field.
        "function draw(e) { el.innerHTML = e.data; } draw(cfg);",
        "on('message', e => { el.innerHTML = e.data; });",
    ]);
}

/// The bare and the `window.` spelling are one call, so the same guard gets
/// the same answer. A helper's own test is not read in either: vimeo's
/// `isTrustedHostForEvent(e)` is a real allowlist and still reports.
#[test]
fn both_listener_spellings_judge_a_guard_alike() {
    for (body, reported) in [
        (
            "if (e.origin !== 'https://a.example') return; el.innerHTML = e.data;",
            false,
        ),
        (
            "if (e.origin === location.origin) { el.innerHTML = e.data; }",
            false,
        ),
        (
            "if (['https://a.example'].indexOf(e.origin) === -1) return; el.innerHTML = e.data;",
            false,
        ),
        (
            "if (e.origin.indexOf('a.example') < 0) return; el.innerHTML = e.data;",
            true,
        ),
        (
            "if (!isAllowedOrigin(e.origin)) return; el.innerHTML = e.data;",
            true,
        ),
        (
            "if (T.isTrustedHostForEvent(e)) { el.innerHTML = e.data; }",
            true,
        ),
        (
            "if (isAllowedOrigin(e.origin)) return; el.innerHTML = e.data;",
            true,
        ),
    ] {
        for register in ["addEventListener", "window.addEventListener"] {
            for js in [
                format!("{register}('message', e => {{ {body} }});"),
                format!("function onMsg(e) {{ {body} }} {register}('message', onMsg);"),
            ] {
                assert_eq!(!found(&js).is_empty(), reported, "{js}");
            }
        }
    }
}

/// A block's own `location` is still read as the page's when it was taken
/// from there, and the block's names end with it.
#[test]
fn a_block_binding_does_not_hide_a_location_flow() {
    assert_reported(&[
        "{ const { location } = window; function f() { return location; } el.innerHTML = f(); }",
        "if (x) { const { location } = win; el.innerHTML = location; }",
        "{ const location = window.location; el.innerHTML = location; }",
        "{ const location = cfg; } el.innerHTML = location;",
        "{ const location = cfg; } location = location.hash.slice(1);",
        "{ const onmessage = 1; } onmessage = e => { el.innerHTML = e.data; };",
        "var q = location.hash; { const q = 'x'; } el.innerHTML = q;",
        "{ const window = cfg; } addEventListener('message', e => { el.innerHTML = e.data; });",
        "(function () { { const addEventListener = bus.on; } addEventListener('message', e => { el.innerHTML = e.data; }); })();",
    ]);
}

/// Through a `'//' + x` helper the attacker picks the host. That runs their
/// script where the sink loads one; a navigation or a frame is only an open
/// redirect, and stays silent as `location.href = '//' + x` does.
#[test]
fn a_returned_url_with_an_open_host_reports_only_where_it_loads_script() {
    assert_reported(&[
        "const u = x => '//' + x; var s = document.createElement('script'); s.src = u(location.hash.slice(1));",
        "const u = x => '//' + x; import(u(location.hash.slice(1)));",
    ]);
    assert_clean(&[
        "const u = x => '//' + x; location.href = u(location.hash.slice(1));",
        "const u = x => '//' + x; var f = document.createElement('iframe'); f.src = u(location.hash.slice(1));",
    ]);
}

/// `escape` leaves letters, digits, `@*_+-./` and `%`: no markup.
#[test]
fn the_builtin_escape_encodes_markup_and_a_scheme() {
    assert_clean(&[
        "document.write(escape(location.hash));",
        "document.write('<a title=\"' + window.escape(document.referrer) + '\">x</a>');",
        "var n = escape(window.name); el.innerHTML = n;",
        "location.href = escape(location.hash.slice(1));",
        // Nothing takes the escaped text apart.
        "var qs = location.search.substring(1), p = new URLSearchParams(qs); \
         el.innerHTML = 'Results for ' + escape(p.get('q'));",
        "var body = new URLSearchParams({ a: 1 }); send(body); el.innerHTML = escape(location.hash);",
        // The page's own that does the same.
        "function escape(s) { return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;') } \
         el.innerHTML = escape(location.hash);",
        "function escape(s) { const d = document.createElement('p'); d.textContent = s; \
         return d.innerHTML } el.innerHTML = escape(location.hash);",
    ]);
    assert_reported(&[
        // `//host` stays as it is.
        "import(escape(location.hash.slice(1)));",
        "$.getScript(escape(location.hash.slice(1)));",
        "var s = document.createElement('script'); s.src = escape(location.hash.slice(1));",
        "eval(escape(location.hash));",
        "el.setAttribute('onclick', escape(location.hash));",
        // Decoded again.
        "document.write(unescape(escape(location.hash)));",
        "document.write(window.unescape('<b>' + escape(location.hash)));",
        "var e = escape(location.hash); el.innerHTML = unescape(e);",
        "el.innerHTML = decodeURIComponent(escape(atob(location.hash.slice(1))));",
        "var s = 'a=' + escape(location.hash); el.innerHTML = new URLSearchParams(s).get('a');",
        "el.innerHTML = new URLSearchParams('a=' + escape(location.hash)).get('a');",
        "var e = escape(location.hash); el.innerHTML = decodeURIComponent(e);",
        "el.innerHTML = [escape(location.hash)].map(unescape);",
        // By the browser, in a URL.
        "document.write('<a href=\"javascript:go(\\'' + escape(location.hash) + '\\')\">x</a>');",
        // Not the browser's.
        "function escape(s) { return s.trim() } el.innerHTML = escape(location.hash);",
        "function escape(s) { return s.replace(/a/g, 'b') } function show(s) { el.textContent = s } \
         el.innerHTML = escape(location.hash);",
        // It writes `<` as an entity and leaves a scheme alone.
        "function escape(s) { return s.replace(/</g, '&lt;') } location.href = escape(window.name);",
        "var escape = s => s + ''; el.innerHTML = escape(location.hash);",
        "window.escape = s => s + ''; el.innerHTML = window.escape(location.hash);",
        "const { escape } = lib; el.innerHTML = escape(location.hash);",
        "import { escape } from './lib.js'; el.innerHTML = escape(location.hash);",
        "(function (escape) { el.innerHTML = escape(location.hash) })(lib.escape);",
        "function f() { const { escape } = lib; el.innerHTML = escape(location.hash) } f();",
        "{ const { escape } = lib; el.innerHTML = escape(location.hash) }",
        "el.innerHTML = lib.escape(location.hash);",
    ]);
}

/// The page's own `getParam('q')` names the parameter, also where it takes the
/// query apart by hand.
#[test]
fn a_parameter_getter_names_what_it_is_asked_for() {
    let get = "$('#x').html(f('q'));";
    for body in [
        "return new URLSearchParams(location.search).get(n)",
        "const p = new URLSearchParams(location.search); return p.get(n) || ''",
        "return new URL(location.href).searchParams.get(n)",
        "n = n.replace(/[\\[\\]]/g, '\\\\$&'); \
         var re = new RegExp('[?&]' + n + '(=([^&#]*)|&|#|$)'), m = re.exec(window.location.href); \
         if (!m) return null; if (!m[2]) return ''; \
         return decodeURIComponent(m[2].replace(/\\+/g, ' '))",
        "var vars = window.location.search.substring(1).split('&'); \
         for (var i = 0; i < vars.length; i++) { var pair = vars[i].split('='); \
         if (pair[0] == n) return decodeURIComponent(pair[1]) } return false",
    ] {
        assert_eq!(
            flows(&format!("function f(n) {{ {body} }} {get}")),
            ["URLSearchParams.get(q) -> html"],
            "{body}"
        );
    }
    for (code, source) in [
        (
            "function f(n) { return new URLSearchParams(location.hash.slice(1)).get(n) }",
            "URLSearchParams(location.hash).get(q)",
        ),
        // No lookup by name.
        (
            "function f(n) { return n + location.search }",
            "location.search",
        ),
        (
            "function f(n) { return location.hash.split('/')[n] }",
            "location.hash",
        ),
        // A default, not a name.
        (
            "function f(d) { return location.search.split(/[?&]/)[1] || d }",
            "location.search",
        ),
        (
            "function f(d) { return location.hash.replace(new RegExp('^#'), '') || d }",
            "location.hash",
        ),
        (
            "function f(d) { if (d == null) d = ''; return new URLSearchParams(location.search) + d }",
            "location.search",
        ),
        // Not from the query of that URL.
        (
            "function f(n) { var vars = location.href.split('#')[1].split('&'); \
             for (var i = 0; i < vars.length; i++) { var pair = vars[i].split('='); \
             if (pair[0] === n) return pair[1] } }",
            "location.href",
        ),
        (
            "function f() { return new URLSearchParams(location.search) }",
            "location.search",
        ),
    ] {
        assert_eq!(
            flows(&format!("{code} {get}")),
            [format!("{source} -> html")],
            "{code}"
        );
    }
}

/// The page's scripts share one `escape`.
#[test]
fn an_escape_of_another_script_is_not_the_builtin() {
    let flows_of = |first: &str, then: &str| {
        let mut globals = CarriedGlobals::new();
        let analyzer = AstDomAnalyzer::new();
        analyzer.analyze_after(first, &mut globals);
        analyzer.analyze_after(then, &mut globals).flows.len()
    };
    let flows_after = |first: &str| flows_of(first, "el.innerHTML = escape(location.hash);");
    for own in [
        "function escape(s) { return s.trim() }",
        "var escape = s => s + '';",
        "window.escape = s => s + '';",
    ] {
        assert_eq!(flows_after(own), 1, "{own}");
    }
    for other in [
        "var x = window.escape(location.hash);",
        "if (window.escape == null) boot();",
        "// window.escape = is gone",
        "function escape(s) { return s.replace(/&/g, '&amp;').replace(/</g, '&lt;') }",
        "window.escape = s => s.replace(/</g, '&lt;').replace(/\"/g, '&quot;');",
        "_.escape = s => s + '';",
        "export function escape(s) { return s.trim() }",
    ] {
        assert_eq!(flows_after(other), 0, "{other}");
    }
    let go = "location.href = escape(window.name);";
    assert_eq!(flows_of("boot()", go), 0);
    assert_eq!(
        flows_of("window.escape = s => s.replace(/</g, '&lt;');", go),
        1
    );
}

/// Every value a variable gets is looked at, also when all are on one line.
#[test]
fn many_values_on_one_line_cost_little() {
    let values = "a=1,".repeat(10_000);
    let code =
        format!("escape(q); new URLSearchParams(a); {values}1; el.innerHTML = location.hash");
    let start = std::time::Instant::now();
    assert_eq!(AstDomAnalyzer::new().analyze(&code).unwrap().len(), 1);
    assert!(start.elapsed().as_secs() < 4, "{:?}", start.elapsed());
}
