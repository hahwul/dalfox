//! False positives on ordinary library code (jQuery, DataTables, Vue,
//! underscore, …). Each fixture is a minimal hand-written reduction of the
//! shape that fired, not vendored library source.

use super::*;

fn found(js: &str) -> Vec<DomXssVulnerability> {
    AstDomAnalyzer::new().analyze(js).expect("parses")
}

#[test]
fn collection_sizes_are_numeric_not_tainted_markup() {
    for js in [
        "const params = new URLSearchParams(location.search); document.body.innerHTML = params.size;",
        "const map = new Map(); document.body.innerHTML = map.size;",
        "const set = new Set(); document.body.innerHTML = set.size;",
        "const M = Map; const Alias = M; const map = new Alias(); map.set('key', location.hash); document.body.innerHTML = map.size;",
        "const M = Map; { class M {} } const map = new M(); map.set('key', location.hash); document.body.innerHTML = map.size;",
        "const map = new Map(); map.set('key', location.hash); document.body.innerHTML = map.size;",
        "const set = new Set(); set.add(location.hash); document.body.innerHTML = set.size;",
        "const params = new URLSearchParams(); params.set('key', location.hash); document.body.innerHTML = params.size;",
        "const M = Map; const map = new M(); map.set('key', location.hash); document.body.innerHTML = map.size;",
        "const S = Set; const set = new S(); set.add(location.hash); document.body.innerHTML = set.size;",
        "const Params = URLSearchParams; const params = new Params(); params.set('key', location.hash); document.body.innerHTML = params.size;",
        "function render() { const M = Map; const map = new M(); map.set('key', location.hash); document.body.innerHTML = map.size; }",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }

    let source = "const params = new URLSearchParams(location.search); document.body.innerHTML = params.get('q');";
    assert!(
        !found(source).is_empty(),
        "real parameter values must stay tainted"
    );
}

#[test]
fn selector_result_counts_are_not_tainted_by_selector_text() {
    for js in [
        "document.body.innerHTML = document.querySelectorAll(location.hash).length;",
        "document.body.innerHTML = document.getElementsByClassName(location.search).length;",
        "document.body.innerHTML = document.getElementsByTagName(location.hash).length;",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }

    assert!(
        !found("document.body.innerHTML = location.hash;").is_empty(),
        "the source string itself must remain tainted"
    );
}

#[test]
fn custom_selector_method_results_keep_attacker_controlled_fields() {
    let js = "const custom = { querySelectorAll() { return JSON.parse(location.hash.slice(1)); } }; document.body.innerHTML = custom.querySelectorAll().length;";
    assert!(
        !found(js).is_empty(),
        "a page-defined method can return an attacker-controlled object"
    );
}

#[test]
fn shadowed_document_selector_methods_keep_attacker_controlled_fields() {
    let js = "const document = { querySelectorAll() { return JSON.parse(location.hash.slice(1)); } }; window.document.body.innerHTML = document.querySelectorAll(location.hash).length;";
    assert!(
        !found(js).is_empty(),
        "a shadowed document binding can return attacker-controlled values"
    );
}

#[test]
fn unrelated_custom_selector_methods_do_not_taint_dom_collection_counts() {
    let js = "const helper = { querySelectorAll() { return JSON.parse(location.hash.slice(1)); } }; document.body.innerHTML = document.querySelectorAll(location.hash).length;";
    assert!(
        found(js).is_empty(),
        "a custom method elsewhere must not disable the DOM API's numeric result"
    );
}

#[test]
fn dom_collection_properties_have_inert_lengths() {
    for js in [
        "document.body.innerHTML = document.body.children.length;",
        "document.body.innerHTML = document.getElementById('out').childNodes.length;",
        "document.body.innerHTML = document.forms.length;",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }

    let json = "document.body.innerHTML = JSON.parse(location.hash.slice(1)).children.length;";
    assert!(
        !found(json).is_empty(),
        "attacker-controlled JSON objects are not DOM collections"
    );
}

#[test]
fn computed_collection_counts_keep_numeric_semantics() {
    for js in [
        "document.body.innerHTML = new Set(location.hash)['size'];",
        "document.body.innerHTML = document.querySelectorAll(location.hash)['length'];",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }

    let json = "document.body.innerHTML = JSON.parse(location.hash.slice(1))['length'];";
    assert!(
        !found(json).is_empty(),
        "a computed JSON property remains attacker-controlled"
    );
}

#[test]
fn custom_class_named_like_a_collection_keeps_its_size_taint() {
    for js in [
        "class Map { constructor(value) { this._value = value; } get size() { return this._value; } } const map = new Map(location.hash); document.body.innerHTML = map.size;",
        "function render(Map) { const map = new Map(location.hash); document.body.innerHTML = map.size; }",
        "import { Map } from './custom.js'; const map = new Map(location.hash); document.body.innerHTML = map.size;",
    ] {
        assert!(
            !found(js).is_empty(),
            "a shadowed Map.size can return attacker-controlled markup: {js}"
        );
    }
}

#[test]
fn local_bindings_do_not_inherit_outer_builtin_constructor_aliases() {
    for js in [
        "const M = Map; function render(M) { const map = new M(); map.set('key', location.hash); document.body.innerHTML = map.size; }",
        "const M = Map; { class M { constructor(value) { this._size = value; } get size() { return this._size; } } const custom = new M(location.hash); window.document.body.innerHTML = custom.size; }",
        "class M { constructor(value) { this._size = value; } get size() { return this._size; } } { const M = Map; } const custom = new M(location.hash); document.body.innerHTML = custom.size;",
    ] {
        assert!(
            !found(js).is_empty(),
            "a local custom constructor must retain its taint: {js}"
        );
    }
}

#[test]
fn custom_parse_from_string_methods_are_not_dom_sinks() {
    for js in [
        "const parser = { parseFromString(input, mime) { return { body: input }; } }; parser.parseFromString(location.hash, 'text/html');",
        "class DOMParser { parseFromString(input) { return input; } } const parser = new DOMParser(); parser.parseFromString(location.hash, 'text/html');",
    ] {
        assert!(
            found(js).is_empty(),
            "an unrelated method with the same name is not a DOMParser sink: {js}"
        );
    }
}

#[test]
fn plain_object_property_writes_are_not_dom_sinks() {
    for js in [
        "const model = {}; model.innerHTML = location.hash;",
        "const model = {}; model.outerHTML = location.hash;",
        "const model = {}; const alias = model; alias.innerHTML = location.hash;",
        "({}).innerHTML = location.hash;",
    ] {
        assert!(
            found(js).is_empty(),
            "a plain object cannot be a DOM property sink: {js}"
        );
    }
    assert!(
        !found("const el = document.createElement('div'); el.innerHTML = location.hash;")
            .is_empty(),
        "a real DOM element must remain a sink"
    );
    assert!(
        !found("const model = document.createElement('div'); { const model = {}; } model.innerHTML = location.hash;")
            .is_empty(),
        "a block-local object must not hide the outer element"
    );
    assert!(
        !found("const model = {}; model.href = location.hash.slice(1);").is_empty(),
        "URL-shaped fields retain their conservative sink context: {:?}",
        found("const model = {}; model.href = location.hash.slice(1);")
    );
}

/// A function summary walks the body once per parameter *assuming* it is
/// tainted. What that hypothetical walk writes to a field or a global must not
/// survive into the real walk — jQuery's `jQuery.ready` (written by a helper
/// that takes it as a parameter) then read as `setTimeout(jQuery.ready)`.
#[test]
fn summary_walk_does_not_leak_hypothetical_taint() {
    for js in [
        // field write from a parameter
        "var x = {}; function init(e) { x.ready = e; } setTimeout(x.ready);",
        // global write from a closure over a parameter
        "var g; function wrap(e) { return function () { g = e; }; } document.body.innerHTML = g;",
        // destructuring a parameter
        "function opts(o) { const { label } = o; return 1; } document.body.innerHTML = label;",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }
}

/// The same shapes with a real source still report.
#[test]
fn summary_walk_keeps_real_field_and_global_flows() {
    for js in [
        "var x = {}; function init(e) { x.ready = e; } init(location.hash); setTimeout(x.ready);",
        "var x = {}; function init() { x.ready = location.hash; } init(); setTimeout(x.ready);",
        "var g; function wrap() { return function () { g = location.hash; }; } document.body.innerHTML = g;",
        "function opts() { const { label } = JSON.parse(location.hash.slice(1)); document.body.innerHTML = label; }",
    ] {
        assert!(!found(js).is_empty(), "{js}");
    }
}

/// A destructured binding is local to its function. Minified bundles (Vue)
/// reuse one-letter names in every function, so a destructured `l` escaping
/// into the global set tainted every unrelated `l` after it.
#[test]
fn destructured_local_does_not_escape_its_function() {
    for js in [
        "function outer() { let l = function () {}; function a() { const { l } = JSON.parse(location.hash.slice(1)); return 1; } setTimeout(l, 0); }",
        "function outer() { let l = function () {}; function a() { const [l] = location.hash.slice(1).split(','); return 1; } setTimeout(l, 0); }",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }
}

#[test]
fn destructured_binding_keeps_real_flows() {
    for js in [
        "const { l } = JSON.parse(location.hash.slice(1)); setTimeout(l, 0);",
        "function a() { const [l] = location.hash.slice(1).split(','); setTimeout(l, 0); }",
        "function a() { const { l } = JSON.parse(location.hash.slice(1)); [1].forEach(function () { document.body.innerHTML = l; }); }",
        "const { l } = JSON.parse(location.hash.slice(1)); function b() { document.body.innerHTML = l; }",
    ] {
        assert!(!found(js).is_empty(), "{js}");
    }
}

/// A navigation sink only runs script when the tainted text supplies the
/// scheme. Reloads, path rewrites and share links lead with the page's own
/// URL or a literal that already fixes the scheme.
#[test]
fn navigation_with_pinned_scheme_is_not_a_finding() {
    for js in [
        "window.location.href = window.location.href;",
        "window.location.href = window.location.origin + window.location.pathname;",
        "location.href = location.pathname + '?page=2';",
        "location.replace(location.href.split('#')[0]);",
        "document.getElementById('a').href = location.pathname + '#top';",
        "var a = document.createElement('a'); a.href = location.protocol + '//' + location.host + location.pathname;",
        "document.getElementById('x').setAttribute('href', '/search' + location.search);",
        "window.open('https://www.facebook.com/sharer.php?u=' + location.href, '_blank');",
        "location.assign(`/login?next=${location.pathname}`);",
        "location.href = ' \\t/x?' + location.hash;",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }
}

#[test]
fn navigation_with_tainted_scheme_still_reports() {
    for js in [
        "location.href = location.hash.slice(1);",
        "location.href = decodeURIComponent(location.hash.substring(1));",
        "location.href = new URLSearchParams(location.search).get('next');",
        "location.href = location.pathname.substring(1);",
        "location.href = 'java' + location.hash.slice(1);",
        "location.href = 'javascript:' + location.hash.slice(1);",
        "location.href = 'JavaScript:' + location.hash;",
        "location.href = 'java\\tscript:' + location.hash;",
        "location.href = 'data:text/html,' + location.hash;",
        "location.href = '' + location.hash.slice(1);",
        "location.href = `${location.hash.slice(1)}/x`;",
        "document.getElementById('x').setAttribute('href', location.hash.slice(1));",
        "window.open(location.hash.slice(1));",
        // `src` is not pinned by a scheme: the host still matters.
        "var s = document.createElement('script'); s.src = '/' + location.hash.slice(1);",
    ] {
        assert!(!found(js).is_empty(), "{js}");
    }
}

/// When several tainted arguments of one call reach different sinks (htmx's
/// `swap(elt, content, spec)`), the finding named whichever parameter a
/// `HashMap` yielded first, so rescans of the same page disagreed on the sink
/// and source — and `--baseline` read it as a new finding.
#[test]
fn summary_call_reports_the_same_flow_every_run() {
    let js = "function swap(a, b, c) { document.body.innerHTML = a; setTimeout(b); eval(c); }\n\
              function pick(a, b) { return a || b; }\n\
              var h = location.hash; swap(h, h, h);\n\
              document.write(pick(location.search, document.cookie));";
    let first: Vec<(String, String)> = found(js).into_iter().map(|v| (v.source, v.sink)).collect();
    assert_eq!(
        first,
        [
            ("location.hash".to_string(), "innerHTML".to_string()),
            ("location.search".to_string(), "document.write".to_string()),
        ]
    );
    for _ in 0..32 {
        let again: Vec<(String, String)> =
            found(js).into_iter().map(|v| (v.source, v.sink)).collect();
        assert_eq!(again, first);
    }
}

/// An image never runs its `src`, so analytics beacons that put the page URL
/// or referrer on a tracking pixel are not sinks.
#[test]
fn image_src_beacon_is_not_a_finding() {
    for js in [
        "(new Image()).src = 'https://stats.example.com/p?r=' + document.referrer + '&u=' + location.href;",
        "new Image().src = location.hash.slice(1);",
        "var img = new Image(); img.src = '/track?u=' + location.href;",
        "var img = new Image(1, 1); img.src = location.hash.slice(1);",
        "var i = document.createElement('img'); i.src = '/px.gif?ref=' + document.referrer;",
        "var i = document.createElement('IMG'); i.setAttribute('src', location.hash.slice(1));",
    ] {
        assert!(found(js).is_empty(), "{js}: {:?}", found(js));
    }
}

#[test]
fn script_and_frame_src_still_report() {
    for js in [
        "var s = document.createElement('script'); s.src = location.hash.slice(1);",
        "var f = document.createElement('iframe'); f.src = location.hash.slice(1);",
        "document.getElementById('x').src = location.hash.slice(1);",
        "var img = new Image(); var s = document.createElement('script'); s.src = location.hash.slice(1);",
        // a rebound name is no longer the image
        "var img = new Image(); img = document.createElement('script'); img.src = location.hash.slice(1);",
        // minified bundles reuse one name for an image in one function and
        // a script in the next
        "function a(){ var e = new Image(); e.src = '/p'; } function b(e){ e.src = location.hash.slice(1); }",
        "function a(){ var e = new Image(); function c(){ var e = document.createElement('script'); e.src = location.hash.slice(1); } }",
    ] {
        assert!(!found(js).is_empty(), "{js}");
    }
}
