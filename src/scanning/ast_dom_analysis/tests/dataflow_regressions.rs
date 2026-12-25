use super::*;

const EL: &str = "var el = document.getElementById('x');\n";

fn findings(js: &str) -> Vec<DomXssVulnerability> {
    AstDomAnalyzer::new().analyze(&format!("{EL}{js}")).unwrap()
}

#[test]
fn common_source_spellings_and_propagation_shapes_are_tracked() {
    for (js, source) in [
        ("el.innerHTML = document.location.hash;", "location"),
        (
            "const {hash} = location; el.innerHTML = hash;",
            "location.hash",
        ),
        (
            "const {search: s} = window.location; document.write(s);",
            "location.search",
        ),
        ("el.innerHTML = new URL(location).hash;", "location.hash"),
        (
            "const u = new URL(location.href); el.innerHTML = u.hash;",
            "location.hash",
        ),
        ("el.innerHTML = localStorage.token;", "localStorage"),
        (
            "const o = Object.fromEntries(new URLSearchParams(location.search)); el.innerHTML = o.q;",
            "location.search",
        ),
        (
            "for (const [k, v] of new URLSearchParams(location.search)) { el.innerHTML += v; }",
            "location.search",
        ),
        (
            "new URLSearchParams(location.search).forEach((v) => { el.innerHTML = v; });",
            "location.search",
        ),
        (
            "[location.hash].forEach(function (v) { el.innerHTML = v; });",
            "location.hash",
        ),
        (
            "(function (v) { el.innerHTML = v; })(location.hash);",
            "location.hash",
        ),
        (
            "((v) => { document.write(v); })(location.search);",
            "location.search",
        ),
        (
            "const q = n => new URLSearchParams(location.search).get(n); el.innerHTML = q('x');",
            "URLSearchParams.get(x)",
        ),
        (
            "class A { constructor(e) { this.e = e; } render(v) { this.e.innerHTML = v; } } new A(el).render(location.hash);",
            "location.hash",
        ),
        (
            "async function f() { return location.hash; } f().then(v => { el.innerHTML = v; });",
            "location.hash",
        ),
        // A helper that roots a `.then` chain still reports its own sink.
        (
            "function load(q) { el.innerHTML = q; return Promise.resolve(q); } load(location.hash).then(v => {});",
            "location.hash",
        ),
        (
            "window.addEventListener('message', ({data}) => { el.innerHTML = data.html; });",
            "data",
        ),
        (
            "window.onmessage = function ({data}) { el.innerHTML = data; };",
            "data",
        ),
        ("location = location.hash.slice(1);", "location.hash"),
        (
            "window.location = decodeURIComponent(location.hash.slice(1));",
            "location.hash",
        ),
        // A URL cut out of the page URL is attacker-chosen, scheme included.
        (
            "const u = new URL(document.URL.split('next=')[1]); location.href = u.href;",
            "location.search",
        ),
        (
            "el.appendChild(document.createRange().createContextualFragment(location.hash));",
            "location.hash",
        ),
        // A destructured first parameter keeps the second at index 1.
        (
            "function f({a}, b) { el.innerHTML = b; } f({}, location.hash);",
            "location.hash",
        ),
        // Summaries are keyed by name and collide across scopes in minified
        // bundles; the tainted-argument fallback has to keep the flow.
        (
            "(function(){ function a(e){ console.log(e); return 1; } })(); (function(){ function a(e){ return e; } el.innerHTML = a(location.hash); })();",
            "location.hash",
        ),
        // Class members are walked like function literals, and `this.*`
        // fields reach the class's other methods.
        (
            "class C { r() { el.innerHTML = location.hash; } }",
            "location.hash",
        ),
        (
            "const C = class { h = () => { el.innerHTML = location.hash; }; };",
            "location.hash",
        ),
        (
            "class C { constructor() { this.state = {v: location.hash}; } r() { el.innerHTML = this.state.v; } }",
            "location.hash",
        ),
        (
            "class C { constructor() { this.v = location.hash; } h = () => { el.innerHTML = this.v; }; }",
            "location.hash",
        ),
        (
            "class C { static v = location.hash; static r() { el.innerHTML = this.v; } }",
            "location.hash",
        ),
        (
            "class C { constructor() { this.v = location.hash; } r() { [1].forEach(() => { el.innerHTML = this.v; }); } }",
            "location.hash",
        ),
        // An arrow shares the enclosing method's `this`.
        (
            "class C { constructor() { fetch('/').then(() => { this.v = location.hash; }); } r() { el.innerHTML = this.v; } }",
            "location.hash",
        ),
        (
            "class C { r() { el.innerHTML = this.v; } v = location.hash; }",
            "location.hash",
        ),
        (
            "class C extends HTMLElement { connectedCallback() { this.innerHTML = new URLSearchParams(location.search).get('q'); } }",
            "URLSearchParams",
        ),
        (
            "class C { static { el.innerHTML = location.hash; } }",
            "location.hash",
        ),
        // A default applies whenever the argument is missing.
        (
            "const f = (v = location.hash) => { el.innerHTML = v; }; f();",
            "location.hash",
        ),
        (
            "function f({q = location.hash} = {}) { el.innerHTML = q; } f();",
            "location.hash",
        ),
        (
            "const o = {get v() { return location.hash; }}; el.innerHTML = o.v;",
            "location.hash",
        ),
        (
            "function getParam(name, url = window.location.href) { var m = new RegExp('[?&]' + name + '=([^&#]*)').exec(url); return m ? decodeURIComponent(m[1]) : ''; } el.innerHTML = getParam('q');",
            "URLSearchParams.get(q)",
        ),
        (
            "const getParam = (name, url = location.href) => new URL(url).searchParams.get(name); el.innerHTML = getParam('q');",
            "URLSearchParams.get(q)",
        ),
        (
            "(function (a, v = location.hash) { el.innerHTML = v; })('x');",
            "location.hash",
        ),
        // The runtime picks how many arguments a callback or method gets, so
        // its defaults apply.
        (
            "el.addEventListener('click', function (e, v = location.hash) { el.innerHTML = v; });",
            "location.hash",
        ),
        (
            "setTimeout(function (v = location.hash) { el.innerHTML = v; });",
            "location.hash",
        ),
        (
            "[1].forEach(function (x, i, a, v = location.hash) { el.innerHTML = v; });",
            "location.hash",
        ),
        (
            "(function (v = location.hash) { el.innerHTML = v; })(...[]);",
            "location.hash",
        ),
        (
            "class C { x = location.hash; m(v = this.x) { el.innerHTML = v; } }",
            "location.hash",
        ),
        (
            "class C { #v = location.hash; r() { el.innerHTML = this.#v; } }",
            "location.hash",
        ),
        (
            "class C { constructor() { this.#v = location.hash; } #v; r() { el.innerHTML = this.#v; } }",
            "location.hash",
        ),
        (
            "class C { constructor() { this.v = location.hash; } bind() { el.addEventListener('click', function () { el.innerHTML = this.v; }.bind(this)); } }",
            "location.hash",
        ),
        (
            "class C { constructor() { setTimeout(() => { this.v = location.hash; }); } r() { el.innerHTML = this.v; } }",
            "location.hash",
        ),
        (
            "class C { constructor() { el.addEventListener('message', (e) => { this.v = e.data; }); } r() { el.innerHTML = this.v; } }",
            "data",
        ),
        // `new W(x)` runs W's body, or the class constructor, with `x`.
        (
            "function W(u) { this.u = u; el.innerHTML = this.u; } new W(location.hash);",
            "location.hash",
        ),
        (
            "class C { constructor(u) { el.innerHTML = u; } } new C(location.hash);",
            "location.hash",
        ),
    ] {
        let found = findings(js);
        assert!(
            found.iter().any(|v| v.source.contains(source)),
            "{js}: expected a finding from {source}, got {found:?}"
        );
    }
}

#[test]
fn destructured_for_of_assignment_targets_keep_iterable_taint() {
    for code in [
        "let value; for ([value] of [location.hash]) { el.innerHTML = value; }",
        "let value; for ({value} of [{value: location.hash}]) { el.innerHTML = value; }",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "destructured for-of target lost source taint: {code} -> {found:?}"
        );
    }

    let after_loop = findings("for (const value of [location.hash]) {} document.write(value);");
    assert!(
        after_loop.is_empty(),
        "a block-scoped for-of binding leaked taint past its loop: {after_loop:?}"
    );
}

#[test]
fn beforeinput_handler_value_is_a_user_input_source() {
    let found = findings(
        "el.addEventListener('beforeinput', event => { el.innerHTML = event.target.value; });",
    );
    assert!(
        found.iter().any(|v| v.sink == "innerHTML"),
        "beforeinput target value lost source taint: {found:?}"
    );
}

#[test]
fn input_event_property_handlers_taint_target_value() {
    for code in [
        "el.oninput = event => { el.innerHTML = event.target.value; };",
        "el.onpaste = function (e) { el.innerHTML = e.target.value; };",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "input event property handler lost source taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn hashchange_and_popstate_property_handlers_taint_payload_fields() {
    for code in [
        "window.onhashchange = event => { el.innerHTML = event.newURL; };",
        "window.onpopstate = ({state}) => { el.innerHTML = state; };",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "history event property handler lost source taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn composition_handlers_taint_live_user_input() {
    for code in [
        "el.addEventListener('compositionend', e => { el.innerHTML = e.target.value; });",
        "el.oncompositionupdate = e => { el.innerHTML = e.target.value; };",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "composition handler lost source taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn qualified_storage_getitem_calls_remain_sources() {
    for code in [
        "el.innerHTML = window.localStorage.getItem('token');",
        "el.innerHTML = globalThis.sessionStorage.getItem('token');",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "qualified storage read lost source taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn global_url_search_params_constructors_keep_query_taint() {
    for code in [
        "const params = new window.URLSearchParams(location.search); el.innerHTML = params.get('q');",
        "const params = new globalThis.URLSearchParams(location.hash); el.innerHTML = params.get('q');",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "global URLSearchParams constructor lost query taint: {code} -> {found:?}"
        );
    }

    let found = findings(
        "function render(URLSearchParams) { const params = new window.URLSearchParams(location.search); el.innerHTML = params.get('q'); } render(function () {});",
    );
    assert!(
        found.iter().any(|v| v.sink == "innerHTML"),
        "a local constructor parameter must not shadow window.URLSearchParams: {found:?}"
    );
}

#[test]
fn global_url_constructors_keep_component_taint() {
    for code in [
        "const url = new window.URL(location.href); el.innerHTML = url.hash;",
        "const url = new globalThis['URL'](location.search); el.innerHTML = url.search;",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "global URL constructor lost component taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn qualified_xhr_constructors_keep_response_sources() {
    for code in [
        "const xhr = new window.XMLHttpRequest(); el.innerHTML = xhr.responseText;",
        "const xhr = new globalThis['XMLHttpRequest'](); el.innerHTML = xhr.response;",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "qualified XHR constructor lost response taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn aliases_of_global_url_and_xhr_constructors_keep_class_flows() {
    for code in [
        "const URLParams = window.URLSearchParams; const params = new URLParams(location.search); el.innerHTML = params.get('q');",
        "const XHR = globalThis.XMLHttpRequest; const xhr = new XHR(); el.innerHTML = xhr.responseText;",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "aliased global constructor lost source taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn computed_storage_properties_are_tainted_values() {
    for code in [
        "el.innerHTML = localStorage['token'];",
        "el.innerHTML = window.sessionStorage[`payload`];",
    ] {
        let found = findings(code);
        assert!(
            found.iter().any(|v| v.sink == "innerHTML"),
            "computed storage read lost source taint: {code} -> {found:?}"
        );
    }
}

#[test]
fn for_in_json_keys_keep_attacker_controlled_names() {
    let found =
        findings("for (const key in JSON.parse(location.hash.slice(1))) { el.innerHTML = key; }");
    assert!(
        found.iter().any(|v| v.sink == "innerHTML"),
        "attacker-controlled JSON key lost source taint: {found:?}"
    );

    let found = findings("for (const index in location.hash) { el.innerHTML = index; }");
    assert!(
        found.is_empty(),
        "string iteration yields numeric indices, not source text: {found:?}"
    );

    let after_loop =
        findings("for (const key in JSON.parse(location.hash.slice(1))) {} document.write(key);");
    assert!(
        after_loop.is_empty(),
        "a block-scoped for-in key leaked taint past its loop: {after_loop:?}"
    );

    let shadowed_json = findings(
        "const JSON = {parse: input => ({safe: true})}; for (const key in JSON.parse(location.hash)) { document.write(key); }",
    );
    assert!(
        shadowed_json.is_empty(),
        "a local JSON.parse implementation must not taint generated keys: {shadowed_json:?}"
    );
}

#[test]
fn local_html_helpers_override_generic_sink_names() {
    let safe = findings("function html(value) { console.log(value); } html(location.hash);");
    assert!(
        safe.is_empty(),
        "a user-defined non-sink named html must not be reported: {safe:?}"
    );

    let dangerous = findings("function html(value) { el.innerHTML = value; } html(location.hash);");
    assert!(
        dangerous.iter().any(|v| v.sink == "innerHTML"),
        "the function summary must keep a real sink under the html name: {dangerous:?}"
    );
}

#[test]
fn with_statement_walks_body_without_leaking_function_locals() {
    let found = findings("with (document) { document.write(location.hash); }");
    assert!(
        found.iter().any(|v| v.sink == "document.write"),
        "sink in a with body was skipped: {found:?}"
    );

    let safe = findings(
        "function render() { with (document) { var q = location.hash; } } render(); document.write(q);",
    );
    assert!(
        safe.is_empty(),
        "var declared in a with body leaked past its function: {safe:?}"
    );
}

#[test]
fn thrown_expressions_still_walk_executable_sinks() {
    let found = findings("throw eval(location.hash);");
    assert!(
        found.iter().any(|v| v.sink == "eval"),
        "eval inside a thrown expression was skipped: {found:?}"
    );
}

/// A page-URL copy pins the navigation sinks it feeds, so the binding must not
/// outlive its scope or survive a rebinding — a stale entry hides a real flow.
#[test]
fn a_page_url_binding_does_not_pin_other_values_of_the_same_name() {
    for js in [
        "function a(){ const url = new URL(location); history.replaceState(null,'',url); } function go(url){ location.href = url; } go(location.hash.slice(1));",
        "const url = new URL(location.href); history.replaceState(null,'',url); const go = function (url) { location.href = url; }; go(location.hash.slice(1));",
        "const url = new URL(location.href); fetch('/next').then(r => r.json()).then(function (url) { location.href = url; });",
        "let u = new URL(location); u = location.hash.slice(1); location.href = u;",
        "var u = new URL(location.hash.slice(1)); [1].forEach(function(){ const u = new URL(location); }); location.href = u.href;",
        "const u = new URL(location); u.href = decodeURIComponent(location.hash.slice(1)); location.href = u;",
    ] {
        let found = findings(js);
        assert!(
            found.iter().any(|v| v.sink == "location.href"),
            "{js}: {found:?}"
        );
    }
}

#[test]
fn neutralized_or_unrelated_values_stay_clean() {
    for js in [
        "el.innerHTML = location.pathname.split('/').length;",
        // Only `data` carries the message; `origin` is checked, not rendered,
        // and it shadows an outer `origin`.
        "window.addEventListener('message', ({origin}) => { el.innerHTML = origin; });",
        "const origin = location.hash; addEventListener('message', ({origin}) => { el.innerHTML = origin; });",
        "const {host: h} = {host: 'x'}; el.innerHTML = h;",
        "['a', 'b'].forEach(v => { el.innerHTML = v; });",
        "(function (v) { el.innerHTML = v; })('static');",
        // The page's own URL, or a copy of it, cannot become `javascript:`.
        "const u = new URL(location.href); location.replace(u.pathname + '?x=1');",
        "if (top !== self) { top.location = self.location; }",
        "location.href = new URL(location.href).origin + '/login';",
        "el.innerHTML = 'Host: ' + new URL(location.href).host;",
        "const url = new URL(location); url.searchParams.set('p', 2); location.href = url;",
        "const {origin} = location; location.href = origin + '/login';",
        // A parameter named `location` is not the Location object.
        "function show(location) { location = location.trim(); console.log(location); } show(location.hash);",
        "function f({a}, b) { el.innerHTML = b; } f(location.hash, 'x');",
        // One class's `this` is not another's, nor the top level's.
        "class A { constructor() { this.v = location.hash; } } class B { r() { el.innerHTML = this.v; } }",
        "class A { constructor() { this.v = location.hash; } } el.innerHTML = this.v;",
        "function A() { this.u = location.hash; } function B() { el.innerHTML = this.u; }",
        "function A() { this.u = location.hash; } el.innerHTML = this.u;",
        "class C { constructor() { this.v = location.hash; } bind() { window.addEventListener('message', function (e) { el.innerHTML = this.v; }); } }",
        "class C { constructor() { this.v = location.hash; } bind() { window.onmessage = function (e) { el.innerHTML = this.v; }; } }",
        "this.v = location.hash; class B { r(a) { el.innerHTML = this.v; return a; } } new B().r(location.search);",
        "class C { constructor() { this.v = location.hash; } load() { var get = db.transaction('n').objectStore('n').get('k'); get.onsuccess = function (ev) { el.innerHTML = this.v; }; } }",
        // A non-arrow function, a nested class and the class itself (static)
        // each have their own `this`.
        "class C { constructor() { this.v = location.hash; } r() { [1].forEach(function () { el.innerHTML = this.v; }); } }",
        "class C { constructor() { this.v = location.hash; } r() { class D { m() { el.innerHTML = this.v; } } } }",
        "class C { static init() { this.v = location.hash; } r() { el.innerHTML = this.v; } }",
        "class C { static { this.v = location.hash; } } el.innerHTML = this.v;",
        "class C { constructor() { this.v = location.hash; } r() { fetch('/').then(function () { el.innerHTML = this.v; }); } }",
        "this.v = location.hash; class B { r() { el.innerHTML = this.v; } }",
        "(function () { this.v = location.hash; })(); var o = { m() { el.innerHTML = this.v; } };",
        "fetch('/').then(function () { this.v = location.hash; }); var o = { m() { el.innerHTML = this.v; } };",
        "const f = () => { this.v = location.hash; }; class B { r() { el.innerHTML = this.v; } }",
        "class C { #v = location.hash; r() { el.innerHTML = this.v; } }",
        "var o = { a() { this.u = location.hash; } }; var p = { b() { el.innerHTML = this.u; } };",
        "const v = location.hash; class C { r(v) { el.innerHTML = v; } }",
        "class C { v = 'static'; r() { el.innerHTML = this.v; } }",
        "class C { static v = location.hash; r() { el.innerHTML = this.v; } }",
        "const v = location.hash; function f(v = 'x') { el.innerHTML = v; } f();",
        "const o = {get v() { return 'x'; }}; el.innerHTML = o.v;",
        // A default only applies when the argument is left out.
        "function outer(x) { function inner(v = x) { el.innerHTML = v; } inner(); }",
        "function outer(x) { const inner = (v = x) => v; el.innerHTML = inner(); } outer('a');",
        "class C { constructor(opts) { function h(v = opts) { el.innerHTML = v; } h(); } } new C({});",
        // …and not when the name it is called by belongs to another function.
        "function get(name, url = location.href) { return new URL(url).searchParams.get(name); } function q() { function get(k) { return store[k]; } el.innerHTML = get('a'); } q();",
        "function e(t, n = location.search) { return n; } function r() { var e = function (t) { return t; }; el.innerHTML = e(1); } r();",
        "function render(html = location.hash) { el.innerHTML = html; } render('<b>x</b>');",
        "const f = (a, v = location.hash) => { el.innerHTML = v; }; f(1, 'x');",
        "(function (v = location.hash) { el.innerHTML = v; })('x');",
        "class C { #v = 'a'; r() { el.innerHTML = this.#v; } }",
        "class C { v = location.hash; r() { el.innerHTML = this.#v; } }",
        "class C { constructor() { this.v = location.hash; } r() { el.addEventListener('click', function () { el.innerHTML = this.v; }.bind(el)); } }",
        "class C { constructor() { setTimeout(function () { this.v = location.hash; }); } r() { el.innerHTML = this.v; } }",
        "function W(u) { el.innerHTML = u; } new W('x');",
        "class C { constructor(u) { el.innerHTML = u; } } new C('<b>');",
        // `currentScript.src` is a source only for a script loaded from a
        // marker-carrying URL (see `PageMarkup::current_script_src`).
        "document.write(new URL(document.currentScript.src).searchParams.get('msg'));",
    ] {
        let found = findings(js);
        assert!(found.is_empty(), "{js}: {found:?}");
    }
}

#[test]
fn a_class_method_sink_is_reported_once() {
    let found = findings("class C { r() { el.innerHTML = location.hash; } } new C().r();");
    assert_eq!(found.len(), 1, "{found:?}");
}

#[test]
fn a_sink_nested_in_a_jquery_argument_is_reported_once() {
    let found = findings("$(eval(location.hash));");
    assert_eq!(
        found.iter().filter(|v| v.sink == "eval").count(),
        1,
        "{found:?}"
    );
}

#[test]
fn current_script_src_is_a_source_only_for_a_reflected_script_url() {
    let markup = PageMarkup {
        current_script_src: true,
        ..Default::default()
    };
    let found = AstDomAnalyzer::new()
        .with_reflected_markup(markup)
        .analyze(
            "var self = document.currentScript.src; var msg = new URL(self).searchParams.get('msg') || ''; if (msg) { document.write(msg); }",
        )
        .unwrap();
    assert!(
        found
            .iter()
            .any(|v| v.sink == "document.write" && v.source.starts_with("markup:")),
        "{found:?}"
    );

    // Other reflected slots on the page do not make it a source.
    let mut markup = PageMarkup::default();
    markup.text.insert("t".to_string());
    let found = AstDomAnalyzer::new()
        .with_reflected_markup(markup)
        .analyze("document.write(document.currentScript.src);")
        .unwrap();
    assert!(found.is_empty(), "{found:?}");
}
