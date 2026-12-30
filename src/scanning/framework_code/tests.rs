use super::*;

/// The page that `template` is with `value` in the place of `$`, escaped as HTML.
fn page(template: &str, value: &str) -> String {
    let value = value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;");
    template.replace('$', &value)
}

/// The first payload for `template`, if it arrives there as code, and its framework.
fn found(template: &str) -> Option<(Framework, bool, String)> {
    let places = places(&page(template, probe()));
    let mut found = places.into_iter().filter(|place| {
        let payload = place.payload(7);
        runs(&page(template, &payload), *place, 7)
    });
    found
        .next()
        .map(|place| (place.framework, place.is_sure, place.payload(7)))
}

fn payload(template: &str) -> Option<String> {
    found(template).map(|(_, _, payload)| payload)
}

const ALPINE: &str = "<script defer src='/alpine.min.js'></script>";

#[test]
fn a_string_of_an_expression_is_left_with_its_quote() {
    for (markup, expected) in [
        ("<div x-data=\"{ q: '$' }\"></div>", "'+alert(7)+'"),
        ("<div x-data='{ q: \"$\" }'></div>", "\"+alert(7)+\""),
        ("<div x-data=\"{ q: `$` }\"></div>", "${alert(7)}"),
        ("<div x-data x-init=\"load('$')\"></div>", "'+alert(7)+'"),
        ("<div x-data><b x-text=\"'$'\"></b></div>", "'+alert(7)+'"),
        ("<div x-data><b :title=\"'$'\"></b></div>", "'+alert(7)+'"),
        ("<div x-data=\"{ page: $ }\"></div>", "alert(7)"),
    ] {
        let markup = format!("{ALPINE}{markup}");
        assert_eq!(payload(&markup).as_deref(), Some(expected), "{markup}");
    }
}

#[test]
fn a_value_that_the_page_escapes_for_the_string_stays_in_it() {
    // What `json_encode` with every flag makes of the quote, or a `\` before it.
    for escaped in [r"\u0027", r"\&#39;"] {
        let template = format!("{ALPINE}<div x-data=\"{{ q: '$' }}\"></div>");
        let page = |value: &str| template.replace('$', &value.replace('\'', escaped));
        let place = places(&page(probe()))[0];
        assert_eq!(place.payload(1), "'+alert(1)+'");
        assert!(!runs(&page(&place.payload(1)), place, 1), "{escaped}");
    }
}

#[test]
fn an_attribute_needs_the_framework_that_reads_it() {
    for markup in [
        // Nothing loads it.
        "<div x-data=\"{ q: '$' }\"></div>",
        "<div ng-app>{{ '$' }}</div>",
        // Alpine reads no attribute outside a component, or in what it is told to leave.
        "<script src=/a.js></script><b x-text=\"'$'\"></b>",
        "<script src=/a.js></script><div x-data><p x-ignore><b x-text=\"'$'\"></b></p></div>",
        // This build runs no code.
        "<script src=/@alpinejs/csp/cdn.min.js></script><div x-data=\"{ q: '$' }\"></div>",
        // No attribute of a framework.
        "<script src=/alpine.js></script><div x-data data-q=\"'$'\"></div>",
        "<script src=/app.js></script><div data-bind=\"text: '$'\"></div>",
        "<script src=/htmx.js></script><div hx-disable><b hx-on:click=\"go('$')\"></b></div>",
        "<script src=/htmx.js></script><b hx-vals='{\"q\": \"$\"}'></b>",
        "<script src=/htmx.js></script><b hx-get=\"/x?q=$\"></b>",
    ] {
        assert_eq!(found(markup), None, "{markup}");
    }
}

#[test]
fn each_framework_is_told_by_its_own_markup() {
    use Framework::*;
    for (markup, framework, expected) in [
        (
            "<script src=/knockout.js></script><b data-bind=\"text: '$'\"></b>",
            Knockout,
            "'+alert(7)+'",
        ),
        (
            "<script src=/htmx.min.js></script><b hx-on:click=\"go('$')\"></b>",
            Htmx,
            "'+alert(7)+'",
        ),
        (
            "<script src=/htmx.min.js></script><b hx-vals=\"js:{q: '$'}\"></b>",
            Htmx,
            "'+alert(7)+'",
        ),
        (
            "<script src=/petite-vue.js init></script><div v-scope><p>$</p></div>",
            PetiteVue,
            "{{alert(7)}}",
        ),
        (
            "<script src=/vue.js></script><div id=app><p>$</p></div>\
             <script>Vue.createApp({}).mount('#app')</script>",
            Vue,
            "{{$emit.constructor('alert(7)')()}}",
        ),
        (
            "<script src=/vue.js></script><div id=app><p :title=\"'$'\"></p></div>\
             <script>new Vue({ el: '#app' })</script>",
            Vue,
            "'+$emit.constructor('alert(7)')()+'",
        ),
        (
            "<script src=/vue.js></script><div id=app><p>$</p></div><script>\
             const App = { data() { return { a: 1 } } };\
             Vue.component('x-y', { template: '<b/>' });\
             createApp(App).mount(document.getElementById('app'))</script>",
            Vue,
            "{{$emit.constructor('alert(7)')()}}",
        ),
        (
            "<script src=/vue.js></script><div id=app><p :title=\"'$'\"></p></div>\
             <script>new Vue({ el: 'div#app', delimiters: ['[[', ']]'] })</script>",
            Vue,
            "'+$emit.constructor('alert(7)')()+'",
        ),
        (
            "<script src=/vue.js></script><div id=app><p v-for=\"i in ['$']\"></p></div>\
             <script>new Vue({ el: '#app' })</script>",
            Vue,
            "'+$emit.constructor('alert(7)')()+'",
        ),
        (
            "<script src=/angular.js></script><html ng-app><title>$</title></html>",
            AngularJs,
            "{{constructor.constructor('alert(7)')()}}",
        ),
        (
            "<script src=/angular.js></script><p>$</p>\
             <script>angular.bootstrap(document, ['app'])</script>",
            AngularJs,
            "{{constructor.constructor('alert(7)')()}}",
        ),
        (
            "<script src=/ko.js></script><b id=a data-bind=\"text: '$'\"></b>\
             <script>ko.applyBindings(vm, document.getElementById('a'))</script>",
            Knockout,
            "'+alert(7)+'",
        ),
        (
            "<script src=/angular.js></script><div ng-app><p>$</p></div>",
            AngularJs,
            "{{constructor.constructor('alert(7)')()}}",
        ),
        (
            "<script src=/angular.js></script><div ng-app><p title='$'></p></div>",
            AngularJs,
            "{{constructor.constructor('alert(7)')()}}",
        ),
        (
            "<script src=/angular.js></script><div ng-app ng-init=\"q = '$'\"></div>",
            AngularJs,
            "'+constructor.constructor('alert(7)')()+'",
        ),
    ] {
        let expected = Some((framework, true, expected.to_string()));
        assert_eq!(found(markup), expected, "{markup}");
    }
}

#[test]
fn text_outside_a_template_is_text() {
    for markup in [
        // Another element is the root.
        "<script src=/vue.js></script><p>$</p><div id=app></div>\
         <script>new Vue({ el: '#app' })</script>",
        // The component has markup of its own.
        "<script src=/vue.js></script><div id=app><p>$</p></div>\
         <script>new Vue({ el: '#app', template: '<b/>' })</script>",
        "<script src=/vue.runtime.global.js></script><div id=app><p>$</p></div>\
         <script>createApp({}).mount('#app')</script>",
        "<script src=/ko.js></script><p data-bind=\"text: '$'\"></p><div id=a></div>\
         <script>ko.applyBindings(vm, document.getElementById('a'))</script>",
        // Nothing makes something of the template.
        "<script src=/alpine.js></script><template><div x-data=\"{ q: '$' }\"></div></template>",
        // Other braces.
        "<script src=/vue.js></script><div id=app><p>$</p></div>\
         <script>createApp({ delimiters: ['[[', ']]'] }).mount('#app')</script>",
        "<script src=/vue.js></script><div id=app><p v-pre>$</p></div>\
         <script>new Vue({ el: '#app' })</script>",
        "<script src=/angular.js></script><div ng-app><p ng-non-bindable>$</p></div>",
        "<script src=/angular.js></script><div ng-app><p ng-non-bindable ng-init=\"q='$'\"></p></div>",
        "<script src=/angular.js></script><div ng-app>\
         <p data-ng-non-bindable ng-init=\"q='$'\"></p></div>",
        "<script src=/angular.js></script><div ng-app></div><p>$</p>",
        "<script src=/angular.js></script><div ng-app>$</div>\
         <script>p.startSymbol('[[')</script>",
        // Nothing starts it.
        "<script src=/angular.js></script><div ng-controller=A>$</div>",
        "<script src=/angular.js></script><div id=a></div><p>$</p>\
         <script>angular.bootstrap(document.getElementById('a'), [])</script>",
        // The call does not get out of the sandbox.
        "<script src=/ajax/libs/angularjs/angular.js@1.5.8></script><div ng-app>$</div>",
        "<script src=https://x.test/angular@1.5.8/angular.js></script><div ng-app>$</div>",
    ] {
        assert_eq!(found(markup), None, "{markup}");
    }
}

#[test]
fn a_bundle_that_mounts_out_of_sight_is_not_sure() {
    let markup = "<div id=app><p v-if=ok>$</p></div><script src=/assets/index-3f.js></script>";
    let (framework, is_sure, _) = found(markup).expect("the markup is written for Vue");
    assert_eq!((framework, is_sure), (Framework::Vue, false));
    // Without a directive nothing says that it is Vue.
    let markup = markup.replace(" v-if=ok", "");
    assert_eq!(found(&markup), None);
}

#[test]
fn what_the_page_does_not_show_is_not_sure() {
    for (markup, framework) in [
        // The component may have a template.
        (
            "<div id=app><p>$</p></div><script type=module>import App from './app.js';\
             createApp(App).mount('#app')</script>",
            Framework::Vue,
        ),
        // The script may choose other braces.
        (
            "<script src=/angular.js></script><script src=/app.js></script><div ng-app>$</div>",
            Framework::AngularJs,
        ),
    ] {
        let (found, is_sure, _) = found(markup).expect(markup);
        assert_eq!((found, is_sure), (framework, false), "{markup}");
    }
    let own_braces = "<script src=/angular.js></script><script src=/app.js></script>\
        <div ng-app>$ {{ name }}</div>";
    assert!(found(own_braces).is_some_and(|(_, is_sure, _)| is_sure));
}

#[test]
fn a_reference_stands_for_a_quote_that_is_taken_out() {
    let template = format!("{ALPINE}<div x-data=\"{{ q: '$' }}\"></div>");
    let page = |value: &str| template.replace('$', &value.replace(['\'', '"'], ""));
    let place = places(&page(probe()))[0];
    assert!(!runs(&page(&place.payload(7)), place, 7));
    let payload = place.payload_of_references(7).unwrap();
    assert_eq!(payload, "&#39;+alert(7)+&#39;");
    assert!(runs(&page(&payload), place, 7));
    // Nor does it get out if the `&` is escaped.
    assert!(!runs(&page(&payload.replace('&', "&amp;")), place, 7));
}

#[test]
fn a_call_with_another_number_is_not_of_this_parameter() {
    let markup = format!("{ALPINE}<div x-data=\"{{ q: '$' }}\"></div>");
    let place = places(&page(&markup, probe()))[0];
    let shown = page(&markup, &place.payload(8));
    assert!(runs(&shown, place, 8));
    assert!(!runs(&shown, place, 7));
}

#[test]
fn the_cheap_gate_lets_every_kind_of_place_pass() {
    for markup in [
        "<div x-data></div>",
        "<div v-scope></div>",
        "<b data-bind='text: a'></b>",
        "<b hx-on:click='a()'></b>",
        "<b hx-vals='js:{}'></b>",
        "<html ng-app>",
        "<html data-ng-app>",
        "<div ng-controller=A>",
        "<script>new Vue({el: '#a'})</script>",
        "<script>createApp({}).mount('#a')</script>",
        "<p v-if=ok></p>",
    ] {
        assert!(may_run(markup), "{markup}");
    }
    for markup in [
        "<p>x data</p>",
        "<b hx-get=/a></b>",
        "<div data-reactroot></div>",
        "",
    ] {
        assert!(!may_run(markup), "{markup}");
    }
}

#[test]
fn a_string_that_is_written_as_html_takes_a_tag() {
    // The string is written with `JSON.stringify`, so no quote gets out of it.
    let page = |template: &str, value: &str| {
        let value = value.replace('\\', "\\\\").replace('"', "\\\"");
        super::tests::page(template, &value.replace('<', "\\u003c"))
    };
    let found = |template: &str| {
        let places = places(&page(template, probe()));
        let mut found = places.into_iter().filter(|place| {
            let payload = place.payload(7);
            runs(&page(template, &payload), *place, 7)
        });
        found.next().map(|place| place.payload(7))
    };
    let markup = "<img src=x onerror=alert(7)>";
    for (template, expected) in [
        (
            "<div x-data='{ q: \"$\" }'><p x-html=q></p></div>",
            Some(markup),
        ),
        (
            "<div x-data='{ page: { \"q\": \"To $\" } }'><p x-html='page.q || none'></p></div>",
            Some(markup),
        ),
        ("<div x-data><p x-html='\"$\"'></p></div>", Some(markup)),
        ("<div x-data='{ q: \"$\" }'><p x-text=q></p></div>", None),
        // Another name, or a function that may escape it.
        (
            "<div x-data='{ q: \"$\" }'><p x-html=query></p></div>",
            None,
        ),
        (
            "<div x-data='{ q: \"$\" }'><p x-html='clean(q)'></p></div>",
            None,
        ),
        ("<div x-data><p x-html='clean(\"$\")'></p></div>", None),
        // What it has is a number, or another variable.
        (
            "<div x-data='{ page: { q: \"$\" }, q: 1 }'><p x-html=q></p></div>",
            None,
        ),
        (
            "<div x-data='{ q: \"$\" }'><p x-html=q.length></p></div>",
            None,
        ),
        (
            "<div x-data='{ q: \"$\" }'></div><div x-data='{ q: 1 }'><p x-html=q></p></div>",
            None,
        ),
    ] {
        let template = format!("{ALPINE}{template}");
        assert_eq!(found(&template).as_deref(), expected, "{template}");
    }
}

/// Each was seen to run in a browser with Alpine 3, petite-vue or Vue 3.
#[test]
fn a_string_that_the_page_goes_to_takes_a_scheme() {
    // `json_encode` with every flag: nothing gets out of the string.
    let page = |template: &str, value: &str| {
        let escape = |c: char| match c {
            c if c.is_ascii_alphanumeric() || c == ' ' => c.to_string(),
            c => format!("\\u{:04x}", c as u32),
        };
        template.replace('$', &value.chars().map(escape).collect::<String>())
    };
    let found = |template: &str| {
        // The place is found by the marker, which has no sign in it.
        let places = places(&page(template, probe()));
        let mut found = places.into_iter().filter(|place| {
            let payload = place.payload(7);
            runs(&page(template, &payload), *place, 7)
        });
        found.next().map(|place| place.payload(7))
    };
    let address = Some("javascript:alert(7)//".to_string());
    let markup = Some("<img src=x onerror=alert(7)>".to_string());
    for (template, expected) in [
        (
            "<div x-data=\"{ q: '$' }\"><a :href=q>x</a></div>",
            &address,
        ),
        (
            "<div x-data=\"{ q: '$' }\"><a x-bind:href=\"q || '/'\">x</a></div>",
            &address,
        ),
        (
            "<div v-scope=\"{ q: '$' }\"><form :action=q></form></div>",
            &address,
        ),
        (
            "<div x-data=\"{ q: '$' }\"><iframe :src=q></iframe></div>",
            &address,
        ),
        (
            "<div x-data=\"{ q: '$' }\"><b @click=\"location.href = q\">x</b></div>",
            &address,
        ),
        (
            "<div x-data=\"{ q: '$' }\"><b @click=\"window.open(q, '_self')\">x</b></div>",
            &address,
        ),
        (
            "<div x-data><b @click.prevent=\"window.location='$'\">x</b></div>",
            &address,
        ),
        (
            "<div x-data=\"{ q: '$' }\"><iframe :srcdoc=q></iframe></div>",
            &markup,
        ),
        (
            "<div x-data=\"{ q: '$' }\" x-init=\"$el.innerHTML = q\"></div>",
            &markup,
        ),
        (
            "<div x-data=\"{ q: '$' }\" x-init=\"n = 1; $refs.o.insertAdjacentHTML('beforeend', q)\"></div>",
            &markup,
        ),
        (
            "<div x-data><b @click=\"$el.innerHTML='$'\">x</b></div>",
            &markup,
        ),
        // The value is not the start of the address.
        (
            "<div x-data=\"{ q: '/u/$' }\"><a :href=q>x</a></div>",
            &None,
        ),
        (
            "<div x-data=\"{ q: '$' }\"><a :href=\"'/u/' + q\">x</a></div>",
            &None,
        ),
        ("<div x-data><a :href=\"'/u/' + '$'\">x</a></div>", &None),
        ("<div x-data><a :href=\"link('$')\">x</a></div>", &None),
        // No script runs there.
        ("<div x-data=\"{ q: '$' }\"><img :src=q></div>", &None),
        ("<div x-data=\"{ q: '$' }\"><b :title=q>x</b></div>", &None),
        (
            "<div x-data=\"{ q: '$' }\" x-init=\"$el.textContent = q\"></div>",
            &None,
        ),
        // A name of the component, and a comparison.
        (
            "<div x-data=\"{ location: '' }\"><b @click=\"location = '$'\">x</b></div>",
            &None,
        ),
        (
            "<div x-data=\"{ open(id) {} }\"><b @click=\"open('$')\">x</b></div>",
            &None,
        ),
        (
            "<div x-data=\"{ q: '$' }\"><b @click=\"if (location.href == q) n = 1\">x</b></div>",
            &None,
        ),
        // It may be changed on the way.
        (
            "<div x-data=\"{ q: '$' }\" x-init=\"$el.innerHTML = clean(q)\"></div>",
            &None,
        ),
    ] {
        // The names of Alpine have the sign that stands for the value.
        let template = template
            .replace("$el", "\u{1}el")
            .replace("$refs", "\u{1}refs");
        let page = found(&format!("{ALPINE}{template}"));
        assert_eq!(&page, expected, "{template}");
    }
    // Not even asked for behind the start of an address, and no proof there.
    let at = |start: &str| {
        let template =
            format!("{ALPINE}<div x-data=\"{{ q: '{start}$' }}\"><a :href=q>x</a></div>");
        move |value: &str| page(&template, value)
    };
    let is_address = |place: &Place| place.way_in == WayIn::Address;
    let (first, behind) = (at(""), at("/u/"));
    assert!(!places(&behind(probe())).iter().any(is_address));
    let place = places(&first(probe()))
        .into_iter()
        .find(is_address)
        .unwrap();
    assert!(runs(&first(&place.payload(7)), place, 7));
    assert!(!runs(&behind(&place.payload(7)), place, 7));
    // Its templates do not see `location`.
    let vue = |markup: &str| {
        found(&format!(
            "<script src=/vue.js></script><div id=app>{markup}</div>\
             <script>Vue.createApp({{}}).mount('#app')</script>"
        ))
    };
    assert_eq!(vue("<a :href=\"'$'\">x</a>"), address);
    assert_eq!(vue("<b @click=\"location.href='$'\">x</b>"), None);
}
