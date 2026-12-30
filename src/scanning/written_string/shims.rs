//! Small stand-ins for the libraries that write a value of a script into the page.
//!
//! `new Vue({data: {q: '…'}})` with `<p v-html="q">`, `Alpine.data`, `ko.applyBindings`,
//! `React.createElement` and `Mustache.render` are no code of the page, so [`super`] knows
//! nothing of them. What they do with a value is little, and is written here as a script that
//! is run before those of the page. The attributes of a framework become one that is run
//! behind them.
//!
//! This is only for a run that asks for uses: a finding needs a payload that comes back and
//! goes the same way.

use crate::scanning::framework_code::args_of;
use crate::utils::html::parse_document_bounded;
use regex::Regex;
use scraper::ElementRef;
use std::fmt::Write;
use std::sync::LazyLock;

/// Attributes of frameworks that are read at most.
const MAX_BINDINGS: usize = 200;
/// Code of one attribute, in bytes.
const MAX_EXPRESSION: usize = 2048;
/// Markup in a script that is read as a template, in bytes.
const MAX_TEMPLATE: usize = 8 << 10;

const VUE: &str = r"var $apps=[];
function Vue(o){$apps.push([o,o.el]);this.$mount=function(e){$apps.push([o,e]);return this}}
Vue.createApp=function(o){var a={mount:function(e){$apps.push([o,e]);return a},use:function(){return a},
component:function(){return a},directive:function(){return a},provide:function(){return a}};return a};
Vue.use=Vue.component=Vue.directive=Vue.filter=function(){};
Vue.ref=Vue.shallowRef=function(v){return{$ref:1,value:v}};
Vue.reactive=Vue.readonly=function(v){return v};
Vue.computed=function(f){return{$ref:1,value:f()}};
Vue.onMounted=Vue.watchEffect=function(f){f()};
function $vm_of(o){
var d=o.data||{};if(typeof d==='function')d=d.call({},{});
var m=Object.assign({},d,o.methods||{});
if(o.setup){var s=o.setup({},{})||{};Object.keys(s).forEach(function(k){var v=s[k];
m[k]=typeof v==='object'&&v&&v.$ref===1?v.value:v})}
var c=o.computed||{};Object.keys(c).forEach(function(k){if(typeof c[k]==='function')m[k]=c[k].call(m)});
m.$el=document.createElement('div');m.$refs={};m.$nextTick=function(f){f&&f.call(m)};
if(typeof o.created==='function')o.created.call(m);
if(typeof o.mounted==='function')o.mounted.call(m);
return m}";

const ALPINE: &str = r"var $data={},$store={};
var Alpine={data:function(n,f){$data[n]=f},store:function(n,v){if(v===undefined)return $store[n];$store[n]=v},
start:function(){},plugin:function(){},directive:function(){},magic:function(){}};";

const KNOCKOUT: &str = r"var $roots=[];
function $un(v){return typeof v==='function'?v():v}
var ko={observable:function(v){return function(n){if(n!==undefined)v=n;return v}},
applyBindings:function(m){$roots.push(m||{})},unwrap:$un,toJS:$un,utils:{unwrapObservable:$un}};
ko.observableArray=ko.observable;
ko.computed=ko.pureComputed=ko.dependentObservable=function(f){return function(){return f()}};";

const REACT: &str = r"function $element(t,p){
p=p||{};
if(typeof t==='function')return t(p);
if(p.dangerouslySetInnerHTML)$sink_react(p.dangerouslySetInnerHTML.__html);
if(t==='a'&&p.href)$sink_href(p.href);
if(t==='iframe'&&p.src&&p.sandbox===undefined)$sink_href(p.src);
if(t==='iframe'&&p.srcDoc&&p.sandbox===undefined)$sink_srcdoc(p.srcDoc);
return document.createElement('div')}
var React={createElement:$element,Fragment:'div',Component:function(p){this.props=p},
useState:function(v){return[typeof v==='function'?v():v,function(){}]},useRef:function(v){return{current:v}},
useEffect:function(f){f()},useLayoutEffect:function(f){f()},useMemo:function(f){return f()},
useCallback:function(f){return f},memo:function(f){return f}};
var ReactDOM={createRoot:function(){return{render:function(){}}},hydrateRoot:function(){},
render:function(){},hydrate:function(){}};
var preact={h:$element,render:function(){}};";

/// Templates that show a value escaped or as it is, with their sections. What this does not
/// know gives a text that nobody knows (`$any`).
const TEMPLATES: &str = r#"function $path(v,p){
if(p==='.'||p==='this')return v&&v['.']!==undefined?v['.']:v;
return p.replace(/^this\./,'').split('.').reduce(function(o,k){return o==null?'':o[k]},v)}
function $plain(t,v){return t.replace(/\{\{\{\s*([\w.]+)\s*\}\}\}|\{\{&\s*([\w.]+)\s*\}\}/g,function(m,a,b){
var x=$path(v,a||b);return x==null?'':x}).replace(/\{\{[^{}]*\}\}/g,'')}
function $inner(o,v){return o&&typeof o==='object'?Object.assign({},v,o):Object.assign({},v,{'.':o})}
function $fill(t,v){
var p=t.indexOf('{{#'),w=t.indexOf('{{^'),a=p<0?w:w<0||p<w?p:w;if(a<0)return $plain(t,v);
var b=t.indexOf('}}',a),n=t.slice(a+3,b).trim().split(' '),h=n[0],k=n.length>1?n[1]:h,no=t.charAt(a+2)==='^';
var c='{{/'+h+'}}',z=t.indexOf(c,b),known=['if','unless','each','with'].includes(h);
if(z<0||n.length>2||n.length===2&&!known)return $any(t,v);
var body=t.slice(b+2,z),inner=body.includes('{{#');
if(body.includes('{{#'+h)||inner&&body.includes('{{else'))return $any(t,v);
var parts=body.split('{{else}}'),x=$path(v,k),is=Array.isArray(x)?x.length>0:!!x,out;
if(no||h==='unless')is=!is;
if(!is)out=parts.length>1?$fill(parts[1],v):'';
else if(no||h==='if'||h==='unless')out=$fill(parts[0],v);
else if(Array.isArray(x))out=x.map(function(o){return $fill(parts[0],$inner(o,v))}).join('');
else out=$fill(parts[0],$inner(x,v));
return $plain(t.slice(0,a),v)+out+$fill(t.slice(z+c.length),v)}
var Mustache={render:function(t,v){return $fill(t,v||{})},parse:function(){},to_html:function(t,v){return $fill(t,v||{})}};
var Handlebars={compile:function(t){return function(v){return $fill(t,v||{})}},registerHelper:function(){}};"#;

/// Markdown lets HTML through, unless an option says otherwise.
const MARKDOWN: &str = r"var $clean=false;
function $cleans(o){return !!o&&(!!o.sanitize||!!(o.renderer&&o.renderer.html))}
function marked(t,o){return $clean||$cleans(o)?'<p></p>':'<p>'+t+'</p>'}
marked.parse=marked.marked=marked;
marked.setOptions=marked.options=marked.use=function(o){if($cleans(o))$clean=true;return marked};
marked.Renderer=function(){};
var showdown={Converter:function(){this.makeHtml=function(t){return '<p>'+t+'</p>'};this.setOption=function(){}}};
function markdownit(o){
var m={use:function(){return m},set:function(n){if(n.html!==undefined)m.$html=n.html;return m},enable:function(){return m},disable:function(){return m},
render:function(t){return m.$html?'<p>'+t+'</p>':'<p></p>'}};
m.$html=o==='commonmark'||!!(o&&o.html);m.renderInline=m.render;return m}";

/// Lodash and Underscore.
const LODASH: &str = r#"function $at(o,p,d){
var k=typeof p==='string'?p.replace(/\[(\w+)\]/g,'.$1').split('.'):[].concat(p);
var v=k.reduce(function(o,k){return o==null?undefined:o[k]},o);return v===undefined?d:v}
function $each(l,f){if(Array.isArray(l))l.forEach(f);else Object.keys(l||{}).forEach(function(k){f(l[k],k)});return l}
var _={get:$at,each:$each,forEach:$each,
map:function(l,f){return(l||[]).map(typeof f==='string'?function(o){return $at(o,f)}:f)},
filter:function(l,f){return(l||[]).filter(f)},find:function(l,f){return(l||[]).find(f)},
join:function(l,s){return(l||[]).join(s)},head:function(l){return l[0]},first:function(l){return l[0]},
extend:Object.assign,assign:Object.assign,merge:Object.assign,
trim:function(s){return String(s).trim()},toString:function(s){return String(s)},identity:function(v){return v},
escape:function(s){return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;')},
unescape:function(s){return String(s).replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&#39;/g,"'").replace(/&amp;/g,'&')},
template:function(t){return function(v){
if(/<%[^=-]/.test(t))return $any(t,v);
return t.replace(/<%-[^%]*%>/g,'').replace(/<%=\s*([\w.]+)\s*%>/g,function(m,p){return $at(v||{},p)})}}};"#;

/// Dialogs and notes that take their text as HTML.
const DIALOGS: &str = r"function $note(m,t,o){if(!toastr.options.escapeHtml&&!(o&&o.escapeHtml)){$sink_dialog(m);if(t)$sink_dialog(t)}}
var toastr={options:{},success:$note,info:$note,warning:$note,error:$note};
function $fire(o,h){if(typeof o==='string'){$sink_dialog(o);if(h)$sink_dialog(h)}
else if(o){if(o.title)$sink_dialog(o.title);if(o.html)$sink_dialog(o.html);if(o.footer)$sink_dialog(o.footer)}
return Promise.resolve({})}
var Swal={fire:$fire,mixin:function(){return Swal}};
function $box(o){$sink_dialog(typeof o==='string'?o:o&&o.message);if(o&&o.title)$sink_dialog(o.title)}
var bootbox={alert:$box,confirm:$box,dialog:$box};
function tippy(t,o){if(o&&o.allowHTML&&typeof o.content==='string')$sink_dialog(o.content)}";

/// Whether `page` opens a dialog that [`DIALOGS`] has.
pub(super) fn has_dialog(page: &str) -> bool {
    const CALLS: [&str; 4] = ["toastr.", "Swal.", "bootbox.", "tippy("];
    CALLS.iter().any(|call| page.contains(call))
}

/// What a script puts there it gets back.
const STORES: &str = r"function $store(){var d={};return{setItem:function(k,v){d[k]=String(v)},
getItem:function(k){return d[k]===undefined?$any():d[k]},removeItem:function(k){d[k]=undefined},clear:function(){d={}}}}
var localStorage=$store(),sessionStorage=$store();";

/// The scripts to run before and behind those of `page`.
pub(super) fn of(page: &str) -> (String, String) {
    let mut before = String::new();
    let has = |word: &str| page.contains(word);
    let is_vue = has("new Vue") || has("createApp") && has("Vue");
    let is_alpine = has("x-data");
    let is_knockout = has("applyBindings");
    let libraries = [
        (is_vue, VUE),
        (is_alpine, ALPINE),
        (is_knockout, KNOCKOUT),
        (has("React.") || has("preact"), REACT),
        (has("Mustache.") || has("Handlebars."), TEMPLATES),
        (
            has("marked") || has("showdown") || has("markdownit"),
            MARKDOWN,
        ),
        (has("lodash") || has("underscore"), LODASH),
        (has_dialog(page), DIALOGS),
        (has("Storage.setItem"), STORES),
    ];
    for (is_used, code) in libraries {
        if is_used {
            before.push_str(code);
            before.push('\n');
        }
    }
    let behind = match is_vue || is_alpine || is_knockout {
        true => bindings(page, is_vue, is_alpine, is_knockout),
        false => String::new(),
    };
    (before, behind)
}

/// What the attributes of a framework do, as a script.
fn bindings(page: &str, is_vue: bool, is_alpine: bool, is_knockout: bool) -> String {
    let document = parse_document_bounded(page);
    let (mut vue, mut alpine, mut knockout) = (String::new(), String::new(), String::new());
    let mut left = MAX_BINDINGS;
    for element in document.tree.nodes().filter_map(ElementRef::wrap) {
        let tag = element.value().name();
        let attrs = element.value().attrs();
        for (name, code) in attrs.filter(|(_, code)| code.len() <= MAX_EXPRESSION) {
            if left == 0 {
                break;
            }
            let own_scope = name == "x-data";
            let is_code = own_scope
                || name.starts_with(['@', ':', 'v', 'x'])
                || is_knockout && name == "data-bind";
            if !is_code || code.trim().is_empty() {
                continue;
            }
            left -= 1;
            if is_knockout && name == "data-bind" {
                for (sink, code) in knockout_sinks(tag, code) {
                    let code = rooted(&code, &[]);
                    let _ = writeln!(knockout, "{sink}($un({code}));");
                }
                continue;
            }
            if is_alpine && own_scope {
                let _ = writeln!(alpine, "{}", alpine_scope(element, code, page));
                continue;
            }
            if is_vue && let Some(statement) = statement_of(tag, name, code, element, "v-for") {
                let _ = writeln!(
                    vue,
                    "if(typeof $at!=='string'||{}.includes($at)){{{statement}}}",
                    selectors_around(element)
                );
            }
        }
    }
    if is_vue {
        vue.push_str(&vue_templates(page));
    }
    let mut out = String::new();
    if is_vue {
        let _ = writeln!(
            out,
            "$apps.forEach(function($app){{var $at=$app[1],$vm=$vm_of($app[0]);\n{vue}}});"
        );
    }
    if is_knockout {
        let _ = writeln!(out, "$roots.forEach(function($vm){{\n{knockout}}});");
    }
    out.push_str(&alpine);
    // The page may start its framework in a callback.
    format!("setTimeout(function(){{\n{out}}},0)")
}

/// The selectors that find `element` or one around it, as a list of a script.
fn selectors_around(element: ElementRef<'_>) -> String {
    let around = element.ancestors().filter_map(ElementRef::wrap);
    let mut selectors = Vec::new();
    for element in around.chain([element]) {
        let element = element.value();
        selectors.push(element.name().to_string());
        selectors.extend(element.id().map(|id| format!("#{id}")));
        selectors.extend(element.classes().map(|class| format!(".{class}")));
    }
    serde_json::to_string(&selectors).unwrap_or_else(|_| "[]".into())
}

/// The `template` of a component stands in a script.
fn vue_templates(page: &str) -> String {
    static SINKS: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"template\s*:\s*(?:`([^`]+)`|'([^'\n]+)'|"((?:[^"\\\n]|\\.)+)")"#)
            .expect("a valid pattern")
    });
    let mut out = String::new();
    for found in SINKS.captures_iter(page).take(8) {
        let template = found.get(1).or(found.get(2)).or(found.get(3));
        let template = template
            .map_or("", |text| text.as_str())
            .replace("\\\"", "\"");
        if template.len() > MAX_TEMPLATE {
            continue;
        }
        let document = parse_document_bounded(&template);
        for element in document.tree.nodes().filter_map(ElementRef::wrap) {
            for (name, code) in element.value().attrs() {
                let tag = element.value().name();
                if let Some(statement) = statement_of(tag, name, code, element, "v-for") {
                    let _ = writeln!(out, "{statement}");
                }
            }
        }
    }
    out
}

/// What the attribute `name="code"` of Vue or Alpine does.
fn statement_of(
    tag: &str,
    name: &str,
    code: &str,
    element: ElementRef<'_>,
    loops: &str,
) -> Option<String> {
    let bare = name.split_once('.').map_or(name, |(name, _)| name);
    let sink = match bare {
        "v-html" => Some("$sink_v_html"),
        "x-html" => Some("$sink_x_html"),
        _ => None,
    };
    let bound = ["v-bind:", "x-bind:", ":"]
        .iter()
        .find_map(|start| name.strip_prefix(start));
    let sink = sink.or_else(|| sink_of(tag, bound?, element));
    let event = ["v-on:", "x-on:", "@"]
        .iter()
        .find_map(|start| name.strip_prefix(start));
    // The names of the loops around it, the inner one first.
    let mut around = vec![element];
    around.extend(element.ancestors().filter_map(ElementRef::wrap));
    let laps: Vec<(String, String)> = around
        .iter()
        .filter_map(|element| lap_of(element.value().attr(loops)?))
        .collect();
    let mut own: Vec<&str> = laps
        .iter()
        .flat_map(|(names, _)| names.split(','))
        .collect();
    own.push("$event");
    let mut statement = match (sink, event) {
        (Some(sink), _) => format!("{sink}({});", rooted(code, &own)),
        (None, Some(_)) => format!("(function($event){{{}}})({{}});", rooted(code, &own)),
        (None, None) if bare == "x-init" || bare == "x-effect" => {
            format!("(function(){{{}}})();", rooted(code, &own))
        }
        _ => return None,
    };
    for (names, items) in &laps {
        let items = rooted(items, &own);
        statement = format!("({items}).forEach(function({names}){{{statement}}});");
    }
    Some(statement)
}

/// `(item, at) in items`
fn lap_of(code: &str) -> Option<(String, String)> {
    let (names, items) = code.split_once(" in ").or(code.split_once(" of "))?;
    let names = names.trim().trim_start_matches('(').trim_end_matches(')');
    let is_name = |name: &str| !name.is_empty() && name.chars().all(is_word);
    let names: Vec<&str> = names.split(',').map(str::trim).collect();
    let is_plain = names.iter().all(|name| is_name(name));
    is_plain.then(|| (names.join(","), items.trim().to_string()))
}

/// What the framework does with an address or a markup for the attribute `name`. Not for
/// `:innerHTML`: the parser of the page makes `:innerhtml` of it, which is no property.
fn sink_of(tag: &str, name: &str, element: ElementRef<'_>) -> Option<&'static str> {
    let is_sandboxed = element.value().attr("sandbox").is_some();
    match (tag, name.split('.').next()?) {
        ("a" | "area", "href") => Some("$sink_href"),
        ("iframe", "src") if !is_sandboxed => Some("$sink_href"),
        ("iframe", "srcdoc") if !is_sandboxed => Some("$sink_srcdoc"),
        ("form", "action") | ("button" | "input", "formaction") => Some("$sink_href"),
        _ => None,
    }
}

/// `x-data` and what stands in its element.
fn alpine_scope(element: ElementRef<'_>, code: &str, page: &str) -> String {
    let code = code.trim();
    let name = &code[..code.find(|c| !is_word(c)).unwrap_or(code.len())];
    let is_registered = !name.is_empty()
        && ["'", "\"", "`"]
            .iter()
            .any(|quote| page.contains(&format!("Alpine.data({quote}{name}{quote}")));
    let data = match is_registered {
        true if name.len() == code.len() => format!("$data.{name}()"),
        true => format!("$data.{code}"),
        false if name.len() == code.len() && !name.is_empty() => format!("{name}()"),
        false => code.to_string(),
    };
    let mut out = format!("(function(){{var $vm=({data})||{{}};$vm.$store=$store;");
    out.push_str("$vm.$el=document.createElement('div');$vm.$refs={};");
    out.push_str("$vm.$nextTick=function(f){f&&f()};if($vm.init)$vm.init();\n");
    let inside = element.descendants().filter_map(ElementRef::wrap);
    let mut left = MAX_BINDINGS;
    for inner in inside {
        // The nearest one has the names.
        let mut around = inner.ancestors().filter_map(ElementRef::wrap);
        let nearest = match inner.value().attr("x-data") {
            Some(_) => Some(inner),
            None => around.find(|element| element.value().attr("x-data").is_some()),
        };
        if nearest.is_none_or(|nearest| nearest.id() != element.id()) {
            continue;
        }
        for (name, code) in inner.value().attrs() {
            if left == 0 || code.len() > MAX_EXPRESSION || code.trim().is_empty() {
                continue;
            }
            let tag = inner.value().name();
            if let Some(statement) = statement_of(tag, name, code, inner, "x-for") {
                left -= 1;
                let _ = writeln!(out, "{statement}");
            }
        }
    }
    out.push_str("})();");
    out
}

/// `html: q, attr: { href: q }`
fn knockout_sinks(tag: &str, code: &str) -> Vec<(&'static str, String)> {
    let mut sinks = Vec::new();
    let closed = format!("{code})");
    for part in args_of(&closed) {
        let Some((name, value)) = part.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().trim_matches(['\'', '"']) {
            "html" => sinks.push(("$sink_ko_html", value.to_string())),
            "attr" => {
                let inner = value.trim_start_matches('{').trim_end_matches('}');
                let closed = format!("{inner})");
                for part in args_of(&closed) {
                    let Some((name, value)) = part.split_once(':') else {
                        continue;
                    };
                    let sink = match (tag, name.trim().trim_matches(['\'', '"'])) {
                        ("a" | "area", "href") | ("iframe", "src") | ("form", "action") => {
                            "$sink_href"
                        }
                        ("iframe", "srcdoc") => "$sink_srcdoc",
                        _ => continue,
                    };
                    sinks.push((sink, value.trim().to_string()));
                }
            }
            _ => {}
        }
    }
    sinks
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '$')
}

/// `code` with `$vm.` before each name that is no `own` one: where a framework looks for it.
fn rooted(code: &str, own: &[&str]) -> String {
    const WORDS: &[&str] = &[
        "true",
        "false",
        "null",
        "undefined",
        "typeof",
        "new",
        "in",
        "of",
        "instanceof",
        "void",
        "this",
        "if",
        "else",
        "return",
        "let",
        "const",
        "var",
        "function",
        "await",
        "async",
        "location",
        "window",
        "document",
        "Math",
        "JSON",
        "Object",
        "Array",
        "String",
        "Number",
        "Date",
        "encodeURIComponent",
        "encodeURI",
        "decodeURIComponent",
        "parseInt",
        "console",
        "alert",
        "setTimeout",
        "eval",
        "fetch",
        "navigator",
        "history",
        "localStorage",
    ];
    let mut out = String::with_capacity(code.len() + 16);
    let mut quote = None;
    let mut chars = code.char_indices().peekable();
    let mut last = ' ';
    while let Some((at, c)) = chars.next() {
        if let Some(open) = quote {
            out.push(c);
            if c == '\\' {
                out.extend(chars.next().map(|(_, c)| c));
            } else if c == open {
                quote = None;
            } else if open == '`' && c == '$' && chars.peek().is_some_and(|(_, c)| *c == '{') {
                // Only a plain name in it is told.
                let rest = &code[at + 2..];
                let end = rest.find('}').unwrap_or(rest.len());
                out.push('{');
                out.push_str(&rooted(&rest[..end], own));
                while chars.next_if(|(next, _)| *next < at + 2 + end).is_some() {}
            }
            last = c;
            continue;
        }
        if matches!(c, '\'' | '"' | '`') {
            quote = Some(c);
        }
        let is_start = is_word(c) && !c.is_ascii_digit() && !is_word(last) && last != '.';
        if !is_start {
            out.push(c);
            if !c.is_whitespace() || is_word(last) {
                last = c;
            }
            continue;
        }
        let rest = &code[at..];
        let name = &rest[..rest.find(|c| !is_word(c)).unwrap_or(rest.len())];
        while chars.next_if(|(next, _)| *next < at + name.len()).is_some() {}
        let behind = rest[name.len()..].trim_start();
        let is_key = matches!(last, '{' | ',') && behind.starts_with(':');
        if !is_key && !own.contains(&name) && !WORDS.contains(&name) {
            out.push_str("$vm.");
        }
        out.push_str(name);
        last = 'a';
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_looked_for_where_the_framework_does() {
        for (code, rooted_code) in [
            ("q", "$vm.q"),
            ("user.bio", "$vm.user.bio"),
            ("rows[0].t + q", "$vm.rows[0].t + $vm.q"),
            ("go('q', q)", "$vm.go('q', $vm.q)"),
            ("{ a: b, c: 'd' }", "{ a: $vm.b, c: 'd' }"),
            ("ok ? '/x' : url", "$vm.ok ? '/x' : $vm.url"),
            ("'<b>' + item.t", "'<b>' + item.t"),
            ("`<b>${q}</b>${item.t}`", "`<b>${$vm.q}</b>${item.t}`"),
            ("typeof q === 'x' && !q", "typeof $vm.q === 'x' && !$vm.q"),
            ("location.href = q", "location.href = $vm.q"),
            ("'it\\'s' + q", "'it\\'s' + $vm.q"),
        ] {
            assert_eq!(rooted(code, &["item"]), rooted_code, "{code}");
        }
    }
}
