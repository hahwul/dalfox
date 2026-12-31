use super::super::page::{kinds_of_use, trials_of_use};
use super::*;

/// The trials of `page`, with the harmless value in place of `@`.
fn trials_on(page: &str) -> Vec<Trial> {
    let page = page.replace('@', markers::bracketed_marker());
    trials_of_use(&page, markers::inner_marker())
}

fn ways_on(page: &str) -> Vec<(Kind, Way)> {
    let trials = trials_on(page).into_iter();
    trials.map(|trial| (trial.kind, trial.way)).collect()
}

const OUT: &str = "<p id=o></p>";

/// A page whose script is `code`, with `out` for an element of it.
fn script(code: &str) -> String {
    format!("{OUT}<script>var out=document.getElementById('o');{code}</script>")
}

const VUE: &str = "<script src=\"/vue/3.5.1/vue.global.js\"></script>";
const VUE_2: &str = "<script src=\"/vue/2.7.16/vue.js\"></script>";
const ALPINE: &str = "<script src=\"/alpinejs/dist/cdn.min.js\" defer></script>";
const KNOCKOUT: &str = "<script src=\"/knockout/knockout-latest.js\"></script>";
const JQUERY: &str = "<script src=\"/jquery-3.7.1.min.js\"></script>";

#[test]
fn the_payload_that_gets_through_the_script_is_found() {
    let markup = Kind::Markup(None);
    let mut wrong = Vec::new();
    for (code, kind, way) in [
        ("out.innerHTML='@'", markup, Way::Plain),
        (
            "out.innerHTML='@'.replace(/<img/gi,'')",
            markup,
            Way::OtherTag,
        ),
        (
            "out.innerHTML='@'.replace('<','&lt;').replace('>','&gt;')",
            markup,
            Way::BehindSigns,
        ),
        (
            "out.innerHTML='@'.split(' ').map(t=>'<i>'+t+'</i>').join(' ')",
            markup,
            Way::NoSpace,
        ),
        ("out.innerHTML='@'.toUpperCase()", markup, Way::NoLetters),
        ("out.innerHTML='@'.substring(0,30)", markup, Way::Short),
        (
            "out.innerHTML='<a href=\"'+'@'.replace(/[<>\"]/g,'')+'\">x</a>'",
            Kind::Markup(Some('"')),
            Way::Scheme,
        ),
        (
            "out.innerHTML='<b title=\"'+'@'.replace(/[<>]/g,'')+'\">x</b>'",
            Kind::Markup(Some('"')),
            Way::Handler,
        ),
        (
            "var u='@';if(u.indexOf('javascript:')!==0)location.href=u",
            Kind::Address,
            Way::MixedCase,
        ),
        (
            "var u='@';if(u.includes('example.com'))location.href=u",
            Kind::Address,
            Way::WithWord("example.com".into()),
        ),
        (
            "var u='@';if(u.includes('//example.com/'))location.href=u",
            Kind::Address,
            Way::WithWord("//example.com/".into()),
        ),
        ("out.innerHTML=atob('@')", markup, Way::Base64),
    ] {
        let ways = ways_on(&script(code));
        if !ways.contains(&(kind, way.clone())) {
            wrong.push(format!("{code}: no {way:?} in {ways:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn nothing_is_tried_where_nothing_runs() {
    let mut wrong = Vec::new();
    for page in [
        script("out.textContent='@'"),
        script("out.innerHTML='@'.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')"),
        script("out.innerHTML='@'.replace(/<[^>]*>?/g,'').replace(/[<>]/g,'')"),
        script("location.href='/go/'+'@'"),
        script("var u='@';if(u.startsWith('/'))location.href=u"),
        script("out.textContent=atob('@')"),
        script("console.log('@')"),
        // The function that decodes it throws, whatever it gets.
        script("out.innerHTML=JSON.parse('@').q.r"),
        // A comment is no script.
        format!("{OUT}<!--<script>document.getElementById('o').innerHTML='@'</script>-->"),
        // The word is there, and no use of it.
        script("var u='@';u.includes('example.com');"),
        // The scripts are too long to be read again for each.
        script("'@'") + &" ".repeat(MAX_READ),
    ] {
        let ways = ways_on(&page);
        if !ways.is_empty() {
            wrong.push(format!("{}: {ways:?}", &page[..page.len().min(200)]));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_framework_reads_its_own_attributes() {
    let markup = Kind::Markup(None);
    let vue = |own: &str, page: &str| {
        format!(
            "{VUE}<div id=app>{page}</div><script>Vue.createApp({{{own}}}).mount('#app')</script>"
        )
    };
    let vue_2 = |own: &str, page: &str| {
        format!("{VUE_2}<div id=app>{page}</div><script>new Vue({{el:'#app',{own}}})</script>")
    };
    let data = "data(){return{q:'@'}}";
    let mut wrong = Vec::new();
    for (page, kind) in [
        (vue(data, "<p v-html=\"q\"></p>"), Some(markup)),
        (vue(data, "<p v-text=\"q\"></p>{{ q }}"), None),
        (vue(data, "<a :href=\"q\">x</a>"), Some(Kind::Address)),
        (vue(data, "<a :title=\"q\">x</a>"), None),
        // The parser makes `:innerhtml` of it.
        (vue(data, "<p :innerHTML=\"q\"></p>"), None),
        (vue(data, "<p :inner-html.prop=\"q\"></p>"), None),
        (vue(data, "<iframe sandbox :src=\"q\"></iframe>"), None),
        (
            vue_2("data:{user:{bio:'@'}}", "<p v-html=\"user.bio\"></p>"),
            Some(markup),
        ),
        (
            vue_2("data:{q:'@',h:'<b>x</b>'}", "<p v-html=\"h\"></p>"),
            None,
        ),
        (
            vue_2(
                "data:{q:'@'},mounted(){this.$el.innerHTML=this.q}",
                "<p>x</p>",
            ),
            Some(markup),
        ),
        (
            vue_2(
                "methods:{go(u){location.href=u}}",
                "<p v-on:click=\"go('@')\">x</p>",
            ),
            Some(Kind::Address),
        ),
        (
            vue_2(
                "methods:{go(u){console.log(u)}}",
                "<p v-on:click=\"go('@')\">x</p>",
            ),
            None,
        ),
        (
            format!(
                "{ALPINE}<script>function box(q){{return{{q:q}}}}</script><div x-data=\"box('@')\"><p x-html=\"q\"></p></div>"
            ),
            Some(markup),
        ),
        (
            format!(
                "{ALPINE}<script>function box(q){{return{{q:q}}}}</script><div x-data=\"box('@')\"><p x-text=\"q\"></p></div>"
            ),
            None,
        ),
        (
            format!(
                "{KNOCKOUT}<p data-bind=\"html: q\"></p><script>ko.applyBindings({{q:ko.observable('@')}})</script>"
            ),
            Some(markup),
        ),
        (
            format!(
                "{KNOCKOUT}<p data-bind=\"text: q\"></p><script>ko.applyBindings({{q:ko.observable('@')}})</script>"
            ),
            None,
        ),
        // Without the library, nobody reads the attribute.
        (
            "<div id=app><p v-html=\"q\"></p></div><script>var q='@'</script>".to_string(),
            None,
        ),
    ] {
        let kinds: Vec<Kind> = trials_on(&page).iter().map(|trial| trial.kind).collect();
        if kinds.first().copied() != kind {
            wrong.push(format!("{page}: {kinds:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_handler_gives_its_string_to_a_function() {
    let markup = Some(Kind::Markup(None));
    let code = Some(Kind::Code(None));
    let handler = |scripts: &str| {
        format!(
            "{JQUERY}{OUT}<a id=l>x</a><button onclick=\"go('@')\">x</button><script>{scripts}</script>"
        )
    };
    let go = |body: &str| handler(&format!("function go(s){{{body}}}"));
    let own = |code: &str| format!("{OUT}<button onclick=\"{code}\">x</button>");
    let mut wrong = Vec::new();
    for (page, kind) in [
        (go("document.getElementById('o')['innerHTML']=s"), markup),
        (
            go("Object.assign(document.getElementById('o'),{innerHTML:s})"),
            markup,
        ),
        (
            go("Object.assign(document.getElementById('o'),{title:s})"),
            None,
        ),
        (go("var x=Object.assign({},{innerHTML:s})"), None),
        (go("(0,eval)(s)"), code),
        (own("eval.call(null,'@')"), code),
        (own("setTimeout.apply(window,['@',1])"), code),
        (own("console.log.call(null,'@')"), None),
        (
            go("var o=document.getElementById('o');o.setAttribute('onclick',s);o.click()"),
            code,
        ),
        // Nobody clicks it.
        (
            go("var o=document.createElement('p');o.setAttribute('onclick',s)"),
            None,
        ),
        (
            go(
                "var b=document.createElement('b');b.setAttribute('onclick','p(\\''+s+'\\')');document.body.append(b);b.click()",
            ),
            Some(Kind::Code(Some('\''))),
        ),
        (
            go(
                "var d=new DOMParser().parseFromString(s,'text/html');document.body.append(...d.body.childNodes)",
            ),
            markup,
        ),
        (
            go(
                "document.getElementById('o').append(document.importNode(new DOMParser().parseFromString(s,'text/html').body,true))",
            ),
            markup,
        ),
        // It stays in the other document.
        (
            go("var d=new DOMParser().parseFromString(s,'text/html');d.body.firstChild"),
            None,
        ),
        (
            go(
                "var t=document.createElement('template');t.innerHTML=s;document.body.append(t.content)",
            ),
            markup,
        ),
        (
            go("var t=document.createElement('template');t.innerHTML=s"),
            None,
        ),
        // The element itself keeps what is in it.
        (
            go("var t=document.createElement('template');t.innerHTML=s;document.body.append(t)"),
            None,
        ),
        (
            go("var t=document.createElement('textarea');t.innerHTML=s;document.body.append(t)"),
            None,
        ),
        (
            go(
                "document.body.append(new DOMParser().parseFromString(s,'text/xml').documentElement)",
            ),
            None,
        ),
        (
            go(
                "var f=document.createElement('iframe');f.setAttribute('src',s);document.body.append(f)",
            ),
            Some(Kind::Address),
        ),
        // The function is made when the page is ready, before anyone clicks.
        (
            handler("$(function(){window.go=function(s){$('#o').html(s)}})"),
            markup,
        ),
        (
            handler("$('#o').on('click',function(){window.go=function(s){$('#o').html(s)}})"),
            None,
        ),
        (
            "<a href=\"javascript:go('@')\">x</a><script>function go(){}</script>".to_string(),
            Some(Kind::Code(Some('\''))),
        ),
        (
            "<iframe sandbox src=\"javascript:go('@')\"></iframe><script>function go(){}</script>"
                .to_string(),
            None,
        ),
        (
            "<script src=\"@\"></script>".to_string(),
            Some(Kind::Script),
        ),
        ("<script src=\"/js/@.js\"></script>".to_string(), None),
    ] {
        let page = page.replace('@', markers::bracketed_marker());
        let (_, kinds) = kinds_of_use(&page, markers::inner_marker());
        if kinds.first().copied() != kind {
            wrong.push(format!("{page}: {kinds:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn a_query_keeps_an_escape_so_it_is_escaped_once_more() {
    let trial = Trial {
        kind: Kind::Markup(None),
        way: Way::Percent,
    };
    let param = |location| Param::new("q", "1", location);
    let as_is = trial.payload(1);
    assert!(as_is.starts_with("%3Cimg%20"), "{as_is}");
    let in_query = trial.payload_for(&param(Location::Query), 1);
    assert_eq!(in_query, as_is.replace('%', "%25"));
    assert_eq!(trial.payload_for(&param(Location::Body), 1), as_is);
    let plain = Trial::plain(Kind::Markup(None));
    assert_eq!(
        plain.payload_for(&param(Location::Query), 1),
        plain.payload(1)
    );
}

#[test]
fn a_filter_that_refused_a_sign_is_not_asked_again() {
    let trial = |way| Trial {
        kind: Kind::Markup(None),
        way,
    };
    assert!(trial(Way::Plain).is_refused_with("<>"));
    assert!(!trial(Way::Escapes).is_refused_with("<>"));
    assert!(!Trial::plain(Kind::Address).is_refused_with("<>"));
    // It was refused for a word.
    assert!(!trial(Way::OtherTag).is_refused_with("<>"));
    // No sign is in it before a script has decoded it.
    let hidden = trial(Way::Base64);
    assert!(hidden.signs().is_empty(), "{}", hidden.payload(1));
    for number in 1..=1000 {
        assert!(!hidden.payload(number).contains(['=', '+', '/']));
    }
}

#[test]
fn a_library_writes_a_value_as_the_page_tells_it_to() {
    let lib = |name: &str, code: &str| {
        let code = script(code);
        format!("<script src=\"/{name}.min.js\"></script>{code}")
    };
    let markdown = |code: &str| lib("marked", &format!("out.innerHTML={code}"));
    let lodash = |code: &str| lib("lodash", &format!("out.innerHTML={code}"));
    let template = |code: &str, with: &str| {
        lib(
            "mustache",
            &format!("out.innerHTML=Mustache.render('{code}',{with})"),
        )
    };
    let mut wrong = Vec::new();
    for (page, runs) in [
        (markdown("marked.parse('@')"), true),
        (markdown("marked.parse('@',{sanitize:true})"), false),
        (
            lib(
                "marked",
                "marked.setOptions({sanitize:true});out.innerHTML=marked('@')",
            ),
            false,
        ),
        (
            lib(
                "marked",
                "var r=new marked.Renderer();r.html=function(){return ''};marked.use({renderer:r});out.innerHTML=marked('@')",
            ),
            false,
        ),
        (markdown("markdownit().render('@')"), false),
        (markdown("markdownit({html:true}).render('@')"), true),
        (markdown("markdownit('commonmark').render('@')"), true),
        (lodash("_.escape('@')"), false),
        (lodash("_.get({a:[{b:'@'}]},'a[0].b')"), true),
        (lodash("_.template('<b><%= q %></b>')({q:'@'})"), true),
        (lodash("_.template('<b><%- q %></b>')({q:'@'})"), false),
        // Nobody reads the condition.
        (
            lodash("_.template('<% if(a){ %><%= q %><% } %>')({q:'@'})"),
            false,
        ),
        (
            "<template id=t><b>{{{q}}}</b></template>".to_string()
                + &lib(
                    "mustache",
                    "out.innerHTML=Mustache.render(document.getElementById('t').innerHTML,{q:'@'})",
                ),
            true,
        ),
        (template("<b>{{{q}}}</b>", "{q:'@'}"), true),
        (template("<b>{{q}}</b>", "{q:'@'}"), false),
        (template("{{#a}}{{{q}}}{{/a}}", "{a:true,q:'@'}"), true),
        (template("{{#a}}{{{q}}}{{/a}}", "{a:false,q:'@'}"), false),
        (template("{{^a}}{{{q}}}{{/a}}", "{a:false,q:'@'}"), true),
        (template("{{#L}}{{{n}}}{{/L}}", "{L:[{n:'@'}]}"), true),
        (template("{{#L}}{{{.}}}{{/L}}", "{L:['a','@']}"), true),
        (
            template("{{#each L}}{{{this.n}}}{{/each}}", "{L:[{n:'@'}]}"),
            true,
        ),
        (
            template("{{#if a}}x{{else}}{{{q}}}{{/if}}", "{a:1,q:'@'}"),
            false,
        ),
        (
            template("{{#if a}}x{{else}}{{{q}}}{{/if}}", "{a:0,q:'@'}"),
            true,
        ),
        // A helper of the page.
        (template("{{#own q}}{{{q}}}{{/own}}", "{q:'@'}"), false),
        (
            "<script id=t type=\"text/x-template\"><b>{{{q}}}</b></script>".to_string()
                + &lib(
                    "handlebars",
                    "out.innerHTML=Handlebars.compile(document.getElementById('t').innerHTML)({q:'@'})",
                ),
            true,
        ),
        (lib("toastr", "toastr.success('@')"), true),
        (
            lib(
                "toastr",
                "toastr.options.escapeHtml=true;toastr.success('@')",
            ),
            false,
        ),
        (lib("sweetalert2", "Swal.fire({html:'@'})"), true),
        (lib("sweetalert2", "Swal.fire({text:'@'})"), false),
        (lib("bootbox", "bootbox.alert('@')"), true),
        (
            lib("tippy", "tippy('#o',{content:'@',allowHTML:true})"),
            true,
        ),
        (lib("tippy", "tippy('#o',{content:'@'})"), false),
        // The page has a function of its own by this name.
        (
            lib(
                "toastr",
                "toastr={success:function(){}};toastr.success('@')",
            ),
            false,
        ),
        (
            script("localStorage.setItem('q','@');out.innerHTML=localStorage.getItem('q')"),
            true,
        ),
        (
            script("localStorage.setItem('q','@');out.innerHTML=localStorage.getItem('p')"),
            false,
        ),
    ] {
        let ways = ways_on(&page);
        if ways.is_empty() == runs {
            wrong.push(format!("{page}: {ways:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_address_is_asked_for_its_parts() {
    let page = |code: &str| {
        script(&format!(
            "var u=new URL('@',location.href);{code};location.href=u.href"
        ))
    };
    let mut wrong = Vec::new();
    for (page, runs) in [
        (page(""), true),
        (page("if(u.hostname==='evil.example')u=0"), true),
        (page("if(u.protocol!=='https:')throw 1"), false),
        (page("if(u.protocol!==location.protocol)throw 1"), false),
        (page("if(u.protocol==='javascript:')throw 1"), false),
        (page("if(u.origin!==location.origin)throw 1"), false),
        (page("if(u.port||u.search||u.hash)throw 1"), true),
        (page("if(u.host!=location.host)throw 1"), false),
        (
            script("var u=new URL('@',location.href);location.href=u"),
            true,
        ),
        (
            script("var u=new URL('@',location.href);location.href='/'+u.pathname"),
            false,
        ),
        (script("var u='@';if(URL.canParse(u))location.href=u"), true),
        (
            script("var u='@';if(!/https?:\\/\\//.test(u))u='/';location.href=u"),
            true,
        ),
        (
            script("var u='@';if(!/^https?:\\/\\//.test(u))u='/';location.href=u"),
            false,
        ),
    ] {
        let ways = ways_on(&page);
        if ways.is_empty() == runs {
            wrong.push(format!("{page}: {ways:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn an_element_with_a_class_reads_its_attributes() {
    let page = |body: &str, attrs: &str| {
        let class = format!("class X extends HTMLElement{{{body}}}");
        format!("<script>{class}customElements.define('x-q',X)</script><x-q {attrs}></x-q>")
    };
    let mut wrong = Vec::new();
    for (page, runs) in [
        (
            page(
                "connectedCallback(){this.innerHTML=this.getAttribute('q')}",
                "q=\"@\"",
            ),
            true,
        ),
        (
            page(
                "connectedCallback(){this.show()}show(){this.innerHTML='<b>'+this.dataset.q}",
                "data-q=\"@\"",
            ),
            true,
        ),
        (
            page(
                "connectedCallback(){this.textContent=this.getAttribute('q')}",
                "q=\"@\"",
            ),
            false,
        ),
        // One of another name, and one that is no class.
        (
            page(
                "connectedCallback(){this.innerHTML=this.getAttribute('q')}",
                "",
            ) + "<x-other q=\"@\"></x-other>",
            false,
        ),
        (
            "<script>customElements.define('x-q',{});customElements.define('x-q')</script><x-q q=\"@\"></x-q>"
                .to_string(),
            false,
        ),
        // Nobody calls it.
        (
            page("show(){this.innerHTML=this.getAttribute('q')}", "q=\"@\""),
            false,
        ),
    ] {
        let ways = ways_on(&page);
        if ways.is_empty() == runs {
            wrong.push(format!("{page}: {ways:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn code_in_the_markup_that_a_script_writes() {
    let link = |value: &str| {
        script(&format!(
            "out.innerHTML='<a onclick=\"go(\\''+{value}+'\\')\">x</a>'"
        ))
    };
    let ways = ways_on(&link("'@'.replace(/[<>\"]/g,'')"));
    assert!(
        ways.contains(&(Kind::Markup(Some('"')), Way::Call('\''))),
        "{ways:?}"
    );
    let ways = ways_on(&link("'@'.replace(/[<>\"'&]/g,'')"));
    assert!(ways.is_empty(), "{ways:?}");
}

#[test]
fn a_value_that_an_attribute_has_encoded_is_known() {
    let page = "<i id=c data-q=\"@\"></i>".to_string()
        + &script("out.innerHTML=atob(document.getElementById('c').dataset.q)");
    let ways = ways_on(&page);
    assert_eq!(ways, [(Kind::Markup(None), Way::Base64)]);
}

/// The first kind of the trials on each page, against what is expected.
fn check_kinds(pages: Vec<(String, Option<Kind>)>) {
    let mut wrong = Vec::new();
    for (page, kind) in pages {
        let kinds: Vec<Kind> = trials_on(&page).iter().map(|trial| trial.kind).collect();
        if kinds.first().copied() != kind {
            wrong.push(format!("{page}: {kinds:?}, not {kind:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

#[test]
fn vue_reads_loops_and_templates() {
    let markup = Some(Kind::Markup(None));
    let vue = |own: &str, page: &str| {
        format!("{VUE_2}<div id=app>{page}</div><script>new Vue({{el:'#app',{own}}})</script>")
    };
    let rows = "data:{rows:[{t:'x'},{t:'@'}]}";
    check_kinds(vec![
        (
            vue(rows, "<p v-for=\"(r, i) in rows\" v-html=\"r.t\"></p>"),
            markup,
        ),
        (
            vue(rows, "<p v-for=\"r of rows\"><b v-html=\"r.t\"></b></p>"),
            markup,
        ),
        (
            vue(rows, "<p v-for=\"r in rows\" v-text=\"r.t\"></p>"),
            None,
        ),
        (
            vue("data:{q:'@'},template:'<p v-html=\"q\"></p>'", ""),
            markup,
        ),
        (
            vue("data:{q:'@'},template:\"<p v-html=\\\"q\\\"></p>\"", ""),
            markup,
        ),
        (vue("data:{q:'@'},template:'<p>{{ q }}</p>'", ""), None),
        (
            vue("data:{q:'@'}", "<iframe :srcdoc=\"q\"></iframe>"),
            markup,
        ),
        (
            vue("data:{q:'@'}", "<iframe sandbox :srcdoc=\"q\"></iframe>"),
            None,
        ),
        (
            vue("data:{q:'@'}", "<form :action=\"q\"></form>"),
            Some(Kind::Address),
        ),
        (
            vue("data:{q:'@'}", "<button v-bind:formaction=\"q\">x</button>"),
            Some(Kind::Address),
        ),
    ]);
}

#[test]
fn alpine_reads_what_the_page_registers() {
    let markup = Some(Kind::Markup(None));
    let register = "<script>Alpine.data('box',function(){return{q:'@'}})</script>";
    let alpine = |code: &str, body: &str| format!("{ALPINE}{code}<div {body}</div>");
    check_kinds(vec![
        (
            alpine(register, "x-data=\"box\"><p x-html=\"q\"></p>"),
            markup,
        ),
        (
            alpine(register, "x-data=\"box()\"><p x-html=\"q\"></p>"),
            markup,
        ),
        (
            alpine(register, "x-data=\"box\"><p x-text=\"q\"></p>"),
            None,
        ),
        (
            alpine("", "x-data=\"{q:'@'}\" x-init=\"$el.innerHTML = q\">"),
            markup,
        ),
        (
            alpine("", "x-data=\"{q:'@'}\" x-init=\"$el.textContent = q\">"),
            None,
        ),
        // The nearest scope has a name of its own.
        (
            alpine(
                "",
                "x-data=\"{q:'@'}\"><div x-data=\"{q:'x'}\"><p x-html=\"q\"></p></div>",
            ),
            None,
        ),
    ]);
}

#[test]
fn knockout_and_react_set_attributes() {
    let markup = Some(Kind::Markup(None));
    let address = Some(Kind::Address);
    let ko = |tag: &str, bind: &str| {
        format!(
            "{KNOCKOUT}<{tag} data-bind=\"{bind}\"></{tag}><script>ko.applyBindings({{q:'@'}})</script>"
        )
    };
    let react = |code: &str| {
        let library = "<script src=\"/react/18.3.1/umd/react.production.min.js\"></script>";
        library.to_string() + &script(&format!("React.createElement({code})"))
    };
    check_kinds(vec![
        (ko("a", "text: 'x', attr: { href: q }"), address),
        (ko("a", "attr: { title: q }"), None),
        (ko("iframe", "attr: { 'srcdoc': q }"), markup),
        (
            react("'div',{dangerouslySetInnerHTML:{__html:'@'}}"),
            markup,
        ),
        (react("'div',null,'@'"), None),
        (react("'a',{href:'@'}"), address),
        (react("'a',{title:'@'}"), None),
        (react("'iframe',{src:'@'}"), address),
        (react("'iframe',{src:'@',sandbox:''}"), None),
        (react("'iframe',{srcDoc:'@'}"), markup),
        (react("'iframe',{srcDoc:'@',sandbox:''}"), None),
        (
            react("function(p){return React.createElement('a',{href:p.to})},{to:'@'}"),
            address,
        ),
    ]);
}

#[test]
fn jquery_takes_more_than_a_selector() {
    let markup = Some(Kind::Markup(None));
    let page = |body: &str, code: &str| format!("{JQUERY}{body}{}", script(code));
    let tip = |name: &str, with: &str| {
        page(
            &format!("<b class=t {name}=\"@\">x</b>"),
            &format!("$('.t').{with}"),
        )
    };
    let unsafe_tip = "tooltip({html:true,sanitize:false})";
    check_kinds(vec![
        (
            page("", "$(location).attr('href','@')"),
            Some(Kind::Address),
        ),
        (
            page("", "$(window).attr('location','@')"),
            Some(Kind::Address),
        ),
        (page("", "$(window).attr('name','@')"), None),
        (page("", "$.globalEval('@')"), Some(Kind::Code(None))),
        (page("", "$.getScript('@')"), Some(Kind::Script)),
        (page("", "$.getScript('/js/@')"), None),
        (page("", "$('#o').append($.parseHTML('@'))"), markup),
        (
            page("<p id=p><i></i></p>", "$('#p').find('i').html('@')"),
            markup,
        ),
        (
            page("<p id=p><i></i></p>", "$('#p').find('i').text('@')"),
            None,
        ),
        (tip("title", unsafe_tip), markup),
        (tip("title", "tooltip({html:true})"), None),
        (tip("title", "tooltip({sanitize:false})"), None),
        (
            tip("data-content", "popover({html:true,sanitize:false})"),
            markup,
        ),
        (tip("alt", unsafe_tip), None),
    ]);
}

#[test]
fn a_script_reads_the_value_out_of_the_page() {
    let markup = Some(Kind::Markup(None));
    let form = "<form id=f><input name=q value=\"@\"></form>";
    let field = |name: &str| {
        let code = format!("new FormData(document.getElementById('f')).get('{name}')");
        form.to_string() + &script(&format!("out.innerHTML={code}"))
    };
    let code = Some(Kind::Code(Some('\'')));
    let go = "<script>function go(){}</script>";
    check_kinds(vec![
        (field("q"), markup),
        (field("p"), None),
        (
            "<title>@</title>".to_string() + &script("out.innerHTML=document.title"),
            markup,
        ),
        (
            "<title>@</title>".to_string() + &script("out.textContent=document.title"),
            None,
        ),
        // Without a list of arguments it runs nothing.
        (script("eval.apply(null);out.innerHTML='@'"), markup),
        (
            format!("<form action=\"javascript:go('@')\"></form>{go}"),
            code,
        ),
        (
            format!("<button formaction=\"javascript:go('@')\">x</button>{go}"),
            code,
        ),
        (
            format!("<iframe src=\"javascript:go('@')\"></iframe>{go}"),
            code,
        ),
        (
            "<script src=\"@\"></script>".to_string(),
            Some(Kind::Script),
        ),
        (
            "<script src=\"@\" integrity=\"sha256-x\"></script>".to_string(),
            None,
        ),
        (
            "<script src=\"@\" type=\"text/template\"></script>".to_string(),
            None,
        ),
    ]);
}

#[test]
fn bundlers_and_their_helpers_are_read() {
    let page = |code: &str| script(&code.replace("OUT", "out.innerHTML"));
    let markup = Some(Kind::Markup(None));
    let mut pages = Vec::new();
    for (code, found) in [
        // An object or a class that computes a property.
        ("var o={get h(){return '<b>'+'@'}};OUT=o.h", markup),
        ("var o={get h(){return 1}};OUT=o.h", None),
        (
            "class C{constructor(q){this.q=q}get h(){return this.q}}OUT=new C('@').h",
            markup,
        ),
        ("class C{get h(){return this.q}}OUT=new C('@').h", None),
        ("class C{static get h(){return '@'}}OUT=C.h", markup),
        (
            "var o={};Object.defineProperty(o,'h',{get:function(){return '@'}});OUT=o.h",
            markup,
        ),
        (
            "var o={};Object.defineProperty(o,'h',{value:'@'});OUT=o.h",
            markup,
        ),
        (
            "var o={};Object.defineProperty(o,'h',{set:function(){}});OUT=o.h||''",
            None,
        ),
        (
            "var o={};Object.defineProperties(o,{h:{get(){return '@'}}});OUT=o.h",
            markup,
        ),
        (
            "var o={};Object.defineProperties(o,{h:{get(){return '@'}}});OUT=o.i",
            None,
        ),
        // The runtime of webpack.
        (
            concat!(
                "(()=>{var m={7:(e,t,n)=>{n.d(t,{s:()=>r});var r=function(q){OUT=q}}},c={};",
                "function n(i){var o=c[i];if(void 0!==o)return o.exports;",
                "var a=c[i]={exports:{}};return m[i](a,a.exports,n),a.exports}",
                "n.d=(e,t)=>{for(var r in t)n.o(t,r)&&!n.o(e,r)&&",
                "Object.defineProperty(e,r,{enumerable:!0,get:t[r]})};",
                "n.o=(e,t)=>Object.prototype.hasOwnProperty.call(e,t);(0,n(7).s)('@')})()"
            ),
            markup,
        ),
        (
            "class C{get h(){return '@'}set h(v){}}OUT=new C().h",
            markup,
        ),
        (
            "var o={get f(){return function(){return '@'}}};OUT=o.f()",
            markup,
        ),
        // Lists of arguments.
        (
            "function f(){var a=[].slice.apply(arguments);OUT=a[0]}f('@')",
            markup,
        ),
        (
            "function f(){var a=[].slice.call(arguments);OUT=a[1]}f(1,'@')",
            markup,
        ),
        (
            "function f(){var a=[].slice.call(arguments,1);OUT=a[1]||''}f(1,'@')",
            None,
        ),
        // Maps.
        ("OUT=new Map(Object.entries({t:'@',u:1})).get('t')", markup),
        ("OUT=new Map(Object.entries({t:'@',u:1})).get('u')", None),
        (
            "var m=new Map;m.set('t',1);m.set('t','@');OUT=m.has('t')?m.get('t'):1",
            markup,
        ),
        (
            "var m=new Map([['t','@']]);m.set('t',1);OUT=m.get('t')",
            None,
        ),
        ("new Map([['t','@']]).forEach(function(v,k){OUT=v})", markup),
        ("new Map([['t','@']]).forEach(function(v,k){OUT=k})", None),
        ("OUT=[...new Map([['t','@']]).values()].join('')", markup),
        ("OUT=[...new Map([['t','@']]).keys()].join('')", None),
        ("for(const [k,v] of new Map([['t','@']]))OUT=v", markup),
        (
            "for(const [k,v] of new Map([['t','@']]).entries())OUT=k",
            None,
        ),
        (
            "var m=new Map([['t','@']]);m.delete('t');OUT=m.get('t')||''",
            None,
        ),
        (
            "var m=new Map([['t','@']]);if(!m.delete('u'))OUT=m.get('t')",
            markup,
        ),
        (
            "var m=new Map([['t','@']]);m.clear();if(m.size)OUT='@'",
            None,
        ),
        ("var m=new WeakMap,o={};m.set(o,'@');OUT=m.get(o)", markup),
        ("var m=new Map([['t','@']]);OUT=JSON.stringify(m)", None),
        (
            "var m=new Map([['t','@']]);OUT=JSON.stringify({m:[...m]})",
            markup,
        ),
        (
            "var m=new Map([['t','@']]);OUT=Object.values(m).join()",
            None,
        ),
    ] {
        pages.push((page(code), found));
    }
    check_kinds(pages);
}

#[test]
fn a_script_knows_the_element_that_it_is_in() {
    let page = |kind: &str, code: &str| {
        format!("<p id=out></p><script {kind} data-q=\"@\">{code}</script>")
    };
    let write = "document.getElementById('out').innerHTML=document.currentScript.dataset.q";
    let markup = Some(Kind::Markup(None));
    check_kinds(vec![
        (page("", write), markup),
        (page("", &format!("{write}.length")), None),
        (page("type=module", write), None),
        // There is none once the script is over.
        (
            page("", &format!("setTimeout(function(){{{write}}})")),
            None,
        ),
    ]);
}

#[test]
fn an_element_behind_a_script_is_not_there_yet() {
    let put = "document.getElementById('t').innerHTML='@'";
    let behind = |code: &str| format!("<script>{code}</script><p id=t></p>");
    let markup = Some(Kind::Markup(None));
    check_kinds(vec![
        (behind(put), None),
        (format!("<p id=t></p><script>{put}</script>"), markup),
        // The script itself is.
        (
            format!(
                "<p id=out></p><script id=t>{}</script>",
                "out.innerHTML=document.getElementById('t')?'@':''"
            ),
            markup,
        ),
        (
            behind(&format!("window.onload=function(){{{put}}}")),
            markup,
        ),
        (
            behind(&format!(
                "document.addEventListener('DOMContentLoaded',function(){{{put}}})"
            )),
            markup,
        ),
        (
            behind(&format!("function f(){{{put}}}")) + "<a onclick=\"f()\">x</a>",
            markup,
        ),
        (
            behind(&format!("function f(){{{put}}}")) + "<script>f()</script>",
            markup,
        ),
        // What waits for something runs later.
        (
            behind(&format!("(async function(){{await fetch('/x');{put}}})()")),
            markup,
        ),
        (
            behind(&format!(
                "new Promise(r=>setTimeout(r,9)).then(function(){{{put}}})"
            )),
            markup,
        ),
        (behind(&format!("(async function(){{{put}}})()")), None),
        (
            behind(&format!("(async function(){{await fetch('/x')}})();{put}")),
            None,
        ),
        (
            behind("if(document.querySelectorAll('p').length){document.body.innerHTML='@'}"),
            None,
        ),
    ]);
}

#[test]
fn a_handler_is_proven_to_do_nothing() {
    let marker = markers::inner_marker();
    let page = |code: &str| {
        let value = markers::bracketed_marker();
        let handler = "<p id=out></p><a href=# onclick=\"show(&quot;@&quot;)\">x</a>";
        handler.replace('@', value) + "<script>" + code + "</script>"
    };
    for (code, is_it) in [
        (
            "function show(m){document.getElementById('out').textContent=m}",
            true,
        ),
        ("function show(m){}", true),
        (
            "function show(m){fetch('/t?n='+encodeURIComponent(m))}",
            true,
        ),
        (
            "function show(m){location.href='/items/'+encodeURIComponent(m)}",
            true,
        ),
        (
            "function show(m){document.getElementById('out').innerHTML=m}",
            false,
        ),
        ("function show(m){location=m}", false),
        // It looks for something in the value.
        (
            "function show(m){if(m.startsWith('java'))location=m}",
            false,
        ),
        ("function show(m){if(m.includes('/news/'))eval(m)}", false),
        // Nobody knows.
        ("", false),
        ("function show(m){other(m)}", false),
        ("function show(m){window.last=m}", false),
        (
            "function show(m){var o={};if(window.x)o.a=1;\
             if(!o.hasOwnProperty('a'))document.getElementById('out').innerHTML=m}",
            false,
        ),
    ] {
        assert_eq!(is_data(&page(code), marker), is_it, "{code}");
    }
    assert!(!is_data("<p>x</p>", marker));
}

/// Most pages of real sites have some 100 KiB.
#[test]
fn a_large_page_is_tried_as_well() {
    let filler = "<p class=a>text</p>".repeat(30_000);
    let page = filler + &script("var n='@';if(n.includes('https'))location.href=n");
    let word = Way::WithWord("https".to_string());
    assert!(ways_on(&page).contains(&(Kind::Address, word)));
}

/// Spellings cost time, so they are for scripts that look at the value.
#[test]
fn nothing_is_tried_where_no_script_asks_for_the_value() {
    let word = "var a=location.href.includes('https');";
    for code in [
        "",
        "var n='@';",
        "var n={a:['@'.trim()]};",
        "function f(){location='@'}",
    ] {
        assert!(
            ways_on(&script(&format!("{word}{code}"))).is_empty(),
            "{code}"
        );
    }
    for asks in [
        "n.includes('https')",
        "n[0]=='j'&&n.includes('https')",
        "n.length>9&&n[10]==':'&&n.includes('https')",
        "/https/.test(n)",
    ] {
        let asked = script(&format!("var n='@';if({asks})location.href=n"));
        assert!(!ways_on(&asked).is_empty(), "{asks}");
    }
}
