use super::*;

/// What becomes of the value `@` in the `scripts`, which have `o` for an element.
fn outcome_of(scripts: &[&str]) -> Outcome {
    let marker = markers::class_marker();
    let payload = format!("<img src=x onerror=alert(1) class={marker}>");
    // As a server writes it that escapes for a script.
    let text = serde_json::to_string(&payload).unwrap();
    let text = text.replace('<', "\\u003c").replace('>', "\\u003e");
    let mut all = vec!["var o = document.getElementById('o');".to_string()];
    all.extend(scripts.iter().map(|script| script.replace('@', &text)));
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    let page = "<p id=o></p><textarea id=\"area\"></textarea><template class=x id=later>";
    follow(page, &all, &payload)
}

#[test]
fn a_string_is_followed_to_the_sink() {
    for script in [
        "var q=@;o.innerHTML='<b>'+q+'</b>';",
        "const q=@;o.innerHTML=`<p>${q}</p>`;",
        "var cfg={q:@,n:1};o.innerHTML='Results for '+cfg.q;",
        "window.APP={state:{term:@}};o.innerHTML=window.APP.state.term;",
        "window.q=@;o.innerHTML=q;",
        "var a=['x',@];o.innerHTML=a.map(function(x){return '<li>'+x+'</li>'}).join('');",
        "var a=['x',@],h='';for(var i=0;i<a.length;i++){h+='<li>'+a[i]+'</li>'}o.innerHTML=h;",
        "for(const x of ['x',@]){o.insertAdjacentHTML('beforeend',x)}",
        "var m={a:@};for(var k in m){o.innerHTML+=m[k]}",
        "function show(t){o.innerHTML=t}show(@);",
        "class V{constructor(t){this.t=t}render(){o.innerHTML=this.t}}new V(@).render();",
        "class A{constructor(t){this.t=t}}class B extends A{r(){o.innerHTML=this.t}}new B(@).r();",
        "function V(t){this.t=t}V.prototype.r=function(){o.innerHTML=this.t};new V(@).r();",
        "(function(cfg){o.innerHTML=cfg.q})({q:@});",
        "o.outerHTML='<div>'+@+'</div>';",
        "document.write(@);",
        "var f=document.createElement('iframe');f.srcdoc=@;",
        "o.appendChild(document.createRange().createContextualFragment(@));",
        "$('#o').html(@);",
        "$(function(){$('#o').append('<li>'+q+'</li>')});var q=@;",
        "$('<div>'+@+'</div>').appendTo('body');",
        "this.$el.html(@);",
        "o.innerHTML=JSON.parse('{\"a\":1}').q||@;",
        "o.innerHTML='<p>{{q}}</p>'.replace('{{q}}',@);",
        "function tpl(s,d){return s.replace(/\\{(\\w+)\\}/g,function(m,k){return d[k]})}\
         o.innerHTML=tpl('<b>{q}</b>',{q:@});",
        "o.innerHTML=@.replace(/<script[^>]*>[\\s\\S]*?<\\/script>/gi,'');",
        "o.innerHTML=@.replace(/<\\/?b>/g,'').trim().slice(0,500);",
        "function f(s){if(!s)return '&lt;empty&gt;';return '<b>'+s+'</b>'}o.innerHTML=f(@);",
        "const {q:{t}={}}={q:{t:@}};o.innerHTML=t;",
        "const n={...{a:1,q:@}};o.innerHTML=n.q;",
        "(async()=>{const q=await Promise.resolve(@);o.innerHTML=q})();",
        "new Promise(r=>r(@)).then(q=>{o.innerHTML=q});",
        "var q=@;document.addEventListener('DOMContentLoaded',function(){o.innerHTML=q});",
        "var q=@;window.onload=function(){o.innerHTML=q};",
        "var q=@;setTimeout(()=>{o.innerHTML=q},1);",
        "var q=@;switch(typeof q){case 'number':break;default:o.innerHTML=q}",
        "var e=document.createElement('p');e.textContent=@;o.innerHTML=e.textContent;",
        "h('div',{dangerouslySetInnerHTML:{__html:@}});",
        "function sprintf(f){var a=arguments,i=1;return f.replace(/%s/g,function(){return a[i++]})}\
         o.innerHTML=sprintf('<b>%s</b>',@);",
        // A name of the page goes before one of the browser.
        "var q=@;var parent=document.getElementById('o');parent.innerHTML=q;",
        "var q=@;if(true){function show(t){o.innerHTML=t}}show(q);",
        "var q=@;a:{if(document.body)break a;}o.innerHTML=q;",
        "function r(e){var t;e:{if(e){t=e;break e}t='none'}o.innerHTML=t}r(@);",
        "var q=@;out:for(var i=0;i<2;i++){for(var j=0;j<2;j++){if(j==1)continue out;}}\
         o.innerHTML=q;",
        "var q=@;var c={};if(c.limit===null){o.textContent='x'}else{o.innerHTML=q}",
        "var q=@;var m=/(<.*)/g.exec(q);o.innerHTML=m[1];",
        "var q=@;o.innerHTML=Array(2).fill(q).join('');",
        "var q=@;var a=[1];a.length=0;a.push(q);var h='';\
         for(var i=0;i<a.length;i++)h+='<li>'+a[i];o.innerHTML=h;",
        "Promise.resolve().then(function(){return @}).then(function(t){o.innerHTML=t});",
        "document.write('<b title=\"');document.write('\">');document.write(@);",
        "$('#o').wrapInner(@);",
    ] {
        let outcome = outcome_of(&[script]);
        assert!(matches!(outcome, Outcome::Runs(_)), "{outcome:?} {script}");
    }
}

#[test]
fn a_string_that_ends_up_as_text_is_harmless() {
    for script in [
        "var q=@;o.textContent=q;",
        "var q=@;o.innerHTML='<b>'+q.length+'</b>';",
        "var PAGE={query:@,total:2};o.innerHTML='<b>'+PAGE.total+'</b>';",
        "var L={none:'<i>none</i>',q:@};o.innerHTML=L['none'];",
        "const {total}={q:@,total:2};o.innerHTML=total;",
        "var a=[{id:1,t:@}];o.innerHTML=a.map(r=>r.id).join();",
        "o.innerHTML=@.replace(/</g,'&lt;');",
        "o.innerHTML=@.replace(/[&<>]/g,c=>({'<':'&lt;','>':'&gt;','&':'&amp;'})[c]);",
        "o.innerHTML=@.replace(/[^\\w ]/g,'');",
        "o.innerHTML=@.replace(/\\x3c/g,'');",
        "o.innerHTML=@.replace(new RegExp('<','g'),'');",
        "o.innerHTML=@.split('<').join('&lt;');",
        "function show(t){o.innerHTML=t.replace(/</g,'&lt;')}show(@);",
        "var A={h:function(s){return s.replace(/</g,'&lt;')},r:function(t){o.innerHTML=this.h(t)}};\
         A.r(@);",
        "function esc(s){var d=document.createElement('div');d.textContent=s;return d.innerHTML}\
         o.innerHTML=esc(@);",
        "function esc(s){return new Option(s).innerHTML}o.innerHTML=esc(@);",
        "$('#o').append($('<li/>').text(@));",
        "$('#o').html($('<div>').text(@).html());",
        "o.append(@);",
        "o.innerHTML=\"<input value='\"+@+\"'>\";",
        "o.innerHTML='<textarea>'+@+'</textarea>';",
        "document.createElement('textarea').innerHTML=@;",
        "var q=@;o.innerHTML=q=='x'?'<b>x</b>':'<i>y</i>';",
        "var q=@;if(/[<>]/.test(q))q='';o.innerHTML=q;",
        "var q=@;q=encodeURIComponent(q);o.innerHTML=q;",
        "o.innerHTML='<b>'+(@|0)+'</b>'+(+@);",
        "var q=@;if(q)o.textContent=q;else o.innerHTML='<i>nothing</i>';",
        "document.getElementById('area').innerHTML=@;",
        "document.querySelector('p title').innerHTML=@;",
        "document.getElementById('later').innerHTML=@;",
        "document.write('<textarea>');document.write(@);document.write('</textarea>');",
        "var c={q:@,a:'x'};delete c.q;for(var k in c)o.innerHTML+=c[k];",
        "o.innerHTML=\"<a href='\"+encodeURI(@)+\"'>x</a>\";",
        "function e(s){var t=document.createTextNode(s),p=document.createElement('p');\
         p.appendChild(t);return p.innerHTML}o.innerHTML=e(@);",
        "var m={'&':'&amp;','<':'&lt;','>':'&gt;'},s=@;\
         Object.keys(m).forEach(function(k){s=s.split(k).join(m[k])});o.innerHTML=s;",
    ] {
        assert_eq!(outcome_of(&[script]), Outcome::Harmless, "{script}");
    }
}

/// What the scripts do not define may be an escaper, or none.
#[test]
fn what_is_not_known_proves_nothing() {
    for script in [
        "o.innerHTML=App.esc(@);",
        "o.innerHTML=t(@);",
        "o.innerHTML=Mustache.render('{{q}}',{q:@});",
        "o.innerHTML=@.escapeHTML();",
        "localStorage.setItem('q',@);o.innerHTML=localStorage.getItem('q');",
        "eval('f(\"'+@+'\")');",
        "function never(){o.innerHTML=q}var q=@;",
        "o.innerHTML=@.replace(/(?=<)/g,'');",
        "o.innerHTML=@.replace(/l/g,'<b>l</b>');",
        "var q=@;eval('q');",
        "var q=@;setTimeout('show()',5);function show(){o.textContent=q}",
        "var d=new DOMParser().parseFromString(@,'text/html');o.append(...d.body.childNodes);",
        "var d=new DOMParser().parseFromString(@,'text/html');o.append(d.body.firstChild);",
        "var d=new DOMParser().parseFromString(@,'text/html');o.appendChild(d.body.firstChild);",
        "var t=document.createElement('template');t.innerHTML=@;o.append(t.content);",
        // The place that writes markup was not run, or something may run it once more.
        "var q=@;if(q.indexOf('<')===-1)o.innerHTML=q;",
        "function check(s){if(/</.test(s))throw new Error('no')}var q=@;check(q);o.innerHTML=q;",
        "var q=@;try{JSON.parse(q);o.innerHTML=q}catch(e){o.textContent=q}",
        "var q=@;window.render=function(e){if(!e)return;o.innerHTML=q}",
        "var App={q:@,init:function(){o.innerHTML=this.q}};",
        "var q=@;try{unknown()}catch(e){o.innerHTML=q}",
        "var q=@;(function(){o.innerHTML=q;var q='x'})();",
        "var q=@;class A{static{o.innerHTML=q}}",
        "var q=@;with(o){innerHTML=q}",
        "var o={};o.innerHTML=@;",
        "if(false)o.innerHTML=@;",
        // One of two values, and only the browser knows which.
        "var q=@;if(window.ESC)q=q.replace(/</g,'&lt;');o.innerHTML=q;",
        "var q=@;function f(s){if(window.RAW)return s;return s.replace(/</g,'&lt;')}\
         o.innerHTML=f(q);",
        "function esc(s){return s.replace(/</g,'&lt;')}o.innerHTML=window.RAW?@:esc(@);",
        // What they do with it is not known.
        "var S={a:{b:{c:{d:{e:@}}}}};App.init(S);o.innerHTML=App.view;",
        "$('#o').html(function(){return @});",
        "$('#o').append(function(){return @});",
        "$('#o').popover({html:true,content:@});",
        "var s=new Set();s.add(@);s.forEach(function(x){o.innerHTML='<i>'+x});",
        "class C{set html(v){o.innerHTML=v}}var c=new C();c.html=@;",
        "var S={q:@,get h(){return '<b>'+this.q}};o.innerHTML=S.h;",
        "var a=['x','y'];a.splice(1,0,@);o.innerHTML=a.join('');",
        "fetch('/x').then(function(){return @}).then(function(t){o.innerHTML=t});",
        "o.title=@;o.innerHTML=o.getAttribute('title');",
        "o.textContent=App.html(@);",
        "var q=@;if(App.isSafe(q))o.innerHTML=q;",
        // Nothing runs in it.
        "var f=document.createElement('iframe');f.setAttribute('sandbox','');f.srcdoc=@;",
    ] {
        assert_eq!(outcome_of(&[script]), Outcome::Unclear, "{script}");
    }
    assert_eq!(
        follow("", &["var a = 1;"], "<svg onload=alert(1)>"),
        Outcome::Unclear
    );
}

#[test]
fn the_scripts_of_a_page_share_their_names() {
    let state = "window.STATE={q:@};";
    let show = "\nfunction show(s) {\n  o.innerHTML = s;\n}\nshow(STATE.q);";
    let Outcome::Runs(hit) = outcome_of(&[state, show]) else {
        panic!("the second script writes it");
    };
    let expected = Hit {
        block: 2,
        line: 3,
        column: 3,
        sink: "innerHTML",
        guarded: false,
    };
    assert_eq!(hit, expected);
    // One that is broken may have changed it.
    let outcome = outcome_of(&["var q=@;", "var = ;", "o.innerHTML=q;"]);
    assert!(matches!(outcome, Outcome::Runs(_)), "{outcome:?}");
    let outcome = outcome_of(&["var q=@;", "var = ;", "o.textContent=q;"]);
    assert_eq!(outcome, Outcome::Unclear);
    // Something decides about it that only the browser knows.
    let Outcome::Runs(hit) = outcome_of(&["if(location.hash)o.innerHTML=@;"]) else {
        panic!("it may be there");
    };
    assert!(hit.guarded);
}

/// A page chooses what its scripts cost.
#[test]
fn a_run_ends() {
    let many = |n: usize, part: &str| part.repeat(n);
    let scripts = [
        "function f(){f()}f();var q=@;o.innerHTML=q;".to_string(),
        "var q=@;while(true){q+=q}o.innerHTML=q;".to_string(),
        "var q=@;for(;;){for(;;){for(;;){q.replace(/./g,q)}}}".to_string(),
        "var a=[@];a.push(a);a.push(a);o.innerHTML=a;".to_string(),
        "var a=[@];a[1e9]=a;for(var i in a)for(var j in a)for(var k in a)a.push(a.concat(a));"
            .to_string(),
        format!("var q=@;o.innerHTML={}q{};", many(400, "("), many(400, ")")),
        format!("var q=@;o.innerHTML={}q;", many(4000, "q+")),
        format!(
            "var q=@;var a={}q{};o.innerHTML=a;",
            many(300, "["),
            many(300, "]")
        ),
        format!("var {}q{}=@;o.innerHTML=q;", many(300, "["), many(300, "]")),
        format!(
            "var q=@;{}",
            many(3000, "o.innerHTML='<b title=\"'+q+'\">';")
        ),
        format!(
            "var q=@,s='{}';for(;;){{for(;;){{s.replace(/a/g,s)}}}}",
            many(100_000, "a")
        ),
        format!(
            "var q=@,o2={{{}}};for(;;){{for(;;){{x(o2)}}}}",
            many(20_000, "a:1,")
        ),
        format!(
            "var q=@;{}",
            many(500, "q.replace(/(a|b|c){1,60}(d|e){1,60}/g,'');")
        ),
        format!("var q=@;o.innerHTML='{}'+q;", many(200_000, "é")),
        format!(
            "var q=@,s='{}';for(;;){{for(;;){{q=window[s];s.length;s==q+s}}}}",
            many(400_000, "a")
        ),
        format!(
            "var q=@,a=[{}];for(;;){{for(;;){{x(a);x[a](a)}}}}",
            many(20_000, "'a',")
        ),
        format!(
            "var q=@,s='{}';for(;;){{for(;;){{s.replace(/(a?b){{250}}/g,'')}}}}",
            many(400_000, "a")
        ),
    ];
    for script in scripts {
        let start = std::time::Instant::now();
        let outcome = outcome_of(&[&script]);
        let took = start.elapsed();
        let head: String = script.chars().take(60).collect();
        println!("{took:?} {outcome:?} {head}");
        assert!(took.as_secs() < 20, "{took:?} {head}");
    }
}
