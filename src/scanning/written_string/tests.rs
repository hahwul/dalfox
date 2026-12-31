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
        "$('#o').html(function(){return @});",
        "$('#o').append(function(){return @});",
        "document.createElement('iframe').setAttribute('srcdoc',@);",
        "o.setHTMLUnsafe(@);",
        "document.querySelectorAll('p')[0].innerHTML=@;",
        "document.getElementsByTagName('p')[0].innerHTML=@;",
        "o.setAttribute('data-q',@);o.innerHTML=o.getAttribute('data-q');",
        "var e=document.createElement('p');e.appendChild(document.createTextNode(@));\
         o.innerHTML=e.textContent;",
        "o.innerHTML=new Text(@).textContent;",
        "new Set(['x',@]).forEach(function(x){o.innerHTML=x});",
        "Promise.all([1,@]).then(function(a){o.innerHTML=a[1]});",
        "Promise.resolve(@).finally(function(){}).then(function(t){o.innerHTML=t});",
        "o.innerHTML=decodeURIComponent(encodeURIComponent(@));",
        "o.innerHTML=@.split('\\n').map(function(l){return '<p>'+l}).join('');",
        "$('<div>',{html:@});",
        "$(o).html(@);",
        "$('#o').text(@);$('#o').html($('#o').text());",
        "$('#o').attr('title',@);$('#o').html($('#o').attr('title'));",
        "$('#o').data({q:@});$('#o').html($('#o').data('q'));",
        "$('<iframe>').attr('srcdoc',@);",
        "$('#o').each(function(){this.innerHTML=@});",
        "$('#o').get(0).innerHTML=@;",
        "$('#o').append(['x',$.trim(@)]);",
        "$.each(['a',@],function(i,x){$('#o').append(x)});",
        "$('#o').html($.map([@],function(x){return '<li>'+x}).join(''));",
        "$('#o').html($.extend(true,{a:1},{q:@}).q);",
        "$('#o').on('click',function(){$('#o').html(q)});var q=@;",
        "$('#o').find('b').html(@);",
        "const {a,...others}={a:1,q:@};o.innerHTML=others.q;",
        "var q=@;o.addEventListener('click',function(){o.innerHTML=q});",
        "o.cloneNode(true).innerHTML=@;",
        "o.querySelector('b').innerHTML=@;",
        "o.querySelectorAll('b')[0].innerHTML=@;",
        "app.box.insertAdjacentHTML('beforeend',@);",
        "app.box.setHTMLUnsafe(@);",
        "var f=document.createDocumentFragment(),e=document.createElement('b');\
         e.innerHTML=@;f.appendChild(e);o.appendChild(f);",
        "var l=[];function add(x){l.push(x)}add(@);o.innerHTML=l.join('');",
        "window.show=function(t){o.innerHTML=t};window.show(@);",
        "var c={z:@,a:'<textarea>'},h='';for(var k in c)h+=c[k];o.innerHTML=h;",
        "o.innerHTML=JSON.stringify({q:@},null);",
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
        "var c={z:'<textarea>',a:@},h='';for(var k in c)h+=c[k];o.innerHTML=h;",
        "o.setAttribute('title',@);o.before(@);",
        "o.insertBefore(document.createTextNode(@),null);",
        "$('#o').text(@).attr({title:@}).show();$('#o').val(@);",
        "$('#o').append(document.createTextNode(@));",
        "o.innerHTML=JSON.stringify({q:@}).replace(/</g,'&lt;');",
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
        "$('#o').dialog({title:@});",
        "$('#o').load(@);",
        "$(App.markup(@));",
        "o.setAttribute('onclick',@);",
        "o.append(App.node(@));",
        "app.box.append(@);",
        "new Function(@)();",
        "setTimeout(@,1);",
        "o.innerHTML=new DOMParser().parseFromString(@,'text/html').body.innerHTML;",
        "o.innerHTML=JSON.stringify({q:@},escaped);",
        "o.innerHTML=JSON.stringify({q:@,toJSON:function(){return 1}});",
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

/// Code that may not run, or that something may leave before its end, changes a value only
/// maybe. In some browser each of these writes the string.
#[test]
fn what_may_not_run_proves_nothing() {
    for script in [
        "var h=@;for(;;){if(App.x)break;h='';break}o.innerHTML=h;",
        "var h=@;while(h){if(App.x)break;h=''}o.innerHTML=h;",
        "var h=@;(function(){if(App.x)return;h=''})();o.innerHTML=h;",
        "var h=@;for(var i=0;i<1;i++){if(App.x)continue;h=''}o.innerHTML=h;",
        "var h=@;try{if(App.x)throw 1;h=''}catch(e){}o.innerHTML=h;",
        "var h=@;try{App.x();h=''}catch(e){}o.innerHTML=h;",
        "var h=@;if(App.x)h='';o.innerHTML=h;",
        "var h=@;App.x&&(h='');o.innerHTML=h;",
        "var h=@;h=App.x?'':h;o.innerHTML=h;",
        "var c={h:@};if(App.x)c.h='';o.innerHTML=c.h;",
        "var c={h:@};if(App.x)delete c.h;o.innerHTML=c.h;",
        "var l=[@];if(App.x)l.pop();o.innerHTML=l.join('');",
        "var l=[@];if(App.x)l.length=0;o.innerHTML=l.join('');",
        "var l=[@,'b'];if(App.x)l.reverse();o.innerHTML=l[1];",
        "var l=[@,'b'];if(App.x)l.shift();o.innerHTML=l[0];",
        "var l=['b',@];if(App.x)l.shift();o.innerHTML=l[0];",
        "var l=[@];if(App.x)l.fill('');o.innerHTML=l[0];",
        "var l=[],q=@;if(App.x)l.push(1);o.innerHTML=l.length?q:'x';",
        "var l=[],q=@;if(App.x)l.push(1);o.innerHTML=l.length?'x':q;",
        "var n=0,q=@;if(App.x)n++;o.innerHTML=n?q:'x';",
        "var n=0,q=@;if(App.x)n++;o.innerHTML=n?'x':q;",
        "var n=0,q=@;for(;;){if(App.x)break;n++;break}o.innerHTML=n?'x':q;",
        "var n=0,q=@;(function(){if(App.x)return;n++})();o.innerHTML=n?'x':q;",
        "var c={},q=@;if(App.x)c.a=1;o.innerHTML=c.a?q:'x';",
        "var c={},q=@;if(App.x)c.a=1;o.innerHTML=c.a?'x':q;",
        "var c={a:1},q=@;if(App.x)delete c.a;o.innerHTML=c.a?'x':q;",
        "var c={a:1},q=@;if(App.x)Object.assign(c,{a:0});o.innerHTML=c.a?'x':q;",
        "var q=@;function f(){if(App.x)return 0;return 1}o.innerHTML=f()?'x':q;",
        "var q=@;function f(){if(App.x)return 1;return 0}o.innerHTML=f()?'x':q;",
        "var q=@;function f(){for(;;){if(App.x)return 1;return 0}}o.innerHTML=f()?'x':q;",
        "var r=/b/g,q=@;if(App.x)r.exec('ab');o.innerHTML=r.lastIndex?q:'x';",
        "var q=@;var e=document.createElement('p');e.textContent='a';if(App.x)e.textContent='';o.innerHTML=e.textContent?'x':q;",
        "var c={a:1,b:1},q=@,n=0;for(var k in c){n++;delete c.b}o.innerHTML=n==1?q:'x';",
        "var a=1,q=@;setTimeout(function(){a=0},1);setTimeout(function(){o.innerHTML=a?'x':q},1);",
        "var a=1,q=@;o.onclick=function(){a=0};window.onresize=function(){o.innerHTML=a?'x':q};",
        "var a=1,q=@;$('#o').on('click',function(){o.innerHTML=a?'x':q;a=0});",
        "var a=[1],q=@;$('#o').on('click',function(){o.innerHTML=a.length?'x':q;a.pop()});",
        "var q=@;switch(App.x){case 1:q='';break;case 2:o.innerHTML=q}",
        "var h=@,i=0;do{if(App.x)break;h=''}while(i++<1);o.innerHTML=h;",
        "var h=@;a:{if(App.x)break a;h=''}o.innerHTML=h;",
        "var h=@;[1].forEach(function(){if(App.x)return;h=''});o.innerHTML=h;",
        "var h=@;[1,2].some(function(x){if(App.x)return true;h=''});o.innerHTML=h;",
        "var h=@;App.x(function(){h=''});o.innerHTML=h;",
        "var h=@;$.get('/x',function(){h=''}).always(function(){o.innerHTML=h});",
        "var h=@;new Promise(function(r){App.x(r)}).then(function(){h=''});setTimeout(function(){o.innerHTML=h},9);",
        "var l=[@];if(App.x)l[0]='';o.innerHTML=l[0];",
        "var c={a:0},q=@;if(App.x)Object.assign(c,{a:1});o.innerHTML=c.a?'x':q;",
        "var c={a:1},q=@;App.fix(c);o.innerHTML=c.a?'x':q;",
        "var l=[],q=@;App.fill(l);o.innerHTML=l.length?q:'x';",
        "var c={a:1},q=@;c.f=App.f;c.f();o.innerHTML=c.a?'x':q;",
        "var q=@;if(App.x)y=1;o.innerHTML=window.y?'x':q;",
        "var q=@;function f(){if(App.x)return;window.y=1}f();o.innerHTML=window.y?'x':q;",
        "var q=@;function f(){var n=0;o.onclick=function(){o.innerHTML=n?'x':q};if(App.x)return;n=1}f();",
        "var q=@,n=0;function f(){if(App.x)throw 1}try{f();n=1}catch(e){}o.innerHTML=n?'x':q;",
        "var q=@,n=0;x:for(;;){for(;;){if(App.x)break x;break}n=1;break}o.innerHTML=n?'x':q;",
        "var q=@,n=0;switch(1){case 1:if(App.x)break;n=1}o.innerHTML=n?'x':q;",
        "var q=@,n=0;App.x||(n=1);o.innerHTML=n?'x':q;",
        "var q=@,c={};App.x||(c.n=1);o.innerHTML=c.n?'x':q;",
        "var q=@;o.setAttribute('data-n','');if(App.x)o.setAttribute('data-n','1');o.innerHTML=o.getAttribute('data-n')?q:'x';",
        "var q=@;$('#o').data('n','');if(App.x)$('#o').data('n','1');o.innerHTML=$('#o').data('n')?q:'x';",
        "var c={a:1},q=@;App.fix(c);o.innerHTML=JSON.stringify(c)=='{\"a\":1}'?'x':q;",
        "var c={a:1},q=@;c[App.x]=0;o.innerHTML=c.a?'x':q;",
        "var q=@,n=App.n||1;o.innerHTML=n==1?'x':q;",
        "var q=@,c=App.c||{};o.innerHTML=c.n?q:'x';",
        "var q=@,l=[],n=0;l[1]=1;l.forEach(function(){n++});o.innerHTML=n==1?q:'x';",
        "var q=@,c={};if(App.x)c.a=1;o.innerHTML=Object.keys(c).length?q:'x';",
    ] {
        assert_ne!(outcome_of(&[script]), Outcome::Harmless, "{script}");
    }
}

/// Each condition is true in a browser. One that is not known in full may not count as false.
#[test]
fn what_is_known_in_part_is_not_taken_for_false() {
    for script in [
        "var a=['b',@];a.sort();o.innerHTML=a[0];",
        "var q=@;o.innerHTML='ab'.replace('a')==='undefinedb'?q:'x';",
        "var q=@;o.innerHTML='ab'.padStart(3,'-')==='-ab'?q:'x';",
        "var q=@;o.innerHTML='ab'.repeat(2)==='abab'?q:'x';",
        "var q=@;o.innerHTML='a'.localeCompare('b')===-1?q:'x';",
        "var q=@;o.innerHTML=parseInt('ff',16)===255?q:'x';",
        "var q=@;o.innerHTML=parseInt('0x1f')===31?q:'x';",
        "var q=@;o.innerHTML=parseFloat('1e3')===1000?q:'x';",
        "var q=@;o.innerHTML=(255).toString(16)==='ff'?q:'x';",
        "var q=@;o.innerHTML=unescape('%u003C')==='<'?q:'x';",
        "var q=@;o.innerHTML='abc'.split(/(b)/).length===3?q:'x';",
        "var q=@;o.innerHTML='xa'.replace(/x*/g,'-')==='--a-'?q:'x';",
        "var q=@;o.innerHTML='\u{1f600}'.replace(/./g,'x')==='xx'?q:'x';",
        "var q=@;o.innerHTML='\u{1f600}'.split('').length===2?q:'x';",
        "var q=@;o.innerHTML='\u{1f600}'.charCodeAt(0)===55357?q:'x';",
        "var q=@;o.innerHTML=['x',[1,2]].find(function(x){return x>1})===undefined?q:'x';",
    ] {
        assert_ne!(outcome_of(&[script]), Outcome::Harmless, "{script}");
    }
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

/// Each of these is true in a browser, so it has to be known and true here.
#[rustfmt::skip]
const TRUE: &[&str] = &[
    // What helpers of a bundler use.
    "({a:1}).hasOwnProperty('a')&&!({a:1}).hasOwnProperty('b')",
    "Object.hasOwn({a:1},'a')&&!Object.hasOwn({a:1},'b')",
    "Object.prototype.hasOwnProperty.call({a:1},'a')",
    "['a'].hasOwnProperty(0)&&!['a'].hasOwnProperty(1)&&['a'].hasOwnProperty('length')",
    "(function(){return [].slice.call(arguments,1).join('')})('a','b','c')==='bc'",
    "(function(){return Array.prototype.slice.apply(arguments,[1]).join('')})('a','b')==='b'",
    "[].map.call(['a','b'],function(x){return x+1}).join('')==='a1b1'",
    "Array.prototype.concat.apply(['a'],[['b'],'c']).join('')==='abc'",
    // Texts.
    "' ab '.trim()+'|'==='ab|'",
    "' ab '.trimStart()==='ab '",
    "' ab '.trimEnd()===' ab'",
    "'aB'.toLowerCase()+'aB'.toUpperCase()==='abAB'",
    "'a'.concat('b',1)==='ab1'",
    "'abcdef'.substring(4,1)==='bcd'",
    "'abcdef'.slice(-3,-1)==='de'",
    "'abcdef'.slice(2)==='cdef'",
    "'abcdef'.substr(-3,2)==='de'",
    "'abcdef'.substr(1,3)==='bcd'",
    "'abc'.charAt(1)==='b'",
    "'abc'.charAt()==='a'",
    "'abcabc'.indexOf('c')===2",
    "'abcabc'.lastIndexOf('c')===5",
    "'abc'.indexOf('x')===-1",
    "'abcabc'.indexOf('c',3)===5",
    "'abc'.indexOf('a',-2)===0",
    "'abc'.indexOf('a',9)===-1",
    "'abc'.includes('a',1)===false",
    "'abc'.startsWith('b',1)",
    "'a1b2'.search(/[0-9]/)===1",
    "'abc'.search(/[0-9]/)===-1",
    "'abc'.search(/c/g)===2",
    "Array.isArray('a')===false",
    "Array.isArray([])",
    "'abc'.includes('bc')",
    "'abc'.startsWith('ab')",
    "'abc'.endsWith('bc')",
    "'abc'.charCodeAt(1)===98",
    "'a,b,c'.split(',').length===3",
    "'abc'.split('').join('-')==='a-b-c'",
    "'a1b22c'.split(/\\d+/).join()==='a,b,c'",
    "'abc'.split().length===1",
    "'abc'.toString()==='abc'",
    "'abc'.at(9)===undefined",
    "'\u{1f600}bc'.length===4",
    "'\u{1f600}bc'.indexOf('b')===2",
    "'\u{1f600}bc'.slice(2)==='bc'",
    "'\u{1f600}bc'[3]==='c'",
    "/b/.exec('\u{1f600}bc').index===2",
    "'abc'.substr(1.5,1.5)==='b'",
    "'\u{e9}a'.replace(/a/,function(m,at){return at})==='\u{e9}1'",
    "isNaN('abc'.charCodeAt(-1))",
    "'abc'.split(/b*/).join()==='a,c'",
    "'a b'.split(/\\b/).join()==='a, ,b'",
    "''.split(/x*/).length===0",
    "'a,b,c'.split(',',2).join()==='a,b'",
    "'a,b,c'.split(/,/,2).join()==='a,b'",
    "String(12)==='12'",
    "String(-0)==='0'",
    "String(1e21)==='1e+21'",
    "String(1.5e-7)==='1.5e-7'",
    "String(-1/0)==='-Infinity'",
    "(5).toString()==='5'",
    // Patterns.
    "/b+/.test('abbc')",
    "!/^b/.test('abbc')",
    "/B/i.test('abc')",
    "'a1b22'.match(/\\d+/g).join()==='1,22'",
    "'a1b22'.match(/([a-z])(\\d)/)[2]==='1'",
    "'abc'.match(/x/)===null",
    "'abc'.match(/x/g)===null",
    "/c/.exec('abc').index===2",
    "/(a)|(b)/.exec('b')[1]===undefined",
    "/b/g.test('abc')",
    "/b/g.exec('ac')===null",
    "(function(){var r=/b/g;r.exec('abab');return r.exec('abab').index})()===3",
    "/[[&&]/.test('&')",
    "/[^]/.test('\\n')",
    "/{a}/.test('{a}')",
    "/\\bfoo\\b/.test('a foo b')",
    "/^[\\w\\d]+$/.test('a_1')",
    "/\\W/.test('-')",
    "/\\D/.test('x')",
    "!/^\\w$/.test('\u{e9}')",
    "new RegExp('a.c','i').test('ABC')",
    "new RegExp(/x/).test('x')",
    // Replacing.
    "'a-b-c'.replace('-','+')==='a+b-c'",
    "'a-b-c'.replaceAll('-','+')==='a+b+c'",
    "'a-b'.replace(/(\\w)-(\\w)/,'$2-$1')==='b-a'",
    "'abc'.replace('b','[$&]')==='a[b]c'",
    "'abc'.replace('b','$$')==='a$c'",
    "'abc'.replace('b','$0')==='a$0c'",
    "'abc'.replace('b','$1')==='a$1c'",
    "'abc'.replace(/(b)/,'$2')==='a$2c'",
    "'abc'.replace('b',\"$'\")==='acc'",
    "'abc'.replace('b','$`')==='aac'",
    "'abc'.replace('b','${x}')==='a${x}c'",
    "'abc'.replace(/(?<m>b)/,'[$<m>]')==='a[b]c'",
    "'abc'.replace('b','$<m>')==='a$<m>c'",
    "'ab'.replace(/[ab]/g,function(c,at){return c+at})==='a0b1'",
    "'ab'.replace('x','y')==='ab'",
    // Lists.
    "[1,2,3].map(function(x){return x*2}).join('')==='246'",
    "[1,2,3].filter(function(x){return x>1}).length===2",
    "[1,2,3].find(function(x){return x>1})===2",
    "[1,2].find(function(x){return x>5})===undefined",
    "[1,2,3].some(function(x){return x>2})",
    "![1,2,3].some(function(x){return x>3})",
    "[1,2,3].every(function(x){return x>0})",
    "![1,2,3].every(function(x){return x>1})",
    "[1,2].flatMap(function(x){return [x,x]}).join()==='1,1,2,2'",
    "[1,2,3].reduce(function(a,b){return a+b})===6",
    "['a','b'].reduce(function(a,b){return a+b},'x')==='xab'",
    "(function(){var a=[2];a.push(3);a.unshift(1);return a.join()})()==='1,2,3'",
    "(function(){var a=[1,2,3];return a.pop()+a.shift()+a.length})()===5",
    "[].pop()===undefined",
    "[].shift()===undefined",
    "[1].concat([2,3],4).join()==='1,2,3,4'",
    "[1,2,3,4].slice(1,3).join()==='2,3'",
    "[1,2,3].slice(1).join()==='2,3'",
    "[1,2,3].slice().length===3",
    "[1,2,3].at(1)===2",
    "[1,2,3].at(-1)===3",
    "[1,2,3].at(-2)===2",
    "[1,2,3].at(-4)===undefined",
    "[1,2].join(undefined)==='1,2'",
    "[1,2,3].reverse().join()==='3,2,1'",
    "[1,[2,3],4].flat().join()==='1,2,3,4'",
    "[1,2].fill('x').join('')==='xx'",
    "[1,2].includes(2)",
    "![1,2].includes(3)",
    "['a','b'].indexOf('b')===1",
    "['a','b'].indexOf('c')===-1",
    "[1,2].toString()==='1,2'",
    "Array(1,2).length===2",
    "Array.of(7).join()==='7'",
    "new Array('a','b').join('')==='ab'",
    "Array.from('ab').join('-')==='a-b'",
    "Array.isArray([])",
    "!Array.isArray({})",
    // Objects.
    "Object.keys({a:1,b:2}).join()==='a,b'",
    "Object.values({a:1,b:2}).join()==='1,2'",
    "Object.entries({a:1})[0].join()==='a,1'",
    "Object.assign({a:1},{b:2}).b===2",
    "Object.create({a:1}).a===1",
    "Object.freeze({a:1}).a===1",
    "(function(a,b){return this.x+a+b}).call({x:1},2,3)===6",
    "(function(a,b){return this.x+a+b}).apply({x:1},[2,3])===6",
    "(function(a,b){return this.x+a+b}).bind({x:1},2)(3)===6",
    // Numbers and the rest.
    "Number('12')===12",
    "parseInt('12px')===12",
    "parseInt('1.9')===1",
    "parseFloat('1.5em')===1.5",
    "escape('a b/<')==='a%20b/%3C'",
    "isNaN('x')",
    "!isNaN('12')",
    "isNaN(parseInt('x'))",
    "isNaN(undefined)",
    "!isNaN('')",
    "Number.isNaN(parseInt('x'))",
    "!Number.isNaN('x')",
    "Boolean('a')",
    "!Boolean('')",
    "encodeURIComponent('a b<&/')==='a%20b%3C%26%2F'",
    "encodeURI('a b<&/')==='a%20b%3C&/'",
    "decodeURIComponent('%3Cb%3E')==='<b>'",
    "JSON.parse('{\"a\":[1,null,true,\"x\"]}').a[3]==='x'",
    "JSON.parse('[1,2]').length===2",
    "JSON.parse('[-1,1.5]').join()==='-1,1.5'",
    "new Object().x===undefined",
    "JSON.stringify({a:[1,'x',null],b:true})==='{\"a\":[1,\"x\",null],\"b\":true}'",
    "JSON.stringify({a:undefined,b:1.5,c:parseInt('x'),d:-2})==='{\"b\":1.5,\"c\":null,\"d\":-2}'",
    "JSON.stringify([{},[],undefined])==='[{},[],null]'",
    "JSON.stringify(undefined)===undefined",
    "JSON.stringify({a:[1],b:{}},null,2)==='{\\n  \"a\": [\\n    1\\n  ],\\n  \"b\": {}\\n}'",
    "JSON.stringify([1],null,'--')==='[\\n--1\\n]'",
    "Object.keys({b:1,a:2,10:3,9:4}).join()==='9,10,b,a'",
    "Object.keys(JSON.parse('{\"b\":1,\"a\":2,\"b\":3}')).join()==='b,a'",
    "Object.keys(Object.assign({b:1},{c:1,a:2,b:3})).join()==='b,c,a'",
    "JSON.stringify({b:1,a:'x'})==='{\"b\":1,\"a\":\"x\"}'",
    "JSON.stringify('a\"b')==='\"a\\\\\"b\"'",
];

#[test]
fn what_is_known_is_what_a_browser_makes_of_it() {
    let mut wrong = Vec::new();
    for is_true in TRUE {
        let if_so = outcome_of(&[&format!("var q=@;if({is_true})o.innerHTML=q;")]);
        let if_not = outcome_of(&[&format!("var q=@;o.innerHTML=({is_true})?'x':q;")]);
        if !matches!(if_so, Outcome::Runs(_)) || if_not != Outcome::Harmless {
            wrong.push(format!("{is_true}: {if_so:?}, {if_not:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What the scripts of `page` do with the value `@`, which the server escapes for its place.
fn kinds_on(page: &str) -> Vec<UseKind> {
    let page = page.replace('@', markers::bracketed_marker());
    kinds_of_use(&page, markers::open_marker()).1
}

/// A page with an element for each way to read a value, and one with `script`.
fn page_with(script: &str) -> String {
    format!(
        "<html><body><p id=o></p><div id=d data-user-name=\"@\" title=\"@\">x</div>\
         <p id=t class=msg>@</p><textarea id=area>@</textarea>\
         <form name=search id=sf><input id=q name=q value=\"@\"></form>\
         <iframe id=f></iframe><iframe id=s sandbox></iframe><a id=a>go</a>\
         <script>{script}</script></body></html>"
    )
}

#[test]
fn a_page_tells_what_its_scripts_do_with_a_value() {
    use UseKind::{Address, Code, Markup};
    for (script, kind) in [
        // Where the page goes.
        ("var n=\"@\";location=n;", Address),
        ("var n=\"@\";location.href=n;", Address),
        ("var c={next:\"@\"};window.location.href=c.next;", Address),
        ("document.location=\"@\";", Address),
        ("window.location=\"@\";", Address),
        ("location.assign(\"@\");", Address),
        ("window.location.replace(\"@\");", Address),
        ("window.open(\"@\");", Address),
        ("open(\"@\",'_blank');", Address),
        (
            "var n=\"@\";setTimeout(function(){location.href=n},9);",
            Address,
        ),
        ("var n=\"@\";if(n){location.href=n}", Address),
        ("var n=\"@\"||'/';location.href=n;", Address),
        ("document.getElementById('f').src=\"@\";", Address),
        ("document.getElementById('a').href=\"@\";", Address),
        ("$('#a').attr('href',\"@\");", Address),
        // Code, alone or in a string of it.
        ("eval(\"@\");", Code(None)),
        ("setTimeout(\"@\",1);", Code(None)),
        ("new Function(\"@\")();", Code(None)),
        ("setTimeout(\"show('@')\",1);", Code(Some('\''))),
        // The page has the scheme.
        ("location.href=\"javascript:@\";", Code(None)),
        ("var location=\"@\";", Address),
        ("location='javascript:go(\"@\")';", Code(Some('"'))),
        // What is read from the page itself.
        ("location.href=document.getElementById('q').value;", Address),
        ("location.href=document.search.q.value;", Address),
        ("location.href=document.forms[0].q.value;", Address),
        (
            "location.href=document.forms['search'].elements['q'].value;",
            Address,
        ),
        (
            "o.innerHTML=document.getElementById('q').value;",
            Markup(None),
        ),
        (
            "o.innerHTML=document.querySelector('[name=q]').value;",
            Markup(None),
        ),
        (
            "o.innerHTML=document.querySelector('#area').value;",
            Markup(None),
        ),
        (
            "o.innerHTML=document.getElementById('t').textContent;",
            Markup(None),
        ),
        (
            "o.innerHTML=document.getElementById('d').dataset.userName;",
            Markup(None),
        ),
        (
            "o.innerHTML=document.getElementById('d').getAttribute('title');",
            Markup(None),
        ),
        ("$('#o').html($('#q').val());", Markup(None)),
        ("$('#o').html($('#d').data('user-name'));", Markup(None)),
        ("$('#o').html($('#d').attr('title'));", Markup(None)),
        ("$('#o').html($('.msg').text());", Markup(None)),
        ("var v=\"@\";o.innerHTML='<b>'+v+'</b>';", Markup(None)),
        // An attribute has to be left first.
        (
            "o.innerHTML='<a href=\"/?q='+\"@\"+'\">x</a>';",
            Markup(Some('"')),
        ),
        (
            "o.innerHTML='<a title=/'+\"@\"+'>x</a>';",
            Markup(Some(' ')),
        ),
        ("o.innerHTML='<a title=\"b\">'+\"@\"+'</a>';", Markup(None)),
        // A clock, and what it hands on.
        (
            "var n=\"@\",s=5,t=setInterval(function(){if(--s<=0){clearInterval(t);location=n}},9);",
            Address,
        ),
        ("setTimeout(function(u){location.href=u},9,\"@\");", Address),
        // Code that is made, and called.
        ("new Function('return '+\"@\")();", Code(None)),
        ("var f=new Function('a',\"@\");f(1);", Code(None)),
        // Each of the elements with a handler.
        (
            "document.querySelectorAll('[title]').forEach(function(e){\
             e.onclick=function(){location.href=e.dataset.userName}});",
            Address,
        ),
        (
            "$('p,div').each(function(){$('#o').html($(this).attr('title'))});",
            Markup(None),
        ),
        (
            "$(document).on('click','#d',function(){location.href=$(this).data('user-name')});",
            Address,
        ),
        (
            "document.getElementById('d').addEventListener('click',function(e){\
             location.href=e.target.dataset.userName});",
            Address,
        ),
        // The element is put on the page.
        (
            "var a=document.createElement('a');a.href=\"@\";document.body.appendChild(a);",
            Address,
        ),
        (
            "var a=document.createElement('a');a.href=\"@\";a.click();",
            Address,
        ),
        (
            "var i=document.createElement('iframe');i.src=\"@\";o.append(i);",
            Address,
        ),
    ] {
        let script = format!("var o=document.getElementById('o');{script}");
        assert_eq!(kinds_on(&page_with(&script)), [kind], "{script}");
    }
}

#[test]
fn a_value_that_a_script_does_nothing_with_has_no_use() {
    for script in [
        // Something stands before it, so it brings no scheme.
        "location.href='/'+\"@\";",
        "location.href='/go?u='+encodeURIComponent(\"@\");",
        "location.href='https://a.example/'+document.getElementById('q').value;",
        "window.open('/p/'+\"@\");",
        // It is asked first.
        "var n=\"@\";if(/^\\//.test(n)){location.href=n}",
        "var n=\"@\";if(n.startsWith('/')){location.href=n}",
        "var n=\"@\";if(['/a','/b'].includes(n)){location.href=n}",
        "var n=\"@\";if(App.ok(n)){location.href=n}",
        "function f(n){if(!App.ok(n))return;location.href=n}f(\"@\");",
        "var n=\"@\",p=new URL(n,location.href).protocol;\
         if(['http:','https:'].includes(p))location.href=n;",
        "var n=\"@\",p=new URL(n,location.href).protocol;\
         if(['http:','https:'].some(function(x){return x===p}))location.href=n;",
        "var n=\"@\",p=new URL(n,location.href).protocol;if(/^https?:$/.test(p))location.href=n;",
        "var n=\"@\",ok={'http:':1};if(ok[new URL(n,location.href).protocol])location.href=n;",
        "var n=\"@\";switch(new URL(n,location.href).protocol){case 'http:':location.href=n}",
        "var n=\"@\",u=new URL(n,location.href);location.href=u.host===location.host?n:'/';",
        "var n=\"@\",a=document.createElement('a');a.href=n;\
         if(a.hostname===location.hostname)location.href=n;",
        // What it is then is decided by that.
        "var n=\"@\",ok=false;if(App.ok(n))ok=true;if(ok)location.href=n;",
        "var n=\"@\",to='/';if(App.ok(n))to=n;location.href=to;",
        "var n=\"@\",c={};if(App.ok(n))c.to=n;location.href=c.to;",
        "function f(u){if(App.ok(u))return u;return '/'}location.href=f(\"@\");",
        "var n=\"@\";location.href=App.ok(n)&&n||'/';",
        "var n=\"@\";App.check(n,function(){location.href=n});",
        "var n=\"@\";App.check(n).then(function(){location.href=n});",
        "var a=document.getElementById('a');a.href=\"@\";if(a.protocol!=='http:')a.href='/';",
        // Nothing gets it, or only as text.
        "var n=\"@\";",
        // The link is only there to read it, or gets something else.
        "var a=document.createElement('a');a.href=\"@\";console.log(a.host);",
        "var a=document.getElementById('a');a.href=\"@\";a.href='/';",
        "var i=document.createElement('iframe');i.sandbox.add('allow-forms');i.src=\"@\";\
         document.body.append(i);",
        "var i=document.createElement('iframe');i.src=\"@\";i.setAttribute('sandbox','');\
         document.body.append(i);",
        // A window that does not know this one.
        "window.open(\"@\",'_blank','noopener');",
        "new Function(\"@\");",
        // Another element, or none.
        "location.href=document.querySelectorAll('input,textarea')[5].value;",
        "location.href=$('input').eq(1).val();",
        "location.href=$('input').last().val();",
        "var x=document.getElementById('none');if(x)location.href=\"@\";",
        "$('#none').attr('href',\"@\");",
        "$('#none').on('click',function(){location.href=\"@\"});",
        "location.href=document.getElementById('d').value;",
        "var n=\"@\";location.href='/home';",
        "var n=\"@\";console.log(n);",
        "var n=\"@\";function go(u){return u}go(n);",
        "document.getElementById('o').textContent=\"@\";",
        "document.getElementById('o').textContent=document.getElementById('q').value;",
        "$('#o').text($('#q').val());",
        "document.getElementById('q').value=\"@\";",
        "document.title=\"@\";",
        // An own name of the page.
        "(function(){var location={};location.href=\"@\"})();",
        "function f(){var location;location=\"@\"}f();",
        "function eval2(x){}eval2(\"@\");",
        "setTimeout(function(){},\"@\");",
        // The frame may do nothing.
        "document.getElementById('s').src=\"@\";",
        "var i=new Image();i.src=\"@\";",
        // The value was escaped or changed.
        "o.innerHTML=\"@\".replace(/</g,'&lt;').length;",
        "location.href=parseInt(\"@\");",
    ] {
        assert_eq!(kinds_on(&page_with(script)), [], "{script}");
    }
    // No script, and one that does not have it.
    assert_eq!(kinds_on("<p>@</p>"), []);
    assert_eq!(kinds_on("<p>@</p><script>location.href='/x'</script>"), []);
}

#[test]
fn only_a_field_with_text_has_the_value() {
    let go = "<script>var o=document.getElementById('n');location.href=o&&o.value</script>";
    for (element, has_use) in [
        ("<input id=n value=\"@\">", true),
        ("<input id=n type=hidden value=\"@\">", true),
        ("<button id=n value=\"@\">x</button>", true),
        ("<input id=n type=number value=\"@\">", false),
        ("<input id=n type=Date value=\"@\">", false),
        ("<input id=n type=file value=\"@\">", false),
        ("<div id=n value=\"@\">x</div>", false),
        ("<template><input id=n value=\"@\"></template>", false),
    ] {
        let kinds = kinds_on(&format!("{element}{go}"));
        assert_eq!(!kinds.is_empty(), has_use, "{element}");
    }
}

#[test]
fn a_handler_runs_for_its_element() {
    for (page, has_use) in [
        (
            "<b onclick=\"go(this)\" data-to=\"@\">x</b>\
             <script>function go(e){location.href=e.dataset.to}</script>",
            true,
        ),
        (
            "<b onclick=\"location.href=this.dataset.to\" data-to=\"@\">x</b>",
            true,
        ),
        (
            "<b onclick=\"go(event)\" data-to=\"@\">x</b>\
             <script>function go(e){location.href=e.target.dataset.to}</script>",
            true,
        ),
        (
            "<b onclick=\"location.href=this.dataset.to\">x</b><i data-to=\"@\"></i>",
            false,
        ),
    ] {
        assert_eq!(!kinds_on(page).is_empty(), has_use, "{page}");
    }
}

#[test]
fn a_slow_selector_of_the_page_is_not_asked() {
    let many = "<p>".repeat(40_000);
    for css in ["p~p~b", "p+p+b", "p p p p p p p b", ":not(p) b"] {
        let page = format!(
            "<i title=\"@\"></i>{many}<script>location.href=document.querySelector('{css}').title</script>"
        );
        let start = std::time::Instant::now();
        assert_eq!(kinds_on(&page), [], "{css}");
        assert!(start.elapsed().as_secs() < 20, "{css}");
    }
}

/// Whether the page is sure to do nothing with the string of `go('…')`.
fn is_left_alone(handler: &str, scripts: &str) -> bool {
    let payload = "';alert(1)//";
    let handler = handler.replace('@', "\\';alert(1)//");
    let page = format!("{scripts}<p id=o></p><a id=a>l</a><b onclick=\"{handler}\">x</b>");
    do_nothing(&page, &[], payload, "alert")
}

#[test]
fn a_string_that_no_script_uses_is_left_alone() {
    let analytics = "window.dataLayer=window.dataLayer||[];\
         function gtag(){dataLayer.push(arguments)}gtag('js',new Date());gtag('config','G-1');";
    let manager = "(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':new Date().getTime()});\
         var f=d.getElementsByTagName(s)[0],j=d.createElement(s);j.async=true;\
         j.src='https://www.googletagmanager.com/gtm.js?id='+i;f.parentNode.insertBefore(j,f)\
         })(window,document,'script','dataLayer','GTM-1');";
    let pixel = "!function(f,b,e,v,n,t,s){if(f.fbq)return;n=f.fbq=function(){n.callMethod?\
         n.callMethod.apply(n,arguments):n.queue.push(arguments)};n.queue=[];t=b.createElement(e);\
         t.src=v;s=b.getElementsByTagName(e)[0];s.parentNode.insertBefore(t,s)}\
         (window,document,'script','https://connect.facebook.net/en_US/fbevents.js');fbq('init','1');";
    let own = "<script>function go(x){console.log(x)}</script>";
    for (handler, script) in [
        ("go('@')", ""),
        ("go('@')", analytics),
        ("go('@')", manager),
        ("go('@')", pixel),
        ("gtag('event','go',{label:'@'})", analytics),
        ("dataLayer.push({q:'@'})", analytics),
        (
            "go('@')",
            "document.getElementById('o').innerHTML='<i>'+new Date().getFullYear()",
        ),
        (
            "go('@')",
            "window.App=window.App||{};App.base='/';o.title=App.base",
        ),
        (
            "go('@')",
            "window.App=window.App||{};App.rows=App.rows||[];App.rows.push(1)",
        ),
        (
            "go('@')",
            "$(function(){$('.a').on('click',function(){$(this).html('<b>x</b>')})})",
        ),
        ("window.open('/x?q=@')", ""),
        ("location.href='/x?q=@'", ""),
        ("return confirm('Delete @?')", ""),
        ("navigator.clipboard.writeText('@')", ""),
        ("fetch('/x?q=@')", ""),
        (
            "show('@')",
            "function show(t){document.getElementById('o').textContent=t}",
        ),
        ("show('@')", "function show(t){$('#o').text(t).show()}"),
        ("show('@')", "function show(t){if(t==='x'){console.log(1)}}"),
        (
            "show('@')",
            "function show(t){location.href='/s?q='+encodeURIComponent(t)}",
        ),
        ("go('@')", "var q='@',field=document.getElementById('o')"),
        (
            "show('@')",
            "function show(t){document.title=t;none.textContent=t}",
        ),
    ] {
        let page = format!("{own}<script>{script}</script>");
        assert!(is_left_alone(handler, &page), "{handler} {script}");
    }
}

#[test]
fn a_string_that_may_be_used_is_not_left_alone() {
    for (handler, script) in [
        // Nobody knows the function, or it may be another one.
        ("go('@')", ""),
        ("App.go('@')", "window.App=window.App||{}"),
        ("App.go('@')", "window.App=window.App||{go:function(x){}}"),
        ("go('@')", "window.go=window.go||function(x){}"),
        ("go('@')", "function go(x){App.go(x)}"),
        ("go('@')", "function go(x){new Dialog(x)}"),
        ("go('@')", "var Q=window.Q||[];function go(x){Q.push(x)}"),
        ("go('@')", "function go(x){localStorage.setItem('q',x)}"),
        // It is kept for something else to read.
        ("next='@'", ""),
        ("go('@')", "var s={};function go(x){s.q=x}"),
        ("this.dataset.q='@';go(this)", ""),
        // Another value would do something.
        ("location.href='@'", ""),
        ("window.open('@')", ""),
        ("go('@')", "function go(x){location.href=x}"),
        ("go('@')", "function go(x){location.href=''+x}"),
        (
            "go('@')",
            "function go(x){document.getElementById('a').href=x}",
        ),
        ("go('@')", "function go(x){$('#a').attr('href',x)}"),
        ("go('@')", "function go(x){$('#a').attr('onclick',x)}"),
        ("go('@')", "function go(x){$('#a').prop('innerHTML',x)}"),
        (
            "go('@')",
            "function go(x){document.getElementById('a').setAttribute('href',x)}",
        ),
        (
            "go('@')",
            "function go(x){document.getElementById('a').setAttribute('onclick',x)}",
        ),
        (
            "go('@')",
            "function go(x){document.getElementById('o').innerHTML=x}",
        ),
        (
            "go('@')",
            "function go(x){document.getElementById('o').innerHTML=x.length<9?x:''}",
        ),
        (
            "go('@')",
            "function go(x){if(x.length<9)document.getElementById('o').innerHTML=x}",
        ),
        (
            "go('@')",
            "function go(x){if(x.indexOf('<')>=0)document.getElementById('o').innerHTML=x}",
        ),
        ("go('@')", "function go(x){$('#o').html(x)}"),
        (
            "go('@')",
            "function go(x){$('#o').html(function(){return x})}",
        ),
        (
            "go('@')",
            "function go(x){$('#o').append(function(){return '<b>'+x})}",
        ),
        (
            "go('@')",
            "function go(x){$('<p>'+x+'</p>').appendTo('#o')}",
        ),
        (
            "go('@')",
            "function go(x){$('<p>',{html:x}).appendTo('#o')}",
        ),
        (
            "go('@')",
            "function go(x){Object.assign(document.getElementById('o'),{innerHTML:x})}",
        ),
        (
            "go('@')",
            "function go(x){Reflect.set(document.getElementById('o'),'innerHTML',x)}",
        ),
        (
            "go('@')",
            "function go(x){document.execCommand('insertHTML',false,x)}",
        ),
        ("go('@')", "function go(x){document.write(x)}"),
        ("go('@')", "function go(x){eval(x)}"),
        ("go('@')", "function go(x){setTimeout(x,1)}"),
        ("go('@')", "function go(x){setTimeout(\"p('\"+x+\"')\",1)}"),
        ("go('@')", "function go(x){new Function(x)()}"),
        ("go('@')", "function go(x){import(x)}"),
        (
            "go('@')",
            "function go(x){var s=document.createElement('script');s.src=x;document.body.append(s)}",
        ),
        (
            "go('@')",
            "function go(x){var s=document.createElement('script');s.text=x;document.body.append(s)}",
        ),
        (
            "go('@')",
            "function go(x){document.body.append(document.createRange().createContextualFragment(x))}",
        ),
        (
            "go('@')",
            "function go(x){document.body.append(new DOMParser().parseFromString(x,'text/html').body)}",
        ),
        // The function is made by something that does not parse, or runs too long.
        ("go('@')", "function go(x){ x x }"),
        (
            "go('@')",
            "function go(x){while(App.more()){}console.log(x)}",
        ),
    ] {
        let page = format!("<script>{script}</script>");
        assert!(!is_left_alone(handler, &page), "{handler} {script}");
    }
}

#[test]
fn a_payload_runs_only_if_it_gets_there_whole() {
    let number = 7;
    let runs = |kind: UseKind, page: &str, write: fn(&str) -> String| {
        let page = page.replace('@', &write(&kind.payload(number)));
        Trial::plain(kind)
            .runs(&page, number)
            .map(|found| found.sink)
    };
    let as_json = |payload: &str| {
        let text = serde_json::to_string(payload).unwrap();
        let text = text[1..text.len() - 1].replace('<', "\\u003c");
        text.replace('>', "\\u003e").replace('\'', "\\u0027")
    };
    fn escaped(text: &str) -> String {
        let text = text.replace('&', "&amp;").replace('"', "&quot;");
        text.replace('<', "&lt;").replace('>', "&gt;")
    }
    let go = "<script>var n=\"@\";location.href=n;</script>";
    assert_eq!(runs(UseKind::Address, go, as_json), Some("location"));
    // The filter took the scheme, or a sign that the call needs.
    let without_scheme = |payload: &str| payload.replace("javascript:", "");
    assert_eq!(runs(UseKind::Address, go, without_scheme), None);
    let unsafe_too = |payload: &str| payload.replace("javascript:", "unsafe:javascript:");
    assert_eq!(runs(UseKind::Address, go, unsafe_too), None);
    let without_call = |payload: &str| payload.replace(['(', ')'], "");
    assert_eq!(runs(UseKind::Address, go, without_call), None);

    let run = "<script>setTimeout(\"show('@')\",1)</script>";
    let code = UseKind::Code(Some('\''));
    assert_eq!(runs(code, run, as_json), Some("setTimeout"));
    let with_slash = |payload: &str| payload.replace('\'', "\\\\'");
    assert_eq!(runs(code, run, with_slash), None);

    let own_scheme = "<script>location=\"javascript:go('@')\"</script>";
    assert_eq!(runs(code, own_scheme, as_json), Some("location"));
    let unclosed = "<script>location=\"javascript:'@\"</script>";
    assert_eq!(runs(code, unclosed, as_json), None);

    let made = "<script>new Function('return '+\"@\")()</script>";
    assert_eq!(runs(UseKind::Code(None), made, as_json), Some("Function"));

    let link = "<p id=o></p><script>\
        document.getElementById('o').innerHTML='<a href=\"/'+\"@\"+'\">x</a>'</script>";
    let quoted = UseKind::Markup(Some('"'));
    assert!(runs(quoted, link, as_json).is_some());
    assert_eq!(runs(UseKind::Markup(None), link, as_json), None);

    let write = "<p id=o></p><input id=q value=\"@\"><script>\
        document.getElementById('o').innerHTML=document.getElementById('q').value</script>";
    assert!(runs(UseKind::Markup(None), write, escaped).is_some());
    // Escaped twice, it is text in the sink too.
    let twice = |payload: &str| escaped(&escaped(payload));
    assert_eq!(runs(UseKind::Markup(None), write, twice), None);
}

/// `scripts` in elements of their own, and one that goes to the value behind them.
fn before_a_use(scripts: &str) -> String {
    format!("{scripts}<script>location.href=\"@\";</script>")
}

#[test]
fn how_one_script_ends_is_nothing_to_the_next() {
    let mut wrong = Vec::new();
    for scripts in [
        "<script>throw 1;</script>",
        "<script>if(window.a)throw 1;</script>",
        "<script>if(\"@\"==window.a)throw 1;</script>",
        "<script>unknown(\"@\").a.b();throw \"@\";</script>",
        "<script>for(;;);</script>",
        "<script>function f(){f()}f();</script>",
        "<script>var a=1 b</script>",
        "<script>\u{1f}\u{8b}\u{0}\u{fffd}`${</script>",
    ] {
        // One that breaks off, and a page that has nothing else.
        for scripts in [scripts.to_string(), scripts.repeat(5)] {
            let page = before_a_use(&scripts);
            if kinds_on(&page) != [UseKind::Address] {
                wrong.push(page);
            }
        }
    }
    let deep = format!("<script>{}</script>", "(".repeat(20_000));
    let large = format!("<script>{}</script>", "a=1;".repeat(150_000));
    let long = "<script>var a='x';for(;;)a+=a;</script>".to_string();
    for scripts in [deep, large, long] {
        if kinds_on(&before_a_use(&scripts)) != [UseKind::Address] {
            wrong.push(scripts[..30].to_string());
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A page with a lot of code has a lot that is not known. That makes no condition of it.
#[test]
fn what_is_not_known_is_no_condition() {
    let payload = Trial::plain(UseKind::Address).payload(1);
    let runs = |script: &str| {
        let page = format!("<script>{script}location.href=\"@\";</script>");
        let page = page.replace('@', &payload);
        let found = Trial::plain(UseKind::Address).runs(&page, 1);
        found.map(|found| found.guarded)
    };
    for script in [
        "",
        "var a=unknown(\"@\");if(window.b)a=1;",
        "var a=unknown(\"@\");if(window.b)a={};",
        "var a={b:unknown(\"@\")};a[window.b];",
        "var a={b:unknown(\"@\")};if(window.b)a=[a];",
    ] {
        assert_eq!(runs(script), Some(false), "{script}");
    }
    let page = "<script>var a=\"@\";if(window.b)a='/';location.href=a;</script>";
    let found = Trial::plain(UseKind::Address).runs(&page.replace('@', &payload), 1);
    assert_eq!(found.map(|found| found.guarded), Some(true));
}
