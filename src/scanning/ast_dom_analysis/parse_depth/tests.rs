use super::*;
use oxc_allocator::Allocator;
use oxc_parser::Parser;
use oxc_span::SourceType;

const NO_LIMIT: Cost = Cost {
    levels: usize::MAX,
    bytes_read: usize::MAX,
};

fn cost(source: &str, limit: Cost) -> Result<Cost, Refusal> {
    read(source, limit).map(|reading| reading.cost)
}

fn levels(source: &str) -> usize {
    match cost(source, NO_LIMIT) {
        Ok(cost) => cost.levels,
        Err(why) => panic!("{why:?}: {}", &source[..source.len().min(200)]),
    }
}

/// Every unit keeps a parser frame open around the ones after it.
#[test]
fn nested_code_counts_a_level_per_unit() {
    let n = 100;
    for (head, open, close) in [
        ("x=", "(", ")"),
        ("x=", "[", "]"),
        ("x=", "({a:", "})"),
        ("", "f(", ")"),
        ("", "{", "}"),
        ("x=", "!", ""),
        ("x=", "+-", ""),
        ("x=", "typeof ", ""),
        ("x=", "typ\\u0065of ", ""),
        ("x=", "new ", ""),
        ("", "a=", ""),
        ("", "a??=", ""),
        ("", "a=>", ""),
        ("x=", "2**", ""),
        ("x=", "a?b:", ""),
        ("x=", "a?", ":b"),
        ("x=", "`${", "}`"),
        ("", "a:", ""),
        ("", "if(a)", ""),
        ("", "if(a);else ", ""),
        ("", "if(a){}else ", ""),
        ("", "for(;;)", ""),
        ("", "for(;;)export default ", ""),
        ("", "while(a)", ""),
        ("", "with(a)", ""),
        ("", "do ", ""),
        ("", "function f(){", "}"),
        ("x=", "()=>{", "}"),
        ("x=", "class{a(){", "}}"),
        ("x=", "class extends ", "{}"),
        // What hides a closing bracket from a scan that does not read tokens.
        ("x=", "('))'+", ")"),
        ("x=", "(/*))*/", ")"),
        ("x=", "(//))\n", ")"),
        ("x=", "(`))`+", ")"),
        ("x=", "(/[)/\\])]/.test(", "))"),
        ("x=", "(a\u{a0}/b/", ")"),
        ("x=", "+-/**/", ""),
        ("x=", "-\u{200b}", ""),
    ] {
        let source = format!("{head}{}a{}", open.repeat(n), close.repeat(n));
        assert!(levels(&source) >= n, "{open:?}: {}", levels(&source));
    }
}

#[test]
fn code_that_does_not_nest_stays_flat() {
    for unit in [
        "a: for(;;) break a; x = {k: v, j: 1}; y = c ? d : e; z = a - -b + +c;",
        "!a; !b; typeof c;",
        "if (a) b; else if (c) d; else e;",
        "if (a) { b() } else { c() }\n",
        "do a(); while (b);",
        "let a = b\nlet c = d\n",
        "a++\nb\n",
        "function f(a, b = 1) { return a / b / 2 }",
        "function f() {} /[(]/.test(a);",
        "class A extends B { static c = 1; #d = 2; e() { return this.#d } get f() {} }",
        "switch (a) { case 1: case 2: b; break; default: c }",
        "try { a } catch { b } finally { c }",
        "x = a ? b : c ? d : e;",
        "f(a => a, function () {}, `${a}b${c}`);",
        "x = a / b / c + /[/(]/g.exec('(')[0];",
        "import a, {b as c} from 'd'; export {c as default, e as as}; export * as f from 'g';",
        "'(((';`(((`;/* ((( */ // (((\n",
        "var as = 1, of = 2, async = 3, get = 4; as = of; f(as, get);",
        "x = {as: 1, extends: 2, class: 3, default: 4, if: 5}; x.class.if;",
        "caf\\u00e9 = \\u{61}rguments; ℘ = é;",
        "x = a <!--b\n;",
    ] {
        let source = unit.repeat(500);
        assert!(levels(&source) < 12, "{unit:?}: {}", levels(&source));
    }
}

#[test]
fn a_script_that_cannot_be_followed_is_refused() {
    for source in [
        // TypeScript and JSX, which oxc reads on into.
        "a as b",
        "a satisfies (b|typeof import(({[c]})))",
        "x=<a>b</a>",
        "x=<a>b",
        "x=<a/>b",
        "x=1<<<a>b</a>",
        "class A implements B{}",
        "class A extends B<C>{}",
        "class A extends B, C{}",
        "class A{[a:b]:c}",
        "@a class B{}",
        // Not JavaScript.
        "(",
        "a)",
        "(]",
        "a b",
        "'a\n'",
        "`${a",
        "/* a",
        "x=/a",
        "3in a",
        "typ\\u+065of a",
        "typ\\u{65of a",
        "{{ template }} %}",
    ] {
        assert!(
            matches!(cost(source, NO_LIMIT), Err(Refusal::Invalid(_))),
            "{source:?}"
        );
    }
    // Valid, and one of two readings.
    for source in ["{}/1/a", "x=function(){}/1/a", "yield\n/1/a"] {
        assert!(
            matches!(cost(source, NO_LIMIT), Err(Refusal::Unclear(_))),
            "{source:?}"
        );
    }
}

#[test]
fn limits_hold_for_what_is_read_twice() {
    let nest = |open: &str, close: &str| format!("x={}a{}", open.repeat(200), close.repeat(200));
    let read = |source: &str| cost(source, NO_LIMIT).expect("valid").bytes_read / source.len();
    // Tried as parameters at every level, then read as an expression.
    for (open, close) in [
        ("(a=", ")"),
        ("({a:b=(", ")})"),
        ("(a,b=", ")"),
        ("([", "])"),
    ] {
        assert!(read(&nest(open, close)) > 80, "{open:?}");
    }
    // A call, or an expression no parameter list starts with.
    for (open, close) in [
        ("f(a=", ")"),
        ("(a+", ")"),
        ("(function(){", "})"),
        ("(a=>", ")"),
    ] {
        assert_eq!(read(&nest(open, close)), 1, "{open:?}");
    }
    let source = nest("(a=", ")");
    let limit = |levels, bytes_read| cost(&source, Cost { levels, bytes_read }).err();
    assert_eq!(limit(1000, 1 << 20), None);
    assert_eq!(limit(300, 1 << 20), Some(Refusal::TooDeep));
    assert_eq!(limit(1000, 1 << 15), Some(Refusal::TooDeep));
}

/// A module has no HTML comments, so a script that is written in one may be
/// refused as a module and still run.
#[test]
fn an_html_comment_is_read_as_the_browser_reads_it() {
    for (source, as_module) in [
        ("a(); <!-- don't\nb()", false),
        ("a();\n--> it's over\nb()", false),
        ("a(); <!-- hide (\nb()", false),
        ("a();\nb()", true),
        ("a <!--b\n;", true),
    ] {
        let reading = read(source, NO_LIMIT).expect(source);
        assert_eq!(reading.as_module, as_module, "{source:?}");
    }
    assert!(read("a(); <!-- don't\nb((", NO_LIMIT).is_err());
}

/// What a piece of code is, and what its hole takes.
#[derive(Clone, Copy, PartialEq)]
enum Is {
    Expression,
    Statement,
}
use Is::{Expression as E, Statement as S};

const PIECES: &[(Is, Is, &str, &str)] = &[
    (S, S, "a;<!--(\n", ""),
    (S, S, "a;\n--> '\n", ""),
    (E, E, "(", ")"),
    (E, E, "[", "]"),
    (E, E, "({a:", "})"),
    (E, E, "- ", ""),
    (E, E, "void ", ""),
    (E, E, "a=", ""),
    (E, E, "a=>", ""),
    (E, E, "(a,b)=>", ""),
    (E, E, "async a=>", ""),
    (E, E, "a?", ":b"),
    (E, E, "a?b:", ""),
    (E, E, "f(", ")"),
    (E, E, "`)${", "}(`"),
    (E, E, "a**", ""),
    (E, E, "a<b|", ""),
    (E, E, "a/b/", ""),
    (E, E, "a++/b/", ""),
    (E, E, "/[)]/.test(", ")"),
    (E, E, "class extends ", "{}"),
    (E, E, "class extends f(", "){}"),
    (E, E, "class a extends class{}{a=", "}"),
    (E, E, "class{[", "](){}}"),
    (E, E, "class{a=", "\nb=1}"),
    (E, E, "function(a=", "){}"),
    (E, S, "function(){", "}"),
    (E, S, "async function*(){", "}"),
    (E, S, "()=>{", "}"),
    (E, S, "class{static{", "}}"),
    (E, S, "({get a(){", "}})"),
    (S, S, "if(a)", ""),
    (S, S, "if(a)b;else ", ""),
    (S, S, "if(a)b\nelse ", ""),
    (S, S, "if(a){}else ", ""),
    (S, S, "for(;;)", ""),
    (S, S, "for(var a of b)", ""),
    (S, S, "do ", "\nwhile(a)"),
    (S, S, "with(a)", ""),
    (S, S, "a:", ""),
    (S, S, "{", "}"),
    (S, S, "try{}catch(e){", "}"),
    (S, S, "switch(a){case 1:case 2:b;default:", "}"),
    (S, S, "function f(){", "}"),
    (S, S, "class A{a(){", "}}"),
    (S, S, "function f(){}", ""),
    (S, S, "a;", ""),
    (S, S, "a\n", ""),
    (S, S, "/[(]/;", ""),
    (S, S, "if(a){}/'/;", ""),
    (S, S, "a++\n/b/c;", ""),
    (S, S, "do a;while(b);", ""),
    (S, S, "let a=1\n", ""),
    (S, E, "", ";"),
    (S, E, "return ", "\n"),
    (S, E, "var a=", ";"),
    (S, E, "const{a}=", ";"),
    (S, E, "for(var a of ", ");"),
    (S, E, "for(;;", ");"),
    (S, E, "switch(", "){}"),
    (S, E, "do;while(", ")"),
    (S, E, "export default ", ";"),
];

/// A few pieces nested in turn, over and over: the same sequence every run.
fn nested_pieces(random: &mut impl FnMut(usize) -> usize) -> String {
    let mut cycle = Vec::new();
    let mut is = S;
    while is != S || cycle.is_empty() || random(4) > 0 {
        let fitting: Vec<_> = PIECES.iter().filter(|piece| piece.0 == is).collect();
        let piece = fitting[random(fitting.len())];
        is = piece.1;
        for _ in 0..if piece.0 == piece.1 { 1 + random(6) } else { 1 } {
            cycle.push(piece);
        }
    }
    let gap = ["", "", "/*(*/", "//'\n", "\u{a0}"][random(5)];
    let nested: Vec<_> = cycle.iter().cycle().take(300).collect();
    let mut source = String::new();
    for piece in &nested {
        source += piece.2;
        source += gap;
    }
    source.push('a');
    for piece in nested.iter().rev() {
        source += piece.3;
    }
    source
}

/// The parser gets by with a stack sized by the levels counted here, on code
/// no one wrote a case for. An undercount overflows it and aborts the test
/// run, with the source on stderr. Whatever the parser takes is not `Invalid`.
#[test]
fn the_parser_needs_no_more_stack_than_the_levels_say() {
    // A level takes up to 5.7 KB in a debug build.
    const LEVEL_BYTES: usize = 16 * 1024;
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = move |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % below
    };
    let (mut followed, mut valid, mut scripts) = (0, 0, 0);
    for _ in 0..400 {
        let source = nested_pieces(&mut random);
        let counted = read(&source, NO_LIMIT);
        let stack = match counted {
            Ok(reading) => (reading.cost.levels + 16) * LEVEL_BYTES,
            Err(_) => 64 << 20,
        };
        eprintln!("{counted:?} {}", source.escape_debug());
        let errors = std::thread::scope(|scope| {
            let parse = || {
                // The analyzer leaves out the module where it is refused.
                let as_module = counted.map_or(true, |reading| reading.as_module);
                let module = as_module.then(SourceType::default);
                [module, Some(SourceType::script())].map(|source_type| {
                    let Some(source_type) = source_type else {
                        return 1;
                    };
                    let allocator = Allocator::default();
                    let parsed = Parser::new(&allocator, &source, source_type).parse();
                    parsed.errors.len()
                })
            };
            let thread = std::thread::Builder::new().stack_size(stack);
            thread.spawn_scoped(scope, parse).unwrap().join().unwrap()
        });
        followed += usize::from(counted.is_ok());
        scripts += usize::from(counted.is_ok_and(|reading| !reading.as_module));
        if errors.contains(&0) {
            valid += 1;
            assert!(!matches!(counted, Err(Refusal::Invalid(_))), "{source}");
        }
    }
    assert!(
        followed > 200 && valid > 100 && scripts > 10,
        "{followed} read, {valid} valid, {scripts} only as a script"
    );
}
