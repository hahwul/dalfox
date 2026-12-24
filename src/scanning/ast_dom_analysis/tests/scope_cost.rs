//! Cost regressions for the visitor's per-scope state handling.
//!
//! Every function body (literal, callback, event handler, summary) used to
//! clone the whole live taint/alias/field state on entry and restore it on
//! exit, so `N` tainted bindings followed by `N` function bodies cost
//! O(N²). These tests grow both halves together and require the analysis to
//! scale roughly linearly: quadrupling `N` must not cost anything close to
//! the 16× a quadratic walk pays.

use super::*;
use std::time::Duration;

/// Base size per shape. Large enough that the quadratic term dominates the
/// fixed parse/thread cost in a debug build, small enough to keep the test
/// cheap once the walk is linear.
const BASE_N: usize = 1500;

/// Ratio ceiling for `t(4N) / t(N)`. Linear is ~4; the quadratic walk measured
/// 16–22. The headroom absorbs debug-build noise.
const MAX_SCALING_RATIO: f64 = 10.0;

fn shape(prelude: &str, body: &str, n: usize) -> String {
    let mut s = String::new();
    for i in 0..n {
        s.push_str(&prelude.replace('I', &i.to_string()));
    }
    for i in 0..n {
        s.push_str(&body.replace('I', &i.to_string()));
    }
    s
}

/// Best of three. The clock runs inside the parse thread and counts only its
/// CPU time, so the tests running beside this one don't change the ratio.
fn best_time(src: &str) -> Duration {
    (0..3)
        .map(|_| {
            guarded_parse(src, |types| {
                let start = crate::utils::thread_time();
                let analysis =
                    AstDomAnalyzer::new().analyze_on_stack(src, types, &mut CarriedGlobals::new());
                assert_eq!(analysis.unread, None);
                crate::utils::thread_time() - start
            })
            .expect("shape must be analyzed")
        })
        .min()
        .unwrap_or_default()
}

fn assert_linear(name: &str, prelude: &str, body: &str) {
    let small = shape(prelude, body, BASE_N);
    let large = shape(prelude, body, BASE_N * 4);
    assert!(
        large.len() <= MAX_ANALYZE_SOURCE_BYTES,
        "{name}: shape too big"
    );
    let t_small = best_time(&small);
    let t_large = best_time(&large);
    let ratio = t_large.as_secs_f64() / t_small.as_secs_f64().max(1e-6);
    eprintln!("{name}: N={BASE_N} {t_small:?}, 4N {t_large:?}, ratio {ratio:.1}");
    assert!(
        ratio < MAX_SCALING_RATIO,
        "{name}: 4N/N = {ratio:.1} ({t_small:?} -> {t_large:?}); per-scope state handling went quadratic"
    );
}

#[test]
fn function_literal_bodies_scale_linearly_with_tainted_state() {
    assert_linear(
        "callback",
        "var vI=location.hash;",
        "setTimeout(function(){x()},0);",
    );
    assert_linear("arrow", "var vI=location.hash;", "var fI=()=>{x()};");
}

#[test]
fn hoisted_declaration_summaries_scale_linearly_with_live_state() {
    assert_linear(
        "summary/taint",
        "var vI=location.hash;",
        "if(1){function gI(a){}}",
    );
    assert_linear(
        "summary/instances",
        "var vI=new C();",
        "if(1){function gI(a){}}",
    );
}

#[test]
fn event_handlers_and_callbacks_scale_linearly_with_field_state() {
    assert_linear(
        "event handler",
        "var vI=location.hash;",
        "window.addEventListener('message',function(e){x()});",
    );
    assert_linear(
        "isolated callback",
        "o.fI=location.hash;",
        "setTimeout(function(){x()},0);",
    );
}

/// Each `m.get()` looked for `m.set(` in the whole script.
#[test]
fn map_reads_scale_linearly_with_the_script() {
    assert_linear(
        "map get",
        "const mI=new Map();",
        "y.innerHTML=mI.get(location.hash);",
    );
}

fn walk_with_budget(src: &str, budget: u64) -> (Analysis, u64) {
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, src, SourceType::default()).parse();
    assert!(ret.errors.is_empty(), "{src}");
    let mut visitor = DomXssVisitor::new(src);
    visitor.work_budget = budget;
    visitor.walk_statements(&ret.program.body);
    let steps = visitor.work_steps.get();
    (visitor.into(), steps)
}

#[test]
fn work_budget_stops_the_walk_and_keeps_earlier_findings() {
    let head = "document.write(location.hash);";
    let (_, head_steps) = walk_with_budget(head, u64::MAX);
    let src = format!("{head}{}eval(location.search);", "var a=1;".repeat(200));

    let (all, _) = walk_with_budget(&src, u64::MAX);
    assert!(all.flows.iter().any(|v| v.sink.contains("eval")), "{all:?}");
    assert_eq!(all.unread, None);

    let (cut, steps) = walk_with_budget(&src, head_steps);
    assert_eq!(steps, head_steps, "the walk must stop at its budget");
    assert!(
        cut.flows.iter().any(|v| v.source.contains("location.hash")),
        "findings before the budget ran out are kept: {cut:?}"
    );
    assert!(
        !cut.flows.iter().any(|v| v.sink.contains("eval")),
        "nothing past the budget is walked: {cut:?}"
    );
    let why = Unparsed::Skipped(ParseSkipReason::Work);
    assert_eq!(cut.unread, Some(why), "and not passed off as the whole");
}

#[test]
fn work_budget_is_far_above_a_large_ordinary_script() {
    // A bundle-shaped script near the length cap: many small functions,
    // callbacks and property writes. It must finish well inside the budget.
    let unit = "function hI(a,b){var c=a+b;if(c){o.pI=c;}return c;}\
                setTimeout(function(){hI(1,2);},0);";
    let mut src = String::new();
    let mut i = 0;
    while src.len() + unit.len() + 16 < MAX_ANALYZE_SOURCE_BYTES {
        src.push_str(&unit.replace('I', &i.to_string()));
        i += 1;
    }
    let (_, steps) = walk_with_budget(&src, u64::MAX);
    assert!(
        steps * 5 < max_work_steps(src.len()),
        "{steps} steps for a {}-byte ordinary script leaves too little headroom",
        src.len()
    );
}

/// Each level of these doubled the steps, so a small helper with 18 chained
/// `.replace()` ended the analysis of its script.
#[test]
fn chained_and_nested_calls_are_evaluated_once() {
    let n = 40;
    for value in [
        format!("location.hash{}", ".replace(/a/g, 'b')".repeat(n)),
        format!("location.hash{}", ".split('a')[1]".repeat(n)),
        format!(
            "{}location.hash{}",
            "decodeURIComponent(".repeat(n),
            ")".repeat(n)
        ),
        format!("{}location.hash{}", "f('a' + ".repeat(n), ")".repeat(n)),
        format!(
            "JSON.parse(location.hash){}",
            ".map(v => v.replace(/a/g, 'b'))".repeat(n)
        ),
    ] {
        for script in [
            format!("x.innerHTML = {value};"),
            format!("const v = {value}; x.innerHTML = v;"),
        ] {
            let (analysis, steps) = walk_with_budget(&script, 100_000);
            assert_eq!(analysis.unread, None, "{script}");
            assert_eq!(analysis.flows.len(), 1, "{steps} steps: {script}");
        }
    }
}

/// Every call of a helper, and every helper around it, went through all of its
/// sinks: 300 KB took 9 s.
#[test]
fn a_helper_names_the_request_of_a_few_sinks() {
    let shows = "x.innerHTML = t;".repeat(500);
    let src = format!(
        "function f(u) {{ fetch(u).then(r => r.text()).then(t => {{ {shows} }}) }} \
         function g(u) {{ f(u) }} g(new URLSearchParams(location.search).get('u'));"
    );
    let allocator = Allocator::default();
    let ret = Parser::new(&allocator, &src, SourceType::default()).parse();
    let mut visitor = DomXssVisitor::new(&src);
    visitor.walk_statements(&ret.program.body);
    for name in ["f", "g"] {
        let requests = &visitor.summary(name).expect(name).param_requests[&0];
        assert_eq!(requests.len(), MAX_NAMED_REQUESTS, "{name}");
    }
    visitor.name_requests();
    let named = visitor
        .vulnerabilities
        .iter()
        .filter(|v| v.request.is_some());
    assert_eq!(named.count(), MAX_NAMED_REQUESTS);
    assert_eq!(visitor.vulnerabilities.len(), 500);
}

/// Of many sinks, the one that shows an answer from any host is not left out.
#[test]
fn the_widest_request_of_a_helper_is_named() {
    let narrow = "fetch('/a/' + u).then(r => r.text()).then(t => { x.innerHTML = t });";
    let src = format!(
        "function f(u) {{ {} fetch(u).then(r => r.text()).then(t => {{ x.innerHTML = t }}) }} \
         f(new URLSearchParams(location.search).get('u'));",
        narrow.repeat(MAX_NAMED_REQUESTS)
    );
    let found = AstDomAnalyzer::new().analyze(&src).expect("valid script");
    let whole = found.iter().filter(|v| {
        let request = v.request.as_ref();
        request.is_some_and(|r| r.reach == UrlReach::Whole)
    });
    assert_eq!(whole.count(), 1);
}
