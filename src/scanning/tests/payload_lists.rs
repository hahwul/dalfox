//! Payload lists are built once per parameter shape and shared.

use super::*;
use crate::encoding::pipeline::{EncodingPipeline, EncodingStep};
use crate::parameter_analysis::DelimiterType;
use crate::scanning::generate_param_jobs;

fn js_param(name: &str) -> Param {
    Param {
        injection_context: Some(InjectionContext::Javascript(Some(
            DelimiterType::DoubleQuote,
        ))),
        ..req_param(name, "seed", Location::Query)
    }
}

fn html_param(name: &str) -> Param {
    Param {
        injection_context: Some(InjectionContext::Html(None)),
        ..req_param(name, "seed", Location::Query)
    }
}

#[test]
fn parameters_of_one_shape_share_their_lists() {
    let first = Param {
        invalid_specials: Some(vec!['<', '>', '"']),
        valid_specials: Some(vec!['(', ')']),
        ..html_param("a")
    };
    // Specials arrive in response order, and the rest is not the lists' business.
    let same = Param {
        name: "b".into(),
        value: "other".into(),
        invalid_specials: Some(vec!['"', '>', '<']),
        valid_specials: Some(vec![')', '(']),
        form_action_url: Some("http://example.com/form".into()),
        marker_echoed: true,
        ..first.clone()
    };
    let target = target_with_params(vec![first, js_param("c"), same]);
    let (jobs, total) = generate_param_jobs(&target, &integration_scan_args(true), None, &[]);

    let names: Vec<&str> = jobs.iter().map(|job| job.0.name.as_str()).collect();
    assert_eq!(names, ["a", "c", "b"]);
    assert!(std::ptr::eq(&*jobs[0].1, &*jobs[2].1));
    assert!(std::ptr::eq(&*jobs[0].2, &*jobs[2].2));
    assert!(!std::ptr::eq(&*jobs[0].1, &*jobs[1].1));
    // The bars tick once per payload and parameter, shared or not.
    let ticks: usize = jobs.iter().map(|job| job.1.len() + job.2.len()).sum();
    assert_eq!(total, ticks as u64);
}

/// Dropping one of these fields from `payload_shape` would hide it from the
/// generators.
#[test]
fn every_field_the_generators_read_reaches_them() {
    type Change = fn(&mut Param);
    let changes: [(&str, Change); 9] = [
        ("injection_context", |p| p.injection_context = None),
        ("location", |p| p.location = Location::Body),
        ("valid_specials", |p| p.valid_specials = Some(vec!['"'])),
        ("invalid_specials", |p| {
            p.invalid_specials = Some(vec!['<', '>'])
        }),
        // Read without a profile too: it reorders the DOM breakouts.
        ("escaped_specials", |p| p.escaped_specials = Some(vec!['"'])),
        ("in_js_exec_sink", |p| p.in_js_exec_sink = true),
        ("xml_namespace_candidate", |p| {
            p.xml_namespace_candidate = Some("image/svg+xml".into())
        }),
        ("pre_encoding", |p| p.pre_encoding = Some("2url".into())),
        ("pre_encoding_pipeline", |p| {
            p.pre_encoding_pipeline = Some(EncodingPipeline::new(vec![EncodingStep::Url]))
        }),
    ];
    let args = integration_scan_args(true);
    let lists = |param: &Param| {
        let target = target_with_params(vec![param.clone()]);
        let (jobs, _) = super::generate_param_jobs(&target, &args, None, &[]);
        (jobs[0].1.clone(), jobs[0].2.clone())
    };
    let plain = lists(&js_param("a"));
    for (field, change) in changes {
        let mut param = js_param("a");
        change(&mut param);
        let changed = lists(&param);
        assert!(changed != plain, "{field}");
    }
    // Only read next to a probed character profile.
    let mut profiled = js_param("a");
    profiled.valid_specials = Some(vec!['"']);
    let plain = lists(&profiled);
    profiled.js_breakout = Some("\"}])}])".into());
    assert!(lists(&profiled) != plain, "js_breakout");
}

/// Nothing makes markup of a fullwidth `＜` that the page shows as it was sent.
#[test]
fn a_page_that_keeps_fullwidth_signs_gets_no_payload_of_them() {
    let is_fullwidth = |payload: &Payload| payload.contains('\u{ff08}');
    let count = |keeps_fullwidth: bool, deep_scan: bool, waf: bool| {
        let param = Param {
            invalid_specials: Some(vec!['<', '>', '"']),
            keeps_fullwidth,
            ..html_param("a")
        };
        let args = crate::engine_options::EngineOptions {
            deep_scan,
            ..integration_scan_args(false)
        };
        let strategy = crate::waf::bypass::merge_strategies(&[&crate::waf::WafType::Cloudflare]);
        let target = target_with_params(vec![param]);
        let (jobs, _) = generate_param_jobs(&target, &args, waf.then_some(&strategy), &[]);
        let lists = jobs[0].1.iter().chain(jobs[0].2.iter());
        assert!(!jobs[0].2.is_empty());
        lists.filter(|payload| is_fullwidth(payload)).count()
    };
    for waf in [false, true] {
        assert!(count(false, false, waf) > 0, "{waf}");
        assert_eq!(count(true, false, waf), 0, "{waf}");
    }
    // Asked for all payloads, the scan sends them all.
    assert!(count(true, true, false) > 0);
}

#[test]
fn bypass_variants_are_counted_for_every_parameter() {
    let strategy = crate::waf::bypass::merge_strategies(&[&crate::waf::WafType::Cloudflare]);
    let variants = |names: &[&str]| {
        let stats = Arc::new(crate::waf::bypass::MutationStats::default());
        let mut target = target_with_params(names.iter().map(|n| html_param(n)).collect());
        target.mutation_stats = Some(stats.clone());
        generate_param_jobs(&target, &integration_scan_args(true), Some(&strategy), &[]);
        stats.snapshot().variants
    };
    let mut one = variants(&["a"]);
    assert!(!one.is_empty());
    one.values_mut().for_each(|count| *count *= 3);
    assert_eq!(variants(&["a", "b", "c"]), one);
}

#[tokio::test]
async fn a_late_waf_switch_builds_the_bypass_lists_once() {
    let (mut ctx, _, _, server) = request_efficiency::worker(false).await;
    server.abort();
    let strategy = crate::waf::bypass::merge_strategies(&[&crate::waf::WafType::Cloudflare]);
    let shared = vec!["<shared-csp-payload>".to_string()];
    ctx.waf_switch = Some(Arc::new(WafSwitch {
        engaged: std::sync::atomic::AtomicBool::new(true),
        target: ctx.target.clone(),
        strategy: strategy.clone(),
        shared_payloads: shared.clone(),
        lists: PayloadLists::default(),
    }));
    let (reflection, dom) = ctx.bypass_payloads(&html_param("a"));
    let (again, _) = ctx.bypass_payloads(&html_param("b"));
    assert!(Arc::ptr_eq(&reflection[0], &again[0]));

    let target = target_with_params(vec![html_param("a")]);
    let (jobs, _) = generate_param_jobs(&target, &ctx.args, Some(&strategy), &shared);
    assert!(jobs[0].1[..] == reflection[..] && jobs[0].2[..] == dom[..]);
}

#[tokio::test]
async fn the_overall_bar_ends_at_its_length_when_lists_are_shared() {
    let (ctx, _, _, server) = request_efficiency::worker(false).await;
    let mut target = (*ctx.target).clone();
    target.reflection_params = ["a", "b", "c"]
        .map(|name| Param {
            marker_echoed: true,
            ..html_param(name)
        })
        .to_vec();
    let args = crate::engine_options::EngineOptions {
        max_payloads_per_param: 20,
        ..integration_scan_args(false)
    };
    let mp = Arc::new(MultiProgress::with_draw_target(
        indicatif::ProgressDrawTarget::hidden(),
    ));
    let overall = Arc::new(mp.add(ProgressBar::new(0)));
    run_scanning(
        &target,
        Arc::new(args),
        ScanRunHandles::new(
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(AtomicUsize::new(0)),
        )
        .with_progress(Some(mp), Some(overall.clone())),
    )
    .await;
    server.abort();
    // Both lists of 20, for each of the three.
    assert_eq!(overall.length(), Some(120));
    assert_eq!(overall.position(), 120);
}

/// How a scheme or a tag is spelled does not change what a function does with its string, so a
/// few of each are enough. What may end the string is all sent.
#[test]
fn a_string_of_code_gets_few_payloads_that_stay_in_it() {
    use super::super::param_jobs::{keep_few_that_stay, may_end_string};
    let mut payloads: Vec<String> = Vec::new();
    for number in 0..20 {
        payloads.push(format!("javascript:alert({number})"));
        payloads.push(format!("java\tscript:alert({number})"));
        payloads.push(format!("&#106;avascript:alert({number})"));
        payloads.push(format!("<svg onload=alert({number})>"));
        payloads.push(format!("'-alert({number})-'"));
        payloads.push(format!("&#39;-alert({number})-&#39;"));
        payloads.push(format!("%27-alert({number})-%27"));
        payloads.push(format!("\\'-alert({number})//"));
    }
    keep_few_that_stay(&mut payloads);
    let count = |is_kind: fn(&str) -> bool| payloads.iter().filter(|p| is_kind(p)).count();
    assert_eq!(count(|p| p.contains("script:")), 6);
    assert_eq!(count(|p| p.contains("<svg")), 6);
    assert_eq!(count(|p| p.contains("-alert")), 80);

    let mut param = Param::new("q", "1", Location::Query);
    for (payload, expected) in [
        ("<svg onload=alert(1)>", false),
        ("1&&alert(1)", false),
        ("'-alert(1)-'", true),
        ("\\", true),
        ("&#39;-alert(1)", true),
        ("%27-alert(1)", true),
    ] {
        assert_eq!(may_end_string(&param, payload), expected, "{payload}");
    }
    // The page takes them out, so the quotes around the code are its own.
    param.invalid_specials = Some(vec!['\'', '"', '\\']);
    assert!(!may_end_string(&param, "'-alert(1)-'"));
    assert!(!may_end_string(&param, "\\'-alert(1)//"));
    assert!(may_end_string(&param, "&#39;-alert(1)-&#39;"));
}
