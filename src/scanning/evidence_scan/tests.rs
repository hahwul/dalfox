use super::*;
use crate::parameter_analysis::{DelimiterType, InjectionContext, Location, Param};
use crate::scanning::check_dom_verification::{classify_dom_evidence, classify_dom_evidence_if};
use crate::scanning::payload_families::get_dom_payloads_for_context;

const PAGES: &[&str] = &[
    "<h1>Results for @</h1>",
    "<title>@</title><h1>x</h1>",
    "<textarea>@</textarea>",
    "<!-- @ --><p>x</p>",
    "<p title=\"a > b\">@</p>",
    "<input name=q value=\"@\">",
    "<input name=q value='@'>",
    "<input class=field name=q value=@>",
    "<input class=\"@\" type=text>",
    "<a id=x href=\"@\">next</a>",
    "<a href=\"/s?q=@\">next</a>",
    "<a href=\"javascript:go('@')\">next</a>",
    "<iframe src='@'></iframe>",
    "<iframe srcdoc=\"@\"></iframe>",
    "<img src=x onerror=\"go('@')\">",
    "<img src=x onerror='go(\"@\")'>",
    "<button onclick=@>x</button>",
    "<script>var q = \"@\";</script>",
    "<script>var q = '@'; if (a<b) go()</script>",
    "<script>var q = '<b title=\"@';</script><p class='x'>y</p>",
    "<script>@</script>",
    "<script type=application/json>{\"q\":\"@\"}</script>",
    "<style>a{b:@}</style>",
    "<svg><script>@</script></svg>",
    "<svg><style>@</style></svg>",
    "<math><mtext>@</mtext></math>",
    "<template>@</template>",
    "<noscript>@</noscript>",
    "<select><option>@</option></select>",
    "<a href=\"javascript:void(0)\" onclick=\"menu()\">m</a><p>@</p>",
    "<@>",
    "<p @>x</p>",
];

type Change = fn(&str) -> String;

fn escape(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// What servers do to a value.
const CHANGES: &[Change] = &[
    |v| v.to_string(),
    escape,
    |v| v.replace('<', "&lt;").replace('>', "&gt;"),
    |v| v.replace('"', "&quot;").replace('\'', "&#39;"),
    |v| {
        v.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('<', "\\u003c")
    },
    |v| v.replace(['<', '>'], ""),
    |v| v.replacen('<', "", 1).replacen('>', "", 1),
    |v| v.to_ascii_uppercase(),
    |v| decode_html_entities(v),
    |v| decode_html_entities(v).to_ascii_uppercase(),
    |v| v.replace("class=", "data-c=").replace("id=", "data-i="),
    |v| v.replace("script", ""),
    |v| v.replace(' ', "/"),
    |v| v.replace(' ', "\n"),
    |v| v.replace("(", "&#40;").replace(')', "&#41;"),
    |v| v.replace(':', "&colon;"),
    |v| v.chars().take(40).collect(),
    // Two copies, one of them live.
    |v| format!("{} {v}", escape(v)),
    |v| format!("{} {}", escape(v), v.replace("class=", "data-c=")),
    |v| format!("{}{}", escape(v), v.chars().take(30).collect::<String>()),
];

fn payloads() -> Vec<String> {
    let args = crate::engine_options::EngineOptions::default();
    let mut all: Vec<String> = [
        InjectionContext::Html(None),
        InjectionContext::Attribute(Some(DelimiterType::DoubleQuote)),
        InjectionContext::AttributeUrl(Some(DelimiterType::SingleQuote)),
        InjectionContext::Javascript(Some(DelimiterType::SingleQuote)),
    ]
    .into_iter()
    .flat_map(|context| {
        let mut param = Param::new("q", "", Location::Query);
        param.injection_context = Some(context);
        get_dom_payloads_for_context(&param, &args, &crate::encoding::Selection::all()).unwrap()
    })
    .collect();
    all.sort();
    all.dedup();
    all.extend(
        [
            "\" onfocus=\"[][(![]+[])[+[]]]",
            "'-alert(1)-'",
            "x\" onerror=\"alert(1)",
            "<script>self['ale'+'rt'](1)</script>",
            "java\tscript:alert(1)",
            "java&#115;cript:alert(1)",
        ]
        .map(String::from),
    );
    all
}

/// Leaving the DOM out must never change the answer.
#[test]
fn a_page_that_is_not_parsed_holds_no_evidence() {
    let payloads = payloads();
    // Every 1201st payload for each pair of page and change. All of them pass too,
    // but take minutes.
    let step = 1201;
    let (mut evidence, mut left_out) = (0, 0);
    for (p, page) in PAGES.iter().enumerate() {
        for (c, change) in CHANGES.iter().enumerate() {
            for payload in payloads.iter().skip((p * 7 + c) % step).step_by(step) {
                let html = format!(
                    "<html><body>{}</body></html>",
                    page.replace('@', &change(payload))
                );
                let parsed = classify_dom_evidence_if(true, payload, &html);
                assert_eq!(
                    classify_dom_evidence(payload, &html),
                    parsed,
                    "{payload}\n{html}"
                );
                evidence += usize::from(parsed.is_some());
                left_out += usize::from(!can_hold_evidence(payload, &html));
            }
        }
    }
    assert!(evidence > 100, "{evidence}");
    assert!(left_out > 100, "{left_out}");
}

#[test]
fn an_escaped_echo_is_not_worth_a_dom() {
    let marker = markers::class_marker();
    let payload = format!("\"><svg onload=alert(1) class={marker}>");
    let menu = "<a href=\"javascript:void(0)\" class=menu onclick=\"toggle(this)\">menu</a>";
    let rest = "<script>window.dataLayer = []; function f(a) { return a < 1; }</script>";
    for page in [
        format!("<h1>{}</h1>", escape(&payload)),
        format!("<input value=\"{}\">", escape(&payload)),
        format!(
            "<script>q = \"{}\";</script>",
            payload.replace('<', "\\u003c").replace('"', "\\\"")
        ),
        format!("<a href=\"/s?q=%22%3E%3Csvg%20onload%3Dalert(1)%20class%3D{marker}%3E\">x</a>"),
    ] {
        let page = format!("<html><body>{menu}{page}{rest}</body></html>");
        assert!(!can_hold_evidence(&payload, &page), "{page}");
    }
    let live = format!("<html><body>{menu}<h1>{payload}</h1>{rest}</body></html>");
    assert!(can_hold_evidence(&payload, &live));
}

/// Tags that start in each other would be read over and over.
#[test]
fn overlapping_tags_are_given_up_on() {
    let payload = "<svg onload=alert(1)>";
    let quick = std::time::Instant::now();
    let nested = format!("<a title=\"{}\">", "<b ".repeat(200_000));
    assert!(can_hold_evidence(payload, &nested));
    let open = "<b title=\"".repeat(200_000);
    can_hold_evidence(payload, &open);
    assert!(quick.elapsed() < std::time::Duration::from_secs(5));
}
