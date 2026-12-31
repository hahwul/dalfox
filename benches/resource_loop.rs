//! Reproducible offline allocation and timing workloads.
use dalfox::encoding::*;
use dalfox::scanning::ast_dom_analysis::AstDomAnalyzer;
use dalfox::scanning::result::{FileLocation, FindingType, Result as Finding};
// Benchmark the private production search implementation without changing its API.
#[allow(dead_code)]
#[path = "../src/utils/search.rs"]
mod search;
use dalfox::target_parser::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::hint::black_box;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

struct Counted;
static CALLS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
// SAFETY: delegate to System with the original pointers and layouts.
unsafe impl GlobalAlloc for Counted {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(layout.size() as u64, Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        CALLS.fetch_add(1, Relaxed);
        BYTES.fetch_add(size as u64, Relaxed);
        unsafe { System.realloc(ptr, layout, size) }
    }
}
#[global_allocator]
static ALLOCATOR: Counted = Counted;

fn measure<T>(name: &str, iterations: u64, mut run: impl FnMut() -> T) {
    if std::env::var("BENCH_CASE").is_ok_and(|case| !name.contains(&case)) {
        return;
    }
    for _ in 0..3 {
        drop(black_box(run()));
    }
    let mut samples = Vec::with_capacity(7);
    for _ in 0..7 {
        CALLS.store(0, Relaxed);
        BYTES.store(0, Relaxed);
        let start = Instant::now();
        for _ in 0..iterations {
            drop(black_box(run()));
        }
        let ns = start.elapsed().as_nanos() as u64 / iterations;
        samples.push((
            ns,
            CALLS.load(Relaxed) / iterations,
            BYTES.load(Relaxed) / iterations,
        ));
    }
    samples.sort_unstable();
    let (ns, allocations, bytes) = samples[3];
    if std::env::var_os("BENCH_ASSERT_ALLOCATIONS").is_some() {
        let budget = match name {
            "url_plain" | "url_sparse_prefix" | "url_sparse_suffix" | "zwsp_sparse_prefix"
            | "zwsp_sparse_suffix" | "html_markup" | "html_plain" | "htmlpad_markup"
            | "htmlpad_plain" | "fullwidth_markup" | "fullwidth_plain" | "zwsp_markup"
            | "zwsp_plain" | "4url_plain" | "cookie_header" | "document_kind" => Some(1),
            "url_markup" => Some(2),
            "zwsp_dense" => Some(2),
            "4url_markup" | "url_dense" => Some(3),
            "target_simple" | "target_long_query" => Some(3),
            "casefold_search" | "lowercase_borrowed" => Some(0),
            _ => None,
        };
        if let Some(budget) = budget {
            assert!(
                allocations <= budget,
                "{name}: {allocations} allocations exceed budget {budget}"
            );
        }
    }
    println!(
        "{}",
        serde_json::json!({"case":name,"ns":ns,"allocations":allocations,"bytes":bytes})
    );
}

fn main() {
    let markup = "<div class='test' data-q=\"value\">hello & 안녕</div>".repeat(32);
    let plain = "plain_identifier_0123456789".repeat(128);
    for (name, input) in [("markup", &markup), ("plain", &plain)] {
        measure(&format!("url_{name}"), 200, || url_encode(black_box(input)));
        measure(&format!("html_{name}"), 200, || {
            html_entity_encode(black_box(input))
        });
        measure(&format!("htmlpad_{name}"), 200, || {
            html_entity_zero_padded_encode(black_box(input))
        });
        measure(&format!("fullwidth_{name}"), 200, || {
            unicode_fullwidth_encode(black_box(input))
        });
        measure(&format!("zwsp_{name}"), 200, || {
            zero_width_encode(black_box(input))
        });
        measure(&format!("4url_{name}"), 200, || {
            quadruple_url_encode(black_box(input))
        });
        measure(&format!("adaptive_{name}"), 30, || {
            apply_adaptive_encoding(black_box(input), &['<', '"', '('])
        });
    }
    let bases: Vec<_> = (0..64)
        .map(|i| format!("<div title='{i}'>&value</div>"))
        .collect();
    let encoders = [
        "url", "html", "htmlpad", "2url", "3url", "4url", "base64", "unicode", "zwsp",
    ]
    .map(str::to_string);
    measure("encoder_catalog", 10, || {
        apply_encoders_to_payloads(black_box(&bases), &encoders)
    });
    let duplicate_bases = vec!["unchanged".to_string(); 512];
    measure("encoder_none_duplicates", 100, || {
        apply_encoders_to_payloads(black_box(&duplicate_bases), &["none".to_string()])
    });
    let long_url = format!("https://example.test/path?q={}", "value".repeat(8192));
    measure("target_long_query", 50, || {
        parse_target(black_box(&long_url)).unwrap()
    });
    measure("target_simple", 100, || {
        parse_target(black_box("https://example.test/path?q=value")).unwrap()
    });
    let har = serde_json::json!({"log":{"entries":(0..64).map(|i| serde_json::json!({"request":{
        "method":"GET", "url":format!("https://example.test/{i}?q=value"),
        "headers":[{"name":"Accept","value":"text/html"}],"cookies":[{"name":"sid","value":"a"}]
    }})).collect::<Vec<_>>()}})
    .to_string();
    measure("har_import", 20, || parse_har(black_box(&har)).unwrap());
    let postman = serde_json::json!({"info":{"name":"local"},"variable":[{"key":"host","value":"https://example.test"}],
        "item":(0..64).map(|i| serde_json::json!({"name":format!("request {i}"),"request":{"method":"GET","url":format!("{{{{host}}}}/{i}?q=value")}})).collect::<Vec<_>>()}).to_string();
    measure("postman_import", 20, || {
        parse_postman(black_box(&postman), None).unwrap()
    });
    let spec = serde_json::json!({"openapi":"3.0.0","servers":[{"url":"https://example.test"}],
        "paths":(0..64).map(|i| (format!("/path/{i}"),serde_json::json!({"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string"}}]}}))).collect::<serde_json::Map<_,_>>()}).to_string();
    measure("openapi_import", 10, || {
        parse_openapi(black_box(&spec), None).unwrap()
    });
    let raw = format!(
        "POST /path?q=value HTTP/1.1\r\nHost: example.test\r\nContent-Type: application/x-www-form-urlencoded\r\nCookie: {}\r\n\r\nq=value",
        (0..32)
            .map(|i| format!("c{i}=value"))
            .collect::<Vec<_>>()
            .join("; ")
    );
    measure("raw_http_import", 100, || {
        parse_raw_http_request(black_box(&raw)).unwrap()
    });
    let findings: Vec<_> = (0..64)
        .map(|i| {
            Finding::builder(FindingType::Reflected)
                .data("https://example.test/?q=value")
                .param(format!("q{i}"))
                .payload(&markup)
                .evidence(&markup)
                .build()
        })
        .collect();
    measure("markdown_report", 10, || {
        Finding::results_to_markdown(black_box(&findings), false, false)
    });
    measure("sarif_report", 10, || {
        Finding::results_to_sarif(black_box(&findings), false, false)
    });
    let cookies: Vec<_> = (0..64)
        .map(|i| (format!("c{i}"), "value".to_string()))
        .collect();
    measure("cookie_header", 200, || {
        dalfox::utils::http::compose_cookie_header(black_box(&cookies))
    });
    let analyzer = AstDomAnalyzer::new();
    let js = "const q = new URLSearchParams(location.search).get('q'); document.querySelector('#out').innerHTML = q;";
    measure("ast_small", 20, || analyzer.analyze(black_box(js)).unwrap());
    let js = (0..64)
        .map(|i| format!("function f{i}(x) {{ return x + {i}; }}\n"))
        .collect::<String>();
    measure("ast_functions", 5, || {
        analyzer.analyze(black_box(&js)).unwrap()
    });
    // Keep the original workloads first; extra large fixtures must not affect
    // their allocator state or cache residency when comparing the main binary.
    for (name, input) in [
        ("sparse_prefix", format!("<{plain}")),
        ("sparse_suffix", format!("{plain}<")),
        ("dense", "<".repeat(2048)),
    ] {
        measure(&format!("url_{name}"), 200, || {
            url_encode(black_box(&input))
        });
        measure(&format!("zwsp_{name}"), 200, || {
            zero_width_encode(black_box(&input))
        });
    }
    let rejected_entries: Vec<_> = (0..4096)
        .map(|index| {
            serde_json::json!({"request": {
                "method": "GET", "url": format!("ftp://example.test/ignored/{index}")
            }})
        })
        .collect();
    let rejected_har = serde_json::json!({"log": {"entries": rejected_entries}}).to_string();
    let mut sparse_entries = rejected_entries.clone();
    sparse_entries.push(
        serde_json::json!({"request": {"method": "GET", "url": "https://example.test/retained"}}),
    );
    let sparse_har = serde_json::json!({"log": {"entries": sparse_entries}}).to_string();
    measure("har_sparse_import", 10, || {
        parse_har(black_box(&sparse_har)).unwrap()
    });
    measure("har_rejected_import", 10, || {
        parse_har(black_box(&rejected_har))
    });
    let file_findings: Vec<_> = findings
        .iter()
        .cloned()
        .enumerate()
        .map(|(index, mut finding)| {
            finding.file = Some(FileLocation {
                path: format!("./web components/한글/page {index}.js"),
                line: 1,
                column: 1,
            });
            finding
        })
        .collect();
    measure("sarif_file_report", 10, || {
        Finding::results_to_sarif(black_box(&file_findings), false, false)
    });
    let body = "<section>ordinary text with a long unchanged value</section>".repeat(4096);
    measure("casefold_reference", 30, || {
        black_box(&body)
            .to_ascii_lowercase()
            .contains("javascript:")
    });
    measure("casefold_search", 30, || {
        search::contains_ascii_case_insensitive(black_box(&body), "javascript:")
    });
    measure("lowercase_reference", 30, || {
        black_box(&body).to_ascii_lowercase()
    });
    measure("lowercase_borrowed", 30, || {
        search::ascii_lowercase(black_box(&body))
    });
    measure("document_kind", 100, || is_har_content(black_box(&har)));
}
