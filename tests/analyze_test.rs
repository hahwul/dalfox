//! `dalfox analyze` run as a command: what it prints and how it exits.

use std::path::Path;
use std::process::{Command, Output, Stdio};

struct Site(tempfile::TempDir);

impl Site {
    fn new(files: &[(&str, &str)]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("dalfox.toml"), "").unwrap();
        for (name, text) in files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        self.0.path()
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .current_dir(self.path())
            .args(["--config", "dalfox.toml", "analyze"])
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    }

    fn json(&self, args: &[&str]) -> (Option<i32>, serde_json::Value) {
        let output = self.run(&[args, &["-f", "json"]].concat());
        let report = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|e| panic!("{args:?}: {e}: {output:?}"));
        (output.status.code(), report)
    }
}

const FLOW: &str = "const p = new URLSearchParams(location.search);\n\
    document.querySelector('#out').innerHTML = p.get('q');\n";

#[test]
fn a_saved_site_is_reported_file_by_file() {
    let site = Site::new(&[
        (
            "site/index.html",
            "<script src=js/app.js></script><p>ok</p>",
        ),
        ("site/js/app.js", FLOW),
        ("site/js/broken.js", "if (("),
    ]);
    let (code, report) = site.json(&["site", "--url", "https://shop.test/list?page=2"]);
    assert_eq!(code, Some(1));
    let finding = &report["findings"][0];
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(finding["type"], "A");
    assert_eq!(finding["param"], "q");
    assert!(
        finding["data"]
            .as_str()
            .unwrap()
            .starts_with("https://shop.test/list?page=2&q=%3Cimg"),
        "{finding}"
    );
    let file = Path::new("site").join("js").join("app.js");
    assert!(
        finding["evidence"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{}:2:1 - ", file.display())),
        "{finding}"
    );
    let meta = &report["meta"];
    assert_eq!(meta["total_requests"], 0);
    let status: Vec<_> = meta["target_summary"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| (row["status"].as_str().unwrap(), row["error_code"].as_str()))
        .collect();
    assert_eq!(
        status,
        [
            ("clean", None),
            ("findings", None),
            ("skipped", Some("PARSE_ERROR"))
        ]
    );
}

/// A production bundle: more than the 512 KiB a script of one response may
/// have, and a flow at its very end.
#[test]
fn a_bundle_is_read_to_its_end() {
    let filler = "function a(b, c) { return b + c }\n".repeat(110_000);
    let bundle = format!("{filler}{FLOW}");
    assert!(bundle.len() > 3 << 20 && bundle.len() < 4 << 20);
    let site = Site::new(&[
        ("app.js", &bundle),
        ("page.html", &format!("<script>{bundle}</script>")),
    ]);
    for file in ["app.js", "page.html"] {
        let (code, report) = site.json(&[file]);
        assert_eq!(code, Some(1), "{file}: {}", report["meta"]);
        assert_eq!(report["findings"].as_array().map(Vec::len), Some(1));
        let evidence = report["findings"][0]["evidence"].as_str().unwrap();
        assert!(
            evidence.starts_with(&format!("{file}:110002:")),
            "{evidence}"
        );
    }
}

/// The scanned page writes the script: neither the number of its flows nor a
/// kilobyte of casts may keep the scan busy.
#[test]
fn a_script_written_to_be_slow_is_bounded() {
    let flows = "x.innerHTML=location.hash;".repeat(160_000);
    let casts = format!(
        "x={}a{}",
        "a satisfies (b|typeof import(({[".repeat(40),
        "]}))".repeat(40)
    );
    let twice = format!("x={}a{}", "(a=".repeat(300), ")".repeat(300));
    let read_again = format!("{twice};").repeat(120);
    let parameters: Vec<String> = (0..500).map(|i| format!("p{i}")).collect();
    let walked_again = format!(
        "function f({}){{{}}}\n{FLOW}",
        parameters.join(","),
        "g(a,b);".repeat(3000)
    );
    let page = format!("<script>{walked_again}</script>");
    let site = Site::new(&[
        ("walked_again.js", &walked_again),
        ("walked_again.html", &page),
        ("flows.js", &flows),
        ("casts.js", &casts),
        ("read_again.js", &read_again),
    ]);
    let started = std::time::Instant::now();
    let (code, report) = site.json(&["flows.js"]);
    assert_eq!(code, Some(1));
    assert_eq!(report["findings"].as_array().map(Vec::len), Some(1000));
    // The other 159,000 are left out, and the report says so.
    assert_eq!(report["meta"]["ast_skipped"]["reasons"]["work"], 1);
    for file in ["casts.js", "read_again.js"] {
        let (code, report) = site.json(&[file]);
        assert_eq!(code, Some(2), "{report}");
        let row = &report["meta"]["target_summary"][0];
        assert_eq!(row["error_code"], "PARSE_ERROR", "{row}");
    }
    // Walked once per parameter: the flow after it is not reached.
    for file in ["walked_again.js", "walked_again.html"] {
        let (code, report) = site.json(&[file]);
        assert_eq!(code, Some(2), "{report}");
        let row = &report["meta"]["target_summary"][0];
        assert_eq!(row["status"], "incomplete", "{row}");
        assert_eq!(row["ast_skipped"]["reasons"]["work"], 1, "{row}");
    }
    let taken = started.elapsed();
    assert!(taken.as_secs() < 60, "{taken:?}");
}

/// "Nothing found" has to mean the file was read.
#[test]
fn a_file_that_was_not_read_is_not_clean() {
    let large = format!("{}\n{FLOW}", "var x = 1;\n".repeat(400_000));
    let site = Site::new(&[
        ("clean.js", "let a = 1;"),
        ("broken.js", "if (("),
        ("large.js", &large),
        ("template.html", "<script>if ({{ x }}) (</script>"),
        ("vendor/large.js", &large),
        ("vendor/clean.js", "let a = 1;"),
        ("only/large.js", &large),
    ]);
    for (args, want) in [
        (&["clean.js"][..], 0),
        (&["broken.js"], 2),
        (&["large.js"], 2),
        (&["template.html"], 2),
        (&["clean.js", "broken.js"], 2),
        (&["missing.js"], 2),
        // Passed over in a directory, unless nothing is left.
        (&["vendor"], 0),
        (&["only"], 2),
    ] {
        let output = site.run(args);
        assert_eq!(output.status.code(), Some(want), "{args:?}: {output:?}");
    }
    let (_, report) = site.json(&["vendor"]);
    let row = &report["meta"]["target_summary"][1];
    assert_eq!(row["error_code"], "INPUT_TOO_LARGE");
    assert_eq!(row["ast_skipped"]["reasons"]["size"], 1);
}

#[test]
fn a_script_can_be_piped_in() {
    let site = Site::new(&[("app.js", FLOW)]);
    for args in [&[][..], &["-"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .current_dir(site.path())
            .args(["--config", "dalfox.toml", "analyze", "-S"])
            .args(args)
            .stdin(std::fs::File::open(site.path().join("app.js")).unwrap())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("File: stdin:2:1"), "{text}");
    }
}

#[test]
fn sarif_points_at_the_line_in_the_repository() {
    let site = Site::new(&[("src/my app.js", FLOW)]);
    let output = site.run(&["src", "-f", "sarif"]);
    let sarif: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let place = &sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"];
    assert_eq!(place["artifactLocation"]["uri"], "src/my%20app.js");
    assert_eq!(place["region"]["startLine"], 2);
    assert_eq!(place["region"]["startColumn"], 1);
}

/// With `--url` every file has the same address, so the file has to be part of
/// what makes a finding known.
#[test]
fn a_baseline_tells_files_apart_and_survives_moved_lines() {
    let site = Site::new(&[("a.js", FLOW)]);
    let url = ["--url", "https://shop.test/"];
    let run = |args: &[&str]| site.json(&[args, &url].concat());
    let saved = site.run(&[&["a.js", "-f", "json", "-o", "old.json"], &url[..]].concat());
    assert_eq!(saved.status.code(), Some(1));

    std::fs::write(site.path().join("a.js"), format!("\n\n{FLOW}")).unwrap();
    let (code, report) = run(&["a.js", "--baseline", "old.json"]);
    assert_eq!(code, Some(0), "{report}");

    std::fs::write(site.path().join("b.js"), FLOW).unwrap();
    let (code, report) = run(&["a.js", "b.js", "--baseline", "old.json"]);
    assert_eq!(code, Some(1), "{report}");
    assert_eq!(report["meta"]["baseline"]["new"], 1);
}

#[test]
fn bad_input_is_refused_before_anything_is_written() {
    let site = Site::new(&[("app.js", FLOW), ("empty/readme.md", "")]);
    for args in [
        &["app.js", "-o", "app.js"][..],
        &["app.js", "--url", "/list"],
        &["app.js", "-o", "missing/out.json"],
        &["empty"],
    ] {
        let output = site.run(args);
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
    }
    let kept = std::fs::read_to_string(site.path().join("app.js")).unwrap();
    assert_eq!(kept, FLOW);
}

/// `curl … | dalfox analyze` with a download that failed.
#[test]
fn an_empty_stdin_is_not_a_clean_result() {
    let (code, report) = Site::new(&[]).json(&["-"]);
    assert_eq!(code, Some(2), "{report}");
    assert_eq!(report["meta"]["target_summary"][0]["status"], "skipped");
}

#[test]
fn a_page_whose_scripts_are_elsewhere_says_so() {
    let site = Site::new(&[
        (
            "page.html",
            "<script src=a.js></script><script src=b.js></script>",
        ),
        ("a.js", "let a = 1;"),
    ]);
    let log = |args: &[&str]| {
        let output = site.run(args);
        assert_eq!(output.status.code(), Some(0), "{output:?}");
        [output.stdout, output.stderr]
            .map(|text| String::from_utf8(text).unwrap())
            .concat()
    };
    let alone = log(&["page.html"]);
    assert!(alone.contains("loads 2 script(s)"), "{alone}");
    let with_scripts = log(&["page.html", "a.js"]);
    assert!(!with_scripts.contains("script(s)"), "{with_scripts}");
}

/// Refused before the parser, which has no limit of its own.
#[test]
fn a_script_nested_too_deeply_is_not_clean() {
    let nested = format!("x = {}1{};", "(".repeat(20_000), ")".repeat(20_000));
    let page = format!("<script>{nested}</script>");
    let site = Site::new(&[("deep.js", &nested), ("deep.html", &page)]);
    for file in ["deep.js", "deep.html"] {
        let (code, report) = site.json(&[file]);
        assert_eq!(code, Some(2), "{report}");
        let row = &report["meta"]["target_summary"][0];
        assert_ne!(row["status"], "clean", "{row}");
        assert_eq!(row["ast_skipped"]["reasons"]["nesting"], 1, "{row}");
    }
}
