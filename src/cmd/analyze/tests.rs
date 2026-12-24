use super::*;

fn input(path: &Path) -> Input {
    Input {
        label: path.to_string_lossy().into_owned(),
        source: Source::File(path.to_path_buf()),
        named: true,
    }
}

/// `(line, column, sink)` of every finding in `text` saved under `name`.
fn flows(name: &str, text: &[u8]) -> Vec<(u32, u32, String)> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    std::fs::write(&path, text).unwrap();
    analyze_input(&input(&path), None)
        .results
        .into_iter()
        .map(|r| {
            let file = r.file.expect("a finding of a file says where it is");
            let sink = r.evidence.rsplit_once("Sink: ").unwrap().1;
            (
                file.line,
                file.column,
                sink.trim_end_matches(')').to_string(),
            )
        })
        .collect()
}

fn text_at(text: &str, line: u32, column: u32) -> &str {
    &text.split('\n').nth(line as usize - 1).unwrap()[column as usize - 1..]
}

#[test]
fn a_flow_is_placed_in_the_file_not_in_its_script() {
    let html = "<!doctype html>\n<body onload=\"document.write(location.hash)\">\n\
        <p>one</p>\n<script>\n  let a = 1;\n  eval(location.hash.slice(1));\n</script>\n\
        <script>document.writeln(location.search)</script>\n\
        <a onclick=\"document.write(&quot;<b>&quot; + location.hash)\">x</a>\n\
        <a href=\"javascript:document.write(location.pathname)\">y</a>";
    let found = flows("page.html", html.as_bytes());
    let sinks: Vec<_> = found.iter().map(|(.., sink)| sink.as_str()).collect();
    assert_eq!(
        sinks,
        [
            "eval",
            "document.writeln",
            "document.write",
            "document.write",
            "document.write"
        ]
    );
    for ((line, column, _), code) in found.iter().zip([
        "eval(location.hash",
        "document.writeln(",
        "document.write(location.hash)",
        "document.write(&quot;",
        "document.write(location.pathname)",
    ]) {
        assert!(
            text_at(html, *line, *column).starts_with(code),
            "{line}:{column} should be at {code}"
        );
    }
    // A byte order mark and Windows line ends do not move anything.
    let saved = format!("\u{feff}{}", html.replace('\n', "\r\n"));
    assert_eq!(flows("page.html", saved.as_bytes()), found);
    // Nor does text in another encoding.
    let mut latin1 = html.as_bytes().to_vec();
    let at = html.find("one").unwrap();
    latin1[at] = 0xe9;
    assert_eq!(flows("page.html", &latin1), found);
}

#[test]
fn the_kind_comes_from_the_extension_then_from_the_text() {
    let js = b"document.write(location.hash)";
    let html = b"<script>document.write(location.hash)</script>";
    for (name, text) in [
        ("a.js", &js[..]),
        ("a.MJS", js),
        ("a.txt", js),
        ("noext", js),
        ("a.html", html),
        ("a.HTM", html),
        ("noext", html),
        ("a.txt", b"<!-- saved --><script>document.write(location.hash)</script>"),
        ("a.js", b"<!-- old\ndocument.write(location.hash)"),
        ("noext", b"<!-- old\ndocument.write(location.hash)"),
        (
            "a.xhtml",
            b"<html xmlns='http://www.w3.org/1999/xhtml'><script>document.write(location.hash)</script></html>",
        ),
        (
            "noext",
            b"<?xml version='1.0'?><html xmlns='http://www.w3.org/1999/xhtml'><script>document.write(location.hash)</script></html>",
        ),
        (
            "a.svg",
            b"<svg xmlns='http://www.w3.org/2000/svg'><script>document.write(location.hash)</script></svg>",
        ),
    ] {
        assert_eq!(flows(name, text).len(), 1, "{name}");
    }
}

#[test]
fn a_directory_is_searched_in_name_order_without_dependencies() {
    let dir = tempfile::tempdir().unwrap();
    for file in [
        "b.js",
        "a/z.html",
        "a/b.txt",
        "node_modules/x/index.js",
        ".cache/x.js",
        "c.min.js",
    ] {
        let path = dir.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, "").unwrap();
    }
    let root = dir.path().to_str().unwrap().to_string();
    let names = |paths: &[String]| -> Vec<(String, bool)> {
        collect_inputs(paths)
            .unwrap()
            .into_iter()
            .map(|input| {
                let name = Path::new(&input.label).strip_prefix(&root).unwrap();
                (name.to_string_lossy().replace('\\', "/"), input.named)
            })
            .collect()
    };
    let found = [("a/z.html", false), ("b.js", false), ("c.min.js", false)];
    assert_eq!(
        names(std::slice::from_ref(&root)),
        found.map(|(name, named)| (name.to_string(), named))
    );
    // A file named first is not listed again by its directory.
    let b = format!("{root}/b.js");
    assert_eq!(
        names(&[b, root.clone()]),
        [("b.js", true), ("a/z.html", false), ("c.min.js", false)]
            .map(|(name, named)| (name.to_string(), named))
    );
    let empty = format!("{root}/.cache/..none");
    assert_eq!(
        collect_inputs(&[empty]).unwrap_err().0,
        error_codes::FILE_READ_ERROR
    );
    std::fs::create_dir(dir.path().join("empty")).unwrap();
    assert_eq!(
        collect_inputs(&[format!("{root}/empty")]).unwrap_err().0,
        error_codes::NO_FILE
    );
}

#[test]
fn the_page_policy_grades_its_flows() {
    let grade = |head: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.html");
        let html = format!(
            "<html><head>{head}</head><body><script>\
             document.body.innerHTML = location.hash</script></body></html>"
        );
        std::fs::write(&path, html).unwrap();
        analyze_input(&input(&path), None).results[0].confidence
    };
    use crate::scanning::result::Confidence;
    assert_eq!(grade(""), Some(Confidence::High));
    assert_eq!(
        grade("<meta http-equiv=Content-Security-Policy content=\"script-src 'self'\">"),
        Some(Confidence::Low)
    );
}

#[test]
fn a_config_file_only_sets_options_the_command_has() {
    let config: crate::config::Config = toml::from_str(
        "[scan]\nformat = \"json\"\nonly_poc = [\"v\"]\nlimit = 1\nmin_confidence = \"high\"\nstate_file = \"s\"",
    )
    .unwrap();
    let args = AnalyzeArgs {
        format: "plain".into(),
        paths: vec!["a.js".into()],
        ..Default::default()
    };
    let report = args.report_args(Default::default(), false, false, Some(&config));
    assert_eq!(report.format, "json");
    assert_eq!(report.min_confidence.as_deref(), Some("high"));
    assert!(report.only_poc.is_empty());
    assert_eq!(report.limit, None);
    assert_eq!(report.state_file, None);
    assert_eq!(report.targets, ["a.js"]);

    let mut explicit = crate::cmd::scan::ExplicitArgs::default();
    explicit.insert("format");
    let report = args.report_args(explicit, false, false, Some(&config));
    assert_eq!(report.format, "plain", "a typed option wins");
}

/// What Windows PowerShell writes with `>`. Read as UTF-8 it has no script.
#[test]
fn utf_16_text_is_read() {
    let page = "<script>document.body.innerHTML = location.hash</script>";
    let units = || page.encode_utf16();
    let little: Vec<u8> = units().flat_map(u16::to_le_bytes).collect();
    let big: Vec<u8> = units().flat_map(u16::to_be_bytes).collect();
    for bytes in [
        [&[0xff, 0xfe], little.as_slice()].concat(),
        [&[0xfe, 0xff], big.as_slice()].concat(),
        little,
        big,
    ] {
        assert_eq!(flows("a.html", &bytes).len(), 1, "{:?}", &bytes[..4]);
        assert!(decode(bytes).ends_with(page));
    }
    assert_eq!(decode(b"a\xe9b".to_vec()), "a\u{fffd}b");
}

#[cfg(unix)]
#[test]
fn a_directory_that_cannot_be_listed_is_reported_and_passed_over() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("b.js"), "").unwrap();
    let closed = dir.path().join("a");
    let mode = |mode| std::fs::set_permissions(&closed, PermissionsExt::from_mode(mode)).unwrap();
    std::fs::create_dir(&closed).unwrap();
    mode(0o000);
    // Root lists it anyway.
    let as_root = std::fs::read_dir(&closed).is_ok();
    let inputs = collect_inputs(&[dir.path().to_string_lossy().into_owned()]);
    let error = read_input(&Source::File(closed.clone())).unwrap_err();
    mode(0o700);
    if !as_root {
        assert_eq!(inputs.unwrap().len(), 2);
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
    }
}
