use serde_json::Value;
use std::process::{Command, Output, Stdio};

fn dalfox(config_home: &tempfile::TempDir) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dalfox"));
    command
        .env("XDG_CONFIG_HOME", config_home.path())
        .stdin(Stdio::null());
    command
}

fn stderr_records(output: &Output) -> Vec<Value> {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    std::str::from_utf8(&output.stderr)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn early_argument_diagnostics_are_json_and_do_not_quote_argument_values() {
    let directory = tempfile::tempdir().unwrap();
    let output = dalfox(&directory)
        .args(["--json-diagnostics", "scan", "--format", "private-value"])
        .output()
        .unwrap();
    let records = stderr_records(&output);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["level"], "error");
    assert_eq!(records[0]["code"], "CLI_ARGUMENT_ERROR");
    assert!(!String::from_utf8_lossy(&output.stderr).contains("private-value"));
    assert!(!directory.path().join("dalfox").exists());
}

#[test]
fn completion_rejects_missing_and_unsupported_shells() {
    let directory = tempfile::tempdir().unwrap();
    let cases: [(&[&str], Option<&str>); 2] = [
        (&["--json-diagnostics", "completion"], None),
        (
            &["--json-diagnostics", "completion", "imaginary-shell"],
            Some("imaginary-shell"),
        ),
    ];
    for (args, unsupported) in cases {
        let output = dalfox(&directory).args(args).output().unwrap();
        let records = stderr_records(&output);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["level"], "error");
        assert_eq!(records[0]["code"], "CLI_ARGUMENT_ERROR");
        if let Some(shell) = unsupported {
            assert!(!String::from_utf8_lossy(&output.stderr).contains(shell));
        }
    }
}

#[test]
fn config_notice_and_missing_input_use_the_same_diagnostic_format() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("missing.toml");
    let output = dalfox(&directory)
        .args(["scan", "--json-diagnostics", "--format", "json", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    let records = stderr_records(&output);
    assert_eq!(records.len(), 2);
    assert_eq!(records[0]["level"], "notice");
    assert_eq!(records[0]["code"], "CONFIG_CREATED");
    assert_eq!(records[1]["level"], "error");
    assert_eq!(records[1]["code"], "NO_TARGETS");
    assert!(config.is_file());
}

#[test]
fn strict_config_checks_before_creating_files_or_dispatching() {
    let directory = tempfile::tempdir().unwrap();
    let missing_parent = directory.path().join("missing");
    let output = dalfox(&directory)
        .args([
            "--json-diagnostics",
            "--strict-config",
            "completion",
            "bash",
            "--config",
        ])
        .arg(missing_parent.join("config.toml"))
        .output()
        .unwrap();
    let records = stderr_records(&output);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["level"], "error");
    assert_eq!(records[0]["code"], "CONFIG_LOAD_FAILED");
    assert!(!missing_parent.exists());
}

#[test]
fn strict_config_rejects_parse_errors_unknown_keys_and_invalid_values() {
    let directory = tempfile::tempdir().unwrap();
    let config = directory.path().join("config.toml");
    for (contents, expected_codes) in [
        ("[scan\n", vec!["CONFIG_LOAD_FAILED"]),
        (
            "[scan]\nsilnce = true\nformat = 'unsupported'\n",
            vec!["CONFIG_UNKNOWN_KEY", "CONFIG_INVALID_VALUE"],
        ),
    ] {
        std::fs::write(&config, contents).unwrap();
        let output = dalfox(&directory)
            .args(["--json-diagnostics", "scan", "--strict-config", "--config"])
            .arg(&config)
            .output()
            .unwrap();
        let records = stderr_records(&output);
        let codes: Vec<_> = records
            .iter()
            .map(|r| r["code"].as_str().unwrap())
            .collect();
        assert_eq!(codes, expected_codes);
        assert!(records.iter().all(|r| r["level"] == "error"));
        assert_eq!(std::fs::read_to_string(&config).unwrap(), contents);
    }
}

#[test]
fn strict_config_requires_an_explicit_file_and_accepts_valid_settings() {
    let directory = tempfile::tempdir().unwrap();
    let missing_argument = dalfox(&directory)
        .args(["--json-diagnostics", "scan", "--strict-config"])
        .output()
        .unwrap();
    assert_eq!(
        stderr_records(&missing_argument)[0]["code"],
        "CLI_ARGUMENT_ERROR"
    );

    let config = directory.path().join("config.json");
    std::fs::write(&config, r#"{"scan":{"format":"json"}}"#).unwrap();
    let valid = dalfox(&directory)
        .args(["--json-diagnostics", "--config"])
        .arg(config)
        .args(["scan", "--strict-config"])
        .output()
        .unwrap();
    let records = stderr_records(&valid);
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["code"], "NO_TARGETS");

    let help = dalfox(&directory)
        .args(["--json-diagnostics", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(help.stderr.is_empty());
    assert!(String::from_utf8_lossy(&help.stdout).contains("--json-diagnostics"));
}
