//! E2E smoke tests for explicit --config path handling.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn unique_temp_dir(label: &str) -> PathBuf {
    // `nanos` alone is not unique: the clock is coarser than that on macOS and
    // Windows, so two tests starting in the same tick got the same path and one
    // read the other's truncated (empty) output file. The sequence number makes
    // the name unique within the process.
    static SEQ: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("time moved backwards")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "dalfox-{label}-{}-{nanos}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("create test temp directory");
    dir
}

fn run_payload_with_config(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .arg("--config")
        .arg(path)
        .args(["payload", "event-handlers"])
        .output()
        .expect("run dalfox with explicit --config")
}

fn run_payload_with_xdg_config_home(xdg_home: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .args(["payload", "event-handlers"])
        .env("XDG_CONFIG_HOME", xdg_home)
        .output()
        .expect("run dalfox with explicit XDG_CONFIG_HOME")
}

/// Run a scan against a deliberately invalid target (rejected before any
/// network I/O) with the output format supplied *only* via `--config`, never on
/// the CLI. stdin is closed so the scan can't block reading piped targets.
fn run_scan_with_config(path: &Path) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .args([
            "--config",
            path.to_str().expect("utf8 path"),
            "scan",
            "not-a-valid-url",
        ])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run dalfox scan with explicit --config")
}

const BANNER_MARK: &str = "████";

fn scan_without_probes() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_dalfox"));
    command
        .args([
            "scan",
            "http://127.0.0.1:1/",
            "--skip-discovery",
            "--skip-mining",
            "--skip-xss-scanning",
            "-S",
        ])
        .stdin(std::process::Stdio::null());
    command
}

#[test]
fn test_scan_report_cannot_overwrite_its_config() {
    let dir = tempfile::tempdir().unwrap();
    let xdg_home = dir.path().join("xdg");
    let implicit_config = xdg_home.join("dalfox/config.toml");
    std::fs::create_dir_all(implicit_config.parent().unwrap()).unwrap();
    let explicit_config = dir.path().join("explicit.toml");
    let alias = dir.path().join("report.json");
    let settings = "[scan]\nformat = 'json'\noutput = 'report.json'\n";
    std::fs::write(&explicit_config, settings).unwrap();
    std::fs::hard_link(&explicit_config, &alias).unwrap();
    let implicit_settings = "[scan]\nformat = 'json'\n";
    std::fs::write(&implicit_config, implicit_settings).unwrap();

    let mut explicit = scan_without_probes();
    explicit.args(["--config", "explicit.toml"]);
    let mut implicit = scan_without_probes();
    implicit.env("XDG_CONFIG_HOME", &xdg_home);
    for (mut command, config, contents, output_override) in [
        (explicit, explicit_config, settings, None),
        (
            implicit,
            implicit_config.clone(),
            implicit_settings,
            Some(implicit_config),
        ),
    ] {
        command.current_dir(dir.path()).arg("--dry-run");
        if let Some(path) = output_override {
            command.arg("--output").arg(path);
        }
        let result = command.output().unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), contents);
        assert_config_write_conflict(
            result,
            "--output and the config file must use separate files",
        );
    }
}

#[test]
fn test_scan_state_file_cannot_replace_empty_config() {
    let config = tempfile::NamedTempFile::new().unwrap();
    let result = scan_without_probes()
        .arg("--config")
        .arg(config.path())
        .args(["--format", "json", "--state-file"])
        .arg(config.path())
        .output()
        .unwrap();
    assert_eq!(std::fs::metadata(config.path()).unwrap().len(), 0);
    assert_config_write_conflict(
        result,
        "--state-file and the config file must use separate files",
    );
}

#[test]
fn test_scan_state_backup_cannot_replace_its_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("resume.bak");
    let state = dir.path().join("resume");
    let contents = "[scan]\nformat = 'json'\n";
    let journal = "{\"dalfox_state\":2,\"version\":\"3.3.0\",\"config_hash\":\"old-config\",\"created\":\"fixture\"}\n";
    std::fs::write(&config, contents).unwrap();
    std::fs::write(&state, journal).unwrap();
    let result = scan_without_probes()
        .current_dir(dir.path())
        .args(["--config", "resume.bak", "--state-file", "resume"])
        .output()
        .unwrap();
    assert_eq!(std::fs::read_to_string(&config).unwrap(), contents);
    assert_eq!(std::fs::read_to_string(&state).unwrap(), journal);
    assert!(result.stdout.is_empty(), "{result:?}");
    assert_eq!(result.status.code(), Some(2), "{result:?}");
    let error: serde_json::Value = serde_json::from_slice(&result.stderr).unwrap();
    assert_eq!(error["code"], "FILE_READ_ERROR");
    assert_eq!(
        error["message"],
        "--state-file backup and the config file must use separate files"
    );
}

#[test]
fn test_scan_report_preserves_a_malformed_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("dalfox/config.toml");
    std::fs::create_dir_all(config.parent().unwrap()).unwrap();
    let contents = "[scan\n";
    std::fs::write(&config, contents).unwrap();

    for explicit in [false, true] {
        let mut command = scan_without_probes();
        command.env("XDG_CONFIG_HOME", dir.path());
        if explicit {
            command.arg("--config").arg(&config);
        }
        let result = command
            .args(["--dry-run", "--format", "jsonl", "--output"])
            .arg(&config)
            .output()
            .unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), contents);
        assert_eq!(result.status.code(), Some(2), "{result:?}");
        let stderr = String::from_utf8(result.stderr).unwrap();
        assert!(stderr.starts_with("Warning: failed to load"), "{stderr}");
        let error: serde_json::Value =
            serde_json::from_str(stderr.lines().last().unwrap()).unwrap();
        assert_eq!(error["code"], "INVALID_INPUT_TYPE");
        assert_eq!(
            error["message"],
            "--output and the config file must use separate files"
        );
    }
}

fn assert_config_write_conflict(result: Output, message: &str) {
    assert_eq!(result.status.code(), Some(2), "{result:?}");
    assert!(result.stdout.is_empty(), "{result:?}");
    let error: serde_json::Value =
        serde_json::from_slice(&result.stderr).unwrap_or_else(|err| panic!("{err}: {result:?}"));
    assert_eq!(error["code"], "INVALID_INPUT_TYPE");
    assert_eq!(error["message"], message);
}

#[cfg(unix)]
#[test]
fn test_empty_home_paths_do_not_create_project_config() {
    let dir = unique_temp_dir("cfg-empty-home");
    let profile = dir.join("profile");

    for userprofile in [Path::new(""), profile.as_path()] {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .current_dir(&dir)
            .env_remove("XDG_CONFIG_HOME")
            .env("HOME", "")
            .env("USERPROFILE", userprofile)
            .arg("--silence")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("run dalfox without a target");

        assert_eq!(output.status.code(), Some(2));
        assert!(!dir.join(".config").exists());
        assert_eq!(
            profile.join(".config/dalfox/config.toml").is_file(),
            !userprofile.as_os_str().is_empty()
        );
    }
    std::fs::remove_dir_all(dir).expect("remove test directory");
}

#[cfg(unix)]
fn native_config_path(dir: &Path, non_utf8_name: &[u8], unicode_name: &str) -> PathBuf {
    use std::ffi::OsStr;
    use std::io::ErrorKind;
    use std::os::unix::ffi::OsStrExt;

    // Some filesystems, including the macOS CI volume, require UTF-8 names.
    // Probe the same directory so we still exercise raw bytes where supported.
    const DARWIN_EILSEQ: i32 = 92;
    let probe = dir.join(OsStr::from_bytes(b"encoding-probe-\xff"));
    match std::fs::create_dir(&probe) {
        Ok(()) => {
            std::fs::remove_dir(&probe).expect("remove encoding probe");
            dir.join(OsStr::from_bytes(non_utf8_name))
        }
        Err(err)
            if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::InvalidData)
                || (cfg!(target_os = "macos") && err.raw_os_error() == Some(DARWIN_EILSEQ)) =>
        {
            dir.join(unicode_name)
        }
        Err(err) => panic!("probe filename encoding support: {err}"),
    }
}

#[cfg(unix)]
#[test]
fn test_native_config_path_is_accepted() {
    let dir = tempfile::tempdir().expect("create test temp directory");
    let path = native_config_path(dir.path(), b"config-\xff.json", "config-café.json");
    let output = run_payload_with_config(&path);

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let contents = std::fs::read(&path).expect("config created at the native path");
    serde_json::from_slice::<serde_json::Value>(&contents).expect("created config is JSON");
}

#[cfg(unix)]
#[test]
fn test_native_default_config_directories_are_accepted() {
    for (variable, config_suffix) in [
        ("XDG_CONFIG_HOME", "dalfox/config.toml"),
        ("HOME", ".config/dalfox/config.toml"),
        ("USERPROFILE", ".config/dalfox/config.toml"),
    ] {
        let dir = tempfile::tempdir().expect("create test temp directory");
        let native_path = native_config_path(dir.path(), b"config-dir-\xff", "config-dir-café");
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .env_remove("XDG_CONFIG_HOME")
            .env_remove("HOME")
            .env_remove("USERPROFILE")
            .env(variable, &native_path)
            .args(["payload", "event-handlers"])
            .output()
            .expect("run dalfox with a native config directory");

        assert!(
            output.status.success(),
            "{variable}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            native_path.join(config_suffix).is_file(),
            "{variable} must supply the native config directory"
        );
    }
}

#[test]
fn test_help_flag_after_separator_does_not_print_banner() {
    let dir = unique_temp_dir("cli-literal-help");
    let path = dir.join("config.toml");
    std::fs::write(&path, "[scan]\n").expect("write empty config");
    let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .arg("--config")
        .arg(&path)
        .args(["scan", "--input-type=file", "--format=json", "--", "-h"])
        .current_dir(&dir)
        .output()
        .expect("run dalfox with a literal -h input path");

    assert_eq!(output.status.code(), Some(2));
    let stderr = serde_json::from_slice::<serde_json::Value>(&output.stderr)
        .expect("missing file emits a JSON error");
    assert_eq!(stderr["code"], "FILE_READ_ERROR");
    assert!(output.stdout.is_empty(), "a literal -h cannot show help");
}

#[test]
fn test_missing_json_config_path_is_created() {
    let dir = unique_temp_dir("cfg-create-json");
    let config_path = dir.join("config.json");
    assert!(!config_path.exists());

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "expected success for missing json config path"
    );
    assert!(config_path.exists(), "json config file should be created");
}

#[test]
fn test_missing_toml_config_path_is_created() {
    let dir = unique_temp_dir("cfg-create-toml");
    let config_path = dir.join("config.toml");
    assert!(!config_path.exists());

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "expected success for missing toml config path"
    );
    assert!(config_path.exists(), "toml config file should be created");
}

#[test]
fn test_missing_config_path_creation_emits_notice_on_stderr() {
    // The missing-path scaffold (asserted above) must not be silent: a typo'd
    // `--config` path would otherwise run with built-in defaults while looking
    // like a successful load. The creation is surfaced on stderr, and stdout
    // stays clean so machine-format output is unaffected.
    let dir = unique_temp_dir("cfg-create-notice");
    let config_path = dir.join("config.toml");
    assert!(!config_path.exists());

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "missing config path should succeed"
    );
    assert!(config_path.exists(), "config file should be created");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("Notice:") && stderr.contains("did not exist"),
        "creation of a missing --config path must emit a stderr notice; stderr was:\n{stderr}"
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !stdout.contains("Notice:"),
        "the creation notice must go to stderr, not stdout; stdout was:\n{stdout}"
    );
}

#[test]
fn test_config_warning_escapes_control_characters_in_keys_and_values() {
    let dir = unique_temp_dir("cfg-control-key");
    let path = dir.join("settings.json");
    std::fs::write(
        &path,
        r#"{"scan":{"line\nbreak\r\u001b":true,"format":"unknown\nformat"}}"#,
    )
    .expect("write config");

    let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .arg("--config")
        .arg(&path)
        .arg("--silence")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run dalfox without a target");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(
        stderr
            .lines()
            .any(|line| line.ends_with(r#"unknown key `scan.line\nbreak\r\x1b` ignored"#)),
        "{stderr:?}"
    );
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("Warning: ") && line.contains(r"unknown\nformat")),
        "{stderr:?}"
    );
    std::fs::remove_dir_all(dir).expect("remove test directory");
}

#[cfg(unix)]
#[test]
fn test_config_notice_escapes_control_characters_in_path() {
    let dir = unique_temp_dir("cfg-control-path");
    let path = dir.join("local\nsettings.json");
    let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .arg("--config")
        .arg(&path)
        .arg("--silence")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run dalfox without a target");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert!(path.is_file());
    assert!(
        stderr
            .lines()
            .any(|line| line.starts_with("Notice: --config ")
                && line.contains(r"local\nsettings.json did not exist")),
        "{stderr:?}"
    );
    std::fs::remove_dir_all(dir).expect("remove test directory");
}

#[test]
fn test_existing_config_path_emits_no_creation_notice() {
    // Control: an existing, valid config file is loaded, not created, so no
    // creation notice fires — the notice is scoped to the scaffold case only.
    let dir = unique_temp_dir("cfg-existing-no-notice");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, "[scan]\nformat = \"plain\"\n").expect("write valid toml config");

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "existing config path should succeed"
    );

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stderr.contains("Notice:"),
        "loading an existing config must not emit a creation notice; stderr was:\n{stderr}"
    );
}

#[test]
fn test_existing_valid_json_config_path_is_parsed() {
    let dir = unique_temp_dir("cfg-existing-json");
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, "{\n  \"scan\": {\"format\": \"json\"}\n}\n")
        .expect("write valid json config");

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "valid existing .json config should parse successfully"
    );
}

#[test]
fn test_existing_valid_toml_config_path_is_parsed() {
    let dir = unique_temp_dir("cfg-existing-toml");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, "[scan]\nformat = \"json\"\n").expect("write valid toml config");

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "valid existing .toml config should parse successfully"
    );
}

#[test]
fn test_json_extension_falls_back_to_toml_content() {
    let dir = unique_temp_dir("cfg-json-fallback");
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, "[scan]\nformat = \"json\"\n").expect("write toml-as-json-ext");

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "toml fallback for .json extension should not fail"
    );
}

#[test]
fn test_toml_extension_falls_back_to_json_content() {
    let dir = unique_temp_dir("cfg-toml-fallback");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, "{\"scan\":{\"format\":\"json\"}}\n")
        .expect("write json-as-toml-ext");

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "json fallback for .toml extension should not fail"
    );
}

#[test]
fn test_broken_config_content_is_non_fatal_for_payload_command() {
    let dir = unique_temp_dir("cfg-broken-content");

    let broken_json = dir.join("broken.json");
    std::fs::write(&broken_json, "{\n").expect("write invalid json/toml");
    let json_output = run_payload_with_config(&broken_json);
    assert!(
        json_output.status.success(),
        "broken .json config should not abort payload command"
    );

    let broken_toml = dir.join("broken.toml");
    std::fs::write(&broken_toml, "{\n").expect("write invalid toml/json");
    let toml_output = run_payload_with_config(&broken_toml);
    assert!(
        toml_output.status.success(),
        "broken .toml config should not abort payload command"
    );
}

#[test]
fn test_json_config_array_warns_and_uses_defaults() {
    let dir = unique_temp_dir("cfg-json-array");
    let config_path = dir.join("config.json");
    std::fs::write(&config_path, r#"[{"silence":true}]"#).expect("write positional JSON config");

    let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .arg("--config")
        .arg(&config_path)
        .arg("payload")
        .output()
        .expect("run dalfox with a malformed config");

    assert!(output.status.success(), "a bad config stays non-fatal");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("invalid JSON config at line 1, column "));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(BANNER_MARK), "expected default banner");
}

#[test]
fn test_unreadable_config_path_is_non_fatal_for_payload_command() {
    let dir = unique_temp_dir("cfg-read-error-dir");
    let output = run_payload_with_config(&dir);
    assert!(
        output.status.success(),
        "directory-as-config read error should not abort payload command"
    );
}

#[test]
fn test_config_set_machine_format_suppresses_banner_on_stdout() {
    // Regression: `is_machine_format` was computed only from CLI args, so a
    // `format = "json"` set in the config file (not via `--format`) left the
    // ASCII banner prepended to the JSON document on stdout, breaking any
    // pipeline that parses dalfox's machine output.
    let dir = unique_temp_dir("cfg-machine-format-banner");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, "[scan]\nformat = \"json\"\n").expect("write json-format config");

    let output = run_scan_with_config(&config_path);
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        !stdout.contains(BANNER_MARK),
        "config-set machine format must suppress the banner; stdout was:\n{stdout}"
    );
    assert!(
        stdout.trim_start().starts_with('{'),
        "config-set json format must emit a clean JSON document; stdout was:\n{stdout}"
    );
    serde_json::from_str::<serde_json::Value>(stdout.trim())
        .expect("config-set json output must parse as JSON");
}

#[test]
fn test_explicit_plain_format_overrides_config_for_banner() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.toml");
    std::fs::write(&config_path, "[scan]\nformat = 'json'\n").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .arg("--config")
        .arg(config_path)
        .args(["scan", "not-a-valid-url", "--format", "plain"])
        .stdin(std::process::Stdio::null())
        .output()
        .unwrap();

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains(BANNER_MARK), "{stdout}");
}

#[test]
fn test_compat_subcommand_silence_suppresses_banner() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        &["url", "not-a-valid-url", "-S"][..],
        &["file", "missing-targets.txt", "-S"],
        &["pipe", "-S"],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
            .args(args)
            .current_dir(dir.path())
            .env("XDG_CONFIG_HOME", dir.path())
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();

        let stdout = String::from_utf8_lossy(&output.stdout);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(!stdout.contains(BANNER_MARK), "{args:?}: {stdout}");
    }
}

#[test]
fn test_config_set_plain_format_keeps_banner() {
    // Control for the regression above: a non-machine format must still print
    // the banner, so the suppression is scoped to machine formats only.
    let dir = unique_temp_dir("cfg-plain-format-banner");
    let config_path = dir.join("config.toml");
    std::fs::write(&config_path, "[scan]\nformat = \"plain\"\n")
        .expect("write plain-format config");

    let output = run_scan_with_config(&config_path);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains(BANNER_MARK),
        "plain format must keep the banner; stdout was:\n{stdout}"
    );
}

#[test]
fn test_default_load_or_init_creates_toml_under_xdg_config_home() {
    let xdg_home = unique_temp_dir("xdg-create");
    let output = run_payload_with_xdg_config_home(&xdg_home);
    assert!(
        output.status.success(),
        "default config init should succeed when no config exists"
    );
    assert!(
        xdg_home.join("dalfox").join("config.toml").exists(),
        "default config.toml should be created under XDG_CONFIG_HOME"
    );
}

#[test]
fn test_default_load_or_init_reads_json_when_toml_missing() {
    let xdg_home = unique_temp_dir("xdg-json-only");
    let dalfox_dir = xdg_home.join("dalfox");
    std::fs::create_dir_all(&dalfox_dir).expect("create dalfox config dir");
    std::fs::write(
        dalfox_dir.join("config.json"),
        "{\n  \"scan\": {\"format\": \"json\"}\n}\n",
    )
    .expect("write json config");

    let output = run_payload_with_xdg_config_home(&xdg_home);
    assert!(
        output.status.success(),
        "json config should be read when toml is missing"
    );
}

#[test]
fn test_default_load_or_init_prefers_toml_over_json() {
    let xdg_home = unique_temp_dir("xdg-toml-priority");
    let dalfox_dir = xdg_home.join("dalfox");
    std::fs::create_dir_all(&dalfox_dir).expect("create dalfox config dir");
    std::fs::write(
        dalfox_dir.join("config.toml"),
        "[scan]\nformat = \"jsonl\"\n",
    )
    .expect("write toml config");
    std::fs::write(
        dalfox_dir.join("config.json"),
        "{\n  \"scan\": {\"format\": \"json\"}\n}\n",
    )
    .expect("write json config");

    let output = run_payload_with_xdg_config_home(&xdg_home);
    assert!(
        output.status.success(),
        "toml config should be preferred over json when both exist"
    );
}

#[cfg(unix)]
#[test]
fn test_broken_default_toml_symlink_warns_when_json_exists() {
    use std::os::unix::fs::symlink;

    for target in ["config.toml", "missing.toml"] {
        let xdg_home = unique_temp_dir("xdg-broken-toml-link");
        let dalfox_dir = xdg_home.join("dalfox");
        std::fs::create_dir_all(&dalfox_dir).expect("create dalfox config dir");
        symlink(target, dalfox_dir.join("config.toml")).expect("create config symlink");
        std::fs::write(
            dalfox_dir.join("config.json"),
            r#"{"scan":{"silence":true}}"#,
        )
        .expect("write lower-priority JSON config");

        let output = run_payload_with_xdg_config_home(&xdg_home);
        assert!(
            output.status.success(),
            "an unreadable config stays non-fatal"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("failed to load config") && stderr.contains("config.toml"),
            "expected a warning naming the selected config, got:\n{stderr}"
        );
    }
}

#[test]
fn test_malformed_default_config_warns_without_echoing_values() {
    // One wrong-typed value discards the whole implicit config file, so the
    // run silently reverts every other setting. The warning must name the file
    // and line, and must not quote the value (a mistyped `proxy` / `headers`
    // would print its credential).
    let xdg_home = unique_temp_dir("xdg-malformed");
    let dalfox_dir = xdg_home.join("dalfox");
    std::fs::create_dir_all(&dalfox_dir).expect("create dalfox config dir");
    std::fs::write(
        dalfox_dir.join("config.toml"),
        "[scan]\nsilence = true\nworkers = \"hunter2-secret\"\n",
    )
    .expect("write malformed toml config");

    let output = run_payload_with_xdg_config_home(&xdg_home);
    assert!(output.status.success(), "a bad config stays non-fatal");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("failed to load config")
            && stderr.contains("config.toml")
            && stderr.contains("line 3"),
        "stderr must name the file and line, got:\n{stderr}"
    );
    assert!(
        !stderr.contains("hunter2-secret"),
        "the warning must not echo config values, got:\n{stderr}"
    );
}

#[test]
fn test_invalid_config_urls_and_regex_warn_without_echoing_values() {
    let dir = unique_temp_dir("cfg-invalid-values");
    let config_path = dir.join("config.toml");
    std::fs::write(
        &config_path,
        r#"[scan]
base_url = "invalid-base?token=base-config-secret"
session_check_url = "relative-session?token=session-url-secret"
session_check = "(session-regex-secret"
"#,
    )
    .expect("write invalid config values");

    let output = run_payload_with_config(&config_path);
    assert!(output.status.success(), "invalid fields stay non-fatal");
    let stderr = String::from_utf8_lossy(&output.stderr);
    for field in ["base_url", "session_check_url", "session_check"] {
        assert!(
            stderr.contains(&format!("config scan.{field}:")),
            "{stderr}"
        );
    }
    assert!(!stderr.contains("-secret"), "{stderr}");
}

#[test]
fn test_uncreatable_config_path_warns_instead_of_claiming_creation() {
    // A `--config` path whose parent is a regular file cannot be created.
    let dir = unique_temp_dir("cfg-uncreatable");
    let blocker = dir.join("not-a-directory");
    std::fs::write(&blocker, b"x").expect("write blocking regular file");
    let config_path = blocker.join("config.toml");

    let output = run_payload_with_config(&config_path);
    assert!(
        output.status.success(),
        "an uncreatable config path should still run on built-in defaults"
    );
    assert!(!config_path.exists(), "nothing should have been created");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("could not be created"),
        "a failed scaffold must say so; stderr was:\n{stderr}"
    );
    assert!(
        !stderr.contains("created it with a default template"),
        "a failed scaffold must not claim the file was created; stderr was:\n{stderr}"
    );
}

#[test]
fn test_payload_json_emits_a_parseable_document_without_the_banner() {
    // `dalfox payload --json` with no selector printed the prose summary *and*
    // the ASCII banner: the flag was a silent no-op on that path, and stdout
    // could not be parsed at all. A selector already suppressed the banner;
    // `--json` did not.
    let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .args(["payload", "--json"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run dalfox payload --json");
    let stdout = String::from_utf8_lossy(&output.stdout);

    assert!(
        !stdout.contains(BANNER_MARK),
        "payload --json must suppress the banner; stdout was:\n{stdout}"
    );
    let doc: serde_json::Value =
        serde_json::from_str(stdout.trim()).expect("payload --json must emit a JSON document");
    assert!(
        doc["selectors"].as_array().is_some_and(|a| !a.is_empty()),
        "the summary document must list the selectors; got {doc}"
    );
    assert!(
        doc["counts"]["javascript"].as_u64().is_some_and(|n| n > 0),
        "the summary document must carry the per-selector counts; got {doc}"
    );
}

#[test]
fn test_payload_without_json_keeps_the_human_summary() {
    // The control: the prose form is the default and must not change.
    let output = Command::new(env!("CARGO_BIN_EXE_dalfox"))
        .args(["payload"])
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run dalfox payload");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Provide a selector to list payloads"));
    assert!(serde_json::from_str::<serde_json::Value>(stdout.trim()).is_err());
}
